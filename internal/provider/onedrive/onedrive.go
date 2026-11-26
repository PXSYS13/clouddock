package onedrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIBaseURL     = "https://graph.microsoft.com/v1.0"
	defaultTokenURL       = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
	defaultDrivePath      = "/me/drive"
	defaultChunkThreshold = 4 << 20        // 4 MiB simple PUT limit per Graph API spec
	chunkAlignment        = 320 * 1024     // 320 KiB alignment required by Graph API upload sessions
	defaultChunkSize      = 5 * 320 * 1024 // 1.6 MiB (multiple of 320 KiB per Graph API spec)
	maxListPages          = 10000

	metaTimeout      = 60 * time.Second
	tokenRefreshSkew = 30 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by Microsoft OneDrive Graph REST API v1.0.
type Provider struct {
	id             string
	apiBaseURL     string
	tokenURL       string
	drivePath      string
	rootPrefix     string
	chunkThreshold int64
	chunkSize      int64
	allowedHosts   []string

	metaClient *http.Client
	ioClient   *http.Client
	oauth      *tokenManager
}

type tokenManager struct {
	mu           sync.Mutex
	client       *http.Client
	tokenURL     string
	clientID     string
	clientSecret string
	accessToken  string
	refreshToken string
	expiry       time.Time
	now          func() time.Time
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

type driveResponse struct {
	ID    string `json:"id"`
	Quota struct {
		Total     int64  `json:"total"`
		Used      int64  `json:"used"`
		Remaining *int64 `json:"remaining"`
		Deleted   int64  `json:"deleted"`
		State     string `json:"state"`
	} `json:"quota"`
}

type driveItem struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Size                 int64  `json:"size"`
	ETag                 string `json:"eTag"`
	CTag                 string `json:"cTag"`
	LastModifiedDateTime string `json:"lastModifiedDateTime"`
	Folder               *struct {
		ChildCount int64 `json:"childCount"`
	} `json:"folder"`
	File *struct {
		MimeType string `json:"mimeType"`
		Hashes   struct {
			QuickXorHash string `json:"quickXorHash"`
			SHA1Hash     string `json:"sha1Hash"`
			SHA256Hash   string `json:"sha256Hash"`
		} `json:"hashes"`
	} `json:"file"`
	FileSystemInfo *struct {
		LastModifiedDateTime string `json:"lastModifiedDateTime"`
	} `json:"fileSystemInfo"`
	ParentReference *struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	} `json:"parentReference"`
}

type childrenResponse struct {
	Value    []driveItem `json:"value"`
	NextLink string      `json:"@odata.nextLink"`
}

type uploadSessionResponse struct {
	UploadURL          string `json:"uploadUrl"`
	ExpirationDateTime string `json:"expirationDateTime"`
}

type graphErrorResponse struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// New constructs a Microsoft OneDrive Graph API v1.0 StorageProvider using NetTransport for all egress.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: transport is required", domain.ErrInvalidInput)
	}

	apiBase := strings.TrimRight(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL), "/")
	tokenURL := strings.TrimRight(cfgValue(cfg.Config, "token_url", defaultTokenURL), "/")

	for _, rawURL := range []string{apiBase, tokenURL} {
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, err
		}
	}

	drivePath, err := normalizeDrivePath(cfgValue(cfg.Config, "drive_path", defaultDrivePath))
	if err != nil {
		return nil, err
	}

	chunkThreshold := int64(defaultChunkThreshold)
	if raw := strings.TrimSpace(cfg.Config["chunk_threshold"]); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("%w: invalid chunk_threshold %q", domain.ErrInvalidInput, raw)
		}
		chunkThreshold = v
	}

	chunkSize := int64(defaultChunkSize)
	if raw := strings.TrimSpace(cfg.Config["chunk_size"]); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 || v%chunkAlignment != 0 {
			return nil, fmt.Errorf("%w: invalid chunk_size %q (must be a positive multiple of %d)", domain.ErrInvalidInput, raw, chunkAlignment)
		}
		chunkSize = v
	}

	rawPrefix := cfg.Config["root_prefix"]
	if rawPrefix == "" {
		rawPrefix = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("onedrive: invalid root_prefix: %w", err)
	}

	metaClient := transport.HTTPClient(cfg.ID, metaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:             cfg.ID,
		apiBaseURL:     apiBase,
		tokenURL:       tokenURL,
		drivePath:      drivePath,
		rootPrefix:     rootPrefix,
		chunkThreshold: chunkThreshold,
		chunkSize:      chunkSize,
		allowedHosts:   computeAllowedHosts(apiBase, tokenURL),
		metaClient:     metaClient,
		ioClient:       ioClient,
		oauth:          newTokenManager(metaClient, tokenURL, cfg.Config["client_id"], creds),
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderOneDrive }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
		NativeHashes:       []domain.HashAlgo{domain.HashQuickXor},
		ChunkSize:          p.chunkSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	p.metaClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	endpoint := p.apiBaseURL + p.drivePath
	var dr driveResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &dr); err != nil {
		return domain.Quota{}, err
	}

	total := int64(-1)
	free := int64(-1)
	if dr.Quota.Total > 0 {
		total = dr.Quota.Total
		if dr.Quota.Remaining != nil {
			free = max(*dr.Quota.Remaining, 0)
		} else {
			free = max(total-dr.Quota.Used, 0)
		}
	} else if dr.Quota.Remaining != nil {
		free = max(*dr.Quota.Remaining, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  dr.Quota.Used,
		FreeBytes:  free,
		TrashBytes: dr.Quota.Deleted,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return domain.Entry{}, err
	}

	item, err := p.getItemByPath(ctx, fullRel)
	if err != nil {
		return domain.Entry{}, err
	}
	if fullRel == "" {
		entry := itemToEntry("", item)
		entry.Path = ""
		entry.Name = ""
		entry.IsDir = true
		entry.Size = 0
		return entry, nil
	}
	return itemToEntry(rel, item), nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return nil, err
	}

	type queueItem struct {
		relDir  string
		fullDir string
		depth   int
	}

	queue := []queueItem{{
		relDir:  rel,
		fullDir: fullRel,
		depth:   1,
	}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		children, err := p.listChildrenByPath(ctx, cur.fullDir)
		if err != nil {
			return nil, err
		}

		for _, item := range children {
			if item.Name == "" || strings.ContainsAny(item.Name, `/\`) {
				continue
			}
			if _, err := provider.ValidateRelPath(item.Name); err != nil {
				continue
			}
			childRel, err := provider.JoinRel(cur.relDir, item.Name)
			if err != nil {
				continue
			}
			childFull, err := provider.JoinRel(cur.fullDir, item.Name)
			if err != nil {
				continue
			}

			entry := itemToEntry(childRel, item)
			out = append(out, entry)

			if entry.IsDir && opts.Recursive && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				queue = append(queue, queueItem{
					relDir:  childRel,
					fullDir: childFull,
					depth:   cur.depth + 1,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	item, err := p.getItemByPath(ctx, fullRel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if item.Folder != nil {
		return nil, domain.Entry{}, fmt.Errorf("%w: %s is a directory", domain.ErrInvalidInput, rel)
	}
	entry := itemToEntry(rel, item)

	endpoint := p.pathURL(fullRel, "/content")
	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, err
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		defer resp.Body.Close()
		return nil, domain.Entry{}, mapGraphError(resp)
	}
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("onedrive open: skip offset: %w", err)
		}
	}
	return resp.Body, entry, nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: reader is nil", domain.ErrInvalidInput)
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return domain.Entry{}, err
	}

	h := sha256.New()
	tr := io.TeeReader(r, h)

	if size >= 0 && size <= p.chunkThreshold {
		buf := make([]byte, min(size+1, p.chunkThreshold+1))
		n, readErr := readChunk(tr, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("onedrive put: read payload: %w", readErr)
		}
		if errors.Is(readErr, io.EOF) && int64(n) <= p.chunkThreshold {
			gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
			if err != nil {
				return domain.Entry{}, err
			}
			entry, err := p.putSimple(ctx, rel, fullRel, buf[:n], opts)
			if err != nil {
				return domain.Entry{}, err
			}
			if err := verifyServerSHA256(rel, &entry, gotHex); err != nil {
				return domain.Entry{}, err
			}
			return entry, nil
		}
		// Stream exceeded declared size: spool to a 0600 temp file so total length is known without unbounded RAM.
		spoolFile, totalSize, cleanup, err := spoolToTempFile(buf[:n], tr)
		buf = nil
		if err != nil {
			return domain.Entry{}, fmt.Errorf("onedrive put: spool payload: %w", err)
		}
		defer cleanup()

		gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
		if err != nil {
			return domain.Entry{}, err
		}
		entry, err := p.putSession(ctx, rel, fullRel, spoolFile, totalSize, nil, "", opts)
		if err != nil {
			return domain.Entry{}, err
		}
		if err := verifyServerSHA256(rel, &entry, gotHex); err != nil {
			return domain.Entry{}, err
		}
		return entry, nil
	}

	if size < 0 {
		// Unknown size: probe up to chunkThreshold+1 lazily to avoid upfront 4 MiB allocation for tiny files.
		var probe bytes.Buffer
		n, copyErr := io.CopyN(&probe, tr, p.chunkThreshold+1)
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("onedrive put: read payload: %w", copyErr)
		}
		if errors.Is(copyErr, io.EOF) && n <= p.chunkThreshold {
			gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
			if err != nil {
				return domain.Entry{}, err
			}
			entry, err := p.putSimple(ctx, rel, fullRel, probe.Bytes(), opts)
			if err != nil {
				return domain.Entry{}, err
			}
			if err := verifyServerSHA256(rel, &entry, gotHex); err != nil {
				return domain.Entry{}, err
			}
			return entry, nil
		}
		spoolFile, totalSize, cleanup, err := spoolToTempFile(probe.Bytes(), tr)
		probe.Reset()
		if err != nil {
			return domain.Entry{}, fmt.Errorf("onedrive put: spool payload: %w", err)
		}
		defer cleanup()

		gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
		if err != nil {
			return domain.Entry{}, err
		}
		entry, err := p.putSession(ctx, rel, fullRel, spoolFile, totalSize, nil, "", opts)
		if err != nil {
			return domain.Entry{}, err
		}
		if err := verifyServerSHA256(rel, &entry, gotHex); err != nil {
			return domain.Entry{}, err
		}
		return entry, nil
	}

	// Known large size (> chunkThreshold): stream directly in chunkSize blocks via Resumable Upload Session.
	entry, err := p.putSession(ctx, rel, fullRel, tr, size, h, opts.ExpectedSHA256, opts)
	if err != nil {
		return domain.Entry{}, err
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if err := verifyServerSHA256(rel, &entry, gotHex); err != nil {
		return domain.Entry{}, err
	}
	return entry, nil
}

func (p *Provider) putSimple(ctx context.Context, rel, fullRel string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	endpoint := p.pathURL(fullRel, "/content")
	if !opts.Overwrite {
		endpoint += "?@microsoft.graph.conflictBehavior=fail"
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = int64(len(data))
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapGraphError(resp)
	}

	var item driveItem
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&item); err != nil {
		return domain.Entry{}, fmt.Errorf("onedrive put: decode response: %w", err)
	}
	if !opts.ModTime.IsZero() {
		if item.ID == "" {
			return domain.Entry{}, fmt.Errorf("onedrive put %q set modtime: upload response missing item id", rel)
		}
		patchBody := map[string]any{
			"fileSystemInfo": map[string]string{
				"lastModifiedDateTime": opts.ModTime.UTC().Format(time.RFC3339),
			},
		}
		var patched driveItem
		if err := p.doJSON(ctx, http.MethodPatch, p.itemByIDURL(item.ID), patchBody, &patched); err != nil {
			return domain.Entry{}, fmt.Errorf("onedrive put %q set modtime: %w", rel, err)
		}
		if patched.ID != "" {
			item = patched
		}
	}
	return itemToEntry(rel, item), nil
}

func (p *Provider) putSession(ctx context.Context, rel, fullRel string, r io.Reader, totalSize int64, streamHash hash.Hash, expectedSHA256 string, opts provider.PutOptions) (domain.Entry, error) {
	conflictBehavior := "replace"
	if !opts.Overwrite {
		conflictBehavior = "fail"
	}

	itemMeta := map[string]any{
		"@microsoft.graph.conflictBehavior": conflictBehavior,
	}
	if !opts.ModTime.IsZero() {
		itemMeta["fileSystemInfo"] = map[string]string{
			"lastModifiedDateTime": opts.ModTime.UTC().Format(time.RFC3339),
		}
	}

	sessionReq := map[string]any{
		"item": itemMeta,
	}
	var session uploadSessionResponse
	sessionEndpoint := p.pathURL(fullRel, "/createUploadSession")
	if err := p.doJSON(ctx, http.MethodPost, sessionEndpoint, sessionReq, &session); err != nil {
		return domain.Entry{}, err
	}
	if err := validateUploadURL(session.UploadURL, p.apiBaseURL); err != nil {
		return domain.Entry{}, fmt.Errorf("onedrive upload session: invalid uploadUrl: %w", err)
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	buf := make([]byte, p.chunkSize)
	var offset int64
	var finalItem driveItem
	completed := false

	for offset < totalSize {
		want := min(p.chunkSize, totalSize-offset)
		n, readErr := io.ReadFull(r, buf[:want])
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			p.cancelUploadSession(ctx, session.UploadURL)
			return domain.Entry{}, fmt.Errorf("onedrive upload session: read chunk: %w", readErr)
		}
		if int64(n) != want {
			p.cancelUploadSession(ctx, session.UploadURL)
			return domain.Entry{}, fmt.Errorf("%w: onedrive put %q size mismatch: read %d bytes, declared %d",
				domain.ErrInvalidInput, rel, offset+int64(n), totalSize)
		}

		isFinal := offset+int64(n) == totalSize
		if isFinal && streamHash != nil {
			// Verify no unexpected trailing bytes exist and validate SHA-256 before committing final chunk.
			var extra [1]byte
			extraN, extraErr := r.Read(extra[:])
			if extraN > 0 {
				p.cancelUploadSession(ctx, session.UploadURL)
				return domain.Entry{}, fmt.Errorf("%w: onedrive put %q stream exceeded declared size %d",
					domain.ErrInvalidInput, rel, totalSize)
			}
			if extraErr != nil && !errors.Is(extraErr, io.EOF) {
				p.cancelUploadSession(ctx, session.UploadURL)
				return domain.Entry{}, fmt.Errorf("onedrive upload session: read eof check: %w", extraErr)
			}
			if _, err := verifyExpectedSHA256(rel, streamHash, expectedSHA256); err != nil {
				p.cancelUploadSession(ctx, session.UploadURL)
				return domain.Entry{}, err
			}
		}

		end := offset + int64(n) - 1
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, session.UploadURL, bytes.NewReader(buf[:n]))
		if err != nil {
			p.cancelUploadSession(ctx, session.UploadURL)
			return domain.Entry{}, err
		}
		// Pre-authenticated uploadUrl MUST NOT include an Authorization header per Graph API spec.
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, end, totalSize))
		req.ContentLength = int64(n)

		resp, err := p.ioClient.Do(req)
		if err != nil {
			p.cancelUploadSession(ctx, session.UploadURL)
			return domain.Entry{}, err
		}

		if resp.StatusCode == http.StatusAccepted {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			offset += int64(n)
			continue
		}

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
			if offset+int64(n) != totalSize {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<10))
				_ = resp.Body.Close()
				p.cancelUploadSession(ctx, session.UploadURL)
				return domain.Entry{}, fmt.Errorf("onedrive upload session: server committed prematurely at %d/%d bytes", offset+int64(n), totalSize)
			}
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&finalItem)
			_ = resp.Body.Close()
			if decErr != nil {
				return domain.Entry{}, fmt.Errorf("onedrive upload session: decode completed item: %w", decErr)
			}
			offset += int64(n)
			completed = true
			break
		}

		err = mapGraphError(resp)
		_ = resp.Body.Close()
		p.cancelUploadSession(ctx, session.UploadURL)
		return domain.Entry{}, err
	}

	if !completed || offset != totalSize {
		return domain.Entry{}, errors.New("onedrive upload session: did not receive completed item response")
	}
	return itemToEntry(rel, finalItem), nil
}

func (p *Provider) cancelUploadSession(ctx context.Context, uploadURL string) {
	cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cancelCtx, http.MethodDelete, uploadURL, nil)
	if err != nil {
		return
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<10))
	_ = resp.Body.Close()
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return err
	}
	if fullRel == "" {
		return nil
	}
	_, err = p.ensureDirFull(ctx, fullRel)
	return err
}

func (p *Provider) ensureDirFull(ctx context.Context, fullDir string) (driveItem, error) {
	if fullDir == "" {
		return p.getItemByPath(ctx, "")
	}

	segments := strings.Split(fullDir, "/")
	parentPath := ""
	var last driveItem

	for i, seg := range segments {
		curPath := seg
		if i > 0 {
			curPath = parentPath + "/" + seg
		}

		endpoint := p.childrenURL(parentPath)
		reqBody := map[string]any{
			"name":                              seg,
			"folder":                            map[string]any{},
			"@microsoft.graph.conflictBehavior": "fail",
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return driveItem{}, fmt.Errorf("onedrive mkdir: marshal body: %w", err)
		}

		resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			return req, nil
		})
		if err != nil {
			return driveItem{}, err
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var created driveItem
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&created)
			_ = resp.Body.Close()
			if decErr != nil {
				return driveItem{}, fmt.Errorf("onedrive mkdir: decode response: %w", decErr)
			}
			last = created
			parentPath = curPath
			continue
		}

		statusCode := resp.StatusCode
		statusText := resp.Status
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()

		if statusCode == http.StatusConflict {
			existing, statErr := p.getItemByPath(ctx, curPath)
			if statErr != nil {
				return driveItem{}, statErr
			}
			if existing.Folder == nil {
				return driveItem{}, fmt.Errorf("%w: %s already exists and is not a folder", domain.ErrAlreadyExists, curPath)
			}
			last = existing
			parentPath = curPath
			continue
		}

		return driveItem{}, mapGraphErrorBody(statusCode, statusText, body)
	}

	return last, nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return err
	}

	item, err := p.getItemByPath(ctx, fullRel)
	if err != nil {
		return err
	}

	if item.Folder != nil && !recursive {
		if item.Folder.ChildCount > 0 {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
		hasChildren, checkErr := p.folderHasChildrenByID(ctx, item.ID)
		if checkErr != nil {
			return checkErr
		}
		if hasChildren {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
	}

	endpoint := p.itemByIDURL(item.ID)
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return mapGraphError(resp)
	}
	return nil
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dstRel, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}

	srcFull, err := provider.JoinRel(p.rootPrefix, srcRel)
	if err != nil {
		return err
	}
	dstFull, err := provider.JoinRel(p.rootPrefix, dstRel)
	if err != nil {
		return err
	}

	srcItem, err := p.getItemByPath(ctx, srcFull)
	if err != nil {
		return err
	}
	if srcFull == dstFull {
		return nil
	}

	dstParentFull := provider.ParentRel(dstFull)
	dstName := path.Base(dstFull)
	dstParentItem, err := p.ensureDirFull(ctx, dstParentFull)
	if err != nil {
		return err
	}

	patchBody := map[string]any{
		"name": dstName,
		"parentReference": map[string]string{
			"id": dstParentItem.ID,
		},
	}

	endpoint := p.itemByIDURL(srcItem.ID)
	return p.doJSON(ctx, http.MethodPatch, endpoint, patchBody, nil)
}

func (p *Provider) getItemByPath(ctx context.Context, fullRel string) (driveItem, error) {
	endpoint := p.pathURL(fullRel, "")
	var item driveItem
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &item); err != nil {
		return driveItem{}, err
	}
	return item, nil
}

func (p *Provider) listChildrenByPath(ctx context.Context, fullDir string) ([]driveItem, error) {
	endpoint := p.childrenURL(fullDir)
	seen := map[string]struct{}{endpoint: {}}
	var all []driveItem

	for pages := 0; endpoint != ""; pages++ {
		if pages >= maxListPages {
			return nil, fmt.Errorf("onedrive list: exceeded maximum page limit (%d)", maxListPages)
		}
		var page childrenResponse
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		if page.NextLink == "" {
			break
		}
		if err := validateSameOrigin(page.NextLink, p.apiBaseURL); err != nil {
			return nil, fmt.Errorf("onedrive list: invalid @odata.nextLink: %w", err)
		}
		if _, dup := seen[page.NextLink]; dup {
			return nil, errors.New("onedrive list: duplicate @odata.nextLink detected")
		}
		seen[page.NextLink] = struct{}{}
		endpoint = page.NextLink
	}
	return all, nil
}

func (p *Provider) folderHasChildrenByID(ctx context.Context, itemID string) (bool, error) {
	endpoint := p.itemByIDURL(itemID) + "/children?$top=1"
	var page childrenResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
		return false, err
	}
	return len(page.Value) > 0, nil
}

func (p *Provider) pathURL(fullRel, suffix string) string {
	if fullRel == "" {
		return p.apiBaseURL + p.drivePath + "/root" + suffix
	}
	encoded := encodeGraphPath(fullRel)
	if suffix == "" {
		return p.apiBaseURL + p.drivePath + "/root:/" + encoded
	}
	return p.apiBaseURL + p.drivePath + "/root:/" + encoded + ":" + suffix
}

func (p *Provider) childrenURL(fullDir string) string {
	return p.pathURL(fullDir, "/children")
}

func (p *Provider) itemByIDURL(itemID string) string {
	return p.apiBaseURL + p.drivePath + "/items/" + url.PathEscape(itemID)
}

func encodeGraphPath(fullRel string) string {
	segs := strings.Split(fullRel, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func (p *Provider) doJSON(ctx context.Context, method, endpoint string, reqBody any, out any) error {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("onedrive: marshal request body: %w", err)
		}
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapGraphError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("onedrive: decode response: %w", err)
	}
	return nil
}

func (p *Provider) doWithAuth(ctx context.Context, client *http.Client, makeReq func() (*http.Request, error)) (*http.Response, error) {
	token, err := p.oauth.Token(ctx)
	if err != nil {
		return nil, err
	}

	req, err := makeReq()
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<10))
	_ = resp.Body.Close()

	newToken, refreshErr := p.oauth.ForceRefresh(ctx, token)
	if refreshErr != nil {
		return nil, refreshErr
	}

	retryReq, err := makeReq()
	if err != nil {
		return nil, err
	}
	retryReq.Header.Set("Authorization", "Bearer "+newToken)
	return client.Do(retryReq)
}

func itemToEntry(relPath string, item driveItem) domain.Entry {
	isDir := item.Folder != nil

	var modTime time.Time
	candidates := []string{item.LastModifiedDateTime}
	if item.FileSystemInfo != nil && item.FileSystemInfo.LastModifiedDateTime != "" {
		candidates = []string{item.FileSystemInfo.LastModifiedDateTime, item.LastModifiedDateTime}
	}
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			modTime = t.UTC()
			break
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			modTime = t.UTC()
			break
		}
	}

	name := item.Name
	if relPath != "" {
		name = path.Base(relPath)
	}

	size := item.Size
	if isDir {
		size = 0
	}

	var hashes domain.FileHashes
	var mimeType string
	if !isDir && item.File != nil {
		mimeType = item.File.MimeType
		if item.File.Hashes.QuickXorHash != "" {
			hashes.NativeAlgo = domain.HashQuickXor
			hashes.NativeHash = item.File.Hashes.QuickXorHash
		}
		if item.File.Hashes.SHA256Hash != "" {
			hashes.SHA256 = strings.ToLower(item.File.Hashes.SHA256Hash)
		}
	}

	return domain.Entry{
		Path:     relPath,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		NativeID: item.ID,
		ETag:     item.ETag,
		Hashes:   hashes,
		MimeType: mimeType,
	}
}

func verifyExpectedSHA256(rel string, h hash.Hash, expected string) (string, error) {
	gotHex := hex.EncodeToString(h.Sum(nil))
	if expected != "" && !strings.EqualFold(gotHex, strings.TrimSpace(expected)) {
		return "", fmt.Errorf("%w: onedrive put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotHex, expected)
	}
	return gotHex, nil
}

func verifyServerSHA256(rel string, entry *domain.Entry, gotHex string) error {
	if entry.Hashes.SHA256 != "" && !strings.EqualFold(entry.Hashes.SHA256, gotHex) {
		return fmt.Errorf("%w: onedrive put %q server sha256 mismatch: server=%s client=%s",
			domain.ErrInvalidInput, rel, entry.Hashes.SHA256, gotHex)
	}
	entry.Hashes.SHA256 = gotHex
	return nil
}

func spoolToTempFile(prefix []byte, r io.Reader) (*os.File, int64, func(), error) {
	f, err := os.CreateTemp("", "clouddock-onedrive-*")
	if err != nil {
		return nil, 0, nil, err
	}
	name := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(name)
	}
	_ = f.Chmod(0o600)

	var total int64
	if len(prefix) > 0 {
		wn, wErr := f.Write(prefix)
		total += int64(wn)
		if wErr != nil {
			cleanup()
			return nil, 0, nil, wErr
		}
	}
	cn, cErr := io.Copy(f, r)
	total += cn
	if cErr != nil {
		cleanup()
		return nil, 0, nil, cErr
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, 0, nil, err
	}
	return f, total, cleanup, nil
}

func mapGraphError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return mapGraphErrorBody(resp.StatusCode, resp.Status, body)
}

func mapGraphErrorBody(statusCode int, statusText string, body []byte) error {
	var gerr graphErrorResponse
	msg := strings.TrimSpace(string(body))
	code := ""
	if json.Unmarshal(body, &gerr) == nil && (gerr.Error.Code != "" || gerr.Error.Message != "") {
		code = gerr.Error.Code
		if gerr.Error.Message != "" {
			msg = gerr.Error.Message
		} else {
			msg = gerr.Error.Code
		}
	}
	if msg == "" {
		msg = statusText
	}

	switch {
	case statusCode == http.StatusNotFound || strings.EqualFold(code, "itemNotFound"):
		return fmt.Errorf("%w: onedrive: %s", domain.ErrNotFound, msg)
	case statusCode == http.StatusConflict || strings.EqualFold(code, "nameAlreadyExists"):
		return fmt.Errorf("%w: onedrive: %s", domain.ErrAlreadyExists, msg)
	case statusCode == http.StatusBadRequest || strings.EqualFold(code, "invalidRequest"):
		return fmt.Errorf("%w: onedrive: %s", domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("onedrive api error (%d): %s", statusCode, msg)
	}
}

func newTokenManager(client *http.Client, tokenURL, clientID string, creds domain.EndpointCredentials) *tokenManager {
	var exp time.Time
	if creds.TokenExpiry > 0 {
		exp = time.Unix(creds.TokenExpiry, 0).UTC()
	}
	return &tokenManager{
		client:       client,
		tokenURL:     tokenURL,
		clientID:     clientID,
		clientSecret: creds.ClientSecret,
		accessToken:  creds.AccessToken,
		refreshToken: creds.RefreshToken,
		expiry:       exp,
		now:          time.Now,
	}
}

func (m *tokenManager) Token(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.refreshToken == "" {
		if m.accessToken != "" {
			return m.accessToken, nil
		}
		return "", errors.New("onedrive oauth: missing access token and refresh token")
	}
	return m.refreshLocked(ctx)
}

func (m *tokenManager) ForceRefresh(ctx context.Context, failedToken string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken != "" && m.accessToken != failedToken && !m.isExpiredLocked() {
		return m.accessToken, nil
	}
	if m.refreshToken == "" {
		return "", errors.New("onedrive oauth: cannot refresh token without refresh_token")
	}
	return m.refreshLocked(ctx)
}

func (m *tokenManager) isExpiredLocked() bool {
	if m.expiry.IsZero() {
		return false
	}
	return !m.now().Add(tokenRefreshSkew).Before(m.expiry)
}

func (m *tokenManager) refreshLocked(ctx context.Context) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", m.refreshToken)
	if m.clientID != "" {
		form.Set("client_id", m.clientID)
	}
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("onedrive oauth: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("onedrive oauth: refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("onedrive oauth: read refresh response: %w", err)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("onedrive oauth: decode refresh response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg = msg + ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("onedrive oauth: refresh failed (%d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return "", errors.New("onedrive oauth: refresh response contained empty access_token")
	}

	m.accessToken = tr.AccessToken
	if tr.RefreshToken != "" {
		m.refreshToken = tr.RefreshToken
	}
	if tr.ExpiresIn > 0 {
		m.expiry = m.now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second)
	} else {
		m.expiry = time.Time{}
	}
	return m.accessToken, nil
}

func readChunk(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, err
}

func cfgValue(m map[string]string, key, fallback string) string {
	if m != nil {
		if v := strings.TrimSpace(m[key]); v != "" {
			return v
		}
	}
	return fallback
}

func normalizeDrivePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultDrivePath, nil
	}
	if strings.ContainsAny(trimmed, "?#\\") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: invalid drive_path %q", domain.ErrInvalidInput, raw)
	}
	trimmed = "/" + strings.Trim(trimmed, "/")
	if trimmed == "/" {
		return "", fmt.Errorf("%w: invalid drive_path %q", domain.ErrInvalidInput, raw)
	}
	return trimmed, nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid url %q: %v", domain.ErrInvalidInput, provider.ScrubURLString(raw), err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%w: invalid url %q", domain.ErrInvalidInput, provider.ScrubURLString(raw))
	}
	return nil
}

func normalizedPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}

func validateSameOrigin(raw, baseURL string) error {
	if err := validateHTTPURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid url %q", domain.ErrInvalidInput, provider.ScrubURLString(raw))
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("%w: invalid base url", domain.ErrInvalidInput)
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) ||
		!strings.EqualFold(u.Hostname(), base.Hostname()) ||
		normalizedPort(u) != normalizedPort(base) {
		return fmt.Errorf("%w: cross-origin url %q does not match api_base_url", domain.ErrInvalidInput, provider.ScrubURLString(raw))
	}
	return nil
}

func validateUploadURL(raw, apiBaseURL string) error {
	if err := validateHTTPURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid uploadUrl %q", domain.ErrInvalidInput, provider.ScrubURLString(raw))
	}
	base, err := url.Parse(apiBaseURL)
	if err != nil {
		return fmt.Errorf("%w: invalid api_base_url", domain.ErrInvalidInput)
	}
	if strings.EqualFold(base.Scheme, "https") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: insecure http uploadUrl rejected for https api_base_url", domain.ErrInvalidInput)
	}
	return nil
}

func computeAllowedHosts(apiBase, tokenURL string) []string {
	if apiBase == defaultAPIBaseURL && tokenURL == defaultTokenURL {
		return []string{
			"graph.microsoft.com:443",
			"login.microsoftonline.com:443",
			"*.sharepoint.com:443",
			"*.1drv.com:443",
			"*.livefilestore.com:443",
		}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 2)
	for _, raw := range []string{apiBase, tokenURL} {
		hp := hostPortFromURL(raw)
		if hp == "" {
			continue
		}
		if _, dup := seen[hp]; !dup {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	return out
}

func hostPortFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}
