package dropbox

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
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIBaseURL      = "https://api.dropboxapi.com/2"
	defaultContentBaseURL  = "https://content.dropboxapi.com/2"
	defaultTokenURL        = "https://api.dropboxapi.com/oauth2/token"
	defaultUploadChunkSize = 8 << 20 // 8 MiB

	apiTimeout       = 60 * time.Second
	tokenRefreshSkew = 30 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by Dropbox HTTP API v2.
type Provider struct {
	id              string
	apiBaseURL      string
	contentBaseURL  string
	tokenURL        string
	rootPrefix      string
	uploadChunkSize int64
	allowedHosts    []string

	apiClient    *http.Client
	streamClient *http.Client
	oauth        *tokenManager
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

type spaceUsageResponse struct {
	Used       int64 `json:"used"`
	Allocation struct {
		Tag       string `json:".tag"`
		Allocated int64  `json:"allocated"`
		Used      int64  `json:"used"`
	} `json:"allocation"`
}

type dbxMetadata struct {
	Tag            string `json:".tag"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	PathLower      string `json:"path_lower"`
	PathDisplay    string `json:"path_display"`
	ClientModified string `json:"client_modified"`
	ServerModified string `json:"server_modified"`
	Rev            string `json:"rev"`
	Size           int64  `json:"size"`
	ContentHash    string `json:"content_hash"`
}

type listFolderResponse struct {
	Entries []dbxMetadata `json:"entries"`
	Cursor  string        `json:"cursor"`
	HasMore bool          `json:"has_more"`
}

type commitInfo struct {
	Path           string `json:"path"`
	Mode           string `json:"mode"`
	Autorename     bool   `json:"autorename"`
	ClientModified string `json:"client_modified,omitempty"`
	Mute           bool   `json:"mute"`
}

type uploadSessionCursor struct {
	SessionID string `json:"session_id"`
	Offset    int64  `json:"offset"`
}

type uploadSessionStartArg struct {
	Close bool `json:"close"`
}

type uploadSessionStartResult struct {
	SessionID string `json:"session_id"`
}

type uploadSessionAppendArg struct {
	Cursor uploadSessionCursor `json:"cursor"`
	Close  bool                `json:"close"`
}

type uploadSessionFinishArg struct {
	Cursor uploadSessionCursor `json:"cursor"`
	Commit commitInfo          `json:"commit"`
}

type dbxErrorResponse struct {
	ErrorSummary string `json:"error_summary"`
}

// New constructs a Dropbox API v2 StorageProvider using NetTransport for all egress.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: transport is required", domain.ErrInvalidInput)
	}

	apiBase := strings.TrimRight(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL), "/")
	contentBase := strings.TrimRight(cfgValue(cfg.Config, "content_base_url", defaultContentBaseURL), "/")
	tokenURL := strings.TrimRight(cfgValue(cfg.Config, "token_url", defaultTokenURL), "/")

	for _, rawURL := range []string{apiBase, contentBase, tokenURL} {
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, err
		}
	}

	chunkSize := int64(defaultUploadChunkSize)
	if rawChunk := strings.TrimSpace(cfg.Config["upload_chunk_size"]); rawChunk != "" {
		v, err := strconv.ParseInt(rawChunk, 10, 64)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid upload_chunk_size %q", domain.ErrInvalidInput, rawChunk)
		}
		chunkSize = v
	}

	rawPrefix := cfg.Config["root_prefix"]
	if rawPrefix == "" {
		rawPrefix = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("dropbox: invalid root_prefix: %w", err)
	}

	apiClient := transport.HTTPClient(cfg.ID, apiTimeout, nil)
	streamClient := transport.HTTPClient(cfg.ID, 0, nil)
	if apiClient == nil || streamClient == nil {
		return nil, fmt.Errorf("%w: transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:              cfg.ID,
		apiBaseURL:      apiBase,
		contentBaseURL:  contentBase,
		tokenURL:        tokenURL,
		rootPrefix:      rootPrefix,
		uploadChunkSize: chunkSize,
		allowedHosts:    computeAllowedHosts(apiBase, contentBase, tokenURL),
		apiClient:       apiClient,
		streamClient:    streamClient,
		oauth:           newTokenManager(apiClient, tokenURL, cfg.Config["client_id"], creds),
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderDropbox }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
		NativeHashes:       []domain.HashAlgo{domain.HashDropbox},
		ChunkSize:          p.uploadChunkSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	p.apiClient.CloseIdleConnections()
	p.streamClient.CloseIdleConnections()
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	var usage spaceUsageResponse
	if err := p.doRPC(ctx, "/users/get_space_usage", nil, &usage); err != nil {
		return domain.Quota{}, err
	}

	total := int64(-1)
	free := int64(-1)
	if usage.Allocation.Allocated > 0 {
		total = usage.Allocation.Allocated
		free = max(total-usage.Used, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  usage.Used,
		FreeBytes:  free,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return domain.Entry{}, err
	}
	if dbxPath == "" {
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: time.Now().UTC(),
		}, nil
	}

	reqBody := struct {
		Path           string `json:"path"`
		IncludeDeleted bool   `json:"include_deleted"`
	}{
		Path:           dbxPath,
		IncludeDeleted: false,
	}
	var meta dbxMetadata
	if err := p.doRPC(ctx, "/files/get_metadata", reqBody, &meta); err != nil {
		return domain.Entry{}, err
	}
	if meta.Tag == "deleted" {
		return domain.Entry{}, domain.ErrNotFound
	}
	return metadataToEntry(rel, meta), nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return nil, err
	}

	reqBody := struct {
		Path           string `json:"path"`
		Recursive      bool   `json:"recursive"`
		IncludeDeleted bool   `json:"include_deleted"`
	}{
		Path:           dbxPath,
		Recursive:      opts.Recursive,
		IncludeDeleted: false,
	}

	var page listFolderResponse
	if err := p.doRPC(ctx, "/files/list_folder", reqBody, &page); err != nil {
		return nil, err
	}

	rawEntries := append([]dbxMetadata(nil), page.Entries...)
	for page.HasMore {
		contReq := struct {
			Cursor string `json:"cursor"`
		}{Cursor: page.Cursor}
		page = listFolderResponse{}
		if err := p.doRPC(ctx, "/files/list_folder/continue", contReq, &page); err != nil {
			return nil, err
		}
		rawEntries = append(rawEntries, page.Entries...)
	}

	out := make([]domain.Entry, 0, len(rawEntries))
	for _, meta := range rawEntries {
		if meta.Tag == "deleted" {
			continue
		}
		rawPath := meta.PathDisplay
		if rawPath == "" {
			rawPath = meta.PathLower
		}
		entryRel, ok := p.fromDropboxPath(rawPath)
		if !ok || entryRel == "" || strings.EqualFold(entryRel, rel) {
			continue
		}

		sub := entryRel
		if rel != "" {
			prefix := rel + "/"
			if len(entryRel) <= len(prefix) || !strings.EqualFold(entryRel[:len(prefix)], prefix) {
				continue
			}
			sub = entryRel[len(prefix):]
		}
		depth := strings.Count(sub, "/") + 1
		if !opts.Recursive && depth > 1 {
			continue
		}
		if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
			continue
		}

		out = append(out, metadataToEntry(entryRel, meta))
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
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	argHeader, err := encodeDropboxAPIArg(struct {
		Path string `json:"path"`
	}{Path: dbxPath})
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("dropbox open: encode arg: %w", err)
	}

	endpoint := p.contentBaseURL + "/files/download"
	resp, err := p.doWithAuth(ctx, p.streamClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Dropbox-API-Arg", argHeader)
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, err
	}

	entry := domain.Entry{Path: rel, Name: path.Base(rel)}
	if rawResult := resp.Header.Get("Dropbox-API-Result"); rawResult != "" {
		var meta dbxMetadata
		if json.Unmarshal([]byte(rawResult), &meta) == nil {
			entry = metadataToEntry(rel, meta)
		}
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		defer resp.Body.Close()
		return nil, domain.Entry{}, mapDropboxError(resp)
	}
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("dropbox open: skip offset: %w", err)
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
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return domain.Entry{}, err
	}

	mode := "add"
	if opts.Overwrite {
		mode = "overwrite"
	}
	commit := commitInfo{
		Path:       dbxPath,
		Mode:       mode,
		Autorename: false,
		Mute:       true,
	}
	if !opts.ModTime.IsZero() {
		commit.ClientModified = opts.ModTime.UTC().Format("2006-01-02T15:04:05Z")
	}

	h := sha256.New()
	tr := io.TeeReader(r, h)

	// Single-shot upload when declared size fits in one chunk.
	if size >= 0 && size <= p.uploadChunkSize {
		buf := make([]byte, p.uploadChunkSize+1)
		n, readErr := readChunk(tr, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("dropbox put: read payload: %w", readErr)
		}
		if int64(n) <= p.uploadChunkSize {
			gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
			if err != nil {
				return domain.Entry{}, err
			}
			entry, err := p.uploadSingle(ctx, rel, commit, buf[:n])
			if err != nil {
				return domain.Entry{}, err
			}
			entry.Hashes.SHA256 = gotHex
			return entry, nil
		}
		// Stream exceeded declared size; transition seamlessly to chunked session.
		// buf[p.uploadChunkSize:n] was already hashed via tr, so only hash subsequent bytes from tr.
		rest := io.MultiReader(bytes.NewReader(buf[p.uploadChunkSize:n]), tr)
		entry, err := p.uploadChunkedWithFirst(ctx, rel, commit, buf[:p.uploadChunkSize], rest, h, opts.ExpectedSHA256)
		if err != nil {
			return domain.Entry{}, err
		}
		entry.Hashes.SHA256 = hex.EncodeToString(h.Sum(nil))
		return entry, nil
	}

	buf := make([]byte, p.uploadChunkSize)
	firstN, firstErr := readChunk(tr, buf)
	if firstErr != nil && !errors.Is(firstErr, io.EOF) {
		return domain.Entry{}, fmt.Errorf("dropbox put: read first chunk: %w", firstErr)
	}
	if errors.Is(firstErr, io.EOF) {
		gotHex, err := verifyExpectedSHA256(rel, h, opts.ExpectedSHA256)
		if err != nil {
			return domain.Entry{}, err
		}
		entry, err := p.uploadSingle(ctx, rel, commit, buf[:firstN])
		if err != nil {
			return domain.Entry{}, err
		}
		entry.Hashes.SHA256 = gotHex
		return entry, nil
	}
	entry, err := p.uploadChunkedWithFirst(ctx, rel, commit, buf[:firstN], tr, h, opts.ExpectedSHA256)
	if err != nil {
		return domain.Entry{}, err
	}
	entry.Hashes.SHA256 = hex.EncodeToString(h.Sum(nil))
	return entry, nil
}

func verifyExpectedSHA256(rel string, h hash.Hash, expected string) (string, error) {
	gotHex := hex.EncodeToString(h.Sum(nil))
	if expected != "" && !strings.EqualFold(gotHex, strings.TrimSpace(expected)) {
		return "", fmt.Errorf("%w: dropbox put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotHex, expected)
	}
	return gotHex, nil
}

func (p *Provider) uploadSingle(ctx context.Context, rel string, commit commitInfo, data []byte) (domain.Entry, error) {
	argHeader, err := encodeDropboxAPIArg(commit)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("dropbox upload: encode arg: %w", err)
	}

	var meta dbxMetadata
	if err := p.doContent(ctx, "/files/upload", argHeader, data, &meta); err != nil {
		return domain.Entry{}, err
	}
	return metadataToEntry(rel, meta), nil
}

func (p *Provider) uploadChunkedWithFirst(ctx context.Context, rel string, commit commitInfo, firstChunk []byte, rest io.Reader, h hash.Hash, expectedSHA256 string) (domain.Entry, error) {
	startArg, err := encodeDropboxAPIArg(uploadSessionStartArg{Close: false})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("dropbox upload_session/start: encode arg: %w", err)
	}

	var startRes uploadSessionStartResult
	if err := p.doContent(ctx, "/files/upload_session/start", startArg, firstChunk, &startRes); err != nil {
		return domain.Entry{}, err
	}
	if startRes.SessionID == "" {
		return domain.Entry{}, errors.New("dropbox upload_session/start: empty session_id")
	}

	offset := int64(len(firstChunk))
	buf := make([]byte, p.uploadChunkSize)

	for {
		n, readErr := readChunk(rest, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("dropbox upload_session: read chunk: %w", readErr)
		}

		if errors.Is(readErr, io.EOF) {
			if _, err := verifyExpectedSHA256(rel, h, expectedSHA256); err != nil {
				return domain.Entry{}, err
			}
			finishArg, err := encodeDropboxAPIArg(uploadSessionFinishArg{
				Cursor: uploadSessionCursor{
					SessionID: startRes.SessionID,
					Offset:    offset,
				},
				Commit: commit,
			})
			if err != nil {
				return domain.Entry{}, fmt.Errorf("dropbox upload_session/finish: encode arg: %w", err)
			}
			var meta dbxMetadata
			if err := p.doContent(ctx, "/files/upload_session/finish", finishArg, buf[:n], &meta); err != nil {
				return domain.Entry{}, err
			}
			return metadataToEntry(rel, meta), nil
		}

		appendArg, err := encodeDropboxAPIArg(uploadSessionAppendArg{
			Cursor: uploadSessionCursor{
				SessionID: startRes.SessionID,
				Offset:    offset,
			},
			Close: false,
		})
		if err != nil {
			return domain.Entry{}, fmt.Errorf("dropbox upload_session/append_v2: encode arg: %w", err)
		}
		if err := p.doContent(ctx, "/files/upload_session/append_v2", appendArg, buf[:n], nil); err != nil {
			return domain.Entry{}, err
		}
		offset += int64(n)
	}
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return err
	}
	if dbxPath == "" {
		return nil
	}

	reqBody := struct {
		Path       string `json:"path"`
		Autorename bool   `json:"autorename"`
	}{
		Path:       dbxPath,
		Autorename: false,
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("dropbox mkdir: marshal request: %w", err)
	}

	endpoint := p.apiBaseURL + "/files/create_folder_v2"
	resp, err := p.doWithAuth(ctx, p.apiClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var derr dbxErrorResponse
	if json.Unmarshal(body, &derr) == nil && strings.Contains(derr.ErrorSummary, "path/conflict/folder") {
		return nil
	}
	return mapDropboxErrorBody(resp.StatusCode, resp.Status, body)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	dbxPath, err := p.toDropboxPath(rel)
	if err != nil {
		return err
	}

	if !recursive {
		st, stErr := p.Stat(ctx, rel)
		if stErr != nil {
			return stErr
		}
		if st.IsDir {
			hasChildren, checkErr := p.folderHasChildren(ctx, dbxPath)
			if checkErr != nil {
				return checkErr
			}
			if hasChildren {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	reqBody := struct {
		Path string `json:"path"`
	}{Path: dbxPath}

	return p.doRPC(ctx, "/files/delete_v2", reqBody, nil)
}

func (p *Provider) folderHasChildren(ctx context.Context, dbxPath string) (bool, error) {
	reqBody := struct {
		Path           string `json:"path"`
		Recursive      bool   `json:"recursive"`
		IncludeDeleted bool   `json:"include_deleted"`
		Limit          int    `json:"limit"`
	}{
		Path:           dbxPath,
		Recursive:      false,
		IncludeDeleted: false,
		Limit:          1,
	}
	var page listFolderResponse
	if err := p.doRPC(ctx, "/files/list_folder", reqBody, &page); err != nil {
		return false, err
	}
	for {
		for _, meta := range page.Entries {
			if meta.Tag != "deleted" {
				return true, nil
			}
		}
		if !page.HasMore {
			return false, nil
		}
		contReq := struct {
			Cursor string `json:"cursor"`
		}{Cursor: page.Cursor}
		page = listFolderResponse{}
		if err := p.doRPC(ctx, "/files/list_folder/continue", contReq, &page); err != nil {
			return false, err
		}
	}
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

	srcDBX, err := p.toDropboxPath(srcRel)
	if err != nil {
		return err
	}
	dstDBX, err := p.toDropboxPath(dstRel)
	if err != nil {
		return err
	}

	reqBody := struct {
		FromPath               string `json:"from_path"`
		ToPath                 string `json:"to_path"`
		Autorename             bool   `json:"autorename"`
		AllowOwnershipTransfer bool   `json:"allow_ownership_transfer"`
	}{
		FromPath:               srcDBX,
		ToPath:                 dstDBX,
		Autorename:             false,
		AllowOwnershipTransfer: false,
	}

	return p.doRPC(ctx, "/files/move_v2", reqBody, nil)
}

func (p *Provider) doRPC(ctx context.Context, endpointPath string, reqBody any, out any) error {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("dropbox rpc: marshal body: %w", err)
		}
	}

	endpoint := p.apiBaseURL + endpointPath
	resp, err := p.doWithAuth(ctx, p.apiClient, func() (*http.Request, error) {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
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
		return mapDropboxError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("dropbox rpc: decode response: %w", err)
	}
	return nil
}

func (p *Provider) doContent(ctx context.Context, endpointPath, argHeader string, data []byte, out any) error {
	endpoint := p.contentBaseURL + endpointPath
	resp, err := p.doWithAuth(ctx, p.streamClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Dropbox-API-Arg", argHeader)
		req.ContentLength = int64(len(data))
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapDropboxError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return fmt.Errorf("dropbox content: decode response: %w", err)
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

func (p *Provider) toDropboxPath(cleanRel string) (string, error) {
	full, err := provider.JoinRel(p.rootPrefix, cleanRel)
	if err != nil {
		return "", err
	}
	if full == "" {
		return "", nil
	}
	return "/" + full, nil
}

func (p *Provider) fromDropboxPath(dbxPath string) (string, bool) {
	clean, err := provider.ValidateRelPath(dbxPath)
	if err != nil {
		return "", false
	}
	if p.rootPrefix == "" {
		return clean, true
	}
	if strings.EqualFold(clean, p.rootPrefix) {
		return "", true
	}
	prefix := p.rootPrefix + "/"
	if len(clean) <= len(prefix) || !strings.EqualFold(clean[:len(prefix)], prefix) {
		return "", false
	}
	trimmed, err := provider.ValidateRelPath(clean[len(prefix):])
	if err != nil {
		return "", false
	}
	return trimmed, true
}

// encodeDropboxAPIArg marshals v to JSON and escapes every non-ASCII rune (> 0x7F)
// as \uXXXX (or UTF-16 surrogate pairs for runes > 0xFFFF) so the result is strictly
// 7-bit ASCII and safe for the HTTP Dropbox-API-Arg header.
func encodeDropboxAPIArg(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, r := range string(raw) {
		if r >= 0 && r <= 0x7f {
			// #nosec G115 -- r bounded to ASCII range [0, 0x7f].
			sb.WriteByte(byte(r))
			continue
		}
		if r <= 0xffff {
			fmt.Fprintf(&sb, "\\u%04x", r)
			continue
		}
		r1, r2 := utf16.EncodeRune(r)
		fmt.Fprintf(&sb, "\\u%04x\\u%04x", r1, r2)
	}
	return sb.String(), nil
}

func metadataToEntry(relPath string, m dbxMetadata) domain.Entry {
	isDir := m.Tag == "folder"

	var modTime time.Time
	for _, raw := range []string{m.ClientModified, m.ServerModified} {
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

	name := m.Name
	if relPath != "" {
		name = path.Base(relPath)
	}

	size := m.Size
	if isDir {
		size = 0
	}

	var hashes domain.FileHashes
	if !isDir && m.ContentHash != "" {
		hashes.NativeAlgo = domain.HashDropbox
		hashes.NativeHash = m.ContentHash
	}

	return domain.Entry{
		Path:     relPath,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		NativeID: m.ID,
		ETag:     m.Rev,
		Hashes:   hashes,
	}
}

func mapDropboxError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return mapDropboxErrorBody(resp.StatusCode, resp.Status, body)
}

func mapDropboxErrorBody(statusCode int, statusText string, body []byte) error {
	var derr dbxErrorResponse
	summary := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &derr) == nil && derr.ErrorSummary != "" {
		summary = derr.ErrorSummary
	}
	if summary == "" {
		summary = statusText
	}

	lower := strings.ToLower(summary)
	switch {
	case statusCode == http.StatusNotFound || strings.Contains(lower, "not_found"):
		return fmt.Errorf("%w: dropbox: %s", domain.ErrNotFound, summary)
	case strings.Contains(lower, "conflict"):
		return fmt.Errorf("%w: dropbox: %s", domain.ErrAlreadyExists, summary)
	case statusCode == http.StatusBadRequest || strings.Contains(lower, "malformed_path") || strings.Contains(lower, "not_file") || strings.Contains(lower, "not_folder"):
		return fmt.Errorf("%w: dropbox: %s", domain.ErrInvalidInput, summary)
	default:
		return fmt.Errorf("dropbox api error (%d): %s", statusCode, summary)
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
		return "", errors.New("dropbox oauth: missing access token and refresh token")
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
		return "", errors.New("dropbox oauth: cannot refresh token without refresh_token")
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
		return "", fmt.Errorf("dropbox oauth: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("dropbox oauth: refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("dropbox oauth: read refresh response: %w", err)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("dropbox oauth: decode refresh response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg = msg + ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("dropbox oauth: refresh failed (%d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return "", errors.New("dropbox oauth: refresh response contained empty access_token")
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

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid url %q: %v", domain.ErrInvalidInput, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: invalid url %q", domain.ErrInvalidInput, raw)
	}
	return nil
}

func computeAllowedHosts(apiBase, contentBase, tokenURL string) []string {
	if apiBase == defaultAPIBaseURL && contentBase == defaultContentBaseURL && tokenURL == defaultTokenURL {
		return []string{
			"api.dropboxapi.com:443",
			"content.dropboxapi.com:443",
			"www.dropbox.com:443",
		}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 3)
	for _, raw := range []string{apiBase, contentBase, tokenURL} {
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
