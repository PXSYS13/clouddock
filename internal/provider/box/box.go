package box

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- Box REST API requires Content-MD5/SHA-1 digest; SHA-256 enforces CloudDock integrity
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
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
	defaultAPIBaseURL    = "https://api.box.com/2.0"
	defaultUploadBaseURL = "https://upload.box.com/api/2.0"
	defaultTokenURL      = "https://api.box.com/oauth2/token"
	defaultRootFolderID  = "0"

	itemFields = "id,type,name,size,modified_at,content_modified_at,sha1,etag"
	listLimit  = 1000

	metaTimeout      = 60 * time.Second
	tokenRefreshSkew = 30 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by Box REST API v2.0.
type Provider struct {
	id            string
	apiBaseURL    string
	uploadBaseURL string
	tokenURL      string
	rootFolderID  string
	rootPrefix    string
	allowedHosts  []string

	metaClient *http.Client
	ioClient   *http.Client
	oauth      *tokenManager
	cache      *pathCache
}

type cachedNode struct {
	id       string
	isDir    bool
	parentID string
}

type pathCache struct {
	mu      sync.RWMutex
	entries map[string]cachedNode
}

func newPathCache() *pathCache {
	return &pathCache{entries: make(map[string]cachedNode)}
}

func (c *pathCache) Get(fullRel string) (cachedNode, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.entries[fullRel]
	return n, ok
}

func (c *pathCache) Set(fullRel string, node cachedNode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[fullRel] = node
}

func (c *pathCache) Invalidate(fullRel string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fullRel == "" {
		clear(c.entries)
		return
	}
	delete(c.entries, fullRel)
	prefix := fullRel + "/"
	for k := range c.entries {
		if strings.HasPrefix(k, prefix) {
			delete(c.entries, k)
		}
	}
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

type userMeResponse struct {
	ID          string `json:"id"`
	SpaceAmount int64  `json:"space_amount"`
	SpaceUsed   int64  `json:"space_used"`
}

type boxItem struct {
	Type              string `json:"type"`
	ID                string `json:"id"`
	Name              string `json:"name"`
	Size              int64  `json:"size"`
	ModifiedAt        string `json:"modified_at"`
	ContentModifiedAt string `json:"content_modified_at"`
	SHA1              string `json:"sha1"`
	ETag              string `json:"etag"`
	Parent            *struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"parent"`
}

type boxItemCollection struct {
	TotalCount int       `json:"total_count"`
	Entries    []boxItem `json:"entries"`
	Offset     int       `json:"offset"`
	Limit      int       `json:"limit"`
}

type boxErrorResponse struct {
	Type        string `json:"type"`
	Status      int    `json:"status"`
	Code        string `json:"code"`
	Message     string `json:"message"`
	ContextInfo *struct {
		Conflicts json.RawMessage `json:"conflicts"`
	} `json:"context_info"`
}

// New constructs a Box REST API v2.0 StorageProvider using NetTransport for all egress.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: transport is required", domain.ErrInvalidInput)
	}

	apiBase := strings.TrimRight(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL), "/")
	uploadBase := strings.TrimRight(cfgValue(cfg.Config, "upload_base_url", defaultUploadBaseURL), "/")
	tokenURL := strings.TrimRight(cfgValue(cfg.Config, "token_url", defaultTokenURL), "/")

	for _, rawURL := range []string{apiBase, uploadBase, tokenURL} {
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, err
		}
	}

	rootFolderID := cfgValue(cfg.Config, "root_folder_id", defaultRootFolderID)
	rawPrefix := cfg.Config["root_prefix"]
	if rawPrefix == "" {
		rawPrefix = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("box: invalid root_prefix: %w", err)
	}

	metaClient := transport.HTTPClient(cfg.ID, metaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:            cfg.ID,
		apiBaseURL:    apiBase,
		uploadBaseURL: uploadBase,
		tokenURL:      tokenURL,
		rootFolderID:  rootFolderID,
		rootPrefix:    rootPrefix,
		allowedHosts:  computeAllowedHosts(apiBase, uploadBase, tokenURL),
		metaClient:    metaClient,
		ioClient:      ioClient,
		oauth:         newTokenManager(metaClient, tokenURL, cfg.Config["client_id"], creds),
		cache:         newPathCache(),
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderBox }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA1},
		ChunkSize:          8 << 20,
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
	endpoint := p.apiBaseURL + "/users/me"
	var me userMeResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &me); err != nil {
		return domain.Quota{}, err
	}

	total := int64(-1)
	free := int64(-1)
	if me.SpaceAmount > 0 {
		total = me.SpaceAmount
		free = max(total-me.SpaceUsed, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  me.SpaceUsed,
		FreeBytes:  free,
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
	if fullRel == "" {
		return domain.Entry{
			Path:     "",
			Name:     "",
			IsDir:    true,
			NativeID: p.rootFolderID,
			ModTime:  time.Now().UTC(),
		}, nil
	}

	item, err := p.resolveItem(ctx, fullRel)
	if err != nil {
		return domain.Entry{}, err
	}
	return boxItemToEntry(rel, item), nil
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

	startID := p.rootFolderID
	if fullRel != "" {
		dirItem, err := p.resolveItem(ctx, fullRel)
		if err != nil {
			return nil, err
		}
		if dirItem.Type != "folder" {
			return nil, fmt.Errorf("%w: %s is not a directory", domain.ErrInvalidInput, rel)
		}
		startID = dirItem.ID
	}

	type queueItem struct {
		folderID string
		relDir   string
		fullDir  string
		depth    int
	}

	queue := []queueItem{{
		folderID: startID,
		relDir:   rel,
		fullDir:  fullRel,
		depth:    1,
	}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		children, err := p.listFolderItems(ctx, cur.folderID)
		if err != nil {
			return nil, err
		}
		for _, item := range children {
			if item.Type != "file" && item.Type != "folder" {
				continue
			}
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

			isDir := item.Type == "folder"
			p.cache.Set(childFull, cachedNode{
				id:       item.ID,
				isDir:    isDir,
				parentID: cur.folderID,
			})
			out = append(out, boxItemToEntry(childRel, item))

			if isDir && opts.Recursive && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				queue = append(queue, queueItem{
					folderID: item.ID,
					relDir:   childRel,
					fullDir:  childFull,
					depth:    cur.depth + 1,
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
	item, err := p.resolveItem(ctx, fullRel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if item.Type == "folder" {
		return nil, domain.Entry{}, fmt.Errorf("%w: %s is a directory", domain.ErrInvalidInput, rel)
	}
	entry := boxItemToEntry(rel, item)

	endpoint := fmt.Sprintf("%s/files/%s/content", p.apiBaseURL, url.PathEscape(item.ID))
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
		return nil, domain.Entry{}, mapBoxError(resp)
	}
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("box open: skip offset: %w", err)
		}
	}
	return resp.Body, entry, nil
}

// verifyingReader hashes bytes streamed through r and checks ExpectedSHA256 before
// returning io.EOF, ensuring mismatched uploads abort before the closing multipart boundary.
type verifyingReader struct {
	r        io.Reader
	h        hash.Hash
	h1       hash.Hash
	rel      string
	expected string
	verified bool
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	if n > 0 {
		_, _ = v.h.Write(p[:n])
		if v.h1 != nil {
			_, _ = v.h1.Write(p[:n])
		}
	}
	if errors.Is(err, io.EOF) && !v.verified {
		v.verified = true
		if v.expected != "" {
			gotHex := hex.EncodeToString(v.h.Sum(nil))
			if !strings.EqualFold(gotHex, strings.TrimSpace(v.expected)) {
				return n, fmt.Errorf("%w: box put %q sha256 mismatch: got %s, expected %s",
					domain.ErrInvalidInput, v.rel, gotHex, v.expected)
			}
		}
	}
	return n, err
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
	parentRel := provider.ParentRel(fullRel)
	fileName := path.Base(fullRel)

	parentID, err := p.ensureFolderPath(ctx, parentRel)
	if err != nil {
		return domain.Entry{}, err
	}

	existing, found, err := p.findChild(ctx, parentID, fileName)
	if err != nil && errors.Is(err, domain.ErrNotFound) && parentRel != "" {
		// Cached parent folder ID became stale remotely; invalidate and retry once from root.
		p.cache.Invalidate(parentRel)
		parentID, err = p.ensureFolderPath(ctx, parentRel)
		if err != nil {
			return domain.Entry{}, err
		}
		existing, found, err = p.findChild(ctx, parentID, fileName)
	}
	if err != nil {
		return domain.Entry{}, err
	}
	if found {
		if existing.Type == "folder" {
			return domain.Entry{}, fmt.Errorf("%w: destination %s is a directory", domain.ErrAlreadyExists, rel)
		}
		if !opts.Overwrite {
			return domain.Entry{}, domain.ErrAlreadyExists
		}
	}

	attrs := map[string]any{
		"name": fileName,
	}
	if !found {
		attrs["parent"] = map[string]string{"id": parentID}
	}
	if !opts.ModTime.IsZero() {
		attrs["content_modified_at"] = opts.ModTime.UTC().Format(time.RFC3339)
	}
	attrsJSON, err := json.Marshal(attrs)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("box put: marshal attributes: %w", err)
	}

	contentType := sanitizeContentType(opts.ContentType)

	boundary, err := randomBoundary()
	if err != nil {
		return domain.Entry{}, fmt.Errorf("box put: generate boundary: %w", err)
	}

	// Box strictly requires the "attributes" part to precede the "file" part in multipart/form-data.
	escapedName := escapeMultipartQuoted(fileName)
	prefix := fmt.Sprintf(
		"--%s\r\nContent-Disposition: form-data; name=\"attributes\"\r\n\r\n%s\r\n--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n",
		boundary, attrsJSON, boundary, escapedName, contentType,
	)
	suffix := fmt.Sprintf("\r\n--%s--\r\n", boundary)

	endpoint := fmt.Sprintf("%s/files/content?fields=%s", p.uploadBaseURL, url.QueryEscape(itemFields))
	if found {
		endpoint = fmt.Sprintf("%s/files/%s/content?fields=%s", p.uploadBaseURL, url.PathEscape(existing.ID), url.QueryEscape(itemFields))
	}

	var seekStart int64
	seeker, canSeek := r.(io.ReadSeeker)
	if canSeek {
		if pos, seekErr := seeker.Seek(0, io.SeekCurrent); seekErr == nil {
			seekStart = pos
		} else {
			canSeek = false
		}
	}

	h := sha256.New()
	h1 := sha1.New() // #nosec G401 -- Box API native SHA-1 digest alongside SHA-256
	var lastVR *verifyingReader
	attempt := 0
	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		if attempt > 0 {
			if !canSeek {
				return nil, errors.New("box put: cannot replay non-seekable upload after 401")
			}
			if _, seekErr := seeker.Seek(seekStart, io.SeekStart); seekErr != nil {
				return nil, fmt.Errorf("box put: rewind reader: %w", seekErr)
			}
		}
		attempt++
		h.Reset()
		h1.Reset()

		vr := &verifyingReader{
			r:        r,
			h:        h,
			h1:       h1,
			rel:      rel,
			expected: opts.ExpectedSHA256,
		}
		lastVR = vr
		body := io.MultiReader(strings.NewReader(prefix), vr, strings.NewReader(suffix))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		if size >= 0 {
			req.ContentLength = int64(len(prefix)) + size + int64(len(suffix))
		}
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return domain.Entry{}, mapBoxError(resp)
	}
	if lastVR == nil || !lastVR.verified {
		return domain.Entry{}, fmt.Errorf("%w: box put %q upload stream did not complete verification", domain.ErrInvalidInput, rel)
	}

	var col boxItemCollection
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&col); err != nil {
		return domain.Entry{}, fmt.Errorf("box put: decode response: %w", err)
	}
	if len(col.Entries) == 0 {
		return domain.Entry{}, errors.New("box put: upload response contained no entries")
	}
	uploaded := col.Entries[0]

	gotSHA1 := hex.EncodeToString(h1.Sum(nil))
	if uploaded.SHA1 != "" && !strings.EqualFold(strings.TrimSpace(uploaded.SHA1), gotSHA1) {
		return domain.Entry{}, fmt.Errorf("%w: box put %q server sha1 mismatch: server=%s client=%s",
			domain.ErrInvalidInput, rel, uploaded.SHA1, gotSHA1)
	}

	p.cache.Invalidate(fullRel)
	p.cache.Set(fullRel, cachedNode{
		id:       uploaded.ID,
		isDir:    false,
		parentID: parentID,
	})

	entry := boxItemToEntry(rel, uploaded)
	entry.Hashes.SHA256 = hex.EncodeToString(h.Sum(nil))
	return entry, nil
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
	_, err = p.ensureFolderPath(ctx, fullRel)
	return err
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

	item, err := p.resolveItem(ctx, fullRel)
	if err != nil {
		return err
	}

	var endpoint string
	if item.Type == "folder" {
		if !recursive {
			hasChildren, checkErr := p.folderHasChildren(ctx, item.ID)
			if checkErr != nil {
				return checkErr
			}
			if hasChildren {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
			endpoint = fmt.Sprintf("%s/folders/%s", p.apiBaseURL, url.PathEscape(item.ID))
		} else {
			endpoint = fmt.Sprintf("%s/folders/%s?recursive=true", p.apiBaseURL, url.PathEscape(item.ID))
		}
	} else {
		endpoint = fmt.Sprintf("%s/files/%s", p.apiBaseURL, url.PathEscape(item.ID))
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return mapBoxError(resp)
	}

	p.cache.Invalidate(fullRel)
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

	srcItem, err := p.resolveItem(ctx, srcFull)
	if err != nil {
		return err
	}
	if srcFull == dstFull {
		return nil
	}

	dstParentFull := provider.ParentRel(dstFull)
	dstName := path.Base(dstFull)
	dstParentID, err := p.ensureFolderPath(ctx, dstParentFull)
	if err != nil {
		return err
	}

	var endpoint string
	if srcItem.Type == "folder" {
		endpoint = fmt.Sprintf("%s/folders/%s?fields=%s", p.apiBaseURL, url.PathEscape(srcItem.ID), url.QueryEscape(itemFields))
	} else {
		endpoint = fmt.Sprintf("%s/files/%s?fields=%s", p.apiBaseURL, url.PathEscape(srcItem.ID), url.QueryEscape(itemFields))
	}

	reqBody := map[string]any{
		"name": dstName,
		"parent": map[string]string{
			"id": dstParentID,
		},
	}

	var updated boxItem
	if err := p.doJSON(ctx, http.MethodPut, endpoint, reqBody, &updated); err != nil {
		if errors.Is(err, domain.ErrNotFound) && dstParentFull != "" {
			p.cache.Invalidate(dstParentFull)
			newDstParentID, retryErr := p.ensureFolderPath(ctx, dstParentFull)
			if retryErr != nil {
				return retryErr
			}
			dstParentID = newDstParentID
			reqBody["parent"] = map[string]string{"id": dstParentID}
			if retryPutErr := p.doJSON(ctx, http.MethodPut, endpoint, reqBody, &updated); retryPutErr != nil {
				return retryPutErr
			}
		} else {
			return err
		}
	}

	p.cache.Invalidate(srcFull)
	p.cache.Invalidate(dstFull)
	p.cache.Set(dstFull, cachedNode{
		id:       updated.ID,
		isDir:    updated.Type == "folder",
		parentID: dstParentID,
	})
	return nil
}

func (p *Provider) resolveItem(ctx context.Context, fullRel string) (boxItem, error) {
	if cached, ok := p.cache.Get(fullRel); ok {
		item, err := p.getItemByID(ctx, cached.id, cached.isDir)
		if err == nil {
			return item, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return boxItem{}, err
		}
		p.cache.Invalidate(fullRel)
	}

	segments := strings.Split(fullRel, "/")
	for attempt := 0; attempt < 2; attempt++ {
		parentID := p.rootFolderID
		var curPath string
		var lastItem boxItem
		firstCachedPath := ""
		retryFromRoot := false

		for i, seg := range segments {
			if i == 0 {
				curPath = seg
			} else {
				curPath = curPath + "/" + seg
			}

			isLast := i == len(segments)-1
			if attempt == 0 && !isLast {
				if cached, ok := p.cache.Get(curPath); ok && cached.isDir {
					if firstCachedPath == "" {
						firstCachedPath = curPath
					}
					parentID = cached.id
					continue
				}
			}

			child, found, err := p.findChild(ctx, parentID, seg)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) && attempt == 0 && firstCachedPath != "" {
					p.cache.Invalidate(firstCachedPath)
					retryFromRoot = true
					break
				}
				return boxItem{}, err
			}
			if !found {
				return boxItem{}, domain.ErrNotFound
			}

			isDir := child.Type == "folder"
			p.cache.Set(curPath, cachedNode{
				id:       child.ID,
				isDir:    isDir,
				parentID: parentID,
			})

			if !isLast && !isDir {
				return boxItem{}, domain.ErrNotFound
			}
			parentID = child.ID
			lastItem = child
		}
		if retryFromRoot {
			continue
		}
		return lastItem, nil
	}
	return boxItem{}, domain.ErrNotFound
}

func (p *Provider) ensureFolderPath(ctx context.Context, fullDir string) (string, error) {
	if fullDir == "" {
		return p.rootFolderID, nil
	}
	if cached, ok := p.cache.Get(fullDir); ok && cached.isDir {
		return cached.id, nil
	}

	segments := strings.Split(fullDir, "/")
	for attempt := 0; attempt < 2; attempt++ {
		parentID := p.rootFolderID
		var curPath string
		firstCachedPath := ""
		retryFromRoot := false

		for i, seg := range segments {
			if i == 0 {
				curPath = seg
			} else {
				curPath = curPath + "/" + seg
			}

			if attempt == 0 {
				if cached, ok := p.cache.Get(curPath); ok && cached.isDir {
					if firstCachedPath == "" {
						firstCachedPath = curPath
					}
					parentID = cached.id
					continue
				}
			}

			folder, err := p.createOrGetFolder(ctx, parentID, seg, curPath)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) && attempt == 0 && firstCachedPath != "" {
					p.cache.Invalidate(firstCachedPath)
					retryFromRoot = true
					break
				}
				return "", err
			}
			p.cache.Set(curPath, cachedNode{
				id:       folder.ID,
				isDir:    true,
				parentID: parentID,
			})
			parentID = folder.ID
		}
		if retryFromRoot {
			continue
		}
		return parentID, nil
	}
	return "", domain.ErrNotFound
}

func (p *Provider) createOrGetFolder(ctx context.Context, parentID, name, curPath string) (boxItem, error) {
	endpoint := p.apiBaseURL + "/folders?fields=" + url.QueryEscape(itemFields)
	payload, err := json.Marshal(map[string]any{
		"name":   name,
		"parent": map[string]string{"id": parentID},
	})
	if err != nil {
		return boxItem{}, fmt.Errorf("box mkdir: marshal body: %w", err)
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
		return boxItem{}, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var created boxItem
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&created)
		_ = resp.Body.Close()
		if decErr != nil {
			return boxItem{}, fmt.Errorf("box mkdir: decode response: %w", decErr)
		}
		return created, nil
	}

	statusCode := resp.StatusCode
	statusText := resp.Status
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if statusCode == http.StatusConflict {
		var berr boxErrorResponse
		if json.Unmarshal(body, &berr) == nil && (berr.Code == "item_name_in_use" || berr.Code == "") {
			if conflict, ok := parseConflictItem(&berr); ok {
				if conflict.Type != "folder" {
					return boxItem{}, fmt.Errorf("%w: %s already exists and is not a folder", domain.ErrAlreadyExists, curPath)
				}
				return conflict, nil
			}
			existing, found, findErr := p.findChild(ctx, parentID, name)
			if findErr != nil {
				return boxItem{}, findErr
			}
			if found {
				if existing.Type != "folder" {
					return boxItem{}, fmt.Errorf("%w: %s already exists and is not a folder", domain.ErrAlreadyExists, curPath)
				}
				return existing, nil
			}
		}
	}

	return boxItem{}, mapBoxErrorBody(statusCode, statusText, body)
}

func parseConflictItem(berr *boxErrorResponse) (boxItem, bool) {
	if berr == nil || berr.ContextInfo == nil || len(berr.ContextInfo.Conflicts) == 0 {
		return boxItem{}, false
	}
	raw := bytes.TrimSpace(berr.ContextInfo.Conflicts)
	if len(raw) == 0 || string(raw) == "null" {
		return boxItem{}, false
	}
	if raw[0] == '[' {
		var items []boxItem
		if json.Unmarshal(raw, &items) == nil && len(items) > 0 && items[0].ID != "" {
			return items[0], true
		}
		return boxItem{}, false
	}
	var single boxItem
	if json.Unmarshal(raw, &single) == nil && single.ID != "" {
		return single, true
	}
	return boxItem{}, false
}

func (p *Provider) getItemByID(ctx context.Context, id string, isDir bool) (boxItem, error) {
	kind := "files"
	if isDir {
		kind = "folders"
	}
	endpoint := fmt.Sprintf("%s/%s/%s?fields=%s", p.apiBaseURL, kind, url.PathEscape(id), url.QueryEscape(itemFields))
	var item boxItem
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &item); err != nil {
		return boxItem{}, err
	}
	return item, nil
}

func (p *Provider) findChild(ctx context.Context, parentID, name string) (boxItem, bool, error) {
	items, err := p.listFolderItems(ctx, parentID)
	if err != nil {
		return boxItem{}, false, err
	}
	for _, item := range items {
		if item.Type != "file" && item.Type != "folder" {
			continue
		}
		if strings.EqualFold(item.Name, name) {
			return item, true, nil
		}
	}
	return boxItem{}, false, nil
}

func (p *Provider) listFolderItems(ctx context.Context, folderID string) ([]boxItem, error) {
	var all []boxItem
	offset := 0

	for {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(listLimit))
		q.Set("offset", strconv.Itoa(offset))
		q.Set("fields", itemFields)

		endpoint := fmt.Sprintf("%s/folders/%s/items?%s", p.apiBaseURL, url.PathEscape(folderID), q.Encode())
		var page boxItemCollection
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Entries...)
		if len(page.Entries) == 0 {
			break
		}
		offset += len(page.Entries)
		if page.TotalCount > 0 {
			if offset >= page.TotalCount {
				break
			}
		} else if len(page.Entries) < listLimit {
			break
		}
	}
	return all, nil
}

func (p *Provider) folderHasChildren(ctx context.Context, folderID string) (bool, error) {
	q := url.Values{}
	q.Set("limit", "1")
	q.Set("offset", "0")
	q.Set("fields", "id,type,name")

	endpoint := fmt.Sprintf("%s/folders/%s/items?%s", p.apiBaseURL, url.PathEscape(folderID), q.Encode())
	var page boxItemCollection
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
		return false, err
	}
	return len(page.Entries) > 0 || page.TotalCount > 0, nil
}

func (p *Provider) doJSON(ctx context.Context, method, endpoint string, reqBody any, out any) error {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("box: marshal request body: %w", err)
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
		return mapBoxError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("box: decode response: %w", err)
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

func boxItemToEntry(relPath string, item boxItem) domain.Entry {
	isDir := item.Type == "folder"

	var modTime time.Time
	for _, raw := range []string{item.ContentModifiedAt, item.ModifiedAt} {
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
	if !isDir && item.SHA1 != "" {
		hashes.NativeAlgo = domain.HashSHA1
		hashes.NativeHash = strings.ToLower(item.SHA1)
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
	}
}

func mapBoxError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return mapBoxErrorBody(resp.StatusCode, resp.Status, body)
}

func mapBoxErrorBody(statusCode int, statusText string, body []byte) error {
	var berr boxErrorResponse
	msg := strings.TrimSpace(string(body))
	code := ""
	if json.Unmarshal(body, &berr) == nil && (berr.Code != "" || berr.Message != "") {
		code = berr.Code
		if berr.Message != "" {
			msg = berr.Message
		} else {
			msg = berr.Code
		}
	}
	if msg == "" {
		msg = statusText
	}

	switch {
	case statusCode == http.StatusNotFound || code == "not_found" || code == "trashed":
		return fmt.Errorf("%w: box: %s", domain.ErrNotFound, msg)
	case statusCode == http.StatusConflict || code == "item_name_in_use":
		return fmt.Errorf("%w: box: %s", domain.ErrAlreadyExists, msg)
	case statusCode == http.StatusBadRequest || code == "bad_request" || code == "folder_not_empty":
		return fmt.Errorf("%w: box: %s", domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("box api error (%d): %s", statusCode, msg)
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
		return "", errors.New("box oauth: missing access token and refresh token")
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
		return "", errors.New("box oauth: cannot refresh token without refresh_token")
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
		return "", fmt.Errorf("box oauth: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("box oauth: refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("box oauth: read refresh response: %w", err)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("box oauth: decode refresh response (status %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg = msg + ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("box oauth: refresh failed (%d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return "", errors.New("box oauth: refresh response contained empty access_token")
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

func computeAllowedHosts(apiBase, uploadBase, tokenURL string) []string {
	if apiBase == defaultAPIBaseURL && uploadBase == defaultUploadBaseURL && tokenURL == defaultTokenURL {
		return []string{
			"api.box.com:443",
			"upload.box.com:443",
			"dl.boxcloud.com:443",
			"*.boxcloud.com:443",
		}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 3)
	for _, raw := range []string{apiBase, uploadBase, tokenURL} {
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

func randomBoundary() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "clouddock_box_" + hex.EncodeToString(b[:]), nil
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func escapeMultipartQuoted(s string) string {
	return quoteEscaper.Replace(s)
}

func sanitizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "application/octet-stream"
	}
	mediaType, params, err := mime.ParseMediaType(s)
	if err != nil || mediaType == "" {
		return "application/octet-stream"
	}
	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" || strings.ContainsAny(formatted, "\r\n") {
		return "application/octet-stream"
	}
	return formatted
}
