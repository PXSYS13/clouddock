package opendrive

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- OpenDrive REST API v1 uses MD5 as its native content hash alongside SHA-256 verification.
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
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
	defaultAPIBaseURL   = "https://dev.opendrive.com/api/v1"
	defaultRootFolderID = "0"
	defaultChunkSize    = int64(8 << 20)   // 8 MiB
	maxChunkSize        = int64(128 << 20) // 128 MiB
	defaultMetaTimeout  = 60 * time.Second
	cleanupTimeout      = 15 * time.Second
	maxJSONBodyBytes    = 16 << 20
	maxErrorBodyBytes   = 64 << 10
	tempMoveNamePrefix  = ".clouddock-mv-"
)

var (
	// ErrUnauthorized indicates HTTP 401 Unauthorized from OpenDrive.
	ErrUnauthorized = errors.New("opendrive unauthorized")
	// ErrForbidden indicates HTTP 403 Forbidden from OpenDrive.
	ErrForbidden = errors.New("opendrive forbidden")
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider for OpenDrive REST API v1.
type Provider struct {
	id           string
	apiBaseURL   string
	rootFolderID string
	rootPrefix   string
	chunkSize    int64
	allowedHosts []string

	metaClient *http.Client
	ioClient   *http.Client
	session    *sessionManager
	cache      *pathCache
	nowFunc    func() time.Time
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

func normalizeCacheKey(fullRel string) string {
	return strings.ToLower(fullRel)
}

func (c *pathCache) Get(fullRel string) (cachedNode, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.entries[normalizeCacheKey(fullRel)]
	return n, ok
}

func (c *pathCache) Set(fullRel string, node cachedNode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[normalizeCacheKey(fullRel)] = node
}

func (c *pathCache) Invalidate(fullRel string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fullRel == "" {
		clear(c.entries)
		return
	}
	key := normalizeCacheKey(fullRel)
	delete(c.entries, key)
	prefix := key + "/"
	for k := range c.entries {
		if strings.HasPrefix(k, prefix) {
			delete(c.entries, k)
		}
	}
}

type sessionManager struct {
	mu         sync.Mutex
	client     *http.Client
	apiBaseURL string
	username   string
	password   string
	sessionID  string
}

func newSessionManager(client *http.Client, apiBaseURL, username, password string) *sessionManager {
	return &sessionManager{
		client:     client,
		apiBaseURL: apiBaseURL,
		username:   username,
		password:   password,
	}
}

func (m *sessionManager) currentSID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessionID
}

func (m *sessionManager) getSession(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionID != "" {
		return m.sessionID, nil
	}
	return m.loginLocked(ctx)
}

func (m *sessionManager) relogin(ctx context.Context, failedSID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionID != "" && m.sessionID != failedSID {
		return m.sessionID, nil
	}
	m.sessionID = ""
	return m.loginLocked(ctx)
}

func (m *sessionManager) loginLocked(ctx context.Context) (string, error) {
	payload, err := json.Marshal(map[string]string{
		"username": m.username,
		"passwd":   m.password,
	})
	if err != nil {
		return "", fmt.Errorf("opendrive login marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.apiBaseURL+"/session/login.json", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("opendrive login request: %w", provider.SanitizeURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("opendrive login: %w", sanitizeSessionErr(err, ""))
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapOpenDriveError("login", resp, nil)
	}

	var lr loginResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&lr); err != nil {
		return "", fmt.Errorf("opendrive login decode: %w", err)
	}
	sid := strings.TrimSpace(lr.SessionID)
	if sid == "" {
		return "", fmt.Errorf("%w: opendrive login returned empty SessionID", ErrUnauthorized)
	}
	m.sessionID = sid
	return sid, nil
}

// flexInt64 decodes JSON numbers or quoted numeric strings returned by OpenDrive REST API v1.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			// Handle decimal timestamp strings gracefully.
			fv, fErr := strconv.ParseFloat(s, 64)
			if fErr != nil {
				return err
			}
			*f = flexInt64(fv)
			return nil
		}
		*f = flexInt64(v)
		return nil
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err == nil {
		*f = flexInt64(v)
		return nil
	}
	var fv float64
	if err := json.Unmarshal(trimmed, &fv); err != nil {
		return err
	}
	*f = flexInt64(fv)
	return nil
}

type loginResponse struct {
	SessionID string `json:"SessionID"`
}

type folderListResponse struct {
	DirUpdateTime  flexInt64      `json:"DirUpdateTime"`
	Name           string         `json:"Name"`
	ParentFolderID string         `json:"ParentFolderID"`
	Folders        []odFolderItem `json:"Folders"`
	Files          []odFileItem   `json:"Files"`
}

type odFolderItem struct {
	FolderID     string    `json:"FolderID"`
	Name         string    `json:"Name"`
	DateCreated  flexInt64 `json:"DateCreated"`
	DateModified flexInt64 `json:"DateModified"`
}

type odFileItem struct {
	FileID       string    `json:"FileId"`
	Name         string    `json:"Name"`
	Size         flexInt64 `json:"Size"`
	DateModified flexInt64 `json:"DateModified"`
	FileHash     string    `json:"FileHash"`
	MD5          string    `json:"MD5"`
	Extension    string    `json:"Extension"`
}

type createFileResponse struct {
	FileID       string `json:"FileId"`
	TempLocation string `json:"TempLocation"`
}

type optionalFlexInt64 struct {
	set   bool
	value int64
}

func (o *optionalFlexInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		o.set = false
		o.value = 0
		return nil
	}
	var f flexInt64
	if err := f.UnmarshalJSON(trimmed); err != nil {
		return err
	}
	o.set = true
	o.value = int64(f)
	return nil
}

type closeUploadResponse struct {
	FileID       string            `json:"FileId"`
	Name         string            `json:"Name"`
	Size         optionalFlexInt64 `json:"Size"`
	DateModified flexInt64         `json:"DateModified"`
	FileHash     string            `json:"FileHash"`
	MD5          string            `json:"MD5"`
}

type moveFileResponse struct {
	FileID string `json:"FileId"`
}

type moveFolderResponse struct {
	FolderID string `json:"FolderID"`
}

type odErrorBody struct {
	Error *struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
	} `json:"error"`
}

type resolvedItem struct {
	id       string
	parentID string
	name     string
	isDir    bool
	size     int64
	modTime  time.Time
	md5Hex   string
	fromHint bool
}

// New constructs a pure-Go OpenDrive REST API v1 StorageProvider using NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: opendrive requires a non-nil NetTransport", domain.ErrInvalidInput)
	}

	rawBase := strings.TrimSpace(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL))
	parsed, err := url.Parse(rawBase)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid opendrive api_base_url: %v", domain.ErrInvalidInput, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: opendrive api_base_url must be http or https with host", domain.ErrInvalidInput)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%w: opendrive api_base_url must not contain userinfo", domain.ErrInvalidInput)
	}
	parsed.Scheme = scheme
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""
	apiBaseURL := parsed.String()

	username := strings.TrimSpace(cfgValue(cfg.Config, "username", ""))
	if username == "" {
		return nil, fmt.Errorf("%w: opendrive username is required", domain.ErrInvalidInput)
	}
	if creds.Password == "" {
		return nil, fmt.Errorf("%w: opendrive password is required", domain.ErrInvalidInput)
	}

	rootFolderID := strings.TrimSpace(cfgValue(cfg.Config, "root_folder_id", defaultRootFolderID))
	if err := validateOpaqueID(rootFolderID, "root_folder_id"); err != nil {
		return nil, err
	}

	rawPrefix := cfgValue(cfg.Config, "root_prefix", "")
	if rawPrefix == "" {
		rawPrefix = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("opendrive: invalid root_prefix: %w", err)
	}

	chunkSize := defaultChunkSize
	if rawChunk := strings.TrimSpace(cfgValue(cfg.Config, "chunk_size", "")); rawChunk != "" {
		parsedSize, parseErr := strconv.ParseInt(rawChunk, 10, 64)
		if parseErr != nil || parsedSize <= 0 || parsedSize > maxChunkSize {
			return nil, fmt.Errorf("%w: invalid opendrive chunk_size %q", domain.ErrInvalidInput, rawChunk)
		}
		chunkSize = parsedSize
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: NetTransport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:           cfg.ID,
		apiBaseURL:   apiBaseURL,
		rootFolderID: rootFolderID,
		rootPrefix:   rootPrefix,
		chunkSize:    chunkSize,
		allowedHosts: computeAllowedHosts(parsed, apiBaseURL),
		metaClient:   metaClient,
		ioClient:     ioClient,
		session:      newSessionManager(metaClient, apiBaseURL, username, creds.Password),
		cache:        newPathCache(),
		nowFunc:      time.Now,
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderOpenDrive }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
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
	_, err := p.listFolder(ctx, p.rootFolderID)
	return err
}

func (p *Provider) Quota(_ context.Context) (domain.Quota, error) {
	return domain.Quota{
		TotalBytes: -1,
		UsedBytes:  0,
		FreeBytes:  -1,
		UpdatedAt:  p.nowFunc().UTC(),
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
		}, nil
	}

	item, err := p.resolveItem(ctx, fullRel)
	if err != nil {
		return domain.Entry{}, err
	}
	return resolvedToEntry(rel, item), nil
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

	startID, fromCache, err := p.resolveStartFolderID(ctx, rel, fullRel)
	if err != nil {
		return nil, err
	}

	firstListing, err := p.listFolder(ctx, startID)
	if err != nil && errors.Is(err, domain.ErrNotFound) && fromCache && fullRel != "" {
		p.cache.Invalidate(fullRel)
		if parentRel := provider.ParentRel(fullRel); parentRel != "" {
			p.cache.Invalidate(parentRel)
		}
		startID, _, err = p.resolveStartFolderID(ctx, rel, fullRel)
		if err != nil {
			return nil, err
		}
		firstListing, err = p.listFolder(ctx, startID)
	}
	if err != nil {
		return nil, err
	}

	type queueItem struct {
		folderID   string
		relDir     string
		fullDir    string
		depth      int
		prefetched *folderListResponse
	}

	visited := map[string]struct{}{startID: {}}
	queue := []queueItem{{
		folderID:   startID,
		relDir:     rel,
		fullDir:    fullRel,
		depth:      1,
		prefetched: &firstListing,
	}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		var listing folderListResponse
		if cur.prefetched != nil {
			listing = *cur.prefetched
		} else {
			var listErr error
			listing, listErr = p.listFolder(ctx, cur.folderID)
			if listErr != nil {
				return nil, listErr
			}
		}

		for _, f := range listing.Folders {
			childRel, childFull, ok := validateChildName(cur.relDir, cur.fullDir, f.Name)
			if !ok {
				continue
			}
			p.cache.Set(childFull, cachedNode{
				id:       f.FolderID,
				isDir:    true,
				parentID: cur.folderID,
			})
			out = append(out, domain.Entry{
				Path:     childRel,
				Name:     path.Base(childRel),
				IsDir:    true,
				Size:     0,
				ModTime:  unixTimeOrZero(int64(f.DateModified), int64(f.DateCreated)),
				NativeID: f.FolderID,
			})
			if opts.Recursive && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				if _, seen := visited[f.FolderID]; !seen && f.FolderID != "" {
					visited[f.FolderID] = struct{}{}
					queue = append(queue, queueItem{
						folderID: f.FolderID,
						relDir:   childRel,
						fullDir:  childFull,
						depth:    cur.depth + 1,
					})
				}
			}
		}

		for _, f := range listing.Files {
			childRel, childFull, ok := validateChildName(cur.relDir, cur.fullDir, f.Name)
			if !ok {
				continue
			}
			p.cache.Set(childFull, cachedNode{
				id:       f.FileID,
				isDir:    false,
				parentID: cur.folderID,
			})
			out = append(out, odFileToEntry(childRel, f))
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

	for attempt := range 2 {
		item, resErr := p.resolveItem(ctx, fullRel)
		if resErr != nil {
			return nil, domain.Entry{}, resErr
		}
		if item.isDir {
			return nil, domain.Entry{}, fmt.Errorf("%w: %q is a directory", domain.ErrInvalidInput, rel)
		}
		entry := resolvedToEntry(rel, item)

		resp, doErr := p.doWithSession(ctx, p.ioClient, func(sid string) (*http.Request, error) {
			q := url.Values{}
			q.Set("session_id", sid)
			endpoint := fmt.Sprintf("%s/download/file.json/%s?%s", p.apiBaseURL, url.PathEscape(item.id), q.Encode())
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if reqErr != nil {
				return nil, reqErr
			}
			if offset > 0 {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
			}
			return req, nil
		})
		if doErr != nil {
			return nil, domain.Entry{}, fmt.Errorf("opendrive open %q: %w", rel, doErr)
		}

		if resp.StatusCode == http.StatusNotFound && attempt == 0 && item.fromHint {
			drainAndClose(resp.Body)
			p.cache.Invalidate(fullRel)
			continue
		}
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
			drainAndClose(resp.Body)
			return io.NopCloser(bytes.NewReader(nil)), entry, nil
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			apiErr := p.mapError("open", resp)
			drainAndClose(resp.Body)
			return nil, domain.Entry{}, apiErr
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			skipped, skipErr := io.CopyN(io.Discard, resp.Body, offset)
			if skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					if entry.Size > 0 && offset < entry.Size && skipped < offset {
						_ = resp.Body.Close()
						return nil, domain.Entry{}, fmt.Errorf("opendrive open %q skip offset %d (skipped %d of %d): %w", rel, offset, skipped, entry.Size, io.ErrUnexpectedEOF)
					}
				} else {
					_ = resp.Body.Close()
					return nil, domain.Entry{}, fmt.Errorf("opendrive open %q skip offset %d: %w", rel, offset, skipErr)
				}
			}
		}
		return resp.Body, entry, nil
	}
	return nil, domain.Entry{}, domain.ErrNotFound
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
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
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
		if existing.isDir {
			return domain.Entry{}, fmt.Errorf("%w: destination %q is a directory", domain.ErrAlreadyExists, rel)
		}
		if !opts.Overwrite {
			return domain.Entry{}, fmt.Errorf("%w: %q already exists", domain.ErrAlreadyExists, rel)
		}
	}

	declaredSize := size
	if declaredSize < 0 {
		declaredSize = 0
	}

	// Step 1: POST /upload/create_file.json
	created, err := p.createUploadFile(ctx, parentID, fileName, declaredSize, opts.Overwrite)
	if err != nil && errors.Is(err, domain.ErrNotFound) && parentRel != "" {
		p.cache.Invalidate(parentRel)
		parentID, err = p.ensureFolderPath(ctx, parentRel)
		if err != nil {
			return domain.Entry{}, err
		}
		created, err = p.createUploadFile(ctx, parentID, fileName, declaredSize, opts.Overwrite)
	}
	if err != nil && errors.Is(err, domain.ErrAlreadyExists) && found && opts.Overwrite {
		// Fallback for servers that reject create_file even with open_if_exists=1.
		if delErr := p.deleteFileByID(ctx, existing.id); delErr != nil {
			return domain.Entry{}, delErr
		}
		p.cache.Invalidate(fullRel)
		created, err = p.createUploadFile(ctx, parentID, fileName, declaredSize, true)
	}
	if err != nil {
		return domain.Entry{}, err
	}
	if created.FileID == "" {
		return domain.Entry{}, errors.New("opendrive put: create_file returned empty FileId")
	}

	// Step 2: POST /upload/upload_file_chunk.json in chunk_size parts via multipart/form-data.
	sha256Hash := sha256.New()
	md5Hash := md5.New() // #nosec G401 -- MD5 is OpenDrive's native file hash; SHA-256 is verified independently.
	bufSize := p.chunkSize
	if size == 0 {
		bufSize = 1
	} else if size > 0 && size < bufSize {
		bufSize = size
	}
	buf := make([]byte, bufSize)

	var offset int64
	for {
		if err := ctx.Err(); err != nil {
			return domain.Entry{}, err
		}
		n, readErr := io.ReadFull(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return domain.Entry{}, fmt.Errorf("opendrive put %q read stream: %w", rel, readErr)
		}
		if n > 0 {
			if size >= 0 && offset+int64(n) > size {
				return domain.Entry{}, fmt.Errorf("%w: opendrive put %q stream exceeded declared size %d", domain.ErrInvalidInput, rel, size)
			}
			_, _ = sha256Hash.Write(buf[:n])
			_, _ = md5Hash.Write(buf[:n])
			if upErr := p.uploadChunk(ctx, created.FileID, created.TempLocation, fileName, offset, buf[:n]); upErr != nil {
				return domain.Entry{}, upErr
			}
			offset += int64(n)
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
	}

	if size >= 0 && offset != size {
		return domain.Entry{}, fmt.Errorf("%w: %w: opendrive put %q stream size mismatch: read %d bytes, expected %d",
			domain.ErrInvalidInput, io.ErrUnexpectedEOF, rel, offset, size)
	}

	// Verify ExpectedSHA256 strictly BEFORE calling close_file_upload.json so corrupt streams are never finalized.
	gotSHA256 := hex.EncodeToString(sha256Hash.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotSHA256, strings.TrimSpace(opts.ExpectedSHA256)) {
		return domain.Entry{}, fmt.Errorf("%w: opendrive put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotSHA256, opts.ExpectedSHA256)
	}

	// Step 3: POST /upload/close_file_upload.json
	fileTime := opts.ModTime.UTC().Unix()
	if opts.ModTime.IsZero() {
		fileTime = p.nowFunc().UTC().Unix()
	}
	closed, err := p.closeUploadFile(ctx, created.FileID, created.TempLocation, offset, fileTime)
	if err != nil {
		return domain.Entry{}, err
	}

	finalID := firstNonEmpty(closed.FileID, created.FileID)
	gotMD5 := hex.EncodeToString(md5Hash.Sum(nil))
	serverMD5 := firstNonEmpty(closed.FileHash, closed.MD5)
	if serverMD5 != "" && !strings.EqualFold(strings.TrimSpace(serverMD5), gotMD5) {
		integrityErr := fmt.Errorf("%w: opendrive put %q server md5 mismatch: server=%s client=%s",
			domain.ErrInvalidInput, rel, serverMD5, gotMD5)
		p.cache.Invalidate(fullRel)
		if delErr := p.bestEffortDeleteFile(ctx, finalID); delErr != nil {
			return domain.Entry{}, errors.Join(integrityErr, delErr)
		}
		return domain.Entry{}, integrityErr
	}
	if closed.Size.set && closed.Size.value != offset {
		sizeErr := fmt.Errorf("%w: opendrive put %q server size mismatch: server=%d client=%d",
			domain.ErrInvalidInput, rel, closed.Size.value, offset)
		p.cache.Invalidate(fullRel)
		if delErr := p.bestEffortDeleteFile(ctx, finalID); delErr != nil {
			return domain.Entry{}, errors.Join(sizeErr, delErr)
		}
		return domain.Entry{}, sizeErr
	}

	finalSize := offset
	if closed.Size.set {
		finalSize = closed.Size.value
	}
	modTime := unixTimeOrZero(int64(closed.DateModified), fileTime)
	md5Out := strings.ToLower(firstNonEmpty(serverMD5, gotMD5))

	p.cache.Invalidate(fullRel)
	p.cache.Set(fullRel, cachedNode{
		id:       finalID,
		isDir:    false,
		parentID: parentID,
	})

	return domain.Entry{
		Path:     rel,
		Name:     fileName,
		IsDir:    false,
		Size:     finalSize,
		ModTime:  modTime,
		NativeID: finalID,
		Hashes: domain.FileHashes{
			SHA256:     gotSHA256,
			MD5:        md5Out,
			NativeAlgo: domain.HashMD5,
			NativeHash: md5Out,
		},
	}, nil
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

	for attempt := range 2 {
		item, resErr := p.resolveItem(ctx, fullRel)
		if resErr != nil {
			return resErr
		}

		if item.isDir {
			if !recursive {
				listing, listErr := p.listFolder(ctx, item.id)
				if listErr != nil {
					if errors.Is(listErr, domain.ErrNotFound) && attempt == 0 && item.fromHint {
						p.cache.Invalidate(fullRel)
						continue
					}
					return listErr
				}
				if len(listing.Folders) > 0 || len(listing.Files) > 0 {
					return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
				}
			}
			delErr := p.deleteFolderByID(ctx, item.id)
			if delErr != nil {
				if errors.Is(delErr, domain.ErrNotFound) && attempt == 0 && item.fromHint {
					p.cache.Invalidate(fullRel)
					continue
				}
				return delErr
			}
		} else {
			delErr := p.deleteFileByID(ctx, item.id)
			if delErr != nil {
				if errors.Is(delErr, domain.ErrNotFound) && attempt == 0 && item.fromHint {
					p.cache.Invalidate(fullRel)
					continue
				}
				return delErr
			}
		}

		p.cache.Invalidate(fullRel)
		return nil
	}
	return domain.ErrNotFound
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
	if srcFull == dstFull {
		if _, statErr := p.resolveItem(ctx, srcFull); statErr != nil {
			return statErr
		}
		return nil
	}
	if strings.HasPrefix(dstFull, srcFull+"/") {
		return fmt.Errorf("%w: cannot move directory %q into itself (%q)", domain.ErrInvalidInput, srcRel, dstRel)
	}

	dstParentFull := provider.ParentRel(dstFull)
	dstName := path.Base(dstFull)

	var tracked *moveState
	var origParentID string
	var origName string

	for attempt := range 2 {
		var srcItem resolvedItem
		if tracked != nil {
			srcItem = resolvedItem{
				id:       tracked.id,
				parentID: tracked.parentID,
				name:     tracked.name,
				isDir:    tracked.isDir,
			}
		} else {
			var resErr error
			srcItem, resErr = p.resolveItem(ctx, srcFull)
			if resErr != nil {
				return resErr
			}
			origParentID = srcItem.parentID
			origName = srcItem.name
		}

		dstParentID, dirErr := p.ensureFolderPath(ctx, dstParentFull)
		if dirErr != nil {
			return dirErr
		}

		if tracked != nil && tracked.moved {
			if refreshed, found, findErr := p.findChild(ctx, dstParentID, tracked.name); findErr == nil && found && refreshed.isDir == tracked.isDir {
				srcItem.id = refreshed.id
				srcItem.parentID = dstParentID
			}
		}

		state, moveErr := p.moveOrRenameItem(ctx, srcItem, dstParentID, dstName, dstRel)
		if moveErr != nil {
			p.cache.Invalidate(srcFull)
			p.cache.Invalidate(dstFull)
			if dstParentFull != "" {
				p.cache.Invalidate(dstParentFull)
			}
			if errors.Is(moveErr, domain.ErrNotFound) && attempt == 0 {
				if state.moved || state.name != origName {
					copied := state
					tracked = &copied
				}
				continue
			}
			if rbErr := p.rollbackMove(ctx, state, origParentID, origName); rbErr != nil {
				return errors.Join(moveErr, rbErr)
			}
			return moveErr
		}

		p.cache.Invalidate(srcFull)
		p.cache.Invalidate(dstFull)
		p.cache.Set(dstFull, cachedNode{
			id:       state.id,
			isDir:    srcItem.isDir,
			parentID: dstParentID,
		})
		return nil
	}
	return domain.ErrNotFound
}

type moveState struct {
	id       string
	parentID string
	name     string
	isDir    bool
	moved    bool
}

func (p *Provider) moveOrRenameItem(ctx context.Context, src resolvedItem, dstParentID, dstName, dstRel string) (moveState, error) {
	state := moveState{
		id:       src.id,
		parentID: src.parentID,
		name:     src.name,
		isDir:    src.isDir,
		moved:    src.parentID == dstParentID,
	}

	dstExisting, dstFound, err := p.findChild(ctx, dstParentID, dstName)
	if err != nil {
		return state, err
	}
	if dstFound && dstExisting.id != state.id {
		if state.isDir {
			return state, fmt.Errorf("%w: destination %q already exists", domain.ErrAlreadyExists, dstRel)
		}
		if dstExisting.isDir {
			return state, fmt.Errorf("%w: destination %q is a directory", domain.ErrAlreadyExists, dstRel)
		}
	}

	sameParent := state.parentID == dstParentID
	sameNameFold := strings.EqualFold(state.name, dstName)
	needTempRename := !sameParent && !sameNameFold

	if needTempRename && !strings.HasPrefix(state.name, tempMoveNamePrefix) {
		tmpName, tmpErr := uniqueTempMoveName()
		if tmpErr != nil {
			return state, fmt.Errorf("opendrive move temp name: %w", tmpErr)
		}
		if renErr := p.renameItemByID(ctx, state.id, state.isDir, tmpName); renErr != nil {
			return state, renErr
		}
		state.name = tmpName
	}

	if !sameParent {
		overwrite := !needTempRename
		movedID, mvErr := p.moveItemToFolder(ctx, state.id, state.isDir, dstParentID, overwrite)
		if mvErr != nil {
			return state, mvErr
		}
		state.id = movedID
		state.parentID = dstParentID
		state.moved = true
	}

	if state.name != dstName {
		if renErr := p.renameItemByID(ctx, state.id, state.isDir, dstName); renErr != nil {
			return state, renErr
		}
		state.name = dstName
	}
	return state, nil
}

func (p *Provider) moveItemToFolder(ctx context.Context, itemID string, isDir bool, dstParentID string, overwrite bool) (string, error) {
	if isDir {
		var mvResp moveFolderResponse
		err := p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/folder/move_copy.json", func(sid string) any {
			return map[string]any{
				"session_id":    sid,
				"folder_id":     itemID,
				"dst_folder_id": dstParentID,
				"move":          "true",
			}
		}, &mvResp)
		if err != nil {
			return "", err
		}
		if mvResp.FolderID != "" {
			return mvResp.FolderID, nil
		}
		return itemID, nil
	}

	ow := "false"
	if overwrite {
		ow = "true"
	}
	var mvResp moveFileResponse
	err := p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/file/move_copy.json", func(sid string) any {
		return map[string]any{
			"session_id":          sid,
			"src_file_id":         itemID,
			"dst_folder_id":       dstParentID,
			"move":                "true",
			"overwrite_if_exists": ow,
		}
	}, &mvResp)
	if err != nil {
		return "", err
	}
	if mvResp.FileID != "" {
		return mvResp.FileID, nil
	}
	return itemID, nil
}

func (p *Provider) renameItemByID(ctx context.Context, itemID string, isDir bool, newName string) error {
	if isDir {
		return p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/folder/rename.json", func(sid string) any {
			return map[string]any{
				"session_id":  sid,
				"folder_id":   itemID,
				"folder_name": newName,
			}
		}, nil)
	}
	return p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/file/rename.json", func(sid string) any {
		return map[string]any{
			"session_id":    sid,
			"file_id":       itemID,
			"new_file_name": newName,
		}
	}, nil)
}

func (p *Provider) rollbackMove(ctx context.Context, state moveState, origParentID, origName string) error {
	if state.id == "" || (state.parentID == origParentID && state.name == origName) {
		return nil
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	curID := state.id
	if origParentID != "" && state.parentID != origParentID {
		movedBackID, mvErr := p.moveItemToFolder(cleanCtx, curID, state.isDir, origParentID, false)
		if mvErr != nil {
			return fmt.Errorf("opendrive move rollback to parent %q: %w", origParentID, mvErr)
		}
		curID = movedBackID
	}
	if origName != "" && state.name != origName {
		if renErr := p.renameItemByID(cleanCtx, curID, state.isDir, origName); renErr != nil {
			return fmt.Errorf("opendrive move rollback rename to %q: %w", origName, renErr)
		}
	}
	return nil
}

func (p *Provider) bestEffortDeleteFile(ctx context.Context, fileID string) error {
	if fileID == "" {
		return nil
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := p.deleteFileByID(cleanCtx, fileID); err != nil && !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("opendrive cleanup corrupt file %q: %w", fileID, err)
	}
	return nil
}

func uniqueTempMoveName() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return tempMoveNamePrefix + hex.EncodeToString(b), nil
}

func (p *Provider) resolveStartFolderID(ctx context.Context, rel, fullRel string) (string, bool, error) {
	if fullRel == "" {
		return p.rootFolderID, false, nil
	}
	if cached, ok := p.cache.Get(fullRel); ok {
		if !cached.isDir {
			return "", false, fmt.Errorf("%w: %q is not a directory", domain.ErrInvalidInput, rel)
		}
		return cached.id, true, nil
	}
	item, err := p.resolveItem(ctx, fullRel)
	if err != nil {
		return "", false, err
	}
	if !item.isDir {
		return "", false, fmt.Errorf("%w: %q is not a directory", domain.ErrInvalidInput, rel)
	}
	return item.id, false, nil
}

func (p *Provider) resolveItem(ctx context.Context, fullRel string) (resolvedItem, error) {
	// Fast path: if fullRel is cached, inspect its cached parent folder first (1 API call),
	// falling back cleanly to a full walk if the parent or item was deleted/moved remotely.
	if cached, ok := p.cache.Get(fullRel); ok && cached.parentID != "" {
		name := path.Base(fullRel)
		item, found, err := p.findChild(ctx, cached.parentID, name)
		if err == nil && found && item.id == cached.id && item.isDir == cached.isDir {
			item.fromHint = true
			return item, nil
		}
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return resolvedItem{}, err
		}
		p.cache.Invalidate(fullRel)
		if parentRel := provider.ParentRel(fullRel); parentRel != "" {
			p.cache.Invalidate(parentRel)
		}
	}

	segments := strings.Split(fullRel, "/")
	for attempt := range 2 {
		parentID := p.rootFolderID
		var curPath string
		var lastItem resolvedItem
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
				return resolvedItem{}, err
			}
			if !found {
				if attempt == 0 && firstCachedPath != "" {
					p.cache.Invalidate(firstCachedPath)
					retryFromRoot = true
					break
				}
				return resolvedItem{}, domain.ErrNotFound
			}

			p.cache.Set(curPath, cachedNode{
				id:       child.id,
				isDir:    child.isDir,
				parentID: parentID,
			})

			if !isLast && !child.isDir {
				return resolvedItem{}, domain.ErrNotFound
			}
			parentID = child.id
			lastItem = child
		}
		if retryFromRoot {
			continue
		}
		return lastItem, nil
	}
	return resolvedItem{}, domain.ErrNotFound
}

func (p *Provider) ensureFolderPath(ctx context.Context, fullDir string) (string, error) {
	if fullDir == "" {
		return p.rootFolderID, nil
	}
	if cached, ok := p.cache.Get(fullDir); ok && cached.isDir {
		return cached.id, nil
	}

	segments := strings.Split(fullDir, "/")
	for attempt := range 2 {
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

			existing, found, err := p.findChild(ctx, parentID, seg)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) && attempt == 0 && firstCachedPath != "" {
					p.cache.Invalidate(firstCachedPath)
					retryFromRoot = true
					break
				}
				return "", err
			}

			var folderID string
			if found {
				if !existing.isDir {
					return "", fmt.Errorf("%w: %q already exists and is not a folder", domain.ErrAlreadyExists, curPath)
				}
				folderID = existing.id
			} else {
				created, createErr := p.createFolder(ctx, parentID, seg)
				if createErr != nil {
					if errors.Is(createErr, domain.ErrNotFound) && attempt == 0 && firstCachedPath != "" {
						p.cache.Invalidate(firstCachedPath)
						retryFromRoot = true
						break
					}
					if errors.Is(createErr, domain.ErrAlreadyExists) {
						again, okAgain, findErr := p.findChild(ctx, parentID, seg)
						if findErr != nil {
							return "", findErr
						}
						if okAgain && again.isDir {
							folderID = again.id
						} else {
							return "", createErr
						}
					} else {
						return "", createErr
					}
				} else {
					folderID = created.FolderID
				}
			}

			p.cache.Set(curPath, cachedNode{
				id:       folderID,
				isDir:    true,
				parentID: parentID,
			})
			parentID = folderID
		}
		if retryFromRoot {
			continue
		}
		return parentID, nil
	}
	return "", domain.ErrNotFound
}

func (p *Provider) findChild(ctx context.Context, parentID, name string) (resolvedItem, bool, error) {
	listing, err := p.listFolder(ctx, parentID)
	if err != nil {
		return resolvedItem{}, false, err
	}
	for _, f := range listing.Folders {
		if strings.EqualFold(f.Name, name) {
			return resolvedItem{
				id:       f.FolderID,
				parentID: parentID,
				name:     f.Name,
				isDir:    true,
				modTime:  unixTimeOrZero(int64(f.DateModified), int64(f.DateCreated)),
			}, true, nil
		}
	}
	for _, f := range listing.Files {
		if strings.EqualFold(f.Name, name) {
			return resolvedItem{
				id:       f.FileID,
				parentID: parentID,
				name:     f.Name,
				isDir:    false,
				size:     int64(f.Size),
				modTime:  unixTimeOrZero(int64(f.DateModified), 0),
				md5Hex:   strings.ToLower(strings.TrimSpace(firstNonEmpty(f.FileHash, f.MD5))),
			}, true, nil
		}
	}
	return resolvedItem{}, false, nil
}

func (p *Provider) listFolder(ctx context.Context, folderID string) (folderListResponse, error) {
	resp, err := p.doWithSession(ctx, p.metaClient, func(sid string) (*http.Request, error) {
		endpoint := fmt.Sprintf("%s/folder/list.json/%s/%s", p.apiBaseURL, url.PathEscape(sid), url.PathEscape(folderID))
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return folderListResponse{}, fmt.Errorf("opendrive list folder: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return folderListResponse{}, p.mapError("list", resp)
	}

	var out folderListResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&out); err != nil {
		return folderListResponse{}, fmt.Errorf("opendrive decode folder list: %w", err)
	}
	return out, nil
}

func (p *Provider) createFolder(ctx context.Context, parentID, name string) (odFolderItem, error) {
	var created odFolderItem
	err := p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/folder.json", func(sid string) any {
		return map[string]any{
			"session_id":            sid,
			"folder_name":           name,
			"folder_sub_parent":     parentID,
			"folder_is_public":      0,
			"folder_public_display": 0,
			"folder_public_upload":  0,
			"folder_public_upl":     0,
			"folder_description":    "",
		}
	}, &created)
	if err != nil {
		return odFolderItem{}, err
	}
	if created.FolderID == "" {
		return odFolderItem{}, errors.New("opendrive mkdir: server returned empty FolderID")
	}
	return created, nil
}

func (p *Provider) createUploadFile(ctx context.Context, folderID, fileName string, fileSize int64, overwrite bool) (createFileResponse, error) {
	openIfExists := 0
	if overwrite {
		openIfExists = 1
	}
	var out createFileResponse
	err := p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/upload/create_file.json", func(sid string) any {
		return map[string]any{
			"session_id":     sid,
			"folder_id":      folderID,
			"file_name":      fileName,
			"file_size":      fileSize,
			"open_if_exists": openIfExists,
		}
	}, &out)
	return out, err
}

func (p *Provider) uploadChunk(ctx context.Context, fileID, tempLocation, fileName string, chunkOffset int64, data []byte) error {
	endpoint := p.apiBaseURL + "/upload/upload_file_chunk.json"
	resp, err := p.doWithSession(ctx, p.ioClient, func(sid string) (*http.Request, error) {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)

		fields := [][2]string{
			{"session_id", sid},
			{"file_id", fileID},
			{"temp_location", tempLocation},
			{"chunk_offset", strconv.FormatInt(chunkOffset, 10)},
			{"chunk_size", strconv.Itoa(len(data))},
		}
		for _, kv := range fields {
			if err := mw.WriteField(kv[0], kv[1]); err != nil {
				return nil, fmt.Errorf("opendrive upload chunk write field %s: %w", kv[0], err)
			}
		}
		part, err := mw.CreateFormFile("file_data", fileName)
		if err != nil {
			return nil, fmt.Errorf("opendrive upload chunk create form file: %w", err)
		}
		if _, err := part.Write(data); err != nil {
			return nil, fmt.Errorf("opendrive upload chunk write data: %w", err)
		}
		if err := mw.Close(); err != nil {
			return nil, fmt.Errorf("opendrive upload chunk close multipart: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body.Bytes()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("opendrive upload chunk offset %d: %w", chunkOffset, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return p.mapError("upload-chunk", resp)
	}
	return nil
}

func (p *Provider) closeUploadFile(ctx context.Context, fileID, tempLocation string, fileSize, fileTime int64) (closeUploadResponse, error) {
	var out closeUploadResponse
	err := p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/upload/close_file_upload.json", func(sid string) any {
		return map[string]any{
			"session_id":    sid,
			"file_id":       fileID,
			"temp_location": tempLocation,
			"file_size":     fileSize,
			"file_time":     fileTime,
		}
	}, &out)
	return out, err
}

func (p *Provider) deleteFileByID(ctx context.Context, fileID string) error {
	resp, err := p.doWithSession(ctx, p.metaClient, func(sid string) (*http.Request, error) {
		endpoint := fmt.Sprintf("%s/file.json/%s/%s", p.apiBaseURL, url.PathEscape(sid), url.PathEscape(fileID))
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("opendrive delete file: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return p.mapError("delete-file", resp)
	}
	return nil
}

func (p *Provider) deleteFolderByID(ctx context.Context, folderID string) error {
	return p.doJSONWithSession(ctx, http.MethodPost, p.apiBaseURL+"/folder/remove.json", func(sid string) any {
		return map[string]any{
			"session_id": sid,
			"folder_id":  folderID,
		}
	}, nil)
}

func (p *Provider) doJSONWithSession(ctx context.Context, method, endpoint string, makeBody func(sid string) any, out any) error {
	resp, err := p.doWithSession(ctx, p.metaClient, func(sid string) (*http.Request, error) {
		var bodyReader io.Reader
		hasBody := makeBody != nil
		if hasBody {
			payload, err := json.Marshal(makeBody(sid))
			if err != nil {
				return nil, fmt.Errorf("opendrive marshal request: %w", err)
			}
			bodyReader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if hasBody {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return p.mapError(strings.ToLower(method), resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(out); err != nil {
		return fmt.Errorf("opendrive decode response: %w", err)
	}
	return nil
}

func (p *Provider) doWithSession(ctx context.Context, client *http.Client, makeReq func(sid string) (*http.Request, error)) (*http.Response, error) {
	sid, err := p.session.getSession(ctx)
	if err != nil {
		return nil, err
	}

	req, err := makeReq(sid)
	if err != nil {
		return nil, sanitizeSessionErr(err, sid)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, sanitizeSessionErr(err, sid)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	drainAndClose(resp.Body)

	newSID, reloginErr := p.session.relogin(ctx, sid)
	if reloginErr != nil {
		return nil, reloginErr
	}

	retryReq, err := makeReq(newSID)
	if err != nil {
		return nil, sanitizeSessionErr(err, newSID)
	}
	retryResp, err := client.Do(retryReq)
	if err != nil {
		return nil, sanitizeSessionErr(err, newSID)
	}
	return retryResp, nil
}

// sanitizeSessionErr strips query parameters/userinfo via provider.SanitizeURLError
// and redacts any path-embedded session ID from *url.Error chains while preserving Unwrap().
func sanitizeSessionErr(err error, sid string) error {
	if err == nil {
		return nil
	}
	sanitized := provider.SanitizeURLError(err)
	var ue *url.Error
	if !errors.As(sanitized, &ue) || ue == nil {
		return sanitized
	}
	redactedURL := redactSessionSegment(ue.URL, sid)
	inner := sanitizeSessionErr(ue.Err, sid)
	if redactedURL == ue.URL && inner == ue.Err {
		return sanitized
	}
	return &url.Error{
		Op:  ue.Op,
		URL: redactedURL,
		Err: inner,
	}
}

func redactSessionSegment(rawURL, sid string) string {
	if rawURL == "" || sid == "" {
		return rawURL
	}
	out := strings.ReplaceAll(rawURL, url.PathEscape(sid), "[REDACTED]")
	out = strings.ReplaceAll(out, sid, "[REDACTED]")
	return out
}

func (p *Provider) redactSessionID(msg string) string {
	if msg == "" || p == nil || p.session == nil {
		return msg
	}
	return redactSessionSegment(msg, p.session.currentSID())
}

func (p *Provider) mapError(op string, resp *http.Response) error {
	return mapOpenDriveError(op, resp, p.redactSessionID)
}

func extractRequestSessionID(resp *http.Response) string {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return ""
	}
	u := resp.Request.URL
	if qsid := u.Query().Get("session_id"); qsid != "" {
		return qsid
	}
	for _, marker := range []string{"/folder/list.json/", "/file.json/"} {
		if _, after, ok := strings.Cut(u.Path, marker); ok {
			if seg, _, hasSlash := strings.Cut(after, "/"); hasSlash && seg != "" {
				return seg
			}
		}
	}
	return ""
}

func mapOpenDriveError(op string, resp *http.Response, redact func(string) string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	msg := strings.TrimSpace(string(body))
	var eb odErrorBody
	if json.Unmarshal(body, &eb) == nil && eb.Error != nil && strings.TrimSpace(eb.Error.Message) != "" {
		msg = strings.TrimSpace(eb.Error.Message)
	}
	if msg == "" {
		msg = resp.Status
	}
	msg = provider.ScrubErrorMessage(msg)
	if redact != nil {
		msg = redact(msg)
	}
	msg = redactSessionSegment(msg, extractRequestSessionID(resp))

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: opendrive %s: %s", domain.ErrNotFound, op, msg)
	case http.StatusConflict:
		return fmt.Errorf("%w: opendrive %s: %s", domain.ErrAlreadyExists, op, msg)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: opendrive %s: %s", domain.ErrInvalidInput, op, msg)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: opendrive %s: %s", ErrUnauthorized, op, msg)
	case http.StatusForbidden:
		return fmt.Errorf("%w: opendrive %s: %s", ErrForbidden, op, msg)
	default:
		return fmt.Errorf("opendrive %s: HTTP %d: %s", op, resp.StatusCode, msg)
	}
}

func validateChildName(curRel, curFull, name string) (string, string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", "", false
	}
	if _, err := provider.ValidateRelPath(name); err != nil {
		return "", "", false
	}
	childRel, err := provider.JoinRel(curRel, name)
	if err != nil {
		return "", "", false
	}
	childFull, err := provider.JoinRel(curFull, name)
	if err != nil {
		return "", "", false
	}
	return childRel, childFull, true
}

func resolvedToEntry(rel string, item resolvedItem) domain.Entry {
	size := item.size
	if item.isDir {
		size = 0
	}
	var hashes domain.FileHashes
	if !item.isDir && item.md5Hex != "" {
		hashes.MD5 = item.md5Hex
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = item.md5Hex
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    item.isDir,
		Size:     size,
		ModTime:  item.modTime,
		NativeID: item.id,
		Hashes:   hashes,
	}
}

func odFileToEntry(rel string, f odFileItem) domain.Entry {
	md5Hex := strings.ToLower(strings.TrimSpace(firstNonEmpty(f.FileHash, f.MD5)))
	var hashes domain.FileHashes
	if md5Hex != "" {
		hashes.MD5 = md5Hex
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = md5Hex
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     int64(f.Size),
		ModTime:  unixTimeOrZero(int64(f.DateModified), 0),
		NativeID: f.FileID,
		Hashes:   hashes,
	}
}

func unixTimeOrZero(primary, fallback int64) time.Time {
	if primary > 0 {
		return time.Unix(primary, 0).UTC()
	}
	if fallback > 0 {
		return time.Unix(fallback, 0).UTC()
	}
	return time.Time{}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func cfgValue(m map[string]string, key, fallback string) string {
	if m != nil {
		if v := strings.TrimSpace(m[key]); v != "" {
			return v
		}
	}
	return fallback
}

func validateOpaqueID(id, field string) error {
	if id == "" || strings.ContainsAny(id, `/\?#`) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid opendrive %s", domain.ErrInvalidInput, field)
	}
	for _, r := range id {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("%w: invalid character in opendrive %s", domain.ErrInvalidInput, field)
		}
	}
	return nil
}

func computeAllowedHosts(parsed *url.URL, normalizedBase string) []string {
	if normalizedBase == defaultAPIBaseURL || (strings.EqualFold(parsed.Hostname(), "dev.opendrive.com") && effectivePort(parsed) == "443") {
		return []string{
			"dev.opendrive.com:443",
			"*.opendrive.com:443",
		}
	}
	return []string{net.JoinHostPort(parsed.Hostname(), effectivePort(parsed))}
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.CopyN(io.Discard, body, maxErrorBodyBytes)
	_ = body.Close()
}
