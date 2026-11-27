package hidrive

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- HiDrive REST API v2.1 exposes SHA-1 content hashes (chash)
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	defaultAPIBaseURL    = "https://api.hidrive.strato.com/2.1"
	defaultOAuthEndpoint = "https://my.hidrive.com/oauth2/token" // #nosec G101 -- public HiDrive OAuth2 endpoint URL, not a credential
	defaultMetaTimeout   = 60 * time.Second
	tokenRefreshSkew     = 30 * time.Second
	defaultBufferLimit   = 16 << 20        // 16 MiB before chunked streaming upload
	maxBufferLimit       = int64(64 << 20) // 64 MiB
	cleanupTimeout       = 15 * time.Second
	maxErrorBodyBytes    = 64 << 10
	maxJSONBodyBytes     = 16 << 20

	metaFields = "id,name,type,size,mtime,chash,path"
	dirFields  = "members.id,members.name,members.type,members.size,members.mtime,members.chash"
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by the IONOS / STRATO HiDrive REST API v2.1.
type Provider struct {
	id           string
	apiBaseURL   string
	tokenURL     string
	rootPrefix   string
	bufferLimit  int64
	allowedHosts []string

	metaClient *http.Client
	ioClient   *http.Client
	oauth      *tokenManager
	nowFunc    func() time.Time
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

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

type userMeResponse struct {
	Account    string `json:"account"`
	SpaceTotal int64  `json:"space_total"`
	SpaceUsed  int64  `json:"space_used"`
}

type hidriveMeta struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"` // "file" or "dir"
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	CHash string `json:"chash"`
	Path  string `json:"path"`
}

type hidriveDirResponse struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	Members []hidriveMeta `json:"members"`
}

type hidriveErrorResponse struct {
	Code json.RawMessage `json:"code"`
	Msg  string          `json:"msg"`
}

// New constructs a pure-Go IONOS / STRATO HiDrive REST API v2.1 StorageProvider using NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	rawAPI := cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL)
	parsedAPI, err := validateHTTPURL(rawAPI)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid api_base_url: %v", domain.ErrInvalidInput, err)
	}

	rawToken := cfgValue(cfg.Config, "token_url", defaultOAuthEndpoint)
	parsedToken, err := validateHTTPURL(rawToken)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid token_url: %v", domain.ErrInvalidInput, err)
	}

	if strings.TrimSpace(creds.AccessToken) == "" && strings.TrimSpace(creds.RefreshToken) == "" {
		return nil, fmt.Errorf("%w: access_token or refresh_token is required", domain.ErrInvalidInput)
	}

	rawRoot := cfgValue(cfg.Config, "root_prefix", "")
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("hidrive: invalid root_prefix: %w", err)
	}

	bufferLimit := int64(defaultBufferLimit)
	if raw := cfgValue(cfg.Config, "upload_buffer_limit", ""); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 || v > maxBufferLimit {
			return nil, fmt.Errorf("%w: invalid upload_buffer_limit %q", domain.ErrInvalidInput, raw)
		}
		bufferLimit = v
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:           cfg.ID,
		apiBaseURL:   parsedAPI.String(),
		tokenURL:     parsedToken.String(),
		rootPrefix:   rootPrefix,
		bufferLimit:  bufferLimit,
		allowedHosts: computeAllowedHosts(parsedAPI, parsedToken),
		metaClient:   metaClient,
		ioClient:     ioClient,
		oauth:        newTokenManager(metaClient, parsedToken.String(), cfgValue(cfg.Config, "client_id", ""), creds),
		nowFunc:      time.Now,
	}, nil
}

func cfgValue(m map[string]string, key, fallback string) string {
	if m != nil {
		if v := strings.TrimSpace(m[key]); v != "" {
			return v
		}
	}
	return fallback
}

func validateHTTPURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("missing hostname")
	}
	if u.User != nil {
		return nil, errors.New("userinfo not allowed in URL")
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func computeAllowedHosts(urls ...*url.URL) []string {
	seen := make(map[string]struct{}, len(urls))
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if u == nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		hp := net.JoinHostPort(u.Hostname(), port)
		if _, dup := seen[hp]; !dup {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	return out
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderHiDrive }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA1},
		ChunkSize:          0,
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

func doHTTP(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, provider.SanitizeURLError(err)
	}
	return resp, nil
}

func (p *Provider) doWithAuth(ctx context.Context, client *http.Client, makeReq func() (*http.Request, error)) (*http.Response, error) {
	tok, err := p.oauth.Token(ctx)
	if err != nil {
		return nil, err
	}

	req, err := makeReq()
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := doHTTP(client, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || !p.oauth.CanRefresh() {
		return resp, nil
	}

	drainAndClose(resp.Body)

	newTok, refreshErr := p.oauth.ForceRefresh(ctx, tok)
	if refreshErr != nil {
		return nil, refreshErr
	}

	retryReq, err := makeReq()
	if err != nil {
		return nil, err
	}
	retryReq.Header.Set("Authorization", "Bearer "+newTok)
	return doHTTP(client, retryReq)
}

func (p *Provider) doJSON(ctx context.Context, method, endpoint string, out any) error {
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, method, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHiDriveError(method, resp)
	}
	if out == nil {
		return nil
	}
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(out); decErr != nil {
		return fmt.Errorf("hidrive decode response: %w", decErr)
	}
	return nil
}

// Ping validates authentication and API connectivity via /user/me.
func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

// Quota queries storage quota via GET /user/me?fields=space_total,space_used.
func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	q := url.Values{}
	q.Set("fields", "space_total,space_used")
	endpoint := p.apiBaseURL + "/user/me?" + q.Encode()

	var me userMeResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, &me); err != nil {
		return domain.Quota{}, fmt.Errorf("hidrive quota: %w", err)
	}

	used := max(me.SpaceUsed, 0)
	total := int64(-1)
	free := int64(-1)
	if me.SpaceTotal > 0 {
		total = me.SpaceTotal
		free = max(total-used, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

// Stat retrieves file or directory metadata via GET /meta.
func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	meta, err := p.statRemote(ctx, remotePath)
	if err != nil {
		return domain.Entry{}, err
	}
	return metaToEntry(rel, meta), nil
}

func (p *Provider) statRemote(ctx context.Context, remotePath string) (hidriveMeta, error) {
	q := url.Values{}
	q.Set("path", remotePath)
	q.Set("fields", metaFields)
	endpoint := p.apiBaseURL + "/meta?" + q.Encode()

	var meta hidriveMeta
	if err := p.doJSON(ctx, http.MethodGet, endpoint, &meta); err != nil {
		return hidriveMeta{}, err
	}
	return meta, nil
}

// List enumerates directory entries using GET /dir with BFS recursion, visited tracking, and name validation.
func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	baseRel, _, err := p.toRemotePath(dirPath)
	if err != nil {
		return nil, err
	}

	type queueItem struct {
		rel   string
		depth int
	}

	visited := map[string]struct{}{baseRel: {}}
	queue := []queueItem{{rel: baseRel, depth: 0}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		cur := queue[0]
		queue = queue[1:]

		_, remotePath, pathErr := p.toRemotePath(cur.rel)
		if pathErr != nil {
			return nil, pathErr
		}

		dirResp, listErr := p.listDirRemote(ctx, remotePath)
		if listErr != nil {
			return nil, listErr
		}
		if dirResp.Type != "" && dirResp.Type != "dir" {
			return nil, fmt.Errorf("%w: %q is not a directory", domain.ErrInvalidInput, cur.rel)
		}

		for _, m := range dirResp.Members {
			if m.Type != "file" && m.Type != "dir" {
				continue
			}
			name := m.Name
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				continue
			}
			if _, nameErr := provider.ValidateRelPath(name); nameErr != nil {
				continue
			}
			childRel, joinErr := provider.JoinRel(cur.rel, name)
			if joinErr != nil {
				continue
			}
			canonicalRel, valErr := provider.ValidateRelPath(childRel)
			if valErr != nil || canonicalRel == "" {
				continue
			}

			entry := metaToEntry(canonicalRel, m)
			out = append(out, entry)

			if entry.IsDir && opts.Recursive {
				nextDepth := cur.depth + 1
				if opts.MaxDepth <= 0 || nextDepth < opts.MaxDepth {
					if _, seen := visited[canonicalRel]; !seen {
						visited[canonicalRel] = struct{}{}
						queue = append(queue, queueItem{rel: canonicalRel, depth: nextDepth})
					}
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) listDirRemote(ctx context.Context, remotePath string) (hidriveDirResponse, error) {
	q := url.Values{}
	q.Set("path", remotePath)
	q.Set("members", "all")
	q.Set("fields", dirFields)
	endpoint := p.apiBaseURL + "/dir?" + q.Encode()

	var resp hidriveDirResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, &resp); err != nil {
		return hidriveDirResponse{}, err
	}
	return resp, nil
}

// Open streams a file starting at offset via GET /file, handling Range (206), 200 skip fallback, and 416 past-EOF.
func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	meta, err := p.statRemote(ctx, remotePath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	entry := metaToEntry(rel, meta)
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("hidrive open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	q := url.Values{}
	q.Set("path", remotePath)
	endpoint := p.apiBaseURL + "/file?" + q.Encode()

	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("hidrive open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			skipped, skipErr := io.CopyN(io.Discard, resp.Body, offset)
			if skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					if entry.Size > 0 && offset < entry.Size && skipped < offset {
						_ = resp.Body.Close()
						return nil, domain.Entry{}, fmt.Errorf("hidrive open %q skip offset %d (skipped %d of %d): %w", rel, offset, skipped, entry.Size, io.ErrUnexpectedEOF)
					}
				} else {
					_ = resp.Body.Close()
					return nil, domain.Entry{}, fmt.Errorf("hidrive open %q skip offset %d: %w", rel, offset, skipErr)
				}
			}
		}
		return resp.Body, entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		drainAndClose(resp.Body)
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	apiErr := mapHiDriveError("open", resp)
	drainAndClose(resp.Body)
	return nil, domain.Entry{}, apiErr
}

// Put ensures parent directories exist and uploads a file via POST /file with pre-commit SHA-256 verification.
func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	if !opts.Overwrite {
		if existing, stErr := p.statRemote(ctx, remotePath); stErr == nil {
			if existing.Type == "dir" {
				return domain.Entry{}, fmt.Errorf("%w: target %q is a directory", domain.ErrAlreadyExists, rel)
			}
			return domain.Entry{}, fmt.Errorf("hidrive put %q: %w", rel, domain.ErrAlreadyExists)
		} else if !errors.Is(stErr, domain.ErrNotFound) {
			return domain.Entry{}, stErr
		}
	}

	fullRel := joinRoot(p.rootPrefix, rel)
	parentFull := provider.ParentRel(fullRel)
	if parentFull != "" {
		if mkErr := p.mkdirFullRel(ctx, parentFull); mkErr != nil {
			return domain.Entry{}, mkErr
		}
	}

	parentRemote := "/"
	if parentFull != "" {
		parentRemote = "/" + parentFull
	}
	fileName := path.Base(fullRel)

	if size > p.bufferLimit {
		return p.putStreaming(ctx, rel, remotePath, parentRemote, fileName, r, opts)
	}

	probeBuf, reachedEOF, err := readUpTo(r, p.bufferLimit+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("hidrive put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.bufferLimit {
		return p.putStreaming(ctx, rel, remotePath, parentRemote, fileName, io.MultiReader(bytes.NewReader(probeBuf), r), opts)
	}
	return p.putBuffered(ctx, rel, remotePath, parentRemote, fileName, probeBuf, opts)
}

func (p *Provider) uploadEndpoint(parentRemote, fileName string, opts provider.PutOptions) string {
	q := url.Values{}
	q.Set("dir", parentRemote)
	q.Set("name", fileName)
	if opts.Overwrite {
		q.Set("on_exist", "overwrite")
	} else {
		q.Set("on_exist", "fail")
	}
	if !opts.ModTime.IsZero() {
		q.Set("mtime", strconv.FormatInt(opts.ModTime.UTC().Unix(), 10))
	}
	return p.apiBaseURL + "/file?" + q.Encode()
}

func (p *Provider) putBuffered(ctx context.Context, rel, remotePath, parentRemote, fileName string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	shaSum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(shaSum[:])
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: hidrive put %q sha256 mismatch: got %s want %s", domain.ErrInvalidInput, rel, shaHex, opts.ExpectedSHA256)
	}

	sha1Sum := sha1.Sum(data) // #nosec G401 -- SHA-1 fallback for HiDrive chash metadata
	sha1Hex := hex.EncodeToString(sha1Sum[:])
	contentType := sanitizeContentType(opts.ContentType)
	endpoint := p.uploadEndpoint(parentRemote, fileName, opts)

	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
		if reqErr != nil {
			return nil, reqErr
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("hidrive put %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapHiDriveError("put", resp)
	}

	return p.buildPutEntry(ctx, rel, remotePath, fileName, int64(len(data)), shaHex, sha1Hex, contentType, opts, resp.Body)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (p *Provider) putStreaming(ctx context.Context, rel, remotePath, parentRemote, fileName string, r io.Reader, opts provider.PutOptions) (domain.Entry, error) {
	contentType := sanitizeContentType(opts.ContentType)
	endpoint := p.uploadEndpoint(parentRemote, fileName, opts)

	shaHasher := sha256.New()
	sha1Hasher := sha1.New() // #nosec G401 -- SHA-1 fallback for HiDrive chash metadata
	counter := &countingReader{r: io.TeeReader(r, io.MultiWriter(shaHasher, sha1Hasher))}

	pr, pw := io.Pipe()
	writeErrCh := make(chan error, 1)
	go func() {
		var writeErr error
		defer func() {
			if writeErr != nil {
				_ = pw.CloseWithError(writeErr)
			} else {
				_ = pw.Close()
			}
			writeErrCh <- writeErr
		}()

		if _, copyErr := io.Copy(pw, counter); copyErr != nil {
			writeErr = copyErr
			return
		}
		gotSHA := hex.EncodeToString(shaHasher.Sum(nil))
		if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), gotSHA) {
			writeErr = fmt.Errorf("%w: hidrive put %q sha256 mismatch: got %s want %s", domain.ErrInvalidInput, rel, gotSHA, opts.ExpectedSHA256)
			return
		}
	}()

	attempt := 0
	resp, doErr := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		if attempt > 0 {
			return nil, errors.New("hidrive put: cannot replay non-buffered stream after 401")
		}
		attempt++
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, pr)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	_ = pr.Close()
	writeErr := <-writeErrCh

	if writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		if resp != nil {
			drainAndClose(resp.Body)
		}
		return domain.Entry{}, writeErr
	}
	if doErr != nil {
		return domain.Entry{}, fmt.Errorf("hidrive put %q: %w", rel, doErr)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapHiDriveError("put", resp)
	}
	if writeErr != nil {
		return domain.Entry{}, writeErr
	}

	shaHex := hex.EncodeToString(shaHasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: hidrive put %q sha256 mismatch: got %s want %s", domain.ErrInvalidInput, rel, shaHex, opts.ExpectedSHA256)
	}
	sha1Hex := hex.EncodeToString(sha1Hasher.Sum(nil))

	return p.buildPutEntry(ctx, rel, remotePath, fileName, counter.n, shaHex, sha1Hex, contentType, opts, resp.Body)
}

func (p *Provider) buildPutEntry(ctx context.Context, rel, remotePath, fileName string, size int64, shaHex, sha1Hex, contentType string, opts provider.PutOptions, body io.Reader) (domain.Entry, error) {
	var uploaded hidriveMeta
	decErr := json.NewDecoder(io.LimitReader(body, maxJSONBodyBytes)).Decode(&uploaded)
	if decErr != nil {
		if !errors.Is(decErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("hidrive put %q decode response: %w", rel, decErr)
		}
		modTime := opts.ModTime.UTC()
		if modTime.IsZero() {
			modTime = p.nowFunc().UTC()
		}
		return domain.Entry{
			Path:     rel,
			Name:     fileName,
			IsDir:    false,
			Size:     size,
			ModTime:  modTime,
			ETag:     sha1Hex,
			MimeType: contentType,
			Hashes: domain.FileHashes{
				SHA256:     shaHex,
				NativeAlgo: domain.HashSHA1,
				NativeHash: sha1Hex,
			},
		}, nil
	}

	serverCHash := strings.TrimSpace(uploaded.CHash)
	if serverCHash != "" && !strings.EqualFold(serverCHash, sha1Hex) {
		integrityErr := fmt.Errorf("%w: hidrive put %q server chash mismatch: server=%s client=%s", domain.ErrInvalidInput, rel, serverCHash, sha1Hex)
		if delErr := p.bestEffortDeleteFile(ctx, remotePath); delErr != nil {
			return domain.Entry{}, errors.Join(integrityErr, delErr)
		}
		return domain.Entry{}, integrityErr
	}
	if uploaded.Size != size {
		sizeErr := fmt.Errorf("%w: hidrive put %q server size mismatch: server=%d client=%d", domain.ErrInvalidInput, rel, uploaded.Size, size)
		if delErr := p.bestEffortDeleteFile(ctx, remotePath); delErr != nil {
			return domain.Entry{}, errors.Join(sizeErr, delErr)
		}
		return domain.Entry{}, sizeErr
	}

	entry := metaToEntry(rel, uploaded)
	if entry.ModTime.IsZero() {
		if !opts.ModTime.IsZero() {
			entry.ModTime = opts.ModTime.UTC()
		} else {
			entry.ModTime = p.nowFunc().UTC()
		}
	}
	entry.Hashes.SHA256 = shaHex
	if entry.Hashes.NativeHash == "" {
		entry.Hashes.NativeAlgo = domain.HashSHA1
		entry.Hashes.NativeHash = sha1Hex
	}
	if entry.MimeType == "" {
		entry.MimeType = contentType
	}
	return entry, nil
}

func (p *Provider) bestEffortDeleteFile(ctx context.Context, remotePath string) error {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	q := url.Values{}
	q.Set("path", remotePath)
	endpoint := p.apiBaseURL + "/file?" + q.Encode()
	resp, err := p.doWithAuth(cleanCtx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(cleanCtx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return fmt.Errorf("hidrive cleanup %q: %w", remotePath, err)
	}
	defer drainAndClose(resp.Body)
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("hidrive cleanup %q: %w", remotePath, mapHiDriveError("delete", resp))
}

// MkdirAll creates each directory segment via POST /dir, handling 409 Conflict by verifying it is a directory.
func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	fullRel := joinRoot(p.rootPrefix, rel)
	if fullRel == "" {
		return nil
	}
	return p.mkdirFullRel(ctx, fullRel)
}

func (p *Provider) mkdirFullRel(ctx context.Context, fullRel string) error {
	parts := strings.Split(fullRel, "/")
	for i := range parts {
		segRemote := "/" + strings.Join(parts[:i+1], "/")
		q := url.Values{}
		q.Set("path", segRemote)
		endpoint := p.apiBaseURL + "/dir?" + q.Encode()

		resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
			if reqErr != nil {
				return nil, reqErr
			}
			req.Header.Set("Accept", "application/json")
			return req, nil
		})
		if err != nil {
			return fmt.Errorf("hidrive mkdir %q: %w", segRemote, err)
		}

		status := resp.StatusCode
		if status >= 200 && status < 300 {
			drainAndClose(resp.Body)
			continue
		}
		if status == http.StatusConflict {
			drainAndClose(resp.Body)
			st, stErr := p.statRemote(ctx, segRemote)
			if stErr != nil {
				return stErr
			}
			if st.Type != "dir" {
				return fmt.Errorf("%w: %q exists and is not a directory", domain.ErrAlreadyExists, segRemote)
			}
			continue
		}
		apiErr := mapHiDriveError("mkdir", resp)
		drainAndClose(resp.Body)
		return apiErr
	}
	return nil
}

// Delete removes a file or directory, refusing root deletion and non-empty directories when recursive is false.
func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	meta, err := p.statRemote(ctx, remotePath)
	if err != nil {
		return err
	}

	var endpoint string
	if meta.Type == "dir" {
		if !recursive {
			dirResp, listErr := p.listDirRemote(ctx, remotePath)
			if listErr != nil {
				return listErr
			}
			if len(dirResp.Members) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
			q := url.Values{}
			q.Set("path", remotePath)
			endpoint = p.apiBaseURL + "/dir?" + q.Encode()
		} else {
			if err := p.assertDeleteContainment(remotePath); err != nil {
				return err
			}
			q := url.Values{}
			q.Set("path", remotePath)
			q.Set("recursive", "true")
			endpoint = p.apiBaseURL + "/dir?" + q.Encode()
		}
	} else {
		q := url.Values{}
		q.Set("path", remotePath)
		endpoint = p.apiBaseURL + "/file?" + q.Encode()
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return fmt.Errorf("hidrive delete %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHiDriveError("delete", resp)
	}
	return nil
}

func (p *Provider) assertDeleteContainment(remotePath string) error {
	if remotePath == "" || remotePath == "/" {
		return fmt.Errorf("%w: refusing to delete root", domain.ErrInvalidInput)
	}
	if p.rootPrefix != "" {
		requiredPrefix := "/" + p.rootPrefix + "/"
		if !strings.HasPrefix(remotePath, requiredPrefix) {
			return fmt.Errorf("%w: refusing to delete %q outside root_prefix %q", domain.ErrPathTraversal, remotePath, requiredPrefix)
		}
	}
	return nil
}

// Move relocates or renames a file or directory via POST /file/move or POST /dir/move.
func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcRemote, err := p.toRemotePath(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstRemote, err := p.toRemotePath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}

	srcMeta, err := p.statRemote(ctx, srcRemote)
	if err != nil {
		return err
	}
	if srcRemote == dstRemote {
		return nil
	}
	if srcMeta.Type == "dir" && strings.HasPrefix(dstRemote, srcRemote+"/") {
		return fmt.Errorf("%w: cannot move directory %q into itself %q", domain.ErrInvalidInput, srcRel, dstRel)
	}

	dstFull := joinRoot(p.rootPrefix, dstRel)
	dstParentFull := provider.ParentRel(dstFull)
	if dstParentFull != "" {
		if mkErr := p.mkdirFullRel(ctx, dstParentFull); mkErr != nil {
			return mkErr
		}
	}

	moveRoute := "/file/move"
	if srcMeta.Type == "dir" {
		moveRoute = "/dir/move"
	}

	q := url.Values{}
	q.Set("src", srcRemote)
	q.Set("dst", dstRemote)
	q.Set("on_exist", "overwrite")
	endpoint := p.apiBaseURL + moveRoute + "?" + q.Encode()

	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("hidrive move %q -> %q: %w", srcRel, dstRel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHiDriveError("move", resp)
	}
	return nil
}

func (p *Provider) toRemotePath(relPath string) (cleanRel string, remotePath string, err error) {
	cleanRel, err = provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	full := joinRoot(p.rootPrefix, cleanRel)
	if full == "" {
		return "", "/", nil
	}
	return cleanRel, "/" + full, nil
}

func joinRoot(rootPrefix, rel string) string {
	if rootPrefix == "" {
		return rel
	}
	if rel == "" {
		return rootPrefix
	}
	return rootPrefix + "/" + rel
}

func metaToEntry(rel string, m hidriveMeta) domain.Entry {
	isDir := m.Type == "dir"
	size := m.Size
	if isDir {
		size = 0
	}
	var modTime time.Time
	if m.MTime > 0 {
		modTime = time.Unix(m.MTime, 0).UTC()
	}

	name := ""
	if rel != "" {
		name = path.Base(rel)
	}

	chash := strings.ToLower(strings.TrimSpace(m.CHash))
	var hashes domain.FileHashes
	if !isDir && chash != "" {
		hashes.NativeAlgo = domain.HashSHA1
		hashes.NativeHash = chash
	}

	etag := chash
	if etag == "" {
		etag = m.ID
	}

	return domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		NativeID: m.ID,
		ETag:     etag,
		Hashes:   hashes,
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
		accessToken:  strings.TrimSpace(creds.AccessToken),
		refreshToken: strings.TrimSpace(creds.RefreshToken),
		expiry:       exp,
		now:          time.Now,
	}
}

func (m *tokenManager) CanRefresh() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshToken != ""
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
		return "", errors.New("hidrive oauth: missing access_token and refresh_token")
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
		return "", errors.New("hidrive oauth: cannot refresh token without refresh_token")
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
		return "", fmt.Errorf("hidrive oauth: build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := doHTTP(m.client, req)
	if err != nil {
		return "", fmt.Errorf("hidrive oauth: refresh request failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBodyBytes))
	if err != nil {
		return "", fmt.Errorf("hidrive oauth: read refresh response: %w", err)
	}

	var tr oauthTokenResponse
	decErr := json.Unmarshal(body, &tr)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := resp.Status
		if decErr == nil {
			if tr.Error != "" && tr.ErrorDesc != "" {
				msg = tr.Error + ": " + tr.ErrorDesc
			} else if tr.Error != "" {
				msg = tr.Error
			} else if tr.ErrorDesc != "" {
				msg = tr.ErrorDesc
			}
		}
		return "", fmt.Errorf("hidrive oauth: refresh failed (%d): %s", resp.StatusCode, provider.ScrubErrorMessage(msg))
	}
	if decErr != nil {
		return "", fmt.Errorf("hidrive oauth: decode refresh response: %w", decErr)
	}
	if strings.TrimSpace(tr.AccessToken) == "" {
		return "", errors.New("hidrive oauth: refresh response missing access_token")
	}

	m.accessToken = strings.TrimSpace(tr.AccessToken)
	if strings.TrimSpace(tr.RefreshToken) != "" {
		m.refreshToken = strings.TrimSpace(tr.RefreshToken)
	}
	if tr.ExpiresIn > 0 {
		m.expiry = m.now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second)
	} else {
		m.expiry = time.Time{}
	}
	return m.accessToken, nil
}

func parseContentRangeTotal(raw string) (int64, bool) {
	slash := strings.LastIndexByte(raw, '/')
	if slash < 0 || slash+1 >= len(raw) {
		return 0, false
	}
	totalStr := strings.TrimSpace(raw[slash+1:])
	if totalStr == "*" || totalStr == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func readUpTo(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, limit))
	if err != nil {
		return nil, false, err
	}
	if n < limit {
		return buf.Bytes(), true, nil
	}
	return buf.Bytes(), false, nil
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

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxErrorBodyBytes))
	_ = body.Close()
}

func mapHiDriveError(op string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	msg := strings.TrimSpace(string(body))
	var herr hidriveErrorResponse
	if json.Unmarshal(body, &herr) == nil && herr.Msg != "" {
		msg = herr.Msg
	}
	if msg == "" {
		msg = resp.Status
	}
	msg = provider.ScrubErrorMessage(msg)
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("hidrive %s: %w: %s", op, domain.ErrNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("hidrive %s: %w: %s", op, domain.ErrAlreadyExists, msg)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return fmt.Errorf("hidrive %s: %w: %s", op, domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("hidrive %s: HTTP %d: %s", op, resp.StatusCode, msg)
	}
}
