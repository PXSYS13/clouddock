package seafile

import (
	"bytes"
	"context"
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
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultMetaTimeout     = 60 * time.Second
	maxErrorBodyDrainBytes = 64 << 10
	maxJSONBodyBytes       = 16 << 20
	seafileRollbackTimeout = 15 * time.Second
)

var (
	// ErrUnauthorized indicates HTTP 401 Unauthorized from the Seafile server.
	ErrUnauthorized = errors.New("seafile unauthorized")
	// ErrForbidden indicates HTTP 403 Forbidden from the Seafile server.
	ErrForbidden = errors.New("seafile forbidden")
	// ErrInsufficientStorage indicates HTTP 507 or quota exceeded from Seafile.
	ErrInsufficientStorage = errors.New("seafile insufficient storage")
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// HTTPError captures a non-success Seafile API status while unwrapping to a sentinel error.
type HTTPError struct {
	Op         string
	StatusCode int
	Status     string
	Body       string
	Sentinel   error
}

func (e *HTTPError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("seafile %s: HTTP %d (%s): %s", e.Op, e.StatusCode, e.Status, e.Body)
	}
	return fmt.Sprintf("seafile %s: HTTP %d (%s)", e.Op, e.StatusCode, e.Status)
}

func (e *HTTPError) Unwrap() error { return e.Sentinel }

// Provider implements provider.StorageProvider for Seafile Web API v2.1 using NetTransport.
type Provider struct {
	id          string
	baseURL     string
	baseScheme  string
	allowedHost string
	repoID      string
	rootPrefix  string
	username    string
	password    string

	metaClient *http.Client
	ioClient   *http.Client

	tokenMu     sync.Mutex
	accessToken string
}

type accountInfoResp struct {
	Usage int64 `json:"usage"`
	Total int64 `json:"total"`
}

type authTokenResp struct {
	Token string `json:"token"`
}

type fileDetailResp struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	MTime        int64  `json:"mtime"`
	Type         string `json:"type"`
	LastModified string `json:"last_modified"`
}

type dirEntryResp struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

type uploadResultItem struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Size int64  `json:"size"`
}

// New constructs a pure-Go Seafile Web API v2.1 StorageProvider.
// HTTP clients are created exclusively via transport.HTTPClient.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: seafile provider requires a non-nil NetTransport", domain.ErrInvalidInput)
	}

	rawBase := strings.TrimSpace(cfgValue(cfg.Config, "base_url"))
	if rawBase == "" {
		return nil, fmt.Errorf("%w: seafile base_url is required", domain.ErrInvalidInput)
	}
	parsed, err := url.Parse(rawBase)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid seafile base_url: %v", domain.ErrInvalidInput, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: seafile base_url scheme must be http or https", domain.ErrInvalidInput)
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("%w: seafile base_url missing hostname", domain.ErrInvalidInput)
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	parsed.Scheme = scheme
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""

	repoID := strings.Trim(cfgValue(cfg.Config, "repo_id"), " \t")
	if repoID == "" || strings.ContainsAny(repoID, `/\?#`) || strings.Contains(repoID, "..") {
		return nil, fmt.Errorf("%w: valid seafile repo_id is required", domain.ErrInvalidInput)
	}
	for _, r := range repoID {
		if r <= 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: invalid character in seafile repo_id", domain.ErrInvalidInput)
		}
	}

	rawRoot := strings.TrimSpace(cfgValue(cfg.Config, "root_prefix"))
	if rawRoot == "" {
		rawRoot = strings.TrimSpace(cfg.RootPath)
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("invalid seafile root_prefix: %w", err)
	}

	username := strings.TrimSpace(cfgValue(cfg.Config, "username"))
	token := strings.TrimSpace(creds.AccessToken)
	if token == "" && (username == "" || creds.Password == "") {
		return nil, fmt.Errorf("%w: seafile requires access_token or username+password", domain.ErrInvalidInput)
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: NetTransport returned nil HTTPClient", domain.ErrInvalidInput)
	}

	return &Provider{
		id:          cfg.ID,
		baseURL:     parsed.String(),
		baseScheme:  scheme,
		allowedHost: net.JoinHostPort(hostname, port),
		repoID:      repoID,
		rootPrefix:  rootPrefix,
		username:    username,
		password:    creds.Password,
		metaClient:  metaClient,
		ioClient:    ioClient,
		accessToken: token,
	}, nil
}

func cfgValue(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderSeafile }
func (p *Provider) AllowedHosts() []string    { return []string{p.allowedHost} }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		NativeHashes:       nil,
		ChunkSize:          0,
	}
}

func (p *Provider) Close() error {
	p.metaClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) ensureToken(ctx context.Context) (string, error) {
	p.tokenMu.Lock()
	tok := p.accessToken
	p.tokenMu.Unlock()
	if tok != "" {
		return tok, nil
	}

	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()
	if p.accessToken != "" {
		return p.accessToken, nil
	}
	if p.username == "" || p.password == "" {
		return "", fmt.Errorf("%w: no seafile token or login credentials available", ErrUnauthorized)
	}

	form := url.Values{}
	form.Set("username", p.username)
	form.Set("password", p.password)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/api2/auth-token/", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("seafile auth-token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("seafile auth-token: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapHTTPStatus("auth-token", resp)
	}

	var auth authTokenResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&auth); err != nil {
		return "", fmt.Errorf("seafile decode auth-token: %w", err)
	}
	tok = strings.TrimSpace(auth.Token)
	if tok == "" {
		return "", fmt.Errorf("%w: seafile auth-token returned empty token", ErrUnauthorized)
	}
	p.accessToken = tok
	return tok, nil
}

func (p *Provider) canRefreshToken() bool {
	return p.username != "" && p.password != ""
}

func (p *Provider) invalidateToken(failedTok string) {
	p.tokenMu.Lock()
	if p.accessToken == failedTok {
		p.accessToken = ""
	}
	p.tokenMu.Unlock()
}

func (p *Provider) doAPIRequest(ctx context.Context, method, rawURL, contentType string, body []byte) (*http.Response, error) {
	for attempt := range 2 {
		tok, err := p.ensureToken(ctx)
		if err != nil {
			return nil, err
		}
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("seafile create request: %w", err)
		}
		req.Header.Set("Authorization", "Token "+tok)
		req.Header.Set("Accept", "application/json")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}

		resp, err := p.metaClient.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && p.canRefreshToken() {
			drainAndClose(resp.Body)
			p.invalidateToken(tok)
			continue
		}
		return resp, nil
	}
	return nil, ErrUnauthorized
}

func (p *Provider) repoEndpoint(suffix string, q url.Values) string {
	base := p.baseURL + "/api2/repos/" + url.PathEscape(p.repoID) + suffix
	if len(q) == 0 {
		return base
	}
	return base + "?" + q.Encode()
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

func (p *Provider) toRepoPath(relPath string) (cleanRel string, repoPath string, err error) {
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

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	resp, err := p.doAPIRequest(ctx, http.MethodGet, p.baseURL+"/api2/account/info/", "", nil)
	if err != nil {
		return domain.Quota{}, fmt.Errorf("seafile quota: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Quota{}, mapHTTPStatus("quota", resp)
	}

	var info accountInfoResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&info); err != nil {
		return domain.Quota{}, fmt.Errorf("seafile decode account info: %w", err)
	}

	used := info.Usage
	if used < 0 {
		used = 0
	}
	total := info.Total
	free := int64(-1)
	if total < 0 {
		total = -1
	} else {
		free = total - used
		if free < 0 {
			free = 0
		}
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, repoPath, err := p.toRepoPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	if rel == "" {
		if _, dirErr := p.listDirRaw(ctx, repoPath); dirErr != nil {
			return domain.Entry{}, dirErr
		}
		return domain.Entry{
			Path:  "",
			Name:  "",
			IsDir: true,
		}, nil
	}

	q := url.Values{}
	q.Set("p", repoPath)
	resp, err := p.doAPIRequest(ctx, http.MethodGet, p.repoEndpoint("/file/detail/", q), "", nil)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("seafile stat %q: %w", rel, err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var detail fileDetailResp
		decErr := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&detail)
		drainAndClose(resp.Body)
		if decErr != nil {
			return domain.Entry{}, fmt.Errorf("seafile decode file detail: %w", decErr)
		}
		return domain.Entry{
			Path:     rel,
			Name:     path.Base(rel),
			IsDir:    false,
			Size:     detail.Size,
			ModTime:  parseSeafileTime(detail.MTime, detail.LastModified),
			NativeID: detail.ID,
			ETag:     detail.ID,
		}, nil
	}

	status := resp.StatusCode
	fileErr := mapHTTPStatus("stat", resp)
	drainAndClose(resp.Body)

	// Seafile returns 404 (or 400 in some versions) on /file/detail/ when path is a directory.
	if status == http.StatusNotFound || status == http.StatusBadRequest {
		if _, dirErr := p.listDirRaw(ctx, repoPath); dirErr == nil {
			return domain.Entry{
				Path:  rel,
				Name:  path.Base(rel),
				IsDir: true,
			}, nil
		} else if errors.Is(dirErr, domain.ErrNotFound) {
			return domain.Entry{}, domain.ErrNotFound
		} else {
			return domain.Entry{}, dirErr
		}
	}

	return domain.Entry{}, fileErr
}

func (p *Provider) listDirRaw(ctx context.Context, repoPath string) ([]dirEntryResp, error) {
	q := url.Values{}
	q.Set("p", repoPath)
	resp, err := p.doAPIRequest(ctx, http.MethodGet, p.repoEndpoint("/dir/", q), "", nil)
	if err != nil {
		return nil, fmt.Errorf("seafile list dir %q: %w", repoPath, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapHTTPStatus("list", resp)
	}

	var items []dirEntryResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&items); err != nil {
		return nil, fmt.Errorf("seafile decode dir listing: %w", err)
	}
	return items, nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	baseRel, _, err := p.toRepoPath(dirPath)
	if err != nil {
		return nil, err
	}

	type queueItem struct {
		rel   string
		depth int
	}
	queue := []queueItem{{rel: baseRel, depth: 0}}
	visited := map[string]struct{}{baseRel: {}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		_, repoPath, pathErr := p.toRepoPath(cur.rel)
		if pathErr != nil {
			return nil, pathErr
		}

		items, listErr := p.listDirRaw(ctx, repoPath)
		if listErr != nil {
			return nil, listErr
		}

		for _, item := range items {
			if item.Type != "file" && item.Type != "dir" {
				// Skip symlinks or unsupported entry types.
				continue
			}
			name := item.Name
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				continue
			}
			if _, valErr := provider.ValidateRelPath(name); valErr != nil {
				continue
			}
			childRel, joinErr := provider.JoinRel(cur.rel, name)
			if joinErr != nil {
				continue
			}
			validatedRel, valErr := provider.ValidateRelPath(childRel)
			if valErr != nil {
				continue
			}

			isDir := item.Type == "dir"
			size := item.Size
			if isDir {
				size = 0
			}
			entry := domain.Entry{
				Path:     validatedRel,
				Name:     path.Base(validatedRel),
				IsDir:    isDir,
				Size:     size,
				ModTime:  parseSeafileTime(item.MTime, ""),
				NativeID: item.ID,
				ETag:     item.ID,
			}
			out = append(out, entry)

			if isDir && opts.Recursive {
				nextDepth := cur.depth + 1
				if opts.MaxDepth <= 0 || nextDepth < opts.MaxDepth {
					if _, seen := visited[validatedRel]; !seen {
						visited[validatedRel] = struct{}{}
						queue = append(queue, queueItem{rel: validatedRel, depth: nextDepth})
					}
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, repoPath, err := p.toRepoPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	entry, err := p.Stat(ctx, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open directory %q", domain.ErrInvalidInput, rel)
	}

	// Step 1: fetch one-time download link using authenticated metaClient.
	q := url.Values{}
	q.Set("p", repoPath)
	linkResp, err := p.doAPIRequest(ctx, http.MethodGet, p.repoEndpoint("/file/", q), "", nil)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("seafile download link %q: %w", rel, err)
	}
	if linkResp.StatusCode < 200 || linkResp.StatusCode >= 300 {
		apiErr := mapHTTPStatus("download-link", linkResp)
		drainAndClose(linkResp.Body)
		return nil, domain.Entry{}, apiErr
	}
	dlURL, decErr := p.decodeQuotedURL(linkResp.Body)
	drainAndClose(linkResp.Body)
	if decErr != nil {
		return nil, domain.Entry{}, fmt.Errorf("seafile decode download link: %w", decErr)
	}

	// Step 2: GET download URL WITHOUT Authorization header.
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("seafile create download request: %w", err)
	}
	if offset > 0 {
		dlReq.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	dlResp, err := p.ioClient.Do(dlReq)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("seafile download %q: %w", rel, err)
	}

	switch dlResp.StatusCode {
	case http.StatusPartialContent:
		return dlResp.Body, entry, nil
	case http.StatusOK:
		if offset > 0 {
			if _, err := io.CopyN(io.Discard, dlResp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
				_ = dlResp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("seafile open %q skip offset %d: %w", rel, offset, err)
			}
		}
		return dlResp.Body, entry, nil
	case http.StatusRequestedRangeNotSatisfiable:
		if offset >= entry.Size {
			drainAndClose(dlResp.Body)
			return io.NopCloser(bytes.NewReader(nil)), entry, nil
		}
	}

	apiErr := mapHTTPStatus("download", dlResp)
	drainAndClose(dlResp.Body)
	return nil, domain.Entry{}, apiErr
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, _, err := p.toRepoPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty upload path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}

	if !opts.Overwrite {
		if _, stErr := p.Stat(ctx, rel); stErr == nil {
			return domain.Entry{}, domain.ErrAlreadyExists
		} else if !errors.Is(stErr, domain.ErrNotFound) {
			return domain.Entry{}, stErr
		}
	}

	fullRel := joinRoot(p.rootPrefix, rel)
	parentFull := provider.ParentRel(fullRel)
	if parentFull != "" {
		if err := p.mkdirFullRel(ctx, parentFull); err != nil {
			return domain.Entry{}, err
		}
	}

	parentRepoPath := "/"
	if parentFull != "" {
		parentRepoPath = "/" + parentFull
	}

	// Step 1: obtain upload-link using authenticated metaClient.
	q := url.Values{}
	q.Set("p", parentRepoPath)
	linkResp, err := p.doAPIRequest(ctx, http.MethodGet, p.repoEndpoint("/upload-link/", q), "", nil)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("seafile upload link %q: %w", rel, err)
	}
	if linkResp.StatusCode < 200 || linkResp.StatusCode >= 300 {
		apiErr := mapHTTPStatus("upload-link", linkResp)
		drainAndClose(linkResp.Body)
		return domain.Entry{}, apiErr
	}
	uploadURL, decErr := p.decodeQuotedURL(linkResp.Body)
	drainAndClose(linkResp.Body)
	if decErr != nil {
		return domain.Entry{}, fmt.Errorf("seafile decode upload link: %w", decErr)
	}

	// Step 2: stream multipart/form-data POST WITHOUT Authorization header while computing SHA-256.
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	type copyResult struct {
		written int64
		shaHex  string
		err     error
	}
	doneCh := make(chan copyResult, 1)
	fileName := path.Base(rel)

	go func() {
		defer close(doneCh)
		if err := mw.WriteField("parent_dir", parentRepoPath); err != nil {
			_ = pw.CloseWithError(err)
			doneCh <- copyResult{err: err}
			return
		}
		if err := mw.WriteField("replace", "1"); err != nil {
			_ = pw.CloseWithError(err)
			doneCh <- copyResult{err: err}
			return
		}
		if err := mw.WriteField("ret-json", "1"); err != nil {
			_ = pw.CloseWithError(err)
			doneCh <- copyResult{err: err}
			return
		}
		part, err := mw.CreateFormFile("file", fileName)
		if err != nil {
			_ = pw.CloseWithError(err)
			doneCh <- copyResult{err: err}
			return
		}

		h := sha256.New()
		n, copyErr := io.Copy(part, io.TeeReader(&ctxReader{ctx: ctx, r: r}, h))
		if copyErr != nil {
			_ = pw.CloseWithError(copyErr)
			doneCh <- copyResult{err: copyErr}
			return
		}
		shaHex := hex.EncodeToString(h.Sum(nil))
		if opts.ExpectedSHA256 != "" && !strings.EqualFold(shaHex, strings.TrimSpace(opts.ExpectedSHA256)) {
			mismatchErr := fmt.Errorf("%w: seafile put %q sha256 mismatch: got %s, expected %s",
				domain.ErrInvalidInput, rel, shaHex, opts.ExpectedSHA256)
			_ = pw.CloseWithError(mismatchErr)
			doneCh <- copyResult{err: mismatchErr}
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			doneCh <- copyResult{err: err}
			return
		}
		_ = pw.Close()
		doneCh <- copyResult{
			written: n,
			shaHex:  shaHex,
		}
	}()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, pr)
	if err != nil {
		_ = pr.Close()
		<-doneCh
		return domain.Entry{}, fmt.Errorf("seafile create upload request: %w", err)
	}
	upReq.Header.Set("Content-Type", contentType)

	upResp, doErr := p.ioClient.Do(upReq)
	_ = pr.Close()
	res := <-doneCh

	if res.err != nil && !errors.Is(res.err, io.ErrClosedPipe) {
		if upResp != nil {
			drainAndClose(upResp.Body)
		}
		if errors.Is(res.err, domain.ErrInvalidInput) {
			return domain.Entry{}, res.err
		}
		return domain.Entry{}, fmt.Errorf("seafile upload %q: %w", rel, res.err)
	}
	if doErr != nil {
		return domain.Entry{}, fmt.Errorf("seafile upload %q: %w", rel, doErr)
	}
	defer drainAndClose(upResp.Body)

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return domain.Entry{}, mapHTTPStatus("upload", upResp)
	}
	if res.err != nil {
		return domain.Entry{}, fmt.Errorf("seafile upload stream %q: %w", rel, res.err)
	}

	if opts.ExpectedSHA256 != "" && !strings.EqualFold(res.shaHex, strings.TrimSpace(opts.ExpectedSHA256)) {
		return domain.Entry{}, fmt.Errorf("%w: seafile put %q sha256 mismatch: got %s, expected %s", domain.ErrInvalidInput, rel, res.shaHex, opts.ExpectedSHA256)
	}

	var uploadedID string
	bodyBytes, _ := io.ReadAll(io.LimitReader(upResp.Body, maxErrorBodyDrainBytes))
	var items []uploadResultItem
	if len(bodyBytes) > 0 && json.Unmarshal(bodyBytes, &items) == nil && len(items) > 0 {
		uploadedID = items[0].ID
	}

	entry := domain.Entry{
		Path:     rel,
		Name:     fileName,
		IsDir:    false,
		Size:     res.written,
		ModTime:  time.Now().UTC(),
		NativeID: uploadedID,
		ETag:     uploadedID,
		MimeType: opts.ContentType,
		Hashes: domain.FileHashes{
			SHA256: res.shaHex,
		},
	}

	if st, statErr := p.Stat(ctx, rel); statErr == nil && !st.IsDir {
		entry.ModTime = st.ModTime
		if st.NativeID != "" {
			entry.NativeID = st.NativeID
			entry.ETag = st.ETag
		}
		if st.Size >= 0 {
			entry.Size = st.Size
		}
	}
	return entry, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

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
	for i := 1; i <= len(parts); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		segRepoPath := "/" + strings.Join(parts[:i], "/")
		q := url.Values{}
		q.Set("p", segRepoPath)
		form := url.Values{}
		form.Set("operation", "mkdir")

		resp, err := p.doAPIRequest(ctx, http.MethodPost, p.repoEndpoint("/dir/", q), "application/x-www-form-urlencoded", []byte(form.Encode()))
		if err != nil {
			return fmt.Errorf("seafile mkdir %q: %w", segRepoPath, err)
		}
		status := resp.StatusCode
		if status == http.StatusCreated || status == http.StatusOK {
			drainAndClose(resp.Body)
			continue
		}
		apiErr := mapHTTPStatus("mkdir", resp)
		drainAndClose(resp.Body)

		if status == http.StatusConflict {
			if _, dirErr := p.listDirRaw(ctx, segRepoPath); dirErr == nil {
				continue
			} else if !errors.Is(dirErr, domain.ErrNotFound) && !errors.Is(dirErr, domain.ErrInvalidInput) {
				return dirErr
			}
			return fmt.Errorf("%w: %q exists and is not a directory", domain.ErrAlreadyExists, segRepoPath)
		}

		// Some Seafile versions return 400 when creating a directory that already exists.
		if status == http.StatusBadRequest {
			if _, dirErr := p.listDirRaw(ctx, segRepoPath); dirErr == nil {
				continue
			}
		}
		return apiErr
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, repoPath, err := p.toRepoPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	st, err := p.Stat(ctx, rel)
	if err != nil {
		return err
	}

	endpoint := "/file/"
	if st.IsDir {
		endpoint = "/dir/"
		if !recursive {
			items, listErr := p.listDirRaw(ctx, repoPath)
			if listErr != nil {
				return listErr
			}
			if len(items) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	q := url.Values{}
	q.Set("p", repoPath)
	resp, err := p.doAPIRequest(ctx, http.MethodDelete, p.repoEndpoint(endpoint, q), "", nil)
	if err != nil {
		return fmt.Errorf("seafile delete %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return mapHTTPStatus("delete", resp)
}

func (p *Provider) doMoveOp(ctx context.Context, endpoint, itemRepoPath, dstDirRepoPath string) error {
	q := url.Values{}
	q.Set("p", itemRepoPath)
	form := url.Values{}
	form.Set("operation", "move")
	form.Set("dst_repo", p.repoID)
	form.Set("dst_dir", dstDirRepoPath)

	resp, err := p.doAPIRequest(ctx, http.MethodPost, p.repoEndpoint(endpoint, q), "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := mapHTTPStatus("move", resp)
		drainAndClose(resp.Body)
		return apiErr
	}
	drainAndClose(resp.Body)
	return nil
}

func (p *Provider) doRenameOp(ctx context.Context, endpoint, itemRepoPath, newName string) error {
	q := url.Values{}
	q.Set("p", itemRepoPath)
	form := url.Values{}
	form.Set("operation", "rename")
	form.Set("newname", newName)

	resp, err := p.doAPIRequest(ctx, http.MethodPost, p.repoEndpoint(endpoint, q), "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := mapHTTPStatus("rename", resp)
		drainAndClose(resp.Body)
		return apiErr
	}
	drainAndClose(resp.Body)
	return nil
}

func tempMoveName() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("seafile generate temp move name: %w", err)
	}
	return ".clouddock-mv-" + hex.EncodeToString(raw[:]), nil
}

func joinRepoChild(parentRel, name string) string {
	if parentRel == "" {
		return "/" + name
	}
	return "/" + parentRel + "/" + name
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	src, srcRepoPath, err := p.toRepoPath(srcPath)
	if err != nil {
		return err
	}
	dst, _, err := p.toRepoPath(dstPath)
	if err != nil {
		return err
	}
	if src == "" || dst == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}

	srcEntry, err := p.Stat(ctx, src)
	if err != nil {
		return err
	}
	if src == dst {
		return nil
	}

	srcFull := joinRoot(p.rootPrefix, src)
	dstFull := joinRoot(p.rootPrefix, dst)
	srcParent := provider.ParentRel(srcFull)
	dstParent := provider.ParentRel(dstFull)
	srcBase := path.Base(srcFull)
	dstBase := path.Base(dstFull)

	if dstParent != "" {
		if err := p.mkdirFullRel(ctx, dstParent); err != nil {
			return err
		}
	}

	endpoint := "/file/"
	if srcEntry.IsDir {
		endpoint = "/dir/"
	}

	srcDirRepoPath := "/"
	if srcParent != "" {
		srcDirRepoPath = "/" + srcParent
	}
	dstDirRepoPath := "/"
	if dstParent != "" {
		dstDirRepoPath = "/" + dstParent
	}

	// When both parent directory and basename change, rename to a unique temp name in
	// srcParent first so moving into dstParent never collides with an existing dstParent/srcBase.
	if srcParent != dstParent && srcBase != dstBase {
		tmpBase, tmpErr := tempMoveName()
		if tmpErr != nil {
			return tmpErr
		}
		tmpSrcRepoPath := joinRepoChild(srcParent, tmpBase)
		tmpDstRepoPath := joinRepoChild(dstParent, tmpBase)

		if err := p.doRenameOp(ctx, endpoint, srcRepoPath, tmpBase); err != nil {
			return fmt.Errorf("seafile rename temp %q -> %q: %w", src, dst, err)
		}
		if err := p.doMoveOp(ctx, endpoint, tmpSrcRepoPath, dstDirRepoPath); err != nil {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), seafileRollbackTimeout)
			rbErr := p.doRenameOp(rbCtx, endpoint, tmpSrcRepoPath, srcBase)
			rbCancel()
			if rbErr != nil {
				return errors.Join(
					fmt.Errorf("seafile move %q -> %q: %w", src, dst, err),
					fmt.Errorf("seafile rollback rename %q: %w", src, rbErr),
				)
			}
			return fmt.Errorf("seafile move %q -> %q: %w", src, dst, err)
		}
		if err := p.doRenameOp(ctx, endpoint, tmpDstRepoPath, dstBase); err != nil {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), seafileRollbackTimeout)
			var rbErrs []error
			if mvErr := p.doMoveOp(rbCtx, endpoint, tmpDstRepoPath, srcDirRepoPath); mvErr != nil {
				rbErrs = append(rbErrs, fmt.Errorf("seafile rollback move %q: %w", src, mvErr))
			} else if rnErr := p.doRenameOp(rbCtx, endpoint, tmpSrcRepoPath, srcBase); rnErr != nil {
				rbErrs = append(rbErrs, fmt.Errorf("seafile rollback rename %q: %w", src, rnErr))
			}
			rbCancel()
			if len(rbErrs) > 0 {
				return errors.Join(append([]error{fmt.Errorf("seafile rename %q -> %q: %w", src, dst, err)}, rbErrs...)...)
			}
			return fmt.Errorf("seafile rename %q -> %q: %w", src, dst, err)
		}
		return nil
	}

	if srcParent != dstParent {
		if err := p.doMoveOp(ctx, endpoint, srcRepoPath, dstDirRepoPath); err != nil {
			return fmt.Errorf("seafile move %q -> %q: %w", src, dst, err)
		}
		return nil
	}

	if srcBase != dstBase {
		if err := p.doRenameOp(ctx, endpoint, srcRepoPath, dstBase); err != nil {
			return fmt.Errorf("seafile rename %q -> %q: %w", src, dst, err)
		}
	}

	return nil
}

func (p *Provider) decodeQuotedURL(r io.Reader) (string, error) {
	return decodeQuotedURL(r, p.baseScheme == "https")
}

func decodeQuotedURL(r io.Reader, requireHTTPS bool) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxErrorBodyDrainBytes))
	if err != nil {
		return "", err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", errors.New("empty URL response")
	}

	var out string
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return "", fmt.Errorf("expected JSON quoted URL: %w", err)
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "", errors.New("empty URL string")
	}
	parsed, err := url.Parse(out)
	scheme := ""
	if parsed != nil {
		scheme = strings.ToLower(parsed.Scheme)
	}
	if err != nil || (scheme != "http" && scheme != "https") || parsed.Hostname() == "" {
		return "", fmt.Errorf("invalid URL %q", out)
	}
	if requireHTTPS && scheme != "https" {
		return "", fmt.Errorf("%w: refusing insecure %s URL when base_url uses https", domain.ErrInvalidInput, scheme)
	}
	return out, nil
}

func parseSeafileTime(mtime int64, lastModified string) time.Time {
	if mtime > 0 {
		return time.Unix(mtime, 0).UTC()
	}
	if lastModified != "" {
		if t, err := time.Parse(time.RFC3339, lastModified); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func mapHTTPStatus(op string, resp *http.Response) error {
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	bodyStr := strings.TrimSpace(string(bodyBytes))

	var sentinel error
	switch resp.StatusCode {
	case http.StatusNotFound:
		sentinel = domain.ErrNotFound
	case http.StatusUnauthorized:
		sentinel = ErrUnauthorized
	case http.StatusForbidden:
		sentinel = ErrForbidden
	case http.StatusConflict:
		sentinel = domain.ErrAlreadyExists
	case http.StatusBadRequest:
		sentinel = domain.ErrInvalidInput
	case http.StatusInsufficientStorage:
		sentinel = ErrInsufficientStorage
	}

	return &HTTPError{
		Op:         op,
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Body:       bodyStr,
		Sentinel:   sentinel,
	}
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.CopyN(io.Discard, body, maxErrorBodyDrainBytes)
	_ = body.Close()
}
