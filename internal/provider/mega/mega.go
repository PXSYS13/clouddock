package mega

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gomega "github.com/t3rm1n4l/go-mega"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIURL         = "https://g.api.mega.co.nz"
	defaultAPIHost        = "g.api.mega.co.nz"
	megaChunkSize         = 1 << 20 // 1 MiB max MEGA upload/download chunk size
	defaultRequestTimeout = 60 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// megaNode abstracts *gomega.Node so the provider can be tested with an in-memory tree.
type megaNode interface {
	GetHash() string
	GetName() string
	GetSize() int64
	GetTimeStamp() time.Time
	GetType() int
}

// megaDownload abstracts *gomega.Download.
type megaDownload interface {
	Chunks() int
	ChunkLocation(id int) (position int64, size int, err error)
	DownloadChunk(id int) ([]byte, error)
	Finish() error
}

// megaUpload abstracts *gomega.Upload.
type megaUpload interface {
	Chunks() int
	ChunkLocation(id int) (position int64, size int, err error)
	UploadChunk(id int, chunk []byte) error
	Finish() (megaNode, error)
}

// megaClient is a thin internal interface wrapping *gomega.Mega.
type megaClient interface {
	Login(email, password string) error
	MultiFactorLogin(email, password, twoFactorCode string) error
	GetQuota() (gomega.QuotaResp, error)
	Root() megaNode
	Children(node megaNode) ([]megaNode, error)
	CreateDir(name string, parent megaNode) (megaNode, error)
	NewDownload(src megaNode) (megaDownload, error)
	NewUpload(parent megaNode, name string, fileSize int64) (megaUpload, error)
	Delete(node megaNode, destroy bool) error
	Move(src megaNode, parent megaNode) error
	Rename(src megaNode, name string) error
}

type realMegaUpload struct {
	*gomega.Upload
}

func (u *realMegaUpload) Finish() (megaNode, error) {
	node, err := u.Upload.Finish()
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, nil
	}
	return node, nil
}

type realMegaClient struct {
	m *gomega.Mega
}

func newRealMegaClient(httpClient *http.Client, apiURL string, useHTTPS bool) *realMegaClient {
	m := gomega.New()
	m.SetClient(httpClient)
	m.SetLogger(nil)
	m.SetHTTPS(useHTTPS)
	if apiURL != "" && !strings.EqualFold(apiURL, defaultAPIURL) {
		m.SetAPIUrl(apiURL)
	}
	return &realMegaClient{m: m}
}

func (c *realMegaClient) Login(email, password string) error {
	return c.m.Login(email, password)
}

func (c *realMegaClient) MultiFactorLogin(email, password, twoFactorCode string) error {
	return c.m.MultiFactorLogin(email, password, twoFactorCode)
}

func (c *realMegaClient) GetQuota() (gomega.QuotaResp, error) {
	return c.m.GetQuota()
}

func (c *realMegaClient) Root() megaNode {
	if c.m.FS == nil {
		return nil
	}
	root := c.m.FS.GetRoot()
	if root == nil {
		return nil
	}
	return root
}

func (c *realMegaClient) Children(node megaNode) ([]megaNode, error) {
	n, ok := node.(*gomega.Node)
	if !ok || n == nil {
		return nil, gomega.EARGS
	}
	if c.m.FS == nil {
		return nil, gomega.EINTERNAL
	}
	raw, err := c.m.FS.GetChildren(n)
	if err != nil {
		return nil, err
	}
	out := make([]megaNode, 0, len(raw))
	for _, child := range raw {
		if child != nil {
			out = append(out, child)
		}
	}
	return out, nil
}

func (c *realMegaClient) CreateDir(name string, parent megaNode) (megaNode, error) {
	p, ok := parent.(*gomega.Node)
	if !ok || p == nil {
		return nil, gomega.EARGS
	}
	node, err := c.m.CreateDir(name, p)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, nil
	}
	return node, nil
}

func (c *realMegaClient) NewDownload(src megaNode) (megaDownload, error) {
	n, ok := src.(*gomega.Node)
	if !ok || n == nil {
		return nil, gomega.EARGS
	}
	return c.m.NewDownload(n)
}

func (c *realMegaClient) NewUpload(parent megaNode, name string, fileSize int64) (megaUpload, error) {
	p, ok := parent.(*gomega.Node)
	if !ok || p == nil {
		return nil, gomega.EARGS
	}
	up, err := c.m.NewUpload(p, name, fileSize)
	if err != nil {
		return nil, err
	}
	return &realMegaUpload{Upload: up}, nil
}

func (c *realMegaClient) Delete(node megaNode, destroy bool) error {
	n, ok := node.(*gomega.Node)
	if !ok || n == nil {
		return gomega.EARGS
	}
	return c.m.Delete(n, destroy)
}

func (c *realMegaClient) Move(src megaNode, parent megaNode) error {
	s, okS := src.(*gomega.Node)
	p, okP := parent.(*gomega.Node)
	if !okS || !okP || s == nil || p == nil {
		return gomega.EARGS
	}
	return c.m.Move(s, p)
}

func (c *realMegaClient) Rename(src megaNode, name string) error {
	s, ok := src.(*gomega.Node)
	if !ok || s == nil {
		return gomega.EARGS
	}
	return c.m.Rename(s, name)
}

// closableRoundTripper wraps an HTTP RoundTripper so Provider.Close() immediately cancels
// any in-flight go-mega request (including background pollEvents long-polls), enforces a
// bounded per-request deadline when req.Context() has none, rejects calls after Close() with
// net.ErrClosed, and sanitizes URL query secrets (e.g. &sid=...) out of transport errors.
type closableRoundTripper struct {
	base       http.RoundTripper
	ctx        context.Context
	cancel     context.CancelFunc
	closed     atomic.Bool
	reqTimeout time.Duration
}

func newClosableRoundTripper(base http.RoundTripper, reqTimeout time.Duration) *closableRoundTripper {
	ctx, cancel := context.WithCancel(context.Background())
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}
	return &closableRoundTripper{
		base:       base,
		ctx:        ctx,
		cancel:     cancel,
		reqTimeout: reqTimeout,
	}
}

func (rt *closableRoundTripper) Close() {
	rt.closed.Store(true)
	rt.cancel()
}

func (rt *closableRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.closed.Load() {
		return nil, net.ErrClosed
	}
	if rt.base == nil {
		return nil, errors.New("mega: nil HTTP round-tripper")
	}

	origCtx := req.Context()
	var (
		reqCtx context.Context
		cancel context.CancelFunc
	)
	if deadline, hasDeadline := origCtx.Deadline(); hasDeadline {
		reqCtx, cancel = context.WithDeadline(rt.ctx, deadline)
	} else {
		reqCtx, cancel = context.WithTimeout(rt.ctx, rt.reqTimeout)
	}
	stop := context.AfterFunc(origCtx, cancel)

	cloned := req.Clone(reqCtx)
	resp, err := rt.base.RoundTrip(cloned)
	if err != nil {
		stop()
		cancel()
		if rt.closed.Load() {
			return nil, net.ErrClosed
		}
		return nil, provider.SanitizeURLError(err)
	}

	if resp != nil && resp.Body != nil {
		resp.Body = &cancelOnCloseReadCloser{
			ReadCloser: resp.Body,
			onClose: func() {
				stop()
				cancel()
			},
		}
	} else {
		stop()
		cancel()
	}
	return resp, nil
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(c.onClose)
	return err
}

// Provider implements provider.StorageProvider backed by MEGA.nz.
type Provider struct {
	id            string
	email         string
	password      string
	twoFactorCode string
	apiURL        string
	rootPrefix    string
	allowedHosts  []string
	httpClient    *http.Client
	rt            *closableRoundTripper

	loginMu  sync.Mutex
	loggedIn bool
	mkdirMu  sync.Mutex
	client   megaClient
	nowFunc  func() time.Time
}

// New constructs a MEGA.nz StorageProvider routed through NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	return newWithClient(cfg, creds, transport, nil)
}

func newWithClient(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport, customClient megaClient) (*Provider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}
	email := strings.TrimSpace(cfg.Config["username"])
	if email == "" {
		return nil, fmt.Errorf("%w: username (email) is required", domain.ErrInvalidInput)
	}
	if creds.Password == "" {
		return nil, fmt.Errorf("%w: password is required", domain.ErrInvalidInput)
	}

	rawAPIURL := strings.TrimSpace(cfg.Config["api_url"])
	if rawAPIURL == "" {
		rawAPIURL = defaultAPIURL
	}
	parsed, err := url.Parse(rawAPIURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid api_url %q", domain.ErrInvalidInput, rawAPIURL)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("mega: invalid root_prefix: %w", err)
	}

	rawHTTPClient := transport.HTTPClient(cfg.ID, 0, nil)
	if rawHTTPClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}
	rt := newClosableRoundTripper(rawHTTPClient.Transport, defaultRequestTimeout)
	httpClient := *rawHTTPClient
	httpClient.Transport = rt

	client := customClient
	if client == nil {
		client = newRealMegaClient(&httpClient, parsed.String(), parsed.Scheme == "https")
	}

	return &Provider{
		id:            cfg.ID,
		email:         email,
		password:      creds.Password,
		twoFactorCode: strings.TrimSpace(cfg.Config["two_factor_code"]),
		apiURL:        parsed.String(),
		rootPrefix:    rootPrefix,
		allowedHosts:  computeAllowedHosts(parsed),
		httpClient:    &httpClient,
		rt:            rt,
		client:        client,
		nowFunc:       time.Now,
	}, nil
}

func computeAllowedHosts(u *url.URL) []string {
	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if strings.EqualFold(hostname, defaultAPIHost) && port == "443" {
		return []string{
			"g.api.mega.co.nz:443",
			"*.mega.co.nz:443",
			"*.mega.nz:443",
			"*.userstorage.mega.co.nz:443",
		}
	}
	return []string{net.JoinHostPort(hostname, port)}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderMega }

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
		ChunkSize:          megaChunkSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	if p.rt != nil {
		p.rt.Close()
	}
	if p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
	return nil
}

func (p *Provider) ensureLogin(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	if p.loggedIn {
		return nil
	}
	var err error
	if p.twoFactorCode != "" {
		err = p.client.MultiFactorLogin(p.email, p.password, p.twoFactorCode)
	} else {
		err = p.client.Login(p.email, p.password)
	}
	if err != nil {
		return mapMegaError("login", err)
	}
	p.loggedIn = true
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	if err := p.ensureLogin(ctx); err != nil {
		return domain.Quota{}, err
	}
	q, err := p.client.GetQuota()
	if err != nil {
		return domain.Quota{}, mapMegaError("quota", err)
	}
	total := clampUint64ToInt64(q.Mstrg)
	used := clampUint64ToInt64(q.Cstrg)
	if used < 0 {
		used = 0
	}
	var free int64
	if total <= 0 {
		total = -1
		free = -1
	} else {
		free = max(total-used, 0)
	}
	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, fullRel, err := p.resolveRel(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if err := p.ensureLogin(ctx); err != nil {
		return domain.Entry{}, err
	}
	if fullRel == "" {
		root := p.client.Root()
		modTime := p.nowFunc().UTC()
		nativeID := ""
		if root != nil {
			if ts := root.GetTimeStamp(); !ts.IsZero() {
				modTime = ts.UTC()
			}
			nativeID = root.GetHash()
		}
		return domain.Entry{
			Path:     "",
			Name:     "",
			IsDir:    true,
			ModTime:  modTime,
			NativeID: nativeID,
		}, nil
	}
	node, err := p.lookupNode(ctx, fullRel)
	if err != nil {
		return domain.Entry{}, err
	}
	return nodeToEntry(rel, node), nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	rel, fullRel, err := p.resolveRel(dirPath)
	if err != nil {
		return nil, err
	}
	if err := p.ensureLogin(ctx); err != nil {
		return nil, err
	}

	startNode, err := p.lookupNode(ctx, fullRel)
	if err != nil {
		return nil, err
	}
	if !isDirNode(startNode) {
		return nil, fmt.Errorf("mega list %q: %w: target is not a directory", rel, domain.ErrInvalidInput)
	}

	type queueItem struct {
		node  megaNode
		rel   string
		depth int
	}

	visited := make(map[string]struct{})
	if h := startNode.GetHash(); h != "" {
		visited[h] = struct{}{}
	}
	queue := []queueItem{{node: startNode, rel: rel, depth: 1}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		children, err := p.client.Children(cur.node)
		if err != nil {
			return nil, mapMegaError("list", err)
		}
		for _, child := range children {
			if child == nil {
				continue
			}
			name := child.GetName()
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
			canonicalRel, vErr := provider.ValidateRelPath(childRel)
			if vErr != nil || canonicalRel == "" {
				continue
			}
			entry := nodeToEntry(canonicalRel, child)
			out = append(out, entry)

			if opts.Recursive && entry.IsDir && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				if h := child.GetHash(); h != "" {
					if _, seen := visited[h]; seen {
						continue
					}
					visited[h] = struct{}{}
				}
				queue = append(queue, queueItem{
					node:  child,
					rel:   canonicalRel,
					depth: cur.depth + 1,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, fullRel, err := p.resolveRel(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}
	if err := p.ensureLogin(ctx); err != nil {
		return nil, domain.Entry{}, err
	}

	node, err := p.lookupNode(ctx, fullRel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if isDirNode(node) {
		return nil, domain.Entry{}, fmt.Errorf("mega open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	entry := nodeToEntry(rel, node)
	if offset > 0 && offset >= entry.Size {
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	dl, err := p.client.NewDownload(node)
	if err != nil {
		return nil, domain.Entry{}, mapMegaError("open", err)
	}

	totalChunks := dl.Chunks()
	if totalChunks == 0 {
		if finErr := dl.Finish(); finErr != nil {
			return nil, domain.Entry{}, mapMegaError("download finish", finErr)
		}
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	startChunk := 0
	var skip int
	if offset > 0 {
		found := false
		for i := 0; i < totalChunks; i++ {
			pos, sz, locErr := dl.ChunkLocation(i)
			if locErr != nil {
				return nil, domain.Entry{}, mapMegaError("chunk location", locErr)
			}
			if pos+int64(sz) > offset {
				startChunk = i
				skip = int(offset - pos)
				found = true
				break
			}
		}
		if !found {
			return io.NopCloser(bytes.NewReader(nil)), entry, nil
		}
	}

	reader := &megaChunkReader{
		ctx:         ctx,
		dl:          dl,
		nextChunk:   startChunk,
		totalChunks: totalChunks,
		skip:        skip,
	}
	return reader, entry, nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, fullRel, err := p.resolveRel(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}
	if err := p.ensureLogin(ctx); err != nil {
		return domain.Entry{}, err
	}

	// Ensure parent directories exist and check for pre-existing node.
	parentRel := provider.ParentRel(fullRel)
	parentNode, err := p.mkdirFullRel(ctx, parentRel)
	if err != nil {
		return domain.Entry{}, err
	}

	fileName := path.Base(fullRel)
	existing, findErr := p.findChild(parentNode, fileName)
	if findErr != nil && !errors.Is(findErr, domain.ErrNotFound) {
		return domain.Entry{}, findErr
	}
	if existing != nil {
		if isDirNode(existing) {
			return domain.Entry{}, fmt.Errorf("%w: target %q is a directory", domain.ErrInvalidInput, rel)
		}
		if !opts.Overwrite {
			return domain.Entry{}, fmt.Errorf("%w: %q already exists", domain.ErrAlreadyExists, rel)
		}
	}

	// MEGA's NewUpload requires an exact file size up front.
	src := r
	actualSize := size
	if actualSize < 0 {
		tmpFile, tmpErr := os.CreateTemp("", "clouddock-mega-spool-*")
		if tmpErr != nil {
			return domain.Entry{}, fmt.Errorf("mega put %q: create spool file: %w", rel, tmpErr)
		}
		tmpPath := tmpFile.Name()
		defer func() {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}()
		_ = tmpFile.Chmod(0o600)

		n, copyErr := io.Copy(tmpFile, &ctxReader{ctx: ctx, r: r})
		if copyErr != nil {
			return domain.Entry{}, fmt.Errorf("mega put %q: spool payload: %w", rel, copyErr)
		}
		if _, seekErr := tmpFile.Seek(0, io.SeekStart); seekErr != nil {
			return domain.Entry{}, fmt.Errorf("mega put %q: rewind spool file: %w", rel, seekErr)
		}
		actualSize = n
		src = tmpFile
	}

	hasher := sha256.New()
	tr := io.TeeReader(src, hasher)

	up, err := p.client.NewUpload(parentNode, fileName, actualSize)
	if err != nil {
		return domain.Entry{}, mapMegaError("upload init", err)
	}

	var uploaded int64
	for id := 0; id < up.Chunks(); id++ {
		if err := ctx.Err(); err != nil {
			return domain.Entry{}, err
		}
		_, chkSize, locErr := up.ChunkLocation(id)
		if locErr != nil {
			return domain.Entry{}, mapMegaError("upload chunk location", locErr)
		}
		chunk := make([]byte, chkSize)
		if chkSize > 0 {
			n, readErr := io.ReadFull(tr, chunk)
			if readErr != nil {
				return domain.Entry{}, fmt.Errorf("mega put %q: read chunk %d: %w", rel, id, readErr)
			}
			uploaded += int64(n)
		}
		if err := up.UploadChunk(id, chunk); err != nil {
			return domain.Entry{}, mapMegaError("upload chunk", err)
		}
	}

	if size >= 0 {
		if uploaded != size {
			return domain.Entry{}, fmt.Errorf("%w: mega put %q uploaded %d bytes, declared size %d",
				domain.ErrInvalidInput, rel, uploaded, size)
		}
		hasMore, probeErr := probeEOF(src)
		if hasMore {
			return domain.Entry{}, fmt.Errorf("%w: mega put %q reader exceeded declared size %d",
				domain.ErrInvalidInput, rel, size)
		}
		if probeErr != nil {
			return domain.Entry{}, fmt.Errorf("mega put %q: verify EOF after %d bytes: %w", rel, size, probeErr)
		}
	}

	gotSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), gotSHA256) {
		return domain.Entry{}, fmt.Errorf("%w: mega put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotSHA256, opts.ExpectedSHA256)
	}

	created, err := up.Finish()
	if err != nil {
		return domain.Entry{}, mapMegaError("upload finish", err)
	}

	// Remove previous node on overwrite after new node is safely committed.
	if existing != nil {
		if delErr := p.client.Delete(existing, true); delErr != nil && !errors.Is(delErr, gomega.ENOENT) {
			return domain.Entry{}, mapMegaError("overwrite cleanup", delErr)
		}
	}

	entry := domain.Entry{
		Path:     rel,
		Name:     fileName,
		IsDir:    false,
		Size:     uploaded,
		ModTime:  p.nowFunc().UTC(),
		MimeType: opts.ContentType,
		Hashes: domain.FileHashes{
			SHA256: gotSHA256,
		},
	}
	if created != nil {
		entry.NativeID = created.GetHash()
		if ts := created.GetTimeStamp(); !ts.IsZero() {
			entry.ModTime = ts.UTC()
		}
		if created.GetSize() >= 0 {
			entry.Size = created.GetSize()
		}
	}
	return entry, nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	_, fullRel, err := p.resolveRel(dirPath)
	if err != nil {
		return err
	}
	if err := p.ensureLogin(ctx); err != nil {
		return err
	}
	if fullRel == "" {
		return nil
	}
	_, err = p.mkdirFullRel(ctx, fullRel)
	return err
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, fullRel, err := p.resolveRel(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	if err := p.ensureLogin(ctx); err != nil {
		return err
	}

	node, err := p.lookupNode(ctx, fullRel)
	if err != nil {
		return err
	}

	if isDirNode(node) && !recursive {
		children, chErr := p.client.Children(node)
		if chErr != nil {
			return mapMegaError("delete check children", chErr)
		}
		if len(children) > 0 {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
	}

	if err := p.client.Delete(node, true); err != nil {
		return mapMegaError("delete", err)
	}
	return nil
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcFull, err := p.resolveRel(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstFull, err := p.resolveRel(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}
	if err := p.ensureLogin(ctx); err != nil {
		return err
	}

	srcNode, err := p.lookupNode(ctx, srcFull)
	if err != nil {
		return err
	}
	if srcFull == dstFull {
		return nil
	}

	srcParentRel := provider.ParentRel(srcFull)
	dstParentRel := provider.ParentRel(dstFull)
	dstName := path.Base(dstFull)

	dstParentNode, err := p.mkdirFullRel(ctx, dstParentRel)
	if err != nil {
		return err
	}

	existingDst, findErr := p.findChild(dstParentNode, dstName)
	if findErr != nil && !errors.Is(findErr, domain.ErrNotFound) {
		return findErr
	}
	if existingDst != nil && existingDst.GetHash() != srcNode.GetHash() {
		if isDirNode(existingDst) {
			return fmt.Errorf("%w: destination %q is an existing directory", domain.ErrInvalidInput, dstRel)
		}
		if err := p.client.Delete(existingDst, true); err != nil {
			return mapMegaError("move replace target", err)
		}
	}

	if srcParentRel != dstParentRel {
		if err := p.client.Move(srcNode, dstParentNode); err != nil {
			return mapMegaError("move", err)
		}
	}
	if srcNode.GetName() != dstName {
		if err := p.client.Rename(srcNode, dstName); err != nil {
			return mapMegaError("rename", err)
		}
	}
	return nil
}

func (p *Provider) resolveRel(relPath string) (rel, fullRel string, err error) {
	rel, err = provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	fullRel = joinRoot(p.rootPrefix, rel)
	return rel, fullRel, nil
}

func (p *Provider) lookupNode(ctx context.Context, fullRel string) (megaNode, error) {
	root := p.client.Root()
	if root == nil {
		return nil, fmt.Errorf("mega: filesystem root unavailable")
	}
	if fullRel == "" {
		return root, nil
	}
	cur := root
	for seg := range strings.SplitSeq(fullRel, "/") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		child, err := p.findChild(cur, seg)
		if err != nil {
			return nil, err
		}
		cur = child
	}
	return cur, nil
}

func (p *Provider) findChild(parent megaNode, name string) (megaNode, error) {
	children, err := p.client.Children(parent)
	if err != nil {
		return nil, mapMegaError("children", err)
	}
	for _, child := range children {
		if child != nil && child.GetName() == name {
			return child, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (p *Provider) mkdirFullRel(ctx context.Context, fullRel string) (megaNode, error) {
	p.mkdirMu.Lock()
	defer p.mkdirMu.Unlock()

	root := p.client.Root()
	if root == nil {
		return nil, fmt.Errorf("mega: filesystem root unavailable")
	}
	if fullRel == "" {
		return root, nil
	}
	cur := root
	for seg := range strings.SplitSeq(fullRel, "/") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		child, err := p.findChild(cur, seg)
		if err == nil {
			if !isDirNode(child) {
				return nil, fmt.Errorf("%w: path segment %q is a file, not a directory", domain.ErrInvalidInput, seg)
			}
			cur = child
			continue
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
		created, cErr := p.client.CreateDir(seg, cur)
		if cErr != nil {
			return nil, mapMegaError("mkdir", cErr)
		}
		cur = created
	}
	return cur, nil
}

func isDirNode(n megaNode) bool {
	if n == nil {
		return false
	}
	t := n.GetType()
	return t == gomega.FOLDER || t == gomega.ROOT || t == gomega.INBOX || t == gomega.TRASH
}

func nodeToEntry(rel string, n megaNode) domain.Entry {
	isDir := isDirNode(n)
	size := n.GetSize()
	if isDir || size < 0 {
		size = 0
	}
	name := n.GetName()
	if rel != "" {
		name = path.Base(rel)
	}
	modTime := n.GetTimeStamp().UTC()
	return domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		NativeID: n.GetHash(),
	}
}

func joinRoot(rootPrefix, rel string) string {
	switch {
	case rootPrefix == "":
		return rel
	case rel == "":
		return rootPrefix
	default:
		return rootPrefix + "/" + rel
	}
}

func sanitizeMegaError(err error) error {
	if err == nil {
		return nil
	}
	sanitized := provider.SanitizeURLError(err)
	if scrubbed := provider.ScrubErrorMessage(sanitized.Error()); scrubbed != sanitized.Error() {
		return errors.New(scrubbed)
	}
	return sanitized
}

func mapMegaError(op string, err error) error {
	if err == nil {
		return nil
	}
	err = sanitizeMegaError(err)
	switch {
	case errors.Is(err, gomega.ENOENT):
		return fmt.Errorf("mega %s: %w", op, domain.ErrNotFound)
	case errors.Is(err, gomega.EEXIST):
		return fmt.Errorf("mega %s: %w", op, domain.ErrAlreadyExists)
	case errors.Is(err, gomega.EARGS):
		return fmt.Errorf("mega %s: %w", op, domain.ErrInvalidInput)
	default:
		return fmt.Errorf("mega %s: %w", op, err)
	}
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

func probeEOF(r io.Reader) (bool, error) {
	var extra [1]byte
	for range 16 {
		n, err := r.Read(extra[:])
		if n > 0 {
			return true, nil
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	return false, io.ErrNoProgress
}

type megaChunkReader struct {
	ctx         context.Context
	dl          megaDownload
	nextChunk   int
	totalChunks int
	skip        int
	buf         []byte
	eof         bool
	closed      bool
}

func (r *megaChunkReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	for len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		if r.nextChunk >= r.totalChunks {
			r.eof = true
			if err := r.dl.Finish(); err != nil {
				return 0, mapMegaError("download finish", err)
			}
			return 0, io.EOF
		}
		chunk, err := r.dl.DownloadChunk(r.nextChunk)
		if err != nil {
			return 0, mapMegaError("download chunk", err)
		}
		r.nextChunk++
		if r.skip > 0 {
			if r.skip >= len(chunk) {
				r.skip -= len(chunk)
				continue
			}
			chunk = chunk[r.skip:]
			r.skip = 0
		}
		r.buf = chunk
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *megaChunkReader) Close() error {
	r.closed = true
	r.buf = nil
	return nil
}
