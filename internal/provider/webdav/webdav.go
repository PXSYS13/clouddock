package webdav

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultRequestTimeout  = 60 * time.Second
	maxBufferNonSeekable   = 4 << 20 // 4 MiB max in-memory buffer for non-seekable PUT 409 retry
	maxErrorBodyDrainBytes = 64 << 10
)

var (
	// ErrUnauthorized indicates HTTP 401 Unauthorized from the WebDAV server.
	ErrUnauthorized = errors.New("webdav unauthorized")
	// ErrForbidden indicates HTTP 403 Forbidden from the WebDAV server.
	ErrForbidden = errors.New("webdav forbidden")
	// ErrInsufficientStorage indicates HTTP 507 Insufficient Storage from the WebDAV server.
	ErrInsufficientStorage = errors.New("webdav insufficient storage")
)

var _ provider.StorageProvider = (*Provider)(nil)

// HTTPError captures a non-success WebDAV HTTP status while unwrapping to a sentinel error.
type HTTPError struct {
	Op         string
	StatusCode int
	Status     string
	Sentinel   error
}

func (e *HTTPError) Error() string {
	if e.Sentinel != nil {
		return fmt.Sprintf("webdav %s: %s (%v)", e.Op, e.Status, e.Sentinel)
	}
	return fmt.Sprintf("webdav %s: unexpected HTTP %d (%s)", e.Op, e.StatusCode, e.Status)
}

func (e *HTTPError) Unwrap() error { return e.Sentinel }

// Provider implements provider.StorageProvider over RFC 4918 WebDAV using NetTransport.
type Provider struct {
	id            string
	baseURL       *url.URL
	allowedHost   string
	mountSegments []string
	username      string
	password      string
	accessToken   string
	metaClient    *http.Client
	ioClient      *http.Client
}

// New constructs a pure-Go RFC 4918 WebDAV provider.
// transport MUST be non-nil (default-deny NetGuard enforcement; http.DefaultClient is never used).
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: webdav provider requires a non-nil NetTransport", domain.ErrInvalidInput)
	}
	rawURL := ""
	username := ""
	rootPrefix := strings.TrimSpace(cfg.RootPath)
	if cfg.Config != nil {
		rawURL = strings.TrimSpace(cfg.Config["url"])
		username = strings.TrimSpace(cfg.Config["username"])
		if rp := strings.TrimSpace(cfg.Config["root_prefix"]); rp != "" {
			rootPrefix = rp
		}
	}
	if rawURL == "" {
		return nil, fmt.Errorf("%w: webdav url is required", domain.ErrInvalidInput)
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid webdav url: %v", domain.ErrInvalidInput, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: webdav url scheme must be http or https", domain.ErrInvalidInput)
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("%w: webdav url missing host", domain.ErrInvalidInput)
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	if rootPrefix != "" {
		validated, err := provider.ValidateRelPath(rootPrefix)
		if err != nil {
			return nil, fmt.Errorf("invalid webdav root_prefix: %w", err)
		}
		rootPrefix = validated
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultRequestTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: NetTransport returned nil HTTPClient", domain.ErrInvalidInput)
	}

	baseSegs := splitCleanSegments(parsed.Path)
	prefixSegs := splitCleanSegments(rootPrefix)
	mountSegs := make([]string, 0, len(baseSegs)+len(prefixSegs))
	mountSegs = append(mountSegs, baseSegs...)
	mountSegs = append(mountSegs, prefixSegs...)

	base := &url.URL{
		Scheme: scheme,
		Host:   parsed.Host,
	}

	return &Provider{
		id:            cfg.ID,
		baseURL:       base,
		allowedHost:   net.JoinHostPort(hostname, port),
		mountSegments: mountSegs,
		username:      username,
		password:      creds.Password,
		accessToken:   creds.AccessToken,
		metaClient:    metaClient,
		ioClient:      ioClient,
	}, nil
}

func splitCleanSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	raw := strings.Split(trimmed, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderWebDAV }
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
		ChunkSize:          16 << 20,
	}
}

func (p *Provider) buildURL(rel string, trailingSlash bool) string {
	relSegs := splitCleanSegments(rel)
	total := len(p.mountSegments) + len(relSegs)
	escaped := make([]string, 0, total)
	for _, seg := range p.mountSegments {
		escaped = append(escaped, url.PathEscape(seg))
	}
	for _, seg := range relSegs {
		escaped = append(escaped, url.PathEscape(seg))
	}

	var b strings.Builder
	b.WriteString(p.baseURL.Scheme)
	b.WriteString("://")
	b.WriteString(p.baseURL.Host)
	b.WriteByte('/')
	if len(escaped) > 0 {
		b.WriteString(strings.Join(escaped, "/"))
		if trailingSlash {
			b.WriteByte('/')
		}
	}
	return b.String()
}

func (p *Provider) newRequest(ctx context.Context, method, targetURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return nil, err
	}
	if p.accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.accessToken)
	} else if p.username != "" || p.password != "" {
		req.SetBasicAuth(p.username, p.password)
	}
	req.Header.Set("User-Agent", "CloudDock-WebDAV/1.0")
	return req, nil
}

func mapHTTPStatus(op string, resp *http.Response) error {
	var sentinel error
	switch resp.StatusCode {
	case http.StatusNotFound:
		sentinel = domain.ErrNotFound
	case http.StatusUnauthorized:
		sentinel = ErrUnauthorized
	case http.StatusForbidden:
		sentinel = ErrForbidden
	case http.StatusConflict:
		sentinel = domain.ErrConflict
	case http.StatusPreconditionFailed:
		sentinel = domain.ErrAlreadyExists
	case http.StatusInsufficientStorage:
		sentinel = ErrInsufficientStorage
	case http.StatusMethodNotAllowed:
		sentinel = domain.ErrUnsupported
	}
	return &HTTPError{
		Op:         op,
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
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

func (p *Provider) propfind(ctx context.Context, rel string, depth string, body string, trailingSlash bool) ([]davResponse, error) {
	reqURL := p.buildURL(rel, trailingSlash)
	req, err := p.newRequest(ctx, "PROPFIND", reqURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Depth", depth)
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusMultiStatus && resp.StatusCode != http.StatusOK {
		return nil, mapHTTPStatus("PROPFIND", resp)
	}

	items, err := parseMultistatus(resp.Body)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// hrefToRel converts a server-returned WebDAV <href> into a validated POSIX relative path.
// Any traversal segment, cross-host URI, outside-mount path, or ValidateRelPath violation is rejected.
func (p *Provider) hrefToRel(rawHref string) (string, error) {
	href := strings.TrimSpace(rawHref)
	if href == "" {
		return "", fmt.Errorf("%w: empty href", domain.ErrPathTraversal)
	}

	rawPath := href
	if strings.Contains(href, "://") {
		u, err := url.Parse(href)
		if err != nil {
			return "", fmt.Errorf("%w: invalid href url", domain.ErrPathTraversal)
		}
		if !strings.EqualFold(u.Hostname(), p.baseURL.Hostname()) {
			return "", fmt.Errorf("%w: cross-host href %q", domain.ErrPathTraversal, u.Host)
		}
		rawPath = u.EscapedPath()
	} else {
		if idx := strings.IndexAny(rawPath, "?#"); idx >= 0 {
			rawPath = rawPath[:idx]
		}
	}

	trimmed := strings.Trim(rawPath, "/")
	var decodedSegs []string
	if trimmed != "" {
		for seg := range strings.SplitSeq(trimmed, "/") {
			if seg == "" {
				continue
			}
			unescaped, err := url.PathUnescape(seg)
			if err != nil {
				return "", fmt.Errorf("%w: invalid percent-encoding in href", domain.ErrPathTraversal)
			}
			if unescaped == "" || unescaped == "." || unescaped == ".." ||
				strings.ContainsAny(unescaped, `/\`) {
				return "", fmt.Errorf("%w: hostile href segment %q", domain.ErrPathTraversal, unescaped)
			}
			decodedSegs = append(decodedSegs, unescaped)
		}
	}

	if len(decodedSegs) < len(p.mountSegments) {
		return "", fmt.Errorf("%w: href escapes mount root", domain.ErrPathTraversal)
	}
	for i, mountSeg := range p.mountSegments {
		if decodedSegs[i] != mountSeg {
			return "", fmt.Errorf("%w: href outside mount prefix", domain.ErrPathTraversal)
		}
	}

	relRaw := strings.Join(decodedSegs[len(p.mountSegments):], "/")
	rel, err := provider.ValidateRelPath(relRaw)
	if err != nil {
		return "", err
	}
	return rel, nil
}

func davResponseToEntry(rel string, r davResponse) domain.Entry {
	name := ""
	if rel != "" {
		name = path.Base(rel)
	}
	size := r.Size
	if r.IsDir {
		size = 0
	}
	return domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    r.IsDir,
		Size:     size,
		ModTime:  r.ModTime.UTC(),
		ETag:     r.ETag,
		MimeType: r.ContentType,
	}
}

func (p *Provider) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := p.propfind(ctx, "", "0", propfindRequestBody, true)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	if err := ctx.Err(); err != nil {
		return domain.Quota{}, err
	}
	items, err := p.propfind(ctx, "", "0", propfindQuotaBody, true)
	if err != nil {
		return domain.Quota{}, err
	}

	for _, item := range items {
		if item.HasQuotaUsed || item.HasQuotaAvailable {
			used := item.QuotaUsed
			if used < 0 {
				used = 0
			}
			free := item.QuotaAvailable
			if !item.HasQuotaAvailable {
				free = -1
			} else if free < 0 {
				free = 0
			}
			total := int64(-1)
			if item.HasQuotaUsed && item.HasQuotaAvailable {
				total = used + free
			}
			return domain.Quota{
				TotalBytes: total,
				UsedBytes:  used,
				FreeBytes:  free,
				UpdatedAt:  time.Now().UTC(),
			}, nil
		}
	}

	return domain.Quota{
		TotalBytes: -1,
		UsedBytes:  0,
		FreeBytes:  -1,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	items, err := p.propfind(ctx, rel, "0", propfindRequestBody, rel == "")
	if err != nil {
		return domain.Entry{}, err
	}
	if len(items) == 0 {
		return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
	}

	for _, item := range items {
		parsedRel, hrefErr := p.hrefToRel(item.Href)
		if hrefErr != nil {
			continue
		}
		if parsedRel == rel {
			if !item.HasOKPropstat {
				return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
			}
			return davResponseToEntry(rel, item), nil
		}
	}

	// If server returned a single hostile href, report traversal explicitly.
	if _, hrefErr := p.hrefToRel(items[0].Href); hrefErr != nil {
		return domain.Entry{}, hrefErr
	}
	return domain.Entry{}, fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	baseRel, err := provider.ValidateRelPath(dirPath)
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

		items, err := p.propfind(ctx, cur.rel, "1", propfindRequestBody, true)
		if err != nil {
			return nil, err
		}

		for _, item := range items {
			if !item.HasOKPropstat {
				continue
			}
			childRel, hrefErr := p.hrefToRel(item.Href)
			if hrefErr != nil {
				// Ignore hostile or out-of-root hrefs safely.
				continue
			}
			if childRel == cur.rel {
				// Skip self directory entry returned by Depth: 1 PROPFIND.
				continue
			}
			if provider.ParentRel(childRel) != cur.rel {
				// Ignore unexpected non-direct children.
				continue
			}

			entry := davResponseToEntry(childRel, item)
			out = append(out, entry)

			if entry.IsDir && opts.Recursive {
				childDepth := cur.depth + 1
				if opts.MaxDepth <= 0 || childDepth < opts.MaxDepth {
					if _, seen := visited[childRel]; !seen {
						visited[childRel] = struct{}{}
						queue = append(queue, queueItem{rel: childRel, depth: childDepth})
					}
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, domain.Entry{}, err
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root collection", domain.ErrInvalidInput)
	}

	req, err := p.newRequest(ctx, http.MethodGet, p.buildURL(rel, false), nil)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	resp, err := p.ioClient.Do(req)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		if offset > 0 {
			// Server ignored Range header; discard up to offset so caller starts at offset.
			if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
				_ = resp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("skip offset %d: %w", offset, err)
			}
		}
	case http.StatusPartialContent:
		// Requested range honored.
	default:
		err := mapHTTPStatus("GET", resp)
		drainAndClose(resp.Body)
		return nil, domain.Entry{}, err
	}

	size := resp.ContentLength
	if resp.StatusCode == http.StatusPartialContent {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			size = total
		} else if size >= 0 {
			size += offset
		}
	}
	if size < 0 {
		size = 0
	}

	modTime, _ := parseDAVTime(resp.Header.Get("Last-Modified"))
	entry := domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     size,
		ModTime:  modTime,
		ETag:     cleanETag(resp.Header.Get("ETag")),
		MimeType: strings.TrimSpace(resp.Header.Get("Content-Type")),
	}
	return resp.Body, entry, nil
}

func parseContentRangeTotal(hdr string) (int64, bool) {
	// Format: bytes <start>-<end>/<total>
	slash := strings.LastIndexByte(hdr, '/')
	if slash < 0 || slash+1 >= len(hdr) {
		return 0, false
	}
	totalStr := strings.TrimSpace(hdr[slash+1:])
	if totalStr == "*" {
		return 0, false
	}
	v, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: cannot put to root path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	parent := provider.ParentRel(rel)
	var (
		seeker   io.Seeker
		startPos int64
	)
	if s, ok := r.(io.Seeker); ok {
		if pos, seekErr := s.Seek(0, io.SeekCurrent); seekErr == nil {
			seeker = s
			startPos = pos
		}
	} else if parent != "" && size >= 0 && size <= maxBufferNonSeekable {
		buf, readErr := io.ReadAll(r)
		if readErr != nil {
			return domain.Entry{}, readErr
		}
		br := bytes.NewReader(buf)
		r = br
		seeker = br
		startPos = 0
		size = int64(len(buf))
	}

	entry, status, err := p.doPutOnce(ctx, rel, r, size, opts)
	if err != nil && status == http.StatusConflict && parent != "" && seeker != nil {
		if mkErr := p.MkdirAll(ctx, parent); mkErr != nil {
			return domain.Entry{}, fmt.Errorf("create parent on 409 conflict: %w", mkErr)
		}
		if _, seekErr := seeker.Seek(startPos, io.SeekStart); seekErr != nil {
			return domain.Entry{}, fmt.Errorf("rewind reader for 409 retry: %w", seekErr)
		}
		entry, _, err = p.doPutOnce(ctx, rel, r, size, opts)
	}
	if err != nil {
		return domain.Entry{}, err
	}
	return entry, nil
}

type countingHashReader struct {
	r       io.Reader
	hasher  io.Writer
	written int64
}

func (c *countingHashReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.written += int64(n)
		_, _ = c.hasher.Write(p[:n])
	}
	return n, err
}

func (p *Provider) doPutOnce(ctx context.Context, rel string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, int, error) {
	h256 := sha256.New()
	hr := &countingHashReader{r: r, hasher: h256}

	req, err := p.newRequest(ctx, http.MethodPut, p.buildURL(rel, false), hr)
	if err != nil {
		return domain.Entry{}, 0, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.Header.Set("Content-Type", contentType)
	if !opts.Overwrite {
		req.Header.Set("If-None-Match", "*")
	}

	resp, err := p.ioClient.Do(req)
	if err != nil {
		return domain.Entry{}, 0, err
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		return domain.Entry{}, resp.StatusCode, mapHTTPStatus("PUT", resp)
	}

	gotSHA256 := hex.EncodeToString(h256.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotSHA256, opts.ExpectedSHA256) {
		return domain.Entry{}, resp.StatusCode, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA256, opts.ExpectedSHA256)
	}

	modTime, hasModTime := parseDAVTime(resp.Header.Get("Last-Modified"))
	etag := cleanETag(resp.Header.Get("ETag"))
	if !hasModTime || etag == "" {
		if st, stErr := p.Stat(ctx, rel); stErr == nil {
			if !hasModTime && !st.ModTime.IsZero() {
				modTime = st.ModTime
				hasModTime = true
			}
			if etag == "" && st.ETag != "" {
				etag = st.ETag
			}
		}
	}
	if !hasModTime {
		if !opts.ModTime.IsZero() {
			modTime = opts.ModTime.UTC()
		} else {
			modTime = time.Now().UTC()
		}
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     hr.written,
		ModTime:  modTime,
		ETag:     etag,
		MimeType: contentType,
		Hashes: domain.FileHashes{
			SHA256: gotSHA256,
		},
	}, resp.StatusCode, nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return nil
	}

	segs := strings.Split(rel, "/")
	for i := range segs {
		if err := ctx.Err(); err != nil {
			return err
		}
		prefix := strings.Join(segs[:i+1], "/")
		req, err := p.newRequest(ctx, "MKCOL", p.buildURL(prefix, true), nil)
		if err != nil {
			return err
		}
		resp, err := p.metaClient.Do(req)
		if err != nil {
			return err
		}
		status := resp.StatusCode
		drainAndClose(resp.Body)

		switch status {
		case http.StatusCreated, http.StatusMethodNotAllowed, http.StatusMovedPermanently, http.StatusOK, http.StatusNoContent:
			continue
		default:
			return mapHTTPStatus("MKCOL", resp)
		}
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root collection", domain.ErrInvalidInput)
	}

	if !recursive {
		st, stErr := p.Stat(ctx, rel)
		if stErr != nil {
			return stErr
		}
		if st.IsDir {
			children, listErr := p.List(ctx, rel, provider.ListOptions{Recursive: false})
			if listErr != nil {
				return listErr
			}
			if len(children) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	req, err := p.newRequest(ctx, http.MethodDelete, p.buildURL(rel, false), nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent:
		return nil
	default:
		return mapHTTPStatus("DELETE", resp)
	}
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dst, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	if src == "" || dst == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}

	status, err := p.doMoveOnce(ctx, src, dst)
	if err != nil && status == http.StatusConflict {
		if parent := provider.ParentRel(dst); parent != "" {
			if mkErr := p.MkdirAll(ctx, parent); mkErr != nil {
				return fmt.Errorf("create move destination parent: %w", mkErr)
			}
			_, err = p.doMoveOnce(ctx, src, dst)
		}
	}
	return err
}

func (p *Provider) doMoveOnce(ctx context.Context, src, dst string) (int, error) {
	req, err := p.newRequest(ctx, "MOVE", p.buildURL(src, false), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Destination", p.buildURL(dst, false))
	req.Header.Set("Overwrite", "T")

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer drainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return resp.StatusCode, nil
	default:
		return resp.StatusCode, mapHTTPStatus("MOVE", resp)
	}
}

func (p *Provider) Close() error {
	if p.metaClient != nil {
		p.metaClient.CloseIdleConnections()
	}
	if p.ioClient != nil {
		p.ioClient.CloseIdleConnections()
	}
	return nil
}
