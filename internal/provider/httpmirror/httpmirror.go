package httpmirror

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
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
	defaultMetaTimeout = 60 * time.Second
	maxHTMLBodyBytes   = 4 << 20
	maxErrorBodyBytes  = 64 << 10
	maxRecursiveDepth  = 64
	maxListEntries     = 100000
)

var (
	// ErrUnauthorized indicates HTTP 401 Unauthorized from the mirror server.
	ErrUnauthorized = errors.New("httpmirror unauthorized")
	// ErrForbidden indicates HTTP 403 Forbidden from the mirror server.
	ErrForbidden = errors.New("httpmirror forbidden")
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements a read-only provider.StorageProvider over HTTP/HTTPS directory indexes.
type Provider struct {
	id            string
	baseURL       *url.URL
	allowedHost   string
	mountSegments []string
	username      string
	password      string
	accessToken   string

	metaClient *http.Client
	ioClient   *http.Client
	nowFunc    func() time.Time
}

type htmlLink struct {
	Name  string
	IsDir bool
	URL   string
}

// New constructs a pure-Go read-only HTTP/HTTPS directory mirror StorageProvider using NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: httpmirror requires a non-nil NetTransport", domain.ErrInvalidInput)
	}

	rawURL := strings.TrimSpace(cfgValue(cfg.Config, "url"))
	if rawURL == "" {
		return nil, fmt.Errorf("%w: httpmirror url is required", domain.ErrInvalidInput)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid httpmirror url: %v", domain.ErrInvalidInput, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: httpmirror url scheme must be http or https", domain.ErrInvalidInput)
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("%w: httpmirror url missing host", domain.ErrInvalidInput)
	}
	port := effectivePort(scheme, parsed.Port())

	rawPrefix := strings.TrimSpace(cfgValue(cfg.Config, "root_prefix"))
	if rawPrefix == "" {
		rawPrefix = strings.TrimSpace(cfg.RootPath)
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("httpmirror: invalid root_prefix: %w", err)
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: NetTransport returned nil HTTP client", domain.ErrInvalidInput)
	}

	baseSegs := splitCleanSegments(parsed.Path)
	prefixSegs := splitCleanSegments(rootPrefix)
	mountSegs := make([]string, 0, len(baseSegs)+len(prefixSegs))
	mountSegs = append(mountSegs, baseSegs...)
	mountSegs = append(mountSegs, prefixSegs...)

	return &Provider{
		id: cfg.ID,
		baseURL: &url.URL{
			Scheme: scheme,
			Host:   parsed.Host,
		},
		allowedHost:   net.JoinHostPort(hostname, port),
		mountSegments: mountSegs,
		username:      strings.TrimSpace(cfgValue(cfg.Config, "username")),
		password:      creds.Password,
		accessToken:   creds.AccessToken,
		metaClient:    metaClient,
		ioClient:      ioClient,
		nowFunc:       time.Now,
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderHTTP }
func (p *Provider) AllowedHosts() []string    { return []string{p.allowedHost} }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: false,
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

func (p *Provider) Ping(ctx context.Context) error {
	target := p.buildURL("", true)
	req, err := p.newRequest(ctx, http.MethodHead, target)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("httpmirror ping: %w", sanitizeHTTPError(err))
	}
	status := resp.StatusCode
	drainAndClose(resp.Body)

	if status == http.StatusMethodNotAllowed {
		getReq, getErr := p.newRequest(ctx, http.MethodGet, target)
		if getErr != nil {
			return getErr
		}
		getResp, doErr := p.metaClient.Do(getReq)
		if doErr != nil {
			return fmt.Errorf("httpmirror ping: %w", sanitizeHTTPError(doErr))
		}
		defer drainAndClose(getResp.Body)
		if getResp.StatusCode >= 200 && getResp.StatusCode < 300 {
			return nil
		}
		return mapHTTPStatus("ping", getResp)
	}

	if status >= 200 && status < 300 {
		return nil
	}
	return mapHTTPStatus("ping", resp)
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
	if rel == "" {
		resp, reqErr := p.headOrRangeProbe(ctx, p.buildURL("", true))
		if reqErr != nil {
			return domain.Entry{}, fmt.Errorf("httpmirror stat root: %w", reqErr)
		}
		defer drainAndClose(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return domain.Entry{}, mapHTTPStatus("stat", resp)
		}
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: parseLastModified(resp.Header.Get("Last-Modified")),
		}, nil
	}

	fileURL := p.buildURL(rel, false)
	resp, err := p.headOrRangeProbe(ctx, fileURL)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("httpmirror stat %q: %w", rel, err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		ct := resp.Header.Get("Content-Type")
		finalPath := ""
		if resp.Request != nil && resp.Request.URL != nil {
			finalPath = resp.Request.URL.Path
		}
		isDirRedirect := strings.HasSuffix(finalPath, "/") && (isHTMLContentType(ct) || ct == "")
		entry := responseToEntry(rel, resp, isDirRedirect)
		drainAndClose(resp.Body)
		if isDirRedirect {
			return entry, nil
		}
		// If server returned HTML without redirecting to a trailing slash and has no Content-Length,
		// verify whether <dirURL>/ succeeds as a directory index.
		if isHTMLContentType(ct) && entry.Size == 0 {
			dirEntry, ok, dirErr := p.probeDir(ctx, rel)
			if dirErr != nil {
				return domain.Entry{}, dirErr
			}
			if ok {
				return dirEntry, nil
			}
		}
		return entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok && total == 0 {
			entry := responseToEntry(rel, resp, false)
			drainAndClose(resp.Body)
			return entry, nil
		}
	}

	status := resp.StatusCode
	fileErr := mapHTTPStatus("stat", resp)
	drainAndClose(resp.Body)

	if status == http.StatusNotFound || (status >= 300 && status < 400) {
		dirEntry, ok, dirErr := p.probeDir(ctx, rel)
		if dirErr != nil {
			return domain.Entry{}, dirErr
		}
		if ok {
			return dirEntry, nil
		}
	}
	return domain.Entry{}, fileErr
}

func (p *Provider) probeDir(ctx context.Context, rel string) (domain.Entry, bool, error) {
	dirURL := p.buildURL(rel, true)
	resp, err := p.headOrRangeProbe(ctx, dirURL)
	if err != nil {
		return domain.Entry{}, false, fmt.Errorf("httpmirror stat dir %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		ct := resp.Header.Get("Content-Type")
		if isHTMLContentType(ct) || ct == "" {
			return domain.Entry{
				Path:    rel,
				Name:    path.Base(rel),
				IsDir:   true,
				ModTime: parseLastModified(resp.Header.Get("Last-Modified")),
			}, true, nil
		}
		return domain.Entry{}, false, nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return domain.Entry{}, false, nil
	}
	return domain.Entry{}, false, mapHTTPStatus("stat", resp)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	baseRel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}

	effectiveMaxDepth := opts.MaxDepth
	if effectiveMaxDepth <= 0 || effectiveMaxDepth > maxRecursiveDepth {
		effectiveMaxDepth = maxRecursiveDepth
	}

	type queueItem struct {
		rel   string
		depth int
	}

	visited := map[string]struct{}{baseRel: {}}
	queue := []queueItem{{rel: baseRel, depth: 1}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		links, listErr := p.fetchDirLinks(ctx, cur.rel)
		if listErr != nil {
			return nil, listErr
		}

		for _, link := range links {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			childRel, joinErr := provider.JoinRel(cur.rel, link.Name)
			if joinErr != nil {
				continue
			}
			validatedRel, valErr := provider.ValidateRelPath(childRel)
			if valErr != nil || validatedRel == "" {
				continue
			}

			var entry domain.Entry
			if link.IsDir {
				entry = domain.Entry{
					Path:  validatedRel,
					Name:  path.Base(validatedRel),
					IsDir: true,
				}
			} else {
				var enrichErr error
				entry, enrichErr = p.enrichFileEntry(ctx, validatedRel, link.URL)
				if enrichErr != nil {
					return nil, enrichErr
				}
			}
			if len(out) >= maxListEntries {
				return nil, fmt.Errorf("%w: httpmirror list %q exceeded maximum entry limit (%d)", domain.ErrInvalidInput, baseRel, maxListEntries)
			}
			out = append(out, entry)

			if link.IsDir && opts.Recursive && cur.depth < effectiveMaxDepth {
				if _, seen := visited[validatedRel]; !seen {
					visited[validatedRel] = struct{}{}
					queue = append(queue, queueItem{
						rel:   validatedRel,
						depth: cur.depth + 1,
					})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) fetchDirLinks(ctx context.Context, rel string) ([]htmlLink, error) {
	dirURLStr := p.buildURL(rel, true)
	req, err := p.newRequest(ctx, http.MethodGet, dirURLStr)
	if err != nil {
		return nil, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpmirror list %q: %w", rel, sanitizeHTTPError(err))
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotFound && rel != "" {
		// Distinguish listing a non-directory file from a missing path.
		if st, stErr := p.Stat(ctx, rel); stErr == nil && !st.IsDir {
			return nil, fmt.Errorf("%w: %q is not a directory", domain.ErrInvalidInput, rel)
		}
		return nil, mapHTTPStatus("list", resp)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapHTTPStatus("list", resp)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "" && !isHTMLContentType(ct) {
		return nil, fmt.Errorf("%w: %q is not an HTML directory index (%s)", domain.ErrInvalidInput, rel, ct)
	}

	baseURL, err := url.Parse(dirURLStr)
	if err != nil {
		return nil, fmt.Errorf("httpmirror parse dir url: %w", err)
	}
	if resp.Request != nil && resp.Request.URL != nil {
		// Verify redirect stayed on the same origin and inside the canonical mount prefix.
		if !sameOrigin(baseURL, resp.Request.URL) {
			return nil, fmt.Errorf("%w: httpmirror list %q redirected to different origin", domain.ErrPathTraversal, rel)
		}
		if !isWithinMountPrefix(resp.Request.URL.Path, p.basePrefixPath()) {
			return nil, fmt.Errorf("%w: httpmirror list %q redirected outside mount prefix", domain.ErrPathTraversal, rel)
		}
		baseURL = resp.Request.URL
	}
	return parseHTMLDirectoryLinks(baseURL, resp.Body)
}

func (p *Provider) enrichFileEntry(ctx context.Context, rel, fileURL string) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	fallback := domain.Entry{
		Path:  rel,
		Name:  path.Base(rel),
		IsDir: false,
	}
	resp, err := p.headOrRangeProbe(ctx, fileURL)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("httpmirror stat %q: %w", rel, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return responseToEntry(rel, resp, false), nil
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok && total == 0 {
			return responseToEntry(rel, resp, false), nil
		}
	}
	if resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode >= http.StatusInternalServerError {
		return domain.Entry{}, mapHTTPStatus("list-stat", resp)
	}
	return fallback, nil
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

	entry, err := p.Stat(ctx, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("%w: %q is a directory", domain.ErrInvalidInput, rel)
	}

	req, err := p.newRequest(ctx, http.MethodGet, p.buildURL(rel, false))
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	resp, err := p.ioClient.Do(req)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("httpmirror open %q: %w", rel, sanitizeHTTPError(err))
	}

	switch resp.StatusCode {
	case http.StatusPartialContent:
		if sz := parseResponseSize(resp); sz > 0 {
			entry.Size = sz
		}
		return resp.Body, entry, nil
	case http.StatusOK:
		if entry.Size == 0 && resp.ContentLength > 0 {
			entry.Size = resp.ContentLength
		}
		if offset > 0 {
			skipped, skipErr := io.CopyN(io.Discard, resp.Body, offset)
			if skipErr != nil {
				if errors.Is(skipErr, io.EOF) {
					if entry.Size > 0 && offset < entry.Size && skipped < offset {
						_ = resp.Body.Close()
						return nil, domain.Entry{}, fmt.Errorf("httpmirror open %q skip offset %d (skipped %d of %d): %w", rel, offset, skipped, entry.Size, io.ErrUnexpectedEOF)
					}
				} else {
					_ = resp.Body.Close()
					return nil, domain.Entry{}, fmt.Errorf("httpmirror open %q skip offset %d: %w", rel, offset, skipErr)
				}
			}
		}
		return resp.Body, entry, nil
	case http.StatusRequestedRangeNotSatisfiable:
		cr := resp.Header.Get("Content-Range")
		drainAndClose(resp.Body)
		if total, ok := parseContentRangeTotal(cr); ok {
			entry.Size = total
			if offset >= total {
				return io.NopCloser(bytes.NewReader(nil)), entry, nil
			}
			return nil, domain.Entry{}, mapHTTPStatus("open", resp)
		}
		if entry.Size > 0 && offset >= entry.Size {
			return io.NopCloser(bytes.NewReader(nil)), entry, nil
		}
		return nil, domain.Entry{}, mapHTTPStatus("open", resp)
	default:
		apiErr := mapHTTPStatus("open", resp)
		drainAndClose(resp.Body)
		return nil, domain.Entry{}, apiErr
	}
}

func (p *Provider) Put(_ context.Context, _ string, _ io.Reader, _ int64, _ provider.PutOptions) (domain.Entry, error) {
	return domain.Entry{}, fmt.Errorf("%w: http mirror provider is read-only", domain.ErrUnsupported)
}

func (p *Provider) MkdirAll(_ context.Context, _ string) error {
	return fmt.Errorf("%w: http mirror provider is read-only", domain.ErrUnsupported)
}

func (p *Provider) Delete(_ context.Context, _ string, _ bool) error {
	return fmt.Errorf("%w: http mirror provider is read-only", domain.ErrUnsupported)
}

func (p *Provider) Move(_ context.Context, _, _ string) error {
	return fmt.Errorf("%w: http mirror provider is read-only", domain.ErrUnsupported)
}

func (p *Provider) headOrRangeProbe(ctx context.Context, targetURL string) (*http.Response, error) {
	req, err := p.newRequest(ctx, http.MethodHead, targetURL)
	if err != nil {
		return nil, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		return resp, nil
	}
	drainAndClose(resp.Body)

	getReq, err := p.newRequest(ctx, http.MethodGet, targetURL)
	if err != nil {
		return nil, err
	}
	getReq.Header.Set("Range", "bytes=0-0")
	getResp, err := p.metaClient.Do(getReq)
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}
	return getResp, nil
}

func (p *Provider) basePrefixPath() string {
	if len(p.mountSegments) == 0 {
		return "/"
	}
	return "/" + strings.Join(p.mountSegments, "/") + "/"
}

func isWithinMountPrefix(finalPath, mountPrefix string) bool {
	if finalPath == "" || !strings.HasPrefix(finalPath, "/") {
		return false
	}
	cleaned := path.Clean(finalPath)
	if !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return strings.HasPrefix(cleaned, mountPrefix)
}

func (p *Provider) buildURL(rel string, trailingSlash bool) string {
	relSegs := splitCleanSegments(rel)
	escaped := make([]string, 0, len(p.mountSegments)+len(relSegs))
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

func (p *Provider) newRequest(ctx context.Context, method, targetURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}
	if p.accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.accessToken)
	} else if p.username != "" || p.password != "" {
		req.SetBasicAuth(p.username, p.password)
	}
	req.Header.Set("User-Agent", "CloudDock-HTTPMirror/1.0")
	return req, nil
}

// sanitizeHTTPError applies provider.SanitizeURLError recursively through nested *url.Error chains
// so query parameters, fragments, and embedded userinfo never leak from redirect or transport errors.
func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	sanitized := provider.SanitizeURLError(err)
	var ue *url.Error
	if !errors.As(sanitized, &ue) || ue == nil {
		return sanitized
	}
	inner := sanitizeHTTPError(ue.Err)
	if inner == ue.Err {
		return sanitized
	}
	return &url.Error{
		Op:  ue.Op,
		URL: ue.URL,
		Err: inner,
	}
}

// parseHTMLDirectoryLinks extracts direct child file/directory links from an HTML directory index
// (Apache, Nginx, Caddy, Python http.server, Go http.FileServer) using bounded pure-stdlib parsing.
// Hostile, cross-origin, parent, query, fragment, and path-traversal links are silently discarded.
func parseHTMLDirectoryLinks(baseURL *url.URL, r io.Reader) ([]htmlLink, error) {
	if baseURL == nil || r == nil {
		return nil, fmt.Errorf("%w: baseURL and reader are required", domain.ErrInvalidInput)
	}
	scheme := strings.ToLower(baseURL.Scheme)
	if (scheme != "http" && scheme != "https") || baseURL.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid baseURL", domain.ErrInvalidInput)
	}

	baseDir := &url.URL{
		Scheme: scheme,
		Host:   baseURL.Host,
		Path:   baseURL.Path,
	}
	if !strings.HasPrefix(baseDir.Path, "/") {
		baseDir.Path = "/" + baseDir.Path
	}
	if !strings.HasSuffix(baseDir.Path, "/") {
		baseDir.Path += "/"
	}

	data, err := io.ReadAll(io.LimitReader(r, maxHTMLBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("httpmirror read html index: %w", err)
	}
	if int64(len(data)) > maxHTMLBodyBytes {
		return nil, fmt.Errorf("%w: httpmirror html directory index exceeds maximum size (%d bytes)", domain.ErrInvalidInput, maxHTMLBodyBytes)
	}

	rawHrefs := extractAnchorHrefs(data)
	if len(rawHrefs) == 0 {
		return nil, nil
	}

	seen := make(map[string]int, len(rawHrefs))
	links := make([]htmlLink, 0, len(rawHrefs))

	for _, raw := range rawHrefs {
		link, ok := resolveDirectoryLink(baseDir, raw)
		if !ok {
			continue
		}
		if idx, dup := seen[link.Name]; dup {
			if link.IsDir && !links[idx].IsDir {
				links[idx] = link
			}
			continue
		}
		seen[link.Name] = len(links)
		links = append(links, link)
	}

	sort.Slice(links, func(i, j int) bool { return links[i].Name < links[j].Name })
	return links, nil
}

func resolveDirectoryLink(baseDir *url.URL, rawHref string) (htmlLink, bool) {
	href := strings.TrimSpace(html.UnescapeString(rawHref))
	if href == "" {
		return htmlLink{}, false
	}
	if strings.HasPrefix(href, "#") || strings.HasPrefix(href, "?") {
		return htmlLink{}, false
	}
	if strings.ContainsRune(href, '\\') {
		return htmlLink{}, false
	}
	for _, r := range href {
		if r < 0x20 || r == 0x7f {
			return htmlLink{}, false
		}
	}
	// Reject percent-encoded path separators and NUL bytes before URL resolution.
	lowerHref := strings.ToLower(href)
	if strings.Contains(lowerHref, "%2f") || strings.Contains(lowerHref, "%5c") || strings.Contains(lowerHref, "%00") {
		return htmlLink{}, false
	}

	ref, err := url.Parse(href)
	if err != nil {
		return htmlLink{}, false
	}
	if ref.RawQuery != "" || ref.Fragment != "" || ref.User != nil {
		return htmlLink{}, false
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") && !strings.EqualFold(ref.Scheme, "https") {
		return htmlLink{}, false
	}
	// Reject any dot-dot traversal segment before RFC 3986 resolution so "../secret" cannot clamp onto "/".
	for seg := range strings.SplitSeq(ref.Path, "/") {
		if seg == ".." {
			return htmlLink{}, false
		}
	}

	resolved := baseDir.ResolveReference(ref)
	if !sameOrigin(baseDir, resolved) {
		return htmlLink{}, false
	}
	if resolved.User != nil || resolved.RawQuery != "" || resolved.Fragment != "" {
		return htmlLink{}, false
	}

	basePath := baseDir.Path
	if !strings.HasPrefix(resolved.Path, basePath) {
		return htmlLink{}, false
	}
	tail := strings.TrimPrefix(resolved.Path, basePath)
	if tail == "" {
		return htmlLink{}, false
	}

	isDir := strings.HasSuffix(tail, "/")
	name := strings.TrimSuffix(tail, "/")
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return htmlLink{}, false
	}
	validated, err := provider.ValidateRelPath(name)
	if err != nil || validated != name || validated == "" {
		return htmlLink{}, false
	}

	canonical := buildCanonicalChildURL(baseDir, validated, isDir)
	return htmlLink{
		Name:  validated,
		IsDir: isDir,
		URL:   canonical,
	}, true
}

func buildCanonicalChildURL(baseDir *url.URL, name string, isDir bool) string {
	baseSegs := splitCleanSegments(baseDir.Path)
	escaped := make([]string, 0, len(baseSegs)+1)
	for _, seg := range baseSegs {
		escaped = append(escaped, url.PathEscape(seg))
	}
	escaped = append(escaped, url.PathEscape(name))

	var b strings.Builder
	b.WriteString(baseDir.Scheme)
	b.WriteString("://")
	b.WriteString(baseDir.Host)
	b.WriteByte('/')
	b.WriteString(strings.Join(escaped, "/"))
	if isDir {
		b.WriteByte('/')
	}
	return b.String()
}

// extractAnchorHrefs scans HTML bytes in O(N) time and returns href attribute values
// from <a ...> elements while skipping HTML comments, <script>, <style>, and quoted attribute values.
func extractAnchorHrefs(data []byte) []string {
	var out []string
	n := len(data)
	i := 0

	for i < n {
		lt := bytes.IndexByte(data[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if i+1 >= n {
			break
		}

		// Skip HTML comments <!-- ... -->
		if i+4 <= n && bytes.Equal(data[i:i+4], []byte("<!--")) {
			end := bytes.Index(data[i+4:], []byte("-->"))
			if end < 0 {
				break
			}
			i = i + 4 + end + 3
			continue
		}

		// Skip declarations / processing instructions / closing tags.
		next := data[i+1]
		if !isASCIIAlpha(next) {
			i++
			continue
		}

		// Parse opening tag name.
		tagStart := i + 1
		j := tagStart
		for j < n && isTagNameChar(data[j]) {
			j++
		}
		tagName := asciiLower(data[tagStart:j])

		if tagName == "script" || tagName == "style" {
			i = skipRawTextElement(data, j, tagName)
			continue
		}

		if tagName == "a" && (j >= n || isHTMLSpace(data[j]) || data[j] == '>' || data[j] == '/') {
			href, found, nextIdx := parseAnchorTag(data, j)
			if found {
				out = append(out, href)
			}
			i = nextIdx
			continue
		}

		// Skip any other opening tag while respecting quoted attribute values.
		i = skipTagEnd(data, j)
	}

	return out
}

func parseAnchorTag(data []byte, i int) (href string, found bool, nextIdx int) {
	n := len(data)
	for i < n {
		for i < n && isHTMLSpace(data[i]) {
			i++
		}
		if i >= n {
			return href, found, n
		}
		if data[i] == '>' {
			return href, found, i + 1
		}
		if data[i] == '/' {
			i++
			continue
		}

		nameStart := i
		for i < n && !isHTMLSpace(data[i]) && data[i] != '=' && data[i] != '>' && data[i] != '/' {
			i++
		}
		attrName := asciiLower(data[nameStart:i])

		for i < n && isHTMLSpace(data[i]) {
			i++
		}
		if i >= n || data[i] != '=' {
			continue
		}
		i++ // skip '='
		for i < n && isHTMLSpace(data[i]) {
			i++
		}
		if i >= n {
			return href, found, n
		}

		var val string
		switch data[i] {
		case '"', '\'':
			quote := data[i]
			i++
			valStart := i
			for i < n && data[i] != quote {
				i++
			}
			val = string(data[valStart:i])
			if i < n {
				i++ // skip closing quote
			}
		default:
			valStart := i
			for i < n && !isHTMLSpace(data[i]) && data[i] != '>' {
				i++
			}
			val = string(data[valStart:i])
		}

		if attrName == "href" && !found {
			href = val
			found = true
		}
	}
	return href, found, n
}

func skipTagEnd(data []byte, i int) int {
	n := len(data)
	for i < n {
		switch data[i] {
		case '>':
			return i + 1
		case '"', '\'':
			quote := data[i]
			i++
			for i < n && data[i] != quote {
				i++
			}
			if i < n {
				i++
			}
		default:
			i++
		}
	}
	return n
}

func skipRawTextElement(data []byte, i int, tagName string) int {
	i = skipTagEnd(data, i)
	n := len(data)
	closePrefix := "</" + tagName
	prefixLen := len(closePrefix)
	for i < n {
		lt := bytes.IndexByte(data[i:], '<')
		if lt < 0 {
			return n
		}
		i += lt
		if i+prefixLen <= n && strings.EqualFold(string(data[i:i+prefixLen]), closePrefix) {
			after := i + prefixLen
			if after >= n || isHTMLSpace(data[after]) || data[after] == '>' || data[after] == '/' {
				return skipTagEnd(data, after)
			}
		}
		i++
	}
	return n
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isTagNameChar(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '-' || b == ':'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func asciiLower(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	buf := make([]byte, len(b))
	for idx, c := range b {
		if c >= 'A' && c <= 'Z' {
			buf[idx] = c + ('a' - 'A')
		} else {
			buf[idx] = c
		}
	}
	return string(buf)
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(strings.ToLower(a.Scheme), a.Port()) == effectivePort(strings.ToLower(b.Scheme), b.Port())
}

func responseToEntry(rel string, resp *http.Response, isDir bool) domain.Entry {
	size := int64(0)
	if !isDir {
		size = parseResponseSize(resp)
	}
	var mimeType string
	if !isDir {
		if rawCT := strings.TrimSpace(resp.Header.Get("Content-Type")); rawCT != "" {
			if mt, _, err := mime.ParseMediaType(rawCT); err == nil {
				mimeType = mt
			}
		}
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    isDir,
		Size:     size,
		ModTime:  parseLastModified(resp.Header.Get("Last-Modified")),
		ETag:     strings.TrimSpace(resp.Header.Get("ETag")),
		MimeType: mimeType,
	}
}

func parseResponseSize(resp *http.Response) int64 {
	if resp.StatusCode == http.StatusPartialContent {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			return total
		}
	}
	if resp.ContentLength > 0 {
		return resp.ContentLength
	}
	return 0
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
	total, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || total < 0 {
		return 0, false
	}
	return total, true
}

func parseLastModified(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := http.ParseTime(s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func isHTMLContentType(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(s)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(s, ";")[0]))
	}
	return mt == "text/html" || mt == "application/xhtml+xml"
}

func mapHTTPStatus(op string, resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: httpmirror %s: %s", domain.ErrNotFound, op, resp.Status)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: httpmirror %s: %s", ErrUnauthorized, op, resp.Status)
	case http.StatusForbidden:
		return fmt.Errorf("%w: httpmirror %s: %s", ErrForbidden, op, resp.Status)
	case http.StatusMethodNotAllowed:
		return fmt.Errorf("%w: httpmirror %s: %s", domain.ErrUnsupported, op, resp.Status)
	default:
		return fmt.Errorf("httpmirror %s: HTTP %d (%s)", op, resp.StatusCode, resp.Status)
	}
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

func cfgValue(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	if scheme == "http" {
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
