package httpmirror

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

type testTransport struct {
	rt http.RoundTripper
}

func (t *testTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: t.rt,
	}
}

func (t *testTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestProvider(t *testing.T, srv *httptest.Server, rawURL string, extraCfg map[string]string, creds domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{"url": rawURL}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-http-test",
		Name:   "HTTP Mirror Test",
		Kind:   domain.ProviderHTTP,
		Config: cfgMap,
	}, creds, &testTransport{rt: srv.Client().Transport})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func TestHTTPMirrorNewValidationAndCapabilities(t *testing.T) {
	tr := &testTransport{rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	})}

	p, err := New(provider.EndpointConfig{
		ID:     "ep-mirror",
		Kind:   domain.ProviderHTTP,
		Config: map[string]string{"url": "https://mirror.example.org/pub/"},
	}, domain.EndpointCredentials{}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	if p.ID() != "ep-mirror" || p.Kind() != domain.ProviderHTTP {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	if got := p.AllowedHosts(); !reflect.DeepEqual(got, []string{"mirror.example.org:443"}) {
		t.Fatalf("AllowedHosts() = %v; want [mirror.example.org:443]", got)
	}
	caps := p.Capabilities()
	if caps.SupportsQuota || caps.SupportsServerMove || !caps.SupportsRangeRead || caps.SupportsSetModTime || !caps.CaseSensitive {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 || q.UsedBytes != 0 {
		t.Fatalf("Quota() = %+v; want TotalBytes=-1 FreeBytes=-1 UsedBytes=0", q)
	}

	// Read-only mutations MUST return ErrUnsupported.
	ctx := context.Background()
	if _, err := p.Put(ctx, "a.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrUnsupported) {
		t.Fatalf("Put err = %v; want ErrUnsupported", err)
	}
	if err := p.MkdirAll(ctx, "a/b"); !errors.Is(err, domain.ErrUnsupported) {
		t.Fatalf("MkdirAll err = %v; want ErrUnsupported", err)
	}
	if err := p.Delete(ctx, "a.txt", false); !errors.Is(err, domain.ErrUnsupported) {
		t.Fatalf("Delete err = %v; want ErrUnsupported", err)
	}
	if err := p.Move(ctx, "a.txt", "b.txt"); !errors.Is(err, domain.ErrUnsupported) {
		t.Fatalf("Move err = %v; want ErrUnsupported", err)
	}

	// Validation errors.
	badCases := []struct {
		name string
		cfg  provider.EndpointConfig
		tr   provider.NetTransport
	}{
		{"nil transport", provider.EndpointConfig{Config: map[string]string{"url": "https://mirror.example.org/"}}, nil},
		{"missing url", provider.EndpointConfig{Config: map[string]string{}}, tr},
		{"ftp scheme", provider.EndpointConfig{Config: map[string]string{"url": "ftp://mirror.example.org/"}}, tr},
		{"missing host", provider.EndpointConfig{Config: map[string]string{"url": "https:///pub/"}}, tr},
		{"bad root_prefix", provider.EndpointConfig{Config: map[string]string{"url": "https://mirror.example.org/", "root_prefix": "../escape"}}, tr},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg, domain.EndpointCredentials{}, tc.tr); err == nil {
				t.Fatalf("New(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestHTTPMirrorGoFileServerEndToEndAndCyrillic(t *testing.T) {
	tmp := t.TempDir()
	mustWrite := func(rel string, content string) {
		t.Helper()
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	mustWrite("pub/readme.txt", "0123456789ABCDEFGHIJ")
	mustWrite("pub/docs/2026/отчёт.txt", "Привет, CloudDock!")
	mustWrite("pub/docs/2026/deep/nested.bin", "deep-data")
	mustWrite("pub/page.html", "<html><body>actual html file</body></html>")

	srv := httptest.NewServer(http.FileServer(http.Dir(tmp)))
	t.Cleanup(srv.Close)

	p := newTestProvider(t, srv, srv.URL+"/pub/", nil, domain.EndpointCredentials{})
	ctx := context.Background()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}

	// Path traversal rejected.
	if _, err := p.Stat(ctx, "../escape.txt"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Stat traversal err = %v; want ErrPathTraversal", err)
	}
	if _, err := p.List(ctx, "../escape", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List traversal err = %v; want ErrPathTraversal", err)
	}

	// Stat root, dir, regular file, HTML file, Cyrillic file, missing file.
	stRoot, err := p.Stat(ctx, "")
	if err != nil || !stRoot.IsDir {
		t.Fatalf("Stat root = (%+v, %v); want IsDir=true", stRoot, err)
	}
	stDir, err := p.Stat(ctx, "docs/2026")
	if err != nil || !stDir.IsDir {
		t.Fatalf("Stat dir = (%+v, %v); want IsDir=true", stDir, err)
	}
	stFile, err := p.Stat(ctx, "readme.txt")
	if err != nil || stFile.IsDir || stFile.Size != 20 {
		t.Fatalf("Stat readme.txt = (%+v, %v); want size=20", stFile, err)
	}
	stHTML, err := p.Stat(ctx, "page.html")
	if err != nil || stHTML.IsDir || stHTML.Size == 0 {
		t.Fatalf("Stat page.html = (%+v, %v); want file with size > 0", stHTML, err)
	}
	stCyr, err := p.Stat(ctx, "docs/2026/отчёт.txt")
	if err != nil || stCyr.IsDir || stCyr.Size != int64(len("Привет, CloudDock!")) {
		t.Fatalf("Stat cyrillic = (%+v, %v)", stCyr, err)
	}
	if _, err := p.Stat(ctx, "missing.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat missing err = %v; want ErrNotFound", err)
	}

	// List non-recursive, MaxDepth=1, MaxDepth=2, unlimited (MaxDepth=0).
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List non-recursive error = %v", err)
	}
	gotTop := entryPaths(top)
	wantTop := []string{"docs", "page.html", "readme.txt"}
	if !reflect.DeepEqual(gotTop, wantTop) {
		t.Fatalf("List top = %v; want %v", gotTop, wantTop)
	}

	depth2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	gotDepth2 := entryPaths(depth2)
	wantDepth2 := []string{"docs", "docs/2026", "page.html", "readme.txt"}
	if !reflect.DeepEqual(gotDepth2, wantDepth2) {
		t.Fatalf("List MaxDepth=2 = %v; want %v", gotDepth2, wantDepth2)
	}

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 0})
	if err != nil {
		t.Fatalf("List unlimited error = %v", err)
	}
	gotAll := entryPaths(all)
	wantAll := []string{
		"docs",
		"docs/2026",
		"docs/2026/deep",
		"docs/2026/deep/nested.bin",
		"docs/2026/отчёт.txt",
		"page.html",
		"readme.txt",
	}
	if !reflect.DeepEqual(gotAll, wantAll) {
		t.Fatalf("List unlimited = %v; want %v", gotAll, wantAll)
	}

	// Open full, Range (206), 416 past-EOF, negative offset, dir, root.
	rc, _, err := p.Open(ctx, "docs/2026/отчёт.txt", 0)
	if err != nil {
		t.Fatalf("Open cyrillic error = %v", err)
	}
	body, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(body) != "Привет, CloudDock!" {
		t.Fatalf("Open cyrillic = %q", body)
	}

	rcPart, _, err := p.Open(ctx, "readme.txt", 10)
	if err != nil {
		t.Fatalf("Open range error = %v", err)
	}
	part, _ := io.ReadAll(rcPart)
	_ = rcPart.Close()
	if string(part) != "ABCDEFGHIJ" {
		t.Fatalf("Open range = %q; want ABCDEFGHIJ", part)
	}

	rcEOF, _, err := p.Open(ctx, "readme.txt", 500)
	if err != nil {
		t.Fatalf("Open past-EOF error = %v", err)
	}
	eofData, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofData) != 0 {
		t.Fatalf("Open past-EOF = %q; want empty", eofData)
	}

	if _, _, err := p.Open(ctx, "readme.txt", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "docs", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}

	// root_prefix scoping.
	pSub := newTestProvider(t, srv, srv.URL+"/pub/", map[string]string{"root_prefix": "docs/2026"}, domain.EndpointCredentials{})
	subEntries, err := pSub.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List with root_prefix error = %v", err)
	}
	if got := entryPaths(subEntries); !reflect.DeepEqual(got, []string{"deep", "отчёт.txt"}) {
		t.Fatalf("List root_prefix = %v; want [deep отчёт.txt]", got)
	}
}

func TestHTTPMirrorApacheNginxHostileLinksAnd200SkipFallback(t *testing.T) {
	modTime := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)
	fileData := []byte("0123456789abcdefghij")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pub/":
			// Apache + Nginx + hostile links mixed index.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Last-Modified", modTime.Format(http.TimeFormat))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprintf(w, `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><body>
<h1>Index of /pub/</h1>
<!-- <a href="commented.txt">commented.txt</a> -->
<script>var bad = '<a href="scripted.txt">scripted</a>';</script>
<div title="<a href='attr-injected.txt'>"></div>
<table>
  <tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th></tr>
  <tr><td><a href="/">Parent Directory</a></td></tr>
  <tr><td><a href="../">../</a></td></tr>
  <tr><td><a href="../../etc/passwd">traversal1</a></td></tr>
  <tr><td><a href="..%%2Fsecret.txt">traversal2</a></td></tr>
  <tr><td><a href="a%%2Fb.txt">encoded-slash</a></td></tr>
  <tr><td><a href="https://evil.test/pub/malware.bin">cross-origin</a></td></tr>
  <tr><td><a href="//evil.test/pub/proto-rel.bin">proto-rel</a></td></tr>
  <tr><td><a href="http://127.0.0.1:1/pub/wrong-port.bin">wrong-port</a></td></tr>
  <tr><td><a href="javascript:alert(1)">js</a></td></tr>
  <tr><td><a href="#top">fragment</a></td></tr>
  <tr><td><a href="CON.txt">windows-reserved</a></td></tr>
  <tr><td><a href="sub/nested.txt">multi-segment</a></td></tr>
  <tr><td><a href="dir/"><img src="/icons/folder.gif"></a><A CLASS="d" HREF="dir/">dir/</A></td></tr>
  <tr><td><a href="hello.bin"><img src="/icons/bin.gif"></a><a data-href="wrong.bin" href="./hello.bin">hello.bin</a></td></tr>
  <tr><td><a href="%%D0%%BE%%D1%%82%%D1%%87%%D1%%91%%D1%%82%%202026.txt">отчёт 2026.txt</a></td></tr>
  <tr><td><a href=%s/pub/unquoted.dat>unquoted.dat</a></td></tr>
</table>
</body></html>`, srv.URL)
		case "/pub/dir/":
			// Nginx style directory index with parent link.
			w.Header().Set("Content-Type", "text/html")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = io.WriteString(w, `<pre><a href="../">../</a>
<a href="child.txt">child.txt</a>  10-May-2026 12:30  5</pre>`)
		case "/pub/hello.bin":
			// Deliberately ignore Range header to test 200 OK skip fallback.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("ETag", `"etag-hello"`)
			w.Header().Set("Last-Modified", modTime.Format(http.TimeFormat))
			w.Header().Set("Content-Length", strconv.Itoa(len(fileData)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(fileData)
			}
		case "/pub/отчёт 2026.txt":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", "4")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "test")
			}
		case "/pub/unquoted.dat":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "3")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "dat")
			}
		case "/pub/dir/child.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "child")
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	p := newTestProvider(t, srv, srv.URL+"/pub/", nil, domain.EndpointCredentials{})
	ctx := context.Background()

	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	wantPaths := []string{
		"dir",
		"dir/child.txt",
		"hello.bin",
		"unquoted.dat",
		"отчёт 2026.txt",
	}
	if got := entryPaths(entries); !reflect.DeepEqual(got, wantPaths) {
		t.Fatalf("List filtered entries = %v; want %v", got, wantPaths)
	}

	// Verify HEAD metadata enriched hello.bin (ETag, Size, ModTime).
	for _, e := range entries {
		if e.Path == "hello.bin" {
			if e.Size != int64(len(fileData)) || e.ETag != `"etag-hello"` || !e.ModTime.Equal(modTime) {
				t.Fatalf("hello.bin metadata = %+v", e)
			}
		}
	}

	// Verify Stat on /pub/dir (returns 404 on /pub/dir, 200 on /pub/dir/) detects directory.
	stDir, err := p.Stat(ctx, "dir")
	if err != nil || !stDir.IsDir {
		t.Fatalf("Stat(dir) = (%+v, %v); want IsDir=true", stDir, err)
	}

	// Verify 200 OK skip fallback on Open with offset=12.
	rc, _, err := p.Open(ctx, "hello.bin", 12)
	if err != nil {
		t.Fatalf("Open 200 fallback error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "cdefghij" {
		t.Fatalf("Open 200 fallback = %q; want cdefghij", got)
	}
}

func TestHTTPMirrorAuthAnd405HeadFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("BasicAuthAnd405Fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "mirroruser" || pass != "mirrorpass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, `<a href="item.txt">item.txt</a>`)
				return
			}
			if r.URL.Path == "/item.txt" {
				w.Header().Set("Content-Type", "text/plain")
				if r.Header.Get("Range") == "bytes=0-0" {
					w.Header().Set("Content-Range", "bytes 0-0/11")
					w.WriteHeader(http.StatusPartialContent)
					_, _ = io.WriteString(w, "h")
					return
				}
				_, _ = io.WriteString(w, "hello world")
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)

		// Unauthenticated fails with ErrUnauthorized.
		pBad := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{})
		if err := pBad.Ping(ctx); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("unauth Ping err = %v; want ErrUnauthorized", err)
		}

		// Authenticated succeeds even with HEAD returning 405.
		pOK := newTestProvider(t, srv, srv.URL+"/", map[string]string{"username": "mirroruser"}, domain.EndpointCredentials{Password: "mirrorpass"})
		if err := pOK.Ping(ctx); err != nil {
			t.Fatalf("Ping 405->GET fallback error = %v", err)
		}
		st, err := pOK.Stat(ctx, "item.txt")
		if err != nil || st.IsDir || st.Size != 11 {
			t.Fatalf("Stat 405->Range fallback = (%+v, %v); want size=11", st, err)
		}
	})

	t.Run("BearerAuth", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer secret-token-123" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		p := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{AccessToken: "secret-token-123"})
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Bearer Ping error = %v", err)
		}
	})
}

func TestHTTPMirrorSanitizeURLError(t *testing.T) {
	t.Run("NestedURLError", func(t *testing.T) {
		rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, &url.Error{
				Op:  "Get",
				URL: "https://user:secretpass@mirror.example.org/pub/?token=TOPSECRET",
				Err: context.DeadlineExceeded,
			}
		})
		p, err := New(provider.EndpointConfig{
			ID:     "ep-err",
			Kind:   domain.ProviderHTTP,
			Config: map[string]string{"url": "https://mirror.example.org/pub/"},
		}, domain.EndpointCredentials{}, &testTransport{rt: rt})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer p.Close()

		pingErr := p.Ping(context.Background())
		if pingErr == nil {
			t.Fatal("expected ping error")
		}
		if strings.Contains(pingErr.Error(), "TOPSECRET") || strings.Contains(pingErr.Error(), "secretpass") {
			t.Fatalf("SanitizeURLError failed to scrub credentials/query: %v", pingErr)
		}
		if !errors.Is(pingErr, context.DeadlineExceeded) {
			t.Fatalf("SanitizeURLError lost Unwrap chain: %v", pingErr)
		}
	})

	t.Run("RedirectQueryURLError", func(t *testing.T) {
		var calls int
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://mirror.example.org/pub/next?sig=REDIRECT_SECRET"}},
					Body:       http.NoBody,
					Request:    req,
				}, nil
			}
			return nil, errors.New("connection refused")
		})
		p, err := New(provider.EndpointConfig{
			ID:     "ep-redir-err",
			Kind:   domain.ProviderHTTP,
			Config: map[string]string{"url": "https://mirror.example.org/pub/"},
		}, domain.EndpointCredentials{}, &testTransport{rt: rt})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer p.Close()

		pingErr := p.Ping(context.Background())
		if pingErr == nil {
			t.Fatal("expected ping error after redirect")
		}
		if strings.Contains(pingErr.Error(), "REDIRECT_SECRET") || strings.Contains(pingErr.Error(), "sig=") {
			t.Fatalf("redirect query leaked: %v", pingErr)
		}
	})

	t.Run("ListFileAndMissingDir", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/plain.txt":
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Content-Length", "5")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, "hello")
				}
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		p := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{})
		if _, err := p.List(context.Background(), "plain.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("List on file err = %v; want ErrInvalidInput", err)
		}
		if _, err := p.List(context.Background(), "no-such-dir", provider.ListOptions{}); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("List missing dir err = %v; want ErrNotFound", err)
		}
	})
}

func TestParseHTMLDirectoryLinksRootTraversalBlocked(t *testing.T) {
	rootURL, _ := url.Parse("https://mirror.example.org/")
	body := `
		<a href="../secret.txt">escape1</a>
		<a href="%2e%2e/secret2.txt">escape2</a>
		<a href="valid.txt">valid</a>
		<a href="dir/">dir</a>
	`
	links, err := parseHTMLDirectoryLinks(rootURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseHTMLDirectoryLinks error = %v", err)
	}
	got := make([]string, 0, len(links))
	for _, l := range links {
		got = append(got, l.Name)
	}
	want := []string{"dir", "valid.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("root links = %v; want %v", got, want)
	}
}

func FuzzHTMLIndexParse(f *testing.F) {
	seeds := []string{
		`<pre><a href="../">../</a><a href="dir/">dir/</a><a href="file.txt">file.txt</a></pre>`,
		`<a href="?C=N;O=D">Name</a><a href="../../etc/passwd">bad</a><a href="https://evil.test/x">evil</a>`,
		`<a href="%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82.txt">привет.txt</a>`,
		`<!-- <a href="x">x</a> --><script><a href="y">y</a></script><A HREF=z.bin>z</A>`,
		`<a href="a%2fb">encoded</a><a href="%2e%2e/up">up</a><a href="CON.txt">con</a>`,
		`<a href="unclosed`,
		`<<<<<a href='''""">`,
		`<div title="<a href='fake.txt'>"><a class="c" data-href="no" href="yes.txt">ok</a></div>`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	baseURL, err := url.Parse("https://mirror.example.org/pub/")
	if err != nil {
		f.Fatalf("parse baseURL: %v", err)
	}

	f.Fuzz(func(t *testing.T, rawHTML string) {
		links, parseErr := parseHTMLDirectoryLinks(baseURL, strings.NewReader(rawHTML))
		if parseErr != nil {
			t.Fatalf("parseHTMLDirectoryLinks returned unexpected error: %v", parseErr)
		}
		seen := make(map[string]struct{}, len(links))
		for _, link := range links {
			if link.Name == "" {
				t.Fatal("returned link with empty Name")
			}
			if _, dup := seen[link.Name]; dup {
				t.Fatalf("duplicate link name %q", link.Name)
			}
			seen[link.Name] = struct{}{}

			if strings.ContainsAny(link.Name, `/\`) {
				t.Fatalf("link name contains path separator: %q", link.Name)
			}
			validated, vErr := provider.ValidateRelPath(link.Name)
			if vErr != nil || validated != link.Name {
				t.Fatalf("link name %q failed ValidateRelPath: (%q, %v)", link.Name, validated, vErr)
			}

			u, uErr := url.Parse(link.URL)
			if uErr != nil {
				t.Fatalf("link URL %q failed url.Parse: %v", link.URL, uErr)
			}
			if !sameOrigin(baseURL, u) {
				t.Fatalf("cross-origin link escaped filter: %q", link.URL)
			}
			if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				t.Fatalf("link URL contains forbidden user/query/fragment: %q", link.URL)
			}
			if !strings.HasPrefix(u.Path, baseURL.Path) {
				t.Fatalf("link URL %q escaped base path %q", u.Path, baseURL.Path)
			}
			if link.IsDir && !strings.HasSuffix(u.Path, "/") {
				t.Fatalf("directory link URL %q missing trailing slash", link.URL)
			}
			if !link.IsDir && strings.HasSuffix(u.Path, "/") {
				t.Fatalf("file link URL %q has trailing slash", link.URL)
			}
		}
	})
}

func entryPaths(entries []domain.Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Path
	}
	return out
}

func TestHTTPMirrorRemediationRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("ListEnrich405HeadFallbackAndErrorPropagation", func(t *testing.T) {
		// 1. HEAD returns 405 -> headOrRangeProbe falls back to GET Range: bytes=0-0 -> real size!
		srv405 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, `<a href="data.bin">data.bin</a><a href="empty.bin">empty.bin</a>`)
			case "/data.bin":
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if r.Header.Get("Range") == "bytes=0-0" {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Range", "bytes 0-0/1234")
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write([]byte("x"))
					return
				}
				w.WriteHeader(http.StatusOK)
			case "/empty.bin":
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set("Content-Range", "bytes */0")
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv405.Close)

		p405 := newTestProvider(t, srv405, srv405.URL+"/", nil, domain.EndpointCredentials{})
		entries, err := p405.List(ctx, "", provider.ListOptions{})
		if err != nil {
			t.Fatalf("List with 405 HEAD error = %v", err)
		}
		if len(entries) != 2 || entries[0].Path != "data.bin" || entries[0].Size != 1234 {
			t.Fatalf("List 405 fallback entries = %+v; want data.bin size=1234", entries)
		}
		if entries[1].Path != "empty.bin" || entries[1].Size != 0 || entries[1].IsDir {
			t.Fatalf("List 0-byte 416 entry = %+v; want empty.bin size=0 file", entries[1])
		}

		// Stat on 0-byte file with 405 HEAD -> 416 Content-Range: bytes */0 must succeed as 0-byte file!
		stEmpty, err := p405.Stat(ctx, "empty.bin")
		if err != nil || stEmpty.IsDir || stEmpty.Size != 0 {
			t.Fatalf("Stat 0-byte 405->416 = (%+v, %v); want 0-byte file", stEmpty, err)
		}

		// 2. Propagate 401, 403, 500 during enrichFileEntry instead of emitting zero-size fallback!
		for _, tc := range []struct {
			name   string
			status int
			want   error
		}{
			{"401", http.StatusUnauthorized, ErrUnauthorized},
			{"403", http.StatusForbidden, ErrForbidden},
			{"500", http.StatusInternalServerError, nil},
		} {
			t.Run("EnrichStatus_"+tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "text/html")
						_, _ = io.WriteString(w, `<a href="item.bin">item.bin</a>`)
						return
					}
					w.WriteHeader(tc.status)
				}))
				t.Cleanup(srv.Close)

				p := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{})
				_, listErr := p.List(ctx, "", provider.ListOptions{})
				if listErr == nil {
					t.Fatalf("expected List error on enrich status %d, got nil", tc.status)
				}
				if tc.want != nil && !errors.Is(listErr, tc.want) {
					t.Fatalf("List enrich %d err = %v; want %v", tc.status, listErr, tc.want)
				}
			})
		}

		// 3. Propagate NetGuard blocked error during enrichFileEntry.
		rtNG := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/html"}},
					Body:       io.NopCloser(strings.NewReader(`<a href="blocked.bin">blocked.bin</a>`)),
					Request:    req,
				}, nil
			}
			return nil, domain.ErrNetGuardBlocked
		})
		pNG, err := New(provider.EndpointConfig{
			ID:     "ep-ng",
			Kind:   domain.ProviderHTTP,
			Config: map[string]string{"url": "https://mirror.example.org/"},
		}, domain.EndpointCredentials{}, &testTransport{rt: rtNG})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = pNG.Close() }()
		if _, listErr := pNG.List(ctx, "", provider.ListOptions{}); !errors.Is(listErr, domain.ErrNetGuardBlocked) {
			t.Fatalf("List NetGuard err = %v; want ErrNetGuardBlocked", listErr)
		}

		// 4. Context cancellation inside link loop must stop immediately.
		cancelCtx, cancel := context.WithCancel(ctx)
		var headCount int
		rtCancel := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/html"}},
					Body:       io.NopCloser(strings.NewReader(`<a href="a.bin">a</a><a href="b.bin">b</a><a href="c.bin">c</a>`)),
					Request:    req,
				}, nil
			}
			headCount++
			cancel()
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: 5,
				Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
				Body:          http.NoBody,
				Request:       req,
			}, nil
		})
		pCancel, err := New(provider.EndpointConfig{
			ID:     "ep-cancel",
			Kind:   domain.ProviderHTTP,
			Config: map[string]string{"url": "https://mirror.example.org/"},
		}, domain.EndpointCredentials{}, &testTransport{rt: rtCancel})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = pCancel.Close() }()
		if _, listErr := pCancel.List(cancelCtx, "", provider.ListOptions{}); !errors.Is(listErr, context.Canceled) {
			t.Fatalf("List canceled err = %v; want context.Canceled", listErr)
		}
		if headCount != 1 {
			t.Fatalf("expected loop to stop after 1 HEAD upon cancellation, got %d", headCount)
		}
	})

	t.Run("ParseHTMLRejectsOversizedIndex", func(t *testing.T) {
		baseURL, _ := url.Parse("https://mirror.example.org/pub/")
		oversized := bytes.Repeat([]byte(" "), maxHTMLBodyBytes+1)
		_, err := parseHTMLDirectoryLinks(baseURL, bytes.NewReader(oversized))
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("oversized HTML err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("FetchDirLinksRejectsRedirectOutsideMountPrefix", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/pub/escape/":
				http.Redirect(w, r, "/secret/", http.StatusFound)
			case "/pub/sibling/":
				http.Redirect(w, r, "/pub2/", http.StatusFound)
			case "/secret/", "/pub2/":
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, `<a href="leak.txt">leak.txt</a>`)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		p := newTestProvider(t, srv, srv.URL+"/pub/", nil, domain.EndpointCredentials{})
		if _, err := p.List(ctx, "escape", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("redirect to /secret/ err = %v; want ErrPathTraversal", err)
		}
		if _, err := p.List(ctx, "sibling", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("redirect to /pub2/ err = %v; want ErrPathTraversal", err)
		}
	})

	t.Run("ListDefensiveCapsDepthAndEntries", func(t *testing.T) {
		// 1. Infinite symlink loop must stop at maxRecursiveDepth = 64.
		var loopReqs int
		srvLoop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loopReqs++
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<a href="loop/">loop/</a>`)
		}))
		t.Cleanup(srvLoop.Close)

		pLoop := newTestProvider(t, srvLoop, srvLoop.URL+"/", nil, domain.EndpointCredentials{})
		entries, err := pLoop.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 0})
		if err != nil {
			t.Fatalf("List symlink loop error = %v", err)
		}
		if len(entries) != maxRecursiveDepth || loopReqs != maxRecursiveDepth {
			t.Fatalf("symlink loop entries=%d reqs=%d; want %d", len(entries), loopReqs, maxRecursiveDepth)
		}

		// 2. Entry count > maxListEntries (100000) returns explicit error.
		var bigHTML bytes.Buffer
		for i := range maxListEntries + 1 {
			fmt.Fprintf(&bigHTML, `<a href="d%d/"></a>`, i)
		}
		srvWide := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(bigHTML.Bytes())
		}))
		t.Cleanup(srvWide.Close)

		pWide := newTestProvider(t, srvWide, srvWide.URL+"/", nil, domain.EndpointCredentials{})
		if _, err := pWide.List(ctx, "", provider.ListOptions{Recursive: false}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("wide List > maxListEntries err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("StatAndProbeDirErrorPropagation", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/forbidden-dir":
				http.NotFound(w, r)
			case "/forbidden-dir/":
				w.WriteHeader(http.StatusForbidden)
			case "/html-probe-500":
				// 200 HTML with no Content-Length (Size==0) triggers probeDir.
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
			case "/html-probe-500/":
				w.WriteHeader(http.StatusInternalServerError)
			case "/html-file":
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
			case "/html-file/":
				w.WriteHeader(http.StatusNotFound)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		p := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{})
		if _, err := p.Stat(ctx, "forbidden-dir"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Stat forbidden-dir err = %v; want ErrForbidden", err)
		}
		if _, err := p.Stat(ctx, "html-probe-500"); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("Stat html-probe-500 err = %v; want HTTP 500 error", err)
		}
		stFile, err := p.Stat(ctx, "html-file")
		if err != nil || stFile.IsDir {
			t.Fatalf("Stat html-file (404 on trailing slash) = (%+v, %v); want file", stFile, err)
		}
	})

	t.Run("Open206UpdatesSize416ChecksContentRangeAnd200SkipEOF", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/unknown-size.bin":
				if r.Method == http.MethodHead {
					// Chunked/no Content-Length so Stat returns Size=0.
					w.Header().Set("Content-Type", "application/octet-stream")
					w.WriteHeader(http.StatusOK)
					return
				}
				switch r.Header.Get("Range") {
				case "bytes=5-":
					w.Header().Set("Content-Range", "bytes 5-9/10")
					w.Header().Set("Content-Length", "5")
					w.WriteHeader(http.StatusPartialContent)
					_, _ = io.WriteString(w, "56789")
				case "bytes=50-":
					// 416 with total=100 (> offset=50!) must NOT silently return EOF.
					w.Header().Set("Content-Range", "bytes */100")
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				case "bytes=99-":
					// 416 without Content-Range when entry.Size==0 must NOT silently return EOF.
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				case "bytes=200-":
					// 416 with total=100 (<= offset=200) returns clean empty EOF + updated Size=100.
					w.Header().Set("Content-Range", "bytes */100")
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				}
			case "/truncated.bin":
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusOK)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", http.StatusInternalServerError)
					return
				}
				conn, buf, err := hj.Hijack()
				if err != nil {
					return
				}
				_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
				_ = buf.Flush()
				_ = conn.Close()
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		p := newTestProvider(t, srv, srv.URL+"/", nil, domain.EndpointCredentials{})

		// 206 updates entry.Size from Content-Range total.
		rc206, ent206, err := p.Open(ctx, "unknown-size.bin", 5)
		if err != nil {
			t.Fatalf("Open 206 error = %v", err)
		}
		_, _ = io.ReadAll(rc206)
		_ = rc206.Close()
		if ent206.Size != 10 {
			t.Fatalf("Open 206 entry.Size = %d; want 10", ent206.Size)
		}

		// 416 with Content-Range total > offset returns error.
		if _, _, err := p.Open(ctx, "unknown-size.bin", 50); err == nil {
			t.Fatal("Open 416 with offset < Content-Range total expected error, got nil")
		}
		// 416 without Content-Range when entry.Size == 0 returns error.
		if _, _, err := p.Open(ctx, "unknown-size.bin", 99); err == nil {
			t.Fatal("Open 416 without Content-Range and unknown entry.Size expected error, got nil")
		}
		// 416 with Content-Range total <= offset returns empty EOF and updates Size.
		rcEOF, entEOF, err := p.Open(ctx, "unknown-size.bin", 200)
		if err != nil {
			t.Fatalf("Open 416 past Content-Range total error = %v", err)
		}
		gotEOF, _ := io.ReadAll(rcEOF)
		_ = rcEOF.Close()
		if len(gotEOF) != 0 || entEOF.Size != 100 {
			t.Fatalf("Open 416 past total = (len=%d, size=%d); want (0, 100)", len(gotEOF), entEOF.Size)
		}

		// 200 OK premature EOF during skip returns io.ErrUnexpectedEOF.
		if _, _, err := p.Open(ctx, "truncated.bin", 50); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Open 200-OK premature EOF err = %v; want io.ErrUnexpectedEOF", err)
		}
	})
}
