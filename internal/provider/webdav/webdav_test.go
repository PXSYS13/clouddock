package webdav_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/provider/webdav"
)

type testTransport struct {
	client *http.Client
}

func (t *testTransport) HTTPClient(_ string, _ time.Duration, _ *tls.Config) *http.Client {
	return t.client
}

func (t *testTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

type davNode struct {
	isDir       bool
	data        []byte
	modTime     time.Time
	etag        string
	contentType string
}

type mockWebDAVServer struct {
	mu           sync.RWMutex
	basePath     string // e.g. "/dav" or ""
	nodes        map[string]*davNode
	requireBasic string // "user:pass"
	requireToken string // bearer token
	xmlPrefix    string // "D", "d", or "" (default xmlns)
	quotaUsed    int64
	quotaAvail   int64
	hasQuota     bool
	hostileHrefs []string
	forceStatus  int
	putAttempts  atomic.Int64
	mkcolCalls   atomic.Int64
	srv          *httptest.Server
}

func newMockWebDAVServer(t *testing.T, basePath string) *mockWebDAVServer {
	t.Helper()
	m := &mockWebDAVServer{
		basePath:   strings.TrimRight(basePath, "/"),
		nodes:      make(map[string]*davNode),
		xmlPrefix:  "D",
		quotaUsed:  1024 * 1024,
		quotaAvail: 9 * 1024 * 1024,
		hasQuota:   true,
	}
	m.nodes[""] = &davNode{isDir: true, modTime: time.Now().UTC()}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockWebDAVServer) url() string {
	return m.srv.URL + m.basePath
}

func (m *mockWebDAVServer) transport() provider.NetTransport {
	return &testTransport{client: m.srv.Client()}
}

func (m *mockWebDAVServer) relFromRequestPath(rawPath string) (string, bool) {
	clean := strings.TrimSuffix(rawPath, "/")
	if m.basePath != "" {
		if clean == m.basePath {
			return "", true
		}
		if !strings.HasPrefix(clean, m.basePath+"/") {
			return "", false
		}
		clean = strings.TrimPrefix(clean, m.basePath)
	}
	return strings.Trim(clean, "/"), true
}

func (m *mockWebDAVServer) hrefForRel(rel string, isDir bool) string {
	var parts []string
	if m.basePath != "" {
		for _, s := range strings.Split(strings.Trim(m.basePath, "/"), "/") {
			parts = append(parts, url.PathEscape(s))
		}
	}
	if rel != "" {
		for _, s := range strings.Split(rel, "/") {
			parts = append(parts, url.PathEscape(s))
		}
	}
	out := "/" + strings.Join(parts, "/")
	if isDir && !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

func (m *mockWebDAVServer) checkAuth(r *http.Request) bool {
	m.mu.RLock()
	reqBasic := m.requireBasic
	reqToken := m.requireToken
	m.mu.RUnlock()

	auth := r.Header.Get("Authorization")
	if reqToken != "" {
		return auth == "Bearer "+reqToken
	}
	if reqBasic != "" {
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte(reqBasic))
		return auth == expected
	}
	return true
}

func (m *mockWebDAVServer) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	forced := m.forceStatus
	m.mu.RUnlock()
	if forced != 0 {
		w.WriteHeader(forced)
		return
	}
	if !m.checkAuth(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="CloudDockTest"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	rel, ok := m.relFromRequestPath(r.URL.Path)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	switch r.Method {
	case "PROPFIND":
		m.handlePropfind(w, r, rel)
	case "MKCOL":
		m.handleMkcol(w, rel)
	case http.MethodPut:
		m.handlePut(w, r, rel)
	case http.MethodGet:
		m.handleGet(w, r, rel)
	case http.MethodDelete:
		m.handleDelete(w, rel)
	case "MOVE":
		m.handleMove(w, r, rel)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (m *mockWebDAVServer) handlePropfind(w http.ResponseWriter, r *http.Request, rel string) {
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "0"
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	node, exists := m.nodes[rel]
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	pOpen, pClose, nsAttr := "<D:", "</D:", ` xmlns:D="DAV:"`
	switch m.xmlPrefix {
	case "d":
		pOpen, pClose, nsAttr = "<d:", "</d:", ` xmlns:d="DAV:"`
	case "":
		pOpen, pClose, nsAttr = "<", "</", ` xmlns="DAV:"`
	}

	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	sb.WriteString(pOpen + "multistatus" + nsAttr + ">")

	writeResponse := func(itemRel string, n *davNode) {
		sb.WriteString(pOpen + "response>")
		sb.WriteString(pOpen + "href>" + m.hrefForRel(itemRel, n.isDir) + pClose + "href>")
		sb.WriteString(pOpen + "propstat>")
		sb.WriteString(pOpen + "prop>")
		if n.isDir {
			sb.WriteString(pOpen + "resourcetype>" + pOpen + "collection/>" + pClose + "resourcetype>")
			if itemRel == "" && m.hasQuota {
				sb.WriteString(fmt.Sprintf("%squota-used-bytes>%d%squota-used-bytes>", pOpen, m.quotaUsed, pClose))
				sb.WriteString(fmt.Sprintf("%squota-available-bytes>%d%squota-available-bytes>", pOpen, m.quotaAvail, pClose))
			}
		} else {
			sb.WriteString(pOpen + "resourcetype/>")
			sb.WriteString(fmt.Sprintf("%sgetcontentlength>%d%sgetcontentlength>", pOpen, len(n.data), pClose))
			if n.etag != "" {
				sb.WriteString(fmt.Sprintf(`%sgetetag>"%s"%sgetetag>`, pOpen, n.etag, pClose))
			}
			if n.contentType != "" {
				sb.WriteString(pOpen + "getcontenttype>" + n.contentType + pClose + "getcontenttype>")
			}
		}
		sb.WriteString(pOpen + "getlastmodified>" + n.modTime.UTC().Format(http.TimeFormat) + pClose + "getlastmodified>")
		sb.WriteString(pClose + "prop>")
		sb.WriteString(pOpen + "status>HTTP/1.1 200 OK" + pClose + "status>")
		sb.WriteString(pClose + "propstat>")
		// Include a 404 propstat block just like real RFC 4918 servers (Nextcloud/Apache).
		sb.WriteString(pOpen + "propstat>")
		sb.WriteString(pOpen + "prop>" + pOpen + "getcontentlength>999999" + pClose + "getcontentlength>" + pClose + "prop>")
		sb.WriteString(pOpen + "status>HTTP/1.1 404 Not Found" + pClose + "status>")
		sb.WriteString(pClose + "propstat>")
		sb.WriteString(pClose + "response>")
	}

	writeResponse(rel, node)

	if depth == "1" && node.isDir {
		prefix := ""
		if rel != "" {
			prefix = rel + "/"
		}
		keys := make([]string, 0)
		for k := range m.nodes {
			if k == rel {
				continue
			}
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			rest := strings.TrimPrefix(k, prefix)
			if rest != "" && !strings.Contains(rest, "/") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeResponse(k, m.nodes[k])
		}
		for _, badHref := range m.hostileHrefs {
			sb.WriteString(pOpen + "response>")
			sb.WriteString(pOpen + "href>" + badHref + pClose + "href>")
			sb.WriteString(pOpen + "propstat>")
			sb.WriteString(pOpen + "prop>" + pOpen + "resourcetype/>" + pOpen + "getcontentlength>42" + pClose + "getcontentlength>" + pClose + "prop>")
			sb.WriteString(pOpen + "status>HTTP/1.1 200 OK" + pClose + "status>")
			sb.WriteString(pClose + "propstat>")
			sb.WriteString(pClose + "response>")
		}
	}

	sb.WriteString(pClose + "multistatus>")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = io.WriteString(w, sb.String())
}

func (m *mockWebDAVServer) handleMkcol(w http.ResponseWriter, rel string) {
	m.mkcolCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.nodes[rel]; exists {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	parent := provider.ParentRel(rel)
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		w.WriteHeader(http.StatusConflict)
		return
	}
	m.nodes[rel] = &davNode{isDir: true, modTime: time.Now().UTC()}
	w.WriteHeader(http.StatusCreated)
}

func (m *mockWebDAVServer) handlePut(w http.ResponseWriter, r *http.Request, rel string) {
	m.putAttempts.Add(1)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	parent := provider.ParentRel(rel)
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if r.Header.Get("If-None-Match") == "*" {
		if _, exists := m.nodes[rel]; exists {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
	}
	sum := sha256.Sum256(data)
	etag := hex.EncodeToString(sum[:8])
	now := time.Now().UTC().Truncate(time.Second)
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	_, existed := m.nodes[rel]
	m.nodes[rel] = &davNode{
		isDir:       false,
		data:        data,
		modTime:     now,
		etag:        etag,
		contentType: ct,
	}
	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
	if existed {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (m *mockWebDAVServer) handleGet(w http.ResponseWriter, r *http.Request, rel string) {
	m.mu.RLock()
	node, exists := m.nodes[rel]
	if !exists || node.isDir {
		m.mu.RUnlock()
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data := bytes.Clone(node.data)
	mod := node.modTime
	etag := node.etag
	ct := node.contentType
	m.mu.RUnlock()

	w.Header().Set("Content-Type", ct)
	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Last-Modified", mod.UTC().Format(http.TimeFormat))

	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		spec := strings.TrimPrefix(rng, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		start, err := strconv.Atoi(parts[0])
		if err != nil || start < 0 || start >= len(data) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := data[start:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(data)-1, len(data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockWebDAVServer) handleDelete(w http.ResponseWriter, rel string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, exists := m.nodes[rel]
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if node.isDir {
		prefix := rel + "/"
		for k := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				delete(m.nodes, k)
			}
		}
	}
	delete(m.nodes, rel)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockWebDAVServer) handleMove(w http.ResponseWriter, r *http.Request, srcRel string) {
	dstHeader := r.Header.Get("Destination")
	if dstHeader == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	u, err := url.Parse(dstHeader)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dstRel, ok := m.relFromRequestPath(u.Path)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	srcNode, exists := m.nodes[srcRel]
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	dstParent := provider.ParentRel(dstRel)
	if pNode, ok := m.nodes[dstParent]; !ok || !pNode.isDir {
		w.WriteHeader(http.StatusConflict)
		return
	}
	m.nodes[dstRel] = srcNode
	delete(m.nodes, srcRel)
	if srcNode.isDir {
		srcPrefix := srcRel + "/"
		for k, v := range m.nodes {
			if strings.HasPrefix(k, srcPrefix) {
				newKey := path.Join(dstRel, strings.TrimPrefix(k, srcPrefix))
				m.nodes[newKey] = v
				delete(m.nodes, k)
			}
		}
	}
	w.WriteHeader(http.StatusCreated)
}

func TestWebDAVRequiresTransportAndAllowedHosts(t *testing.T) {
	_, err := webdav.New(provider.EndpointConfig{
		ID:     "no-transport",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": "https://webdav.yandex.ru"},
	}, domain.EndpointCredentials{}, nil)
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil transport err = %v; want ErrInvalidInput", err)
	}

	dummyTransport := &testTransport{client: &http.Client{}}
	cases := []struct {
		rawURL   string
		wantHost string
	}{
		{"https://webdav.yandex.ru", "webdav.yandex.ru:443"},
		{"http://nas.local/dav", "nas.local:80"},
		{"https://nas.local:8443/remote.php/dav", "nas.local:8443"},
	}
	for _, tc := range cases {
		p, err := webdav.New(provider.EndpointConfig{
			ID:     "dav",
			Kind:   domain.ProviderWebDAV,
			Config: map[string]string{"url": tc.rawURL},
		}, domain.EndpointCredentials{}, dummyTransport)
		if err != nil {
			t.Fatalf("New(%q) error = %v", tc.rawURL, err)
		}
		hosts := p.AllowedHosts()
		if len(hosts) != 1 || hosts[0] != tc.wantHost {
			t.Fatalf("AllowedHosts(%q) = %v; want [%s]", tc.rawURL, hosts, tc.wantHost)
		}
		_ = p.Close()
	}
}

func TestWebDAVContractSuite(t *testing.T) {
	srv := newMockWebDAVServer(t, "/dav")
	srv.requireBasic = "alice:s3cr3t"

	p, err := webdav.New(provider.EndpointConfig{
		ID:   "dav-contract",
		Kind: domain.ProviderWebDAV,
		Config: map[string]string{
			"url":      srv.url(),
			"username": "alice",
		},
	}, domain.EndpointCredentials{Password: "s3cr3t"}, srv.transport())
	if err != nil {
		t.Fatalf("webdav.New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ID() != "dav-contract" || p.Kind() != domain.ProviderWebDAV {
		t.Fatalf("unexpected ID/Kind: %q / %q", p.ID(), p.Kind())
	}

	providertest.RunContractSuite(t, p)
}

func TestWebDAVContractSuiteWithRootPrefixAndBearerAuth(t *testing.T) {
	srv := newMockWebDAVServer(t, "/remote.php/dav")
	srv.requireToken = "oauth-bearer-token-xyz"
	srv.nodes["backups"] = &davNode{isDir: true, modTime: time.Now().UTC()}
	srv.nodes["backups/pc1"] = &davNode{isDir: true, modTime: time.Now().UTC()}

	p, err := webdav.New(provider.EndpointConfig{
		ID:   "dav-bearer",
		Kind: domain.ProviderWebDAV,
		Config: map[string]string{
			"url":         srv.url(),
			"root_prefix": "backups/pc1",
		},
	}, domain.EndpointCredentials{AccessToken: "oauth-bearer-token-xyz"}, srv.transport())
	if err != nil {
		t.Fatalf("webdav.New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	providertest.RunContractSuite(t, p)
}

func TestWebDAVMixedXMLNamespacesAndQuotaParsing(t *testing.T) {
	ctx := context.Background()
	for _, prefix := range []string{"D", "d", ""} {
		t.Run("prefix_"+prefix, func(t *testing.T) {
			srv := newMockWebDAVServer(t, "/dav")
			srv.xmlPrefix = prefix
			srv.quotaUsed = 250_000_000
			srv.quotaAvail = 750_000_000

			p, err := webdav.New(provider.EndpointConfig{
				ID:     "dav-xml",
				Kind:   domain.ProviderWebDAV,
				Config: map[string]string{"url": srv.url()},
			}, domain.EndpointCredentials{}, srv.transport())
			if err != nil {
				t.Fatalf("New error = %v", err)
			}
			defer func() { _ = p.Close() }()

			q, err := p.Quota(ctx)
			if err != nil {
				t.Fatalf("Quota() error = %v", err)
			}
			if q.UsedBytes != 250_000_000 || q.FreeBytes != 750_000_000 || q.TotalBytes != 1_000_000_000 {
				t.Fatalf("Quota = %+v; want used=250M free=750M total=1G", q)
			}

			payload := []byte("кириллица и пробелы payload")
			entry, err := p.Put(ctx, "папка с пробелами/файл отчёт.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
			if err != nil {
				t.Fatalf("Put error = %v", err)
			}
			wantSum := sha256.Sum256(payload)
			if entry.Hashes.SHA256 != hex.EncodeToString(wantSum[:]) {
				t.Fatalf("SHA256 = %q; want %x", entry.Hashes.SHA256, wantSum)
			}

			st, err := p.Stat(ctx, "папка с пробелами/файл отчёт.txt")
			if err != nil {
				t.Fatalf("Stat error = %v", err)
			}
			if st.Size != int64(len(payload)) || st.IsDir {
				t.Fatalf("Stat unexpected: %+v", st)
			}

			all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
			if err != nil {
				t.Fatalf("List error = %v", err)
			}
			if len(all) != 2 {
				t.Fatalf("List len = %d; want 2 (%+v)", len(all), all)
			}
		})
	}
}

func TestWebDAVPut409AutoMkdirRetryRangeOpenAndMove(t *testing.T) {
	ctx := context.Background()
	srv := newMockWebDAVServer(t, "/dav")

	p, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-retry",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": srv.url()},
	}, domain.EndpointCredentials{}, srv.transport())
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	// Parent "deep/nested" does NOT exist yet -> first PUT gets 409, triggers MKCOL, retries PUT once.
	payload := []byte("0123456789abcdefghij")
	entry, err := p.Put(ctx, "deep/nested/test file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put with 409 retry error = %v", err)
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("Size = %d; want %d", entry.Size, len(payload))
	}
	if srv.putAttempts.Load() != 2 {
		t.Fatalf("putAttempts = %d; want 2 (initial 409 + retry)", srv.putAttempts.Load())
	}
	if srv.mkcolCalls.Load() < 2 {
		t.Fatalf("mkcolCalls = %d; want >= 2", srv.mkcolCalls.Load())
	}

	// Range Open with offset > 0.
	rc, st, err := p.Open(ctx, "deep/nested/test file.bin", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll error = %v", err)
	}
	if string(got) != "abcdefghij" || st.Size != int64(len(payload)) {
		t.Fatalf("range read = %q (total size=%d); want abcdefghij (20)", got, st.Size)
	}

	// Overwrite=false should return ErrAlreadyExists via HTTP 412.
	if _, err := p.Put(ctx, "deep/nested/test file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// Move to a new parent directory (triggers 409 -> MkdirAll -> retry MOVE).
	if err := p.Move(ctx, "deep/nested/test file.bin", "archive/2026/moved.bin"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "deep/nested/test file.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path should be ErrNotFound; got %v", err)
	}
	if _, err := p.Stat(ctx, "archive/2026/moved.bin"); err != nil {
		t.Fatalf("moved path Stat error = %v", err)
	}
}

func TestWebDAVHostileHrefsIgnoredSafely(t *testing.T) {
	ctx := context.Background()
	srv := newMockWebDAVServer(t, "/dav")
	srv.hostileHrefs = []string{
		"/dav/../../etc/passwd",
		"/dav/..%2f..%2fsecret.txt",
		"/other/outside.txt",
		"https://evil.example.com/dav/hijack.txt",
		"/dav/CON.txt",
		"/dav/ads:stream.txt",
	}

	p, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-hostile",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": srv.url()},
	}, domain.EndpointCredentials{}, srv.transport())
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if _, err := p.Put(ctx, "safe.txt", strings.NewReader("clean"), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put safe.txt error = %v", err)
	}

	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "safe.txt" {
		t.Fatalf("List returned %+v; want only [safe.txt] with all hostile hrefs ignored", entries)
	}
}

func TestWebDAVErrorMapping401_404_507(t *testing.T) {
	ctx := context.Background()
	srv := newMockWebDAVServer(t, "/dav")
	srv.requireBasic = "bob:correctpass"

	// 401 Unauthorized (wrong password)
	badAuth, err := webdav.New(provider.EndpointConfig{
		ID:   "dav-401",
		Kind: domain.ProviderWebDAV,
		Config: map[string]string{
			"url":      srv.url(),
			"username": "bob",
		},
	}, domain.EndpointCredentials{Password: "wrongpass"}, srv.transport())
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = badAuth.Close() }()

	err = badAuth.Ping(ctx)
	if !errors.Is(err, webdav.ErrUnauthorized) {
		t.Fatalf("Ping 401 err = %v; want ErrUnauthorized", err)
	}
	var httpErr *webdav.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTPError 401; got %v", err)
	}

	// Valid auth for 404 and 507 tests
	p, err := webdav.New(provider.EndpointConfig{
		ID:   "dav-ok",
		Kind: domain.ProviderWebDAV,
		Config: map[string]string{
			"url":      srv.url(),
			"username": "bob",
		},
	}, domain.EndpointCredentials{Password: "correctpass"}, srv.transport())
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	// 404 Not Found
	if _, err := p.Stat(ctx, "missing.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat 404 err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open 404 err = %v; want ErrNotFound", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete 404 err = %v; want ErrNotFound", err)
	}

	// 507 Insufficient Storage
	srv.mu.Lock()
	srv.forceStatus = http.StatusInsufficientStorage
	srv.mu.Unlock()

	_, err = p.Put(ctx, "full.bin", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true})
	if !errors.Is(err, webdav.ErrInsufficientStorage) {
		t.Fatalf("Put 507 err = %v; want ErrInsufficientStorage", err)
	}
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected HTTPError 507; got %v", err)
	}
}

func TestWebDAVStrictXMLRejectsDTDAndEntities(t *testing.T) {
	xxeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = io.WriteString(w, `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe "boom">]>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/&xxe;</D:href></D:response></D:multistatus>`)
	}))
	defer xxeSrv.Close()

	p, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-xxe",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": xxeSrv.URL},
	}, domain.EndpointCredentials{}, &testTransport{client: xxeSrv.Client()})
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if _, err := p.List(context.Background(), "", provider.ListOptions{}); err == nil {
		t.Fatal("expected strict XML decoder to reject DTD/ENTITY payload")
	}
}

func TestWebDAVValidationEdgeCasesAndRangeFallback(t *testing.T) {
	ctx := context.Background()
	dummyTransport := &testTransport{client: &http.Client{}}

	badConfigs := []map[string]string{
		{},
		{"url": "ftp://nas.local/dav"},
		{"url": "https:///missing-host"},
		{"url": "https://nas.local/dav", "root_prefix": "../escape"},
	}
	for i, cfg := range badConfigs {
		if _, err := webdav.New(provider.EndpointConfig{
			ID:     fmt.Sprintf("bad-%d", i),
			Kind:   domain.ProviderWebDAV,
			Config: cfg,
		}, domain.EndpointCredentials{}, dummyTransport); err == nil {
			t.Fatalf("expected error for invalid config %+v", cfg)
		}
	}

	// Nil HTTPClient returned by transport must fail.
	if _, err := webdav.New(provider.EndpointConfig{
		ID:     "nil-client",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": "https://nas.local/dav"},
	}, domain.EndpointCredentials{}, &testTransport{client: nil}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil HTTPClient err = %v; want ErrInvalidInput", err)
	}

	// Non-seekable buffer Put hitting 409 + MaxDepth + Quota absent + SHA256 mismatch + Delete/Open/Move validation.
	srv := newMockWebDAVServer(t, "/dav")
	srv.hasQuota = false
	p, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-edges",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": srv.url()},
	}, domain.EndpointCredentials{}, srv.transport())
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	// Quota without server quota props returns unknown capacity (-1) and UsedBytes=0.
	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota absent error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 || q.UsedBytes != 0 {
		t.Fatalf("Quota absent = %+v; want Total=-1 Free=-1 Used=0", q)
	}

	// Non-seekable bytes.Buffer Put into nonexistent parent dir succeeds via 409 retry.
	buf := bytes.NewBufferString("non-seekable-409-payload")
	entry, err := p.Put(ctx, "lvl1/lvl2/lvl3/buf.txt", buf, int64(buf.Len()), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("non-seekable Put 409 retry error = %v", err)
	}
	if entry.Size != int64(len("non-seekable-409-payload")) {
		t.Fatalf("Size = %d; want %d", entry.Size, len("non-seekable-409-payload"))
	}

	// MaxDepth=2 excludes lvl3 and buf.txt.
	d2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range d2 {
		if strings.Count(e.Path, "/")+1 > 2 {
			t.Fatalf("MaxDepth=2 violated by %q", e.Path)
		}
	}

	// ExpectedSHA256 mismatch returns ErrInvalidInput.
	if _, err := p.Put(ctx, "lvl1/bad.txt", strings.NewReader("abc"), 3, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SHA256 mismatch err = %v; want ErrInvalidInput", err)
	}

	// Invalid input guards.
	if _, _, err := p.Open(ctx, "lvl1/lvl2/lvl3/buf.txt", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "a"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}

	// HTTPError.Error() formatting check.
	he1 := &webdav.HTTPError{Op: "PUT", StatusCode: 507, Status: "507 Insufficient Storage", Sentinel: webdav.ErrInsufficientStorage}
	if !strings.Contains(he1.Error(), "507") {
		t.Fatalf("HTTPError.Error() = %q", he1.Error())
	}
	he2 := &webdav.HTTPError{Op: "GET", StatusCode: 502, Status: "502 Bad Gateway"}
	if !strings.Contains(he2.Error(), "502") {
		t.Fatalf("HTTPError.Error() without sentinel = %q", he2.Error())
	}

	// Custom server: ignores Range (returns 200), hostile Stat href, and RFC3339 date.
	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/full.txt":
			w.Header().Set("Last-Modified", "2026-06-01T10:00:00Z")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "0123456789TAIL")
		case r.Method == "PROPFIND" && r.URL.Path == "/hostile":
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><multistatus xmlns="DAV:"><response><href>/../../etc/passwd</href><propstat><prop><resourcetype/></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`)
		case r.Method == "PROPFIND" && r.URL.Path == "/rfc3339":
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><multistatus xmlns="DAV:"><response><href>/rfc3339</href><propstat><prop><resourcetype/><getcontentlength>14</getcontentlength><getlastmodified>2026-06-01T10:00:00Z</getlastmodified><displayname>rfc3339</displayname></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer edgeSrv.Close()

	ep, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-custom",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": edgeSrv.URL},
	}, domain.EndpointCredentials{}, &testTransport{client: edgeSrv.Client()})
	if err != nil {
		t.Fatalf("New edgeSrv error = %v", err)
	}
	defer func() { _ = ep.Close() }()

	rc, _, err := ep.Open(ctx, "full.txt", 10)
	if err != nil {
		t.Fatalf("Open 200 fallback error = %v", err)
	}
	rem, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(rem) != "TAIL" {
		t.Fatalf("200 range fallback = %q; want TAIL", rem)
	}

	if _, err := ep.Stat(ctx, "hostile"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Stat hostile href err = %v; want ErrPathTraversal", err)
	}

	st3339, err := ep.Stat(ctx, "rfc3339")
	if err != nil {
		t.Fatalf("Stat rfc3339 error = %v", err)
	}
	wantTime := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	if !st3339.ModTime.Equal(wantTime) || st3339.Size != 14 {
		t.Fatalf("Stat rfc3339 = %+v; want time=%v size=14", st3339, wantTime)
	}
}

type recordingTransport struct {
	client   *http.Client
	timeouts []time.Duration
}

func (rt *recordingTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	rt.timeouts = append(rt.timeouts, timeout)
	c := *rt.client
	c.Timeout = timeout
	return &c
}

func (rt *recordingTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func TestWebDAVSplitClientsNonRecursiveDeleteAndPutStatFallback(t *testing.T) {
	ctx := context.Background()
	srv := newMockWebDAVServer(t, "/dav")
	rec := &recordingTransport{client: srv.srv.Client()}

	p, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-split",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": srv.url()},
	}, domain.EndpointCredentials{}, rec)
	if err != nil {
		t.Fatalf("New error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if len(rec.timeouts) != 2 || rec.timeouts[0] != 60*time.Second || rec.timeouts[1] != 0 {
		t.Fatalf("HTTPClient timeouts = %v; want [60s 0s]", rec.timeouts)
	}

	// Create directory with child file: non-recursive Delete must fail with ErrInvalidInput.
	if _, err := p.Put(ctx, "dir/child.txt", strings.NewReader("hi"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put child error = %v", err)
	}
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "dir/child.txt"); err != nil {
		t.Fatalf("child.txt should still exist after failed non-recursive delete: %v", err)
	}

	// Empty directory non-recursive Delete succeeds.
	if err := p.MkdirAll(ctx, "emptydir"); err != nil {
		t.Fatalf("MkdirAll emptydir error = %v", err)
	}
	if err := p.Delete(ctx, "emptydir", false); err != nil {
		t.Fatalf("Delete(empty dir, recursive=false) error = %v", err)
	}

	// Recursive Delete on non-empty directory succeeds.
	if err := p.Delete(ctx, "dir", true); err != nil {
		t.Fatalf("Delete(non-empty dir, recursive=true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "dir"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(dir) after recursive delete err = %v; want ErrNotFound", err)
	}

	// Put when server omits Last-Modified and ETag on 201 must fall back to Stat.
	serverMod := time.Date(2026, 7, 15, 8, 30, 0, 0, time.UTC)
	const serverETag = "stat-fallback-etag"
	noHdrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated) // Intentionally omit ETag & Last-Modified
		case "PROPFIND":
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/file.bin</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>4</D:getcontentlength><D:getetag>"%s"</D:getetag><D:getlastmodified>%s</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`,
				serverETag, serverMod.Format(http.TimeFormat))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer noHdrSrv.Close()

	pNoHdr, err := webdav.New(provider.EndpointConfig{
		ID:     "dav-stat-fallback",
		Kind:   domain.ProviderWebDAV,
		Config: map[string]string{"url": noHdrSrv.URL},
	}, domain.EndpointCredentials{}, &testTransport{client: noHdrSrv.Client()})
	if err != nil {
		t.Fatalf("New noHdrSrv error = %v", err)
	}
	defer func() { _ = pNoHdr.Close() }()

	entry, err := pNoHdr.Put(ctx, "file.bin", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put stat fallback error = %v", err)
	}
	if entry.ETag != serverETag || !entry.ModTime.Equal(serverMod) {
		t.Fatalf("Put stat fallback got ETag=%q ModTime=%v; want %q / %v", entry.ETag, entry.ModTime, serverETag, serverMod)
	}
}
