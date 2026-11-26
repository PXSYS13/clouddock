package pcloud_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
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
	"github.com/PXSYS13/clouddock/internal/provider/pcloud"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

type testTransport struct {
	rt http.RoundTripper
}

func (t *testTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	return &http.Client{
		Transport: t.rt,
		Timeout:   timeout,
	}
}

func (t *testTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

type nilClientTransport struct{}

func (nilClientTransport) HTTPClient(string, time.Duration, *tls.Config) *http.Client { return nil }
func (nilClientTransport) DialContext(context.Context, string, string, string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type pcNode struct {
	isFolder    bool
	id          int64
	data        []byte
	sha256      string
	md5         string
	contentType string
	modTime     time.Time
	hashVal     uint64
}

type mockPCloudServer struct {
	mu           sync.Mutex
	apiSrv       *httptest.Server
	dlSrv        *httptest.Server
	dlHost       string
	token        string
	quotaTotal   int64
	nodes        map[string]*pcNode // canonical path starting with "/"
	pendingLinks map[string]string  // token -> remotePath
	nextID       int64

	authLeakedToDownload atomic.Bool
	downloadHits         atomic.Int64
	checksumHits         atomic.Int64
	deleteFolderHits     atomic.Int64
	deleteRecHits        atomic.Int64
	renameFileHits       atomic.Int64
	renameFolderHits     atomic.Int64

	ignoreRange         bool
	injectBadChildPath  string
	corruptChecksumOnce atomic.Bool
	failChecksumOnce    atomic.Bool
	forceHTTPStatus     int
	forceResultCode     int
}

func newMockPCloudServer(t *testing.T, token string) *mockPCloudServer {
	t.Helper()
	m := &mockPCloudServer{
		token:        token,
		quotaTotal:   50 << 30,
		nodes:        map[string]*pcNode{"/": {isFolder: true, id: 1, modTime: time.Now().UTC()}},
		pendingLinks: make(map[string]string),
		nextID:       100,
	}
	m.dlSrv = httptest.NewServer(http.HandlerFunc(m.serveDownload))
	dlParsed, err := url.Parse(m.dlSrv.URL)
	if err != nil {
		t.Fatalf("parse dlSrv url: %v", err)
	}
	m.dlHost = dlParsed.Host
	m.apiSrv = httptest.NewServer(http.HandlerFunc(m.serveAPI))
	t.Cleanup(func() {
		m.apiSrv.Close()
		m.dlSrv.Close()
	})
	return m
}

func (m *mockPCloudServer) transport() provider.NetTransport {
	return &testTransport{rt: &http.Transport{}}
}

func (m *mockPCloudServer) newProvider(t *testing.T, extraCfg map[string]string) provider.StorageProvider {
	t.Helper()
	cfgMap := map[string]string{
		"base_url": m.apiSrv.URL,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := pcloud.New(
		provider.EndpointConfig{ID: "ep-pc", Name: "test-pcloud", Kind: domain.ProviderPCloud, Config: cfgMap},
		domain.EndpointCredentials{AccessToken: m.token},
		m.transport(),
	)
	if err != nil {
		t.Fatalf("pcloud.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func (m *mockPCloudServer) serveDownload(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		m.authLeakedToDownload.Store(true)
		http.Error(w, "Bearer token must NEVER be sent to download host", http.StatusBadRequest)
		return
	}
	m.downloadHits.Add(1)

	tok := strings.TrimPrefix(r.URL.Path, "/dl/")
	if idx := strings.IndexByte(tok, '/'); idx >= 0 {
		tok = tok[:idx]
	}

	m.mu.Lock()
	remotePath, ok := m.pendingLinks[tok]
	var node *pcNode
	if ok {
		node = m.nodes[remotePath]
	}
	ignoreRange := m.ignoreRange
	m.mu.Unlock()

	if !ok || node == nil || node.isFolder {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", node.contentType)
	rangeHdr := r.Header.Get("Range")
	if rangeHdr != "" && !ignoreRange {
		startStr := strings.TrimPrefix(rangeHdr, "bytes=")
		startStr = strings.TrimSuffix(startStr, "-")
		offset, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || offset < 0 || offset >= int64(len(node.data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := node.data[offset:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(node.data)-1, len(node.data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(node.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(node.data)
}

func (m *mockPCloudServer) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.token {
		writePCResult(w, 2094, "Invalid access_token")
		return
	}
	m.mu.Lock()
	httpStatus := m.forceHTTPStatus
	m.forceHTTPStatus = 0
	resCode := m.forceResultCode
	m.forceResultCode = 0
	m.mu.Unlock()

	if httpStatus != 0 {
		http.Error(w, "forced http error", httpStatus)
		return
	}
	if resCode != 0 {
		writePCResult(w, resCode, "forced api error")
		return
	}

	switch r.URL.Path {
	case "/userinfo":
		m.handleUserInfo(w)
	case "/stat":
		m.handleStat(w, r)
	case "/checksumfile":
		m.handleChecksumFile(w, r)
	case "/listfolder":
		m.handleListFolder(w, r)
	case "/getfilelink":
		m.handleGetFileLink(w, r)
	case "/uploadfile":
		m.handleUploadFile(w, r)
	case "/createfolderifnotexists":
		m.handleCreateFolder(w, r)
	case "/deletefile":
		m.handleDeleteFile(w, r)
	case "/deletefolder":
		m.handleDeleteFolder(w, r)
	case "/deletefolderrecursive":
		m.handleDeleteFolderRecursive(w, r)
	case "/renamefile":
		m.handleRename(w, r, false)
	case "/renamefolder":
		m.handleRename(w, r, true)
	default:
		http.Error(w, "unknown endpoint", http.StatusNotFound)
	}
}

func (m *mockPCloudServer) handleUserInfo(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.isFolder {
			used += int64(len(n.data))
		}
	}
	total := m.quotaTotal
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":    0,
		"quota":     total,
		"usedquota": used,
	})
}

func (m *mockPCloudServer) handleStat(w http.ResponseWriter, r *http.Request) {
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	m.mu.Unlock()
	if !ok {
		writePCResult(w, 2055, "File or folder not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":   0,
		"metadata": nodeToMetadata(p, node, nil),
	})
}

func (m *mockPCloudServer) handleChecksumFile(w http.ResponseWriter, r *http.Request) {
	m.checksumHits.Add(1)
	if m.failChecksumOnce.Swap(false) {
		http.Error(w, "checksum service unavailable", http.StatusInternalServerError)
		return
	}
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	m.mu.Unlock()
	if !ok || node.isFolder {
		writePCResult(w, 2009, "File not found.")
		return
	}
	s256 := node.sha256
	if m.corruptChecksumOnce.Swap(false) {
		s256 = strings.Repeat("f", 64)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result": 0,
		"sha256": s256,
		"md5":    node.md5,
	})
}

func (m *mockPCloudServer) handleListFolder(w http.ResponseWriter, r *http.Request) {
	p := normalizePath(r.URL.Query().Get("path"))
	recursive := r.URL.Query().Get("recursive") == "1"

	m.mu.Lock()
	node, ok := m.nodes[p]
	if !ok {
		m.mu.Unlock()
		writePCResult(w, 2005, "Directory does not exist.")
		return
	}
	if !node.isFolder {
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"result":   0,
			"metadata": nodeToMetadata(p, node, nil),
		})
		return
	}
	badChild := m.injectBadChildPath
	meta := m.buildTreeLocked(p, node, recursive, badChild)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":   0,
		"metadata": meta,
	})
}

func (m *mockPCloudServer) buildTreeLocked(dirPath string, dirNode *pcNode, recursive bool, badChild string) map[string]any {
	prefix := dirPath
	if prefix != "/" {
		prefix += "/"
	}
	childPaths := make([]string, 0)
	for k := range m.nodes {
		if k == dirPath || !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if !strings.Contains(rest, "/") {
			childPaths = append(childPaths, k)
		}
	}
	sort.Strings(childPaths)

	contents := make([]map[string]any, 0, len(childPaths)+1)
	for _, cp := range childPaths {
		cn := m.nodes[cp]
		if cn.isFolder && recursive {
			contents = append(contents, m.buildTreeLocked(cp, cn, true, ""))
		} else {
			contents = append(contents, nodeToMetadata(cp, cn, nil))
		}
	}
	if badChild != "" {
		contents = append(contents, map[string]any{
			"name":     "evil.txt",
			"path":     badChild,
			"isfolder": false,
			"size":     1,
			"fileid":   99999,
		})
	}
	return nodeToMetadata(dirPath, dirNode, contents)
}

func (m *mockPCloudServer) handleGetFileLink(w http.ResponseWriter, r *http.Request) {
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	if !ok || node.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2009, "File not found.")
		return
	}
	m.nextID++
	tok := fmt.Sprintf("dl-%d", m.nextID)
	m.pendingLinks[tok] = p
	dlHost := m.dlHost
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":  0,
		"hosts":   []string{dlHost},
		"path":    "/dl/" + tok + "/" + url.PathEscape(path.Base(p)),
		"expires": time.Now().Add(time.Hour).UTC().Format(time.RFC1123Z),
	})
}

func (m *mockPCloudServer) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("nopartial") != "1" {
		writePCResult(w, 2001, "nopartial=1 required")
		return
	}
	parent := normalizePath(r.URL.Query().Get("path"))
	fileName := r.URL.Query().Get("filename")
	if fileName == "" {
		writePCResult(w, 2001, "filename required")
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		writePCResult(w, 2001, "multipart parse failed: "+err.Error())
		return
	}
	part, err := mr.NextPart()
	if err != nil {
		writePCResult(w, 2001, "missing file part: "+err.Error())
		return
	}
	data, err := io.ReadAll(part)
	if err != nil {
		writePCResult(w, 5000, "read upload failed: "+err.Error())
		return
	}
	// Strictly enforce nopartial=1: require closing multipart boundary before committing.
	if _, eofErr := mr.NextPart(); !errors.Is(eofErr, io.EOF) {
		writePCResult(w, 5000, "incomplete multipart payload")
		return
	}

	m.mu.Lock()
	parentNode, ok := m.nodes[parent]
	if !ok || !parentNode.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2005, "Directory does not exist.")
		return
	}
	fullPath := "/" + fileName
	if parent != "/" {
		fullPath = parent + "/" + fileName
	}
	sum256 := sha256.Sum256(data)
	sumMD5 := md5.Sum(data)
	m.nextID++
	node := &pcNode{
		isFolder:    false,
		id:          m.nextID,
		data:        data,
		sha256:      hex.EncodeToString(sum256[:]),
		md5:         hex.EncodeToString(sumMD5[:]),
		contentType: "application/octet-stream",
		modTime:     time.Now().UTC(),
		hashVal:     uint64(m.nextID) * 17,
	}
	m.nodes[fullPath] = node
	meta := nodeToMetadata(fullPath, node, nil)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":   0,
		"fileids":  []int64{node.id},
		"metadata": []map[string]any{meta},
	})
}

func (m *mockPCloudServer) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	p := normalizePath(r.URL.Query().Get("path"))
	if p == "/" {
		writeJSON(w, http.StatusOK, map[string]any{
			"result":   0,
			"metadata": nodeToMetadata("/", m.nodes["/"], nil),
		})
		return
	}
	parent := path.Dir(p)
	m.mu.Lock()
	if _, ok := m.nodes[parent]; !ok {
		m.mu.Unlock()
		writePCResult(w, 2002, "Parent directory does not exist.")
		return
	}
	node, exists := m.nodes[p]
	if !exists {
		m.nextID++
		node = &pcNode{isFolder: true, id: m.nextID, modTime: time.Now().UTC()}
		m.nodes[p] = node
	} else if !node.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2004, "A file with the same name already exists.")
		return
	}
	meta := nodeToMetadata(p, node, nil)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":   0,
		"metadata": meta,
	})
}

func (m *mockPCloudServer) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	if !ok || node.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2009, "File not found.")
		return
	}
	delete(m.nodes, p)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"result": 0})
}

func (m *mockPCloudServer) handleDeleteFolder(w http.ResponseWriter, r *http.Request) {
	m.deleteFolderHits.Add(1)
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	if !ok || !node.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2005, "Directory does not exist.")
		return
	}
	prefix := p + "/"
	for k := range m.nodes {
		if strings.HasPrefix(k, prefix) {
			m.mu.Unlock()
			writePCResult(w, 2006, "Folder is not empty.")
			return
		}
	}
	delete(m.nodes, p)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"result": 0})
}

func (m *mockPCloudServer) handleDeleteFolderRecursive(w http.ResponseWriter, r *http.Request) {
	m.deleteRecHits.Add(1)
	p := normalizePath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	if !ok || !node.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2005, "Directory does not exist.")
		return
	}
	prefix := p + "/"
	for k := range m.nodes {
		if k == p || strings.HasPrefix(k, prefix) {
			delete(m.nodes, k)
		}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"result": 0})
}

func (m *mockPCloudServer) handleRename(w http.ResponseWriter, r *http.Request, expectFolder bool) {
	if expectFolder {
		m.renameFolderHits.Add(1)
	} else {
		m.renameFileHits.Add(1)
	}
	src := normalizePath(r.URL.Query().Get("path"))
	dst := normalizePath(r.URL.Query().Get("topath"))
	m.mu.Lock()
	srcNode, ok := m.nodes[src]
	if !ok || srcNode.isFolder != expectFolder {
		m.mu.Unlock()
		writePCResult(w, 2055, "Source not found.")
		return
	}
	dstParent := path.Dir(dst)
	if pNode, pOK := m.nodes[dstParent]; !pOK || !pNode.isFolder {
		m.mu.Unlock()
		writePCResult(w, 2002, "Destination parent missing.")
		return
	}
	if !expectFolder {
		delete(m.nodes, src)
		m.nodes[dst] = srcNode
	} else {
		prefix := src + "/"
		toMove := make(map[string]*pcNode)
		for k, v := range m.nodes {
			if k == src || strings.HasPrefix(k, prefix) {
				toMove[k] = v
			}
		}
		for k := range toMove {
			delete(m.nodes, k)
		}
		for k, v := range toMove {
			newKey := dst + strings.TrimPrefix(k, src)
			m.nodes[newKey] = v
		}
	}
	meta := nodeToMetadata(dst, srcNode, nil)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"result":   0,
		"metadata": meta,
	})
}

func normalizePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func nodeToMetadata(fullPath string, n *pcNode, contents []map[string]any) map[string]any {
	name := path.Base(fullPath)
	if fullPath == "/" {
		name = "/"
	}
	m := map[string]any{
		"name":        name,
		"path":        fullPath,
		"isfolder":    n.isFolder,
		"size":        int64(len(n.data)),
		"modified":    n.modTime.UTC().Format(time.RFC1123Z),
		"created":     n.modTime.UTC().Format(time.RFC1123Z),
		"contenttype": n.contentType,
		"hash":        n.hashVal,
	}
	if n.isFolder {
		m["folderid"] = n.id
		if contents != nil {
			m["contents"] = contents
		}
	} else {
		m["fileid"] = n.id
	}
	return m
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePCResult(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"result": code,
		"error":  msg,
	})
}

func TestContractSuite(t *testing.T) {
	srv := newMockPCloudServer(t, "pc-secret-token")
	p := srv.newProvider(t, nil)
	providertest.RunContractSuite(t, p)

	if srv.authLeakedToDownload.Load() {
		t.Fatal("Bearer token leaked to download host during contract suite")
	}
	if srv.downloadHits.Load() == 0 {
		t.Fatal("expected at least one download request on separate download host")
	}
}

func TestNewValidationAndRegions(t *testing.T) {
	srv := newMockPCloudServer(t, "tok")
	validCreds := domain.EndpointCredentials{AccessToken: "tok"}

	cases := []struct {
		name      string
		cfg       provider.EndpointConfig
		creds     domain.EndpointCredentials
		transport provider.NetTransport
	}{
		{
			name:      "nil transport",
			cfg:       provider.EndpointConfig{ID: "1"},
			creds:     validCreds,
			transport: nil,
		},
		{
			name:      "nil http client",
			cfg:       provider.EndpointConfig{ID: "1"},
			creds:     validCreds,
			transport: nilClientTransport{},
		},
		{
			name:      "missing access_token",
			cfg:       provider.EndpointConfig{ID: "1"},
			creds:     domain.EndpointCredentials{},
			transport: srv.transport(),
		},
		{
			name:      "invalid region",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"region": "ap"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid base_url",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"base_url": "ftp://invalid"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid root_prefix",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"root_prefix": "../escape"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pcloud.New(tc.cfg, tc.creds, tc.transport); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Verify EU (default) and US region URLs and AllowedHosts via capturing RoundTripper.
	for _, tc := range []struct {
		region   string
		wantHost string
	}{
		{region: "", wantHost: "eapi.pcloud.com"},
		{region: "eu", wantHost: "eapi.pcloud.com"},
		{region: "us", wantHost: "api.pcloud.com"},
	} {
		t.Run("region_"+tc.region, func(t *testing.T) {
			var capturedHost string
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				capturedHost = req.URL.Host
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"result":0,"quota":1000,"usedquota":250}`)),
				}, nil
			})
			p, err := pcloud.New(
				provider.EndpointConfig{ID: "pc-" + tc.region, Kind: domain.ProviderPCloud, Config: map[string]string{"region": tc.region}},
				validCreds,
				&testTransport{rt: rt},
			)
			if err != nil {
				t.Fatalf("pcloud.New() error = %v", err)
			}
			defer p.Close()

			if err := p.Ping(context.Background()); err != nil {
				t.Fatalf("Ping() error = %v", err)
			}
			if capturedHost != tc.wantHost {
				t.Fatalf("region %q routed to %q; want %q", tc.region, capturedHost, tc.wantHost)
			}
			hosts := p.AllowedHosts()
			if len(hosts) != 3 || hosts[0] != "api.pcloud.com:443" || hosts[1] != "eapi.pcloud.com:443" || hosts[2] != "*.pcloud.com:443" {
				t.Fatalf("AllowedHosts = %v", hosts)
			}
			if p.ID() != "pc-"+tc.region || p.Kind() != domain.ProviderPCloud {
				t.Fatalf("unexpected ID/Kind: %s / %s", p.ID(), p.Kind())
			}
			caps := p.Capabilities()
			if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead ||
				len(caps.NativeHashes) != 2 || caps.NativeHashes[0] != domain.HashSHA256 || caps.NativeHashes[1] != domain.HashMD5 {
				t.Fatalf("unexpected Capabilities: %+v", caps)
			}
		})
	}

	// Custom test base_url AllowedHosts
	custom := srv.newProvider(t, nil)
	if h := custom.AllowedHosts(); len(h) != 1 || !strings.HasPrefix(h[0], "127.0.0.1:") {
		t.Fatalf("unexpected custom AllowedHosts: %v", h)
	}
}

func TestNativeSHA256AndChecksumFile(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "tok-hash")
	p := srv.newProvider(t, nil)

	payload := []byte("pcloud native sha256 and md5 verification payload")
	sum256 := sha256.Sum256(payload)
	want256 := hex.EncodeToString(sum256[:])
	sumMD5 := md5.Sum(payload)
	wantMD5 := hex.EncodeToString(sumMD5[:])

	entry, err := p.Put(ctx, "verify/отчёт.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      false,
		ExpectedSHA256: want256,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != want256 || entry.Hashes.MD5 != wantMD5 ||
		entry.Hashes.NativeAlgo != domain.HashSHA256 || entry.Hashes.NativeHash != want256 {
		t.Fatalf("Put hashes = %+v; want sha256=%s md5=%s", entry.Hashes, want256, wantMD5)
	}

	st, err := p.Stat(ctx, "verify/отчёт.bin")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if st.Hashes.SHA256 != want256 || st.Hashes.MD5 != wantMD5 || st.Hashes.NativeAlgo != domain.HashSHA256 {
		t.Fatalf("Stat hashes = %+v; want sha256=%s md5=%s", st.Hashes, want256, wantMD5)
	}
	if srv.checksumHits.Load() < 2 {
		t.Fatalf("expected >= 2 checksumfile calls, got %d", srv.checksumHits.Load())
	}

	// Overwrite=false fails with ErrAlreadyExists.
	if _, err := p.Put(ctx, "verify/отчёт.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// Mismatched ExpectedSHA256 fails with ErrInvalidInput.
	if _, err := p.Put(ctx, "verify/bad.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad ExpectedSHA256 err = %v; want ErrInvalidInput", err)
	}

	// Server checksumfile mismatch fails Put with ErrInvalidInput.
	srv.corruptChecksumOnce.Store(true)
	if _, err := p.Put(ctx, "verify/corrupt.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put server sha256 mismatch err = %v; want ErrInvalidInput", err)
	}

	// Empty path / nil reader rejected.
	if _, err := p.Put(ctx, "", bytes.NewReader(payload), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}
}

func TestDownloadNoBearerLeakAndRangeFallback(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "super-secret-bearer")
	p := srv.newProvider(t, nil)

	payload := []byte("ABCDEFGHIJKLMNOPQRST")
	if _, err := p.Put(ctx, "data/stream.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// 206 Partial Content
	rc, entry, err := p.Open(ctx, "data/stream.bin", 5)
	if err != nil {
		t.Fatalf("Open(offset=5) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "FGHIJKLMNOPQRST" || entry.Size != int64(len(payload)) {
		t.Fatalf("206 got=%q size=%d", got, entry.Size)
	}

	// 200 OK skip fallback when download host ignores Range
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc2, _, err := p.Open(ctx, "data/stream.bin", 12)
	if err != nil {
		t.Fatalf("Open(200 skip) error = %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "MNOPQRST" {
		t.Fatalf("200 skip got=%q; want MNOPQRST", got2)
	}

	// 416 at EOF returns empty stream
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()
	rc3, _, err := p.Open(ctx, "data/stream.bin", int64(len(payload)))
	if err != nil {
		t.Fatalf("Open(EOF) error = %v", err)
	}
	got3, _ := io.ReadAll(rc3)
	_ = rc3.Close()
	if len(got3) != 0 {
		t.Fatalf("EOF got=%q; want empty", got3)
	}

	if srv.authLeakedToDownload.Load() {
		t.Fatal("Bearer token MUST NEVER leak to download host")
	}
	if srv.downloadHits.Load() != 3 {
		t.Fatalf("downloadHits = %d; want 3", srv.downloadHits.Load())
	}

	// Reject opening root or directory.
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "data", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
}

func TestCyrillicMoveAndQuota(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "tok-mv")
	p := srv.newProvider(t, nil)

	payload := []byte("кириллические данные для теста")
	if _, err := p.Put(ctx, "документы/черновик.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put cyrillic error = %v", err)
	}

	// Quota reflects uploaded bytes.
	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota error = %v", err)
	}
	if q.TotalBytes != 50<<30 || q.UsedBytes != int64(len(payload)) || q.FreeBytes != q.TotalBytes-q.UsedBytes {
		t.Fatalf("unexpected Quota: %+v", q)
	}

	// Rename file to another directory (auto-creating destination parent).
	if err := p.Move(ctx, "документы/черновик.txt", "архив/2026/финал.txt"); err != nil {
		t.Fatalf("Move file error = %v", err)
	}
	if srv.renameFileHits.Load() != 1 {
		t.Fatalf("renameFileHits = %d; want 1", srv.renameFileHits.Load())
	}
	if _, err := p.Stat(ctx, "документы/черновик.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path still exists: %v", err)
	}
	rc, _, err := p.Open(ctx, "архив/2026/финал.txt", 0)
	if err != nil {
		t.Fatalf("Open moved cyrillic file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("moved content mismatch: got %q want %q", got, payload)
	}

	// Rename folder.
	if err := p.Move(ctx, "архив", "готово"); err != nil {
		t.Fatalf("Move folder error = %v", err)
	}
	if srv.renameFolderHits.Load() != 1 {
		t.Fatalf("renameFolderHits = %d; want 1", srv.renameFolderHits.Load())
	}
	if _, err := p.Stat(ctx, "готово/2026/финал.txt"); err != nil {
		t.Fatalf("Stat inside moved folder error = %v", err)
	}

	// Edge cases: same path, missing source, empty path.
	if err := p.Move(ctx, "готово/2026/финал.txt", "готово/2026/финал.txt"); err != nil {
		t.Fatalf("same-path Move error = %v", err)
	}
	if err := p.Move(ctx, "missing.txt", "dst.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "", "dst.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty err = %v; want ErrInvalidInput", err)
	}
}

func TestDeleteSemantics(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "tok-del")
	p := srv.newProvider(t, nil)

	// Root deletion refused in both modes.
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root non-recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root recursive err = %v; want ErrInvalidInput", err)
	}

	// Non-empty folder refused when recursive=false.
	if _, err := p.Put(ctx, "folder/child.txt", strings.NewReader("hello"), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.Delete(ctx, "folder", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty folder err = %v; want ErrInvalidInput", err)
	}
	if srv.deleteFolderHits.Load() != 0 {
		t.Fatal("should refuse non-empty folder before calling /deletefolder")
	}

	// Empty folder succeeds when recursive=false.
	if err := p.MkdirAll(ctx, "empty"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := p.Delete(ctx, "empty", false); err != nil {
		t.Fatalf("Delete empty folder error = %v", err)
	}
	if srv.deleteFolderHits.Load() != 1 {
		t.Fatalf("deleteFolderHits = %d; want 1", srv.deleteFolderHits.Load())
	}

	// Recursive delete removes non-empty folder.
	if err := p.Delete(ctx, "folder", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if srv.deleteRecHits.Load() != 1 {
		t.Fatalf("deleteRecHits = %d; want 1", srv.deleteRecHits.Load())
	}
	if _, err := p.Stat(ctx, "folder/child.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}

	// Nonexistent path returns ErrNotFound.
	if err := p.Delete(ctx, "no-such-file", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing err = %v; want ErrNotFound", err)
	}
}

func TestListNestedMaxDepthAndBadPathSkip(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "tok-list")
	p := srv.newProvider(t, nil)

	for _, rel := range []string{"top.txt", "a/mid.txt", "a/b/deep.txt"} {
		if _, err := p.Put(ctx, rel, strings.NewReader("v"), 1, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put %s error = %v", rel, err)
		}
	}

	srv.mu.Lock()
	srv.injectBadChildPath = "/../evil.txt"
	srv.mu.Unlock()

	// Non-recursive root lists "a" and "top.txt" (skips "/../evil.txt").
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List non-recursive error = %v", err)
	}
	if len(top) != 2 || top[0].Path != "a" || top[1].Path != "top.txt" {
		t.Fatalf("top = %+v; want [a, top.txt]", top)
	}

	// Recursive with MaxDepth=2 includes "a", "a/b", "a/mid.txt", "top.txt" but excludes "a/b/deep.txt".
	depth2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range depth2 {
		if e.Path == "a/b/deep.txt" {
			t.Fatalf("MaxDepth=2 unexpectedly included %q", e.Path)
		}
	}
	if len(depth2) != 4 {
		t.Fatalf("MaxDepth=2 count = %d (%+v); want 4", len(depth2), depth2)
	}

	// Full recursive includes all 5 entries ("a", "a/b", "a/b/deep.txt", "a/mid.txt", "top.txt") and skips bad path.
	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("full recursive count = %d (%+v); want 5", len(all), all)
	}

	// Listing a file returns ErrInvalidInput.
	if _, err := p.List(ctx, "top.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List file err = %v; want ErrInvalidInput", err)
	}
}

func TestRootPrefixAndErrorMappings(t *testing.T) {
	ctx := context.Background()
	srv := newMockPCloudServer(t, "tok-rp")
	p := srv.newProvider(t, map[string]string{"root_prefix": "apps/clouddock"})

	if _, err := p.Put(ctx, "cfg/settings.json", strings.NewReader("{}"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put scoped error = %v", err)
	}
	items, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List scoped error = %v", err)
	}
	if len(items) != 2 || items[0].Path != "cfg" || items[1].Path != "cfg/settings.json" {
		t.Fatalf("List scoped = %+v", items)
	}

	// API result error mappings
	resultCases := []struct {
		code int
		want error
	}{
		{code: 2004, want: domain.ErrAlreadyExists},
		{code: 2005, want: domain.ErrNotFound},
		{code: 2006, want: domain.ErrInvalidInput},
		{code: 2000, want: nil}, // non-sentinel auth error
	}
	for _, tc := range resultCases {
		srv.mu.Lock()
		srv.forceResultCode = tc.code
		srv.mu.Unlock()
		_, err := p.Stat(ctx, "cfg/settings.json")
		if err == nil {
			t.Fatalf("expected error for pcloud code %d", tc.code)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("code %d err = %v; want %v", tc.code, err, tc.want)
		}
	}

	// HTTP status error mappings
	httpCases := []struct {
		status int
		want   error
	}{
		{status: http.StatusNotFound, want: domain.ErrNotFound},
		{status: http.StatusConflict, want: domain.ErrAlreadyExists},
		{status: http.StatusBadRequest, want: domain.ErrInvalidInput},
		{status: http.StatusInternalServerError, want: nil},
	}
	for _, tc := range httpCases {
		srv.mu.Lock()
		srv.forceHTTPStatus = tc.status
		srv.mu.Unlock()
		_, err := p.Stat(ctx, "cfg/settings.json")
		if err == nil {
			t.Fatalf("expected error for HTTP %d", tc.status)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("HTTP %d err = %v; want %v", tc.status, err, tc.want)
		}
	}
}

func TestPCloudAuditRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("expected_sha256_aborts_before_mw_close_and_never_commits", func(t *testing.T) {
		srv := newMockPCloudServer(t, "tok-abort")
		p := srv.newProvider(t, nil)

		// 1. New file must never be committed when ExpectedSHA256 mismatches.
		if _, err := p.Put(ctx, "aborted/new.bin", strings.NewReader("bad-data"), 8, provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: strings.Repeat("0", 64),
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Put mismatched sha256 err = %v; want ErrInvalidInput", err)
		}
		if _, err := p.Stat(ctx, "aborted/new.bin"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("aborted upload must NOT be committed; Stat err = %v", err)
		}

		// 2. Existing file must NOT be overwritten when ExpectedSHA256 mismatches.
		orig := []byte("original-safe-content")
		if _, err := p.Put(ctx, "aborted/keep.bin", bytes.NewReader(orig), int64(len(orig)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("initial Put error = %v", err)
		}
		if _, err := p.Put(ctx, "aborted/keep.bin", strings.NewReader("corrupted-overwrite"), 19, provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: strings.Repeat("a", 64),
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("overwrite mismatched sha256 err = %v; want ErrInvalidInput", err)
		}
		rc, _, err := p.Open(ctx, "aborted/keep.bin", 0)
		if err != nil {
			t.Fatalf("Open keep.bin error = %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, orig) {
			t.Fatalf("keep.bin was overwritten despite SHA-256 abort: got %q want %q", got, orig)
		}
	})

	t.Run("checksumfile_error_fails_put", func(t *testing.T) {
		srv := newMockPCloudServer(t, "tok-cs")
		p := srv.newProvider(t, nil)

		srv.failChecksumOnce.Store(true)
		if _, err := p.Put(ctx, "cs-fail.txt", strings.NewReader("hello"), 5, provider.PutOptions{Overwrite: true}); err == nil {
			t.Fatal("expected Put to fail when /checksumfile returns HTTP 500, got nil")
		}
	})

	t.Run("negative_offset_and_unlimited_quota", func(t *testing.T) {
		srv := newMockPCloudServer(t, "tok-neg")
		srv.quotaTotal = 0
		p := srv.newProvider(t, nil)

		if _, err := p.Put(ctx, "f.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if _, _, err := p.Open(ctx, "f.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
		}
		q, err := p.Quota(ctx)
		if err != nil {
			t.Fatalf("Quota error = %v", err)
		}
		if q.TotalBytes != -1 || q.FreeBytes != -1 {
			t.Fatalf("Quota with quota<=0 = %+v; want TotalBytes=-1 FreeBytes=-1", q)
		}
	})

	t.Run("http_error_prioritized_over_closed_pipe", func(t *testing.T) {
		srv := newMockPCloudServer(t, "tok-pipe")
		p := srv.newProvider(t, nil)

		srv.mu.Lock()
		srv.forceHTTPStatus = http.StatusInternalServerError
		srv.mu.Unlock()
		// Large stream triggers io.ErrClosedPipe in writer goroutine when server responds 500 early.
		big := bytes.Repeat([]byte("x"), 256<<10)
		_, err := p.Put(ctx, "early500.bin", bytes.NewReader(big), int64(len(big)), provider.PutOptions{Overwrite: true})
		if err == nil || errors.Is(err, io.ErrClosedPipe) || !strings.Contains(err.Error(), "500") {
			t.Fatalf("expected HTTP 500 error (not ErrClosedPipe), got %v", err)
		}
	})
}
