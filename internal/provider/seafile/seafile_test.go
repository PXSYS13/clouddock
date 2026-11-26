package seafile_test

import (
	"bytes"
	"context"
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
	"github.com/PXSYS13/clouddock/internal/provider/seafile"
)

type testTransport struct {
	rt        http.RoundTripper
	returnNil bool
}

func (t *testTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	if t.returnNil {
		return nil
	}
	return &http.Client{
		Transport: t.rt,
		Timeout:   timeout,
	}
}

func (t *testTransport) DialContext(ctx context.Context, _, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

type sfNode struct {
	id      string
	isDir   bool
	data    []byte
	modTime time.Time
}

type mockSeafileServer struct {
	mu         sync.Mutex
	apiSrv     *httptest.Server
	storageSrv *httptest.Server
	repoID     string
	token      string
	username   string
	password   string
	totalBytes int64
	nodes      map[string]*sfNode // key: "" for root, or "a/b.txt"
	dlLinks    map[string]string  // token -> node key
	upLinks    map[string]string  // token -> parent key
	extraItems map[string][]map[string]any
	nextID     int

	authTokenCalls      atomic.Int64
	authLeakedToStorage atomic.Bool
	storageDownloads    atomic.Int64
	storageUploads      atomic.Int64

	ignoreRange       bool
	mkdirReturns400   bool
	forceUploadStatus int
	forceQuotaStatus  int
	failRenameTarget  string
}

func newMockSeafileServer(t *testing.T, repoID, token, username, password string) *mockSeafileServer {
	t.Helper()
	m := &mockSeafileServer{
		repoID:     repoID,
		token:      token,
		username:   username,
		password:   password,
		totalBytes: 50 << 30,
		nodes: map[string]*sfNode{
			"": {id: "root-id", isDir: true, modTime: time.Now().UTC()},
		},
		dlLinks:    make(map[string]string),
		upLinks:    make(map[string]string),
		extraItems: make(map[string][]map[string]any),
	}
	m.storageSrv = httptest.NewServer(http.HandlerFunc(m.serveStorage))
	m.apiSrv = httptest.NewServer(http.HandlerFunc(m.serveAPI))
	t.Cleanup(func() {
		m.apiSrv.Close()
		m.storageSrv.Close()
	})
	return m
}

func (m *mockSeafileServer) transport() provider.NetTransport {
	return &testTransport{rt: &http.Transport{}}
}

func normRepoKey(p string) string {
	return strings.Trim(p, "/")
}

func (m *mockSeafileServer) allocIDLocked(prefix string) string {
	m.nextID++
	return fmt.Sprintf("%s-%d", prefix, m.nextID)
}

func (m *mockSeafileServer) usedBytesLocked() int64 {
	var used int64
	for _, n := range m.nodes {
		if !n.isDir {
			used += int64(len(n.data))
		}
	}
	return used
}

func (m *mockSeafileServer) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	m.mu.Lock()
	tok := m.token
	m.mu.Unlock()
	if r.Header.Get("Authorization") != "Token "+tok {
		http.Error(w, `{"detail":"Invalid token"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func (m *mockSeafileServer) serveAPI(w http.ResponseWriter, r *http.Request) {
	// Auth token exchange endpoint (no Token header required).
	if r.URL.Path == "/api2/auth-token/" && r.Method == http.MethodPost {
		m.authTokenCalls.Add(1)
		_ = r.ParseForm()
		m.mu.Lock()
		u, p, tok := m.username, m.password, m.token
		m.mu.Unlock()
		if r.FormValue("username") == u && r.FormValue("password") == p {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": tok})
			return
		}
		http.Error(w, `{"non_field_errors":["Unable to login with provided credentials."]}`, http.StatusBadRequest)
		return
	}

	if !m.checkAuth(w, r) {
		return
	}

	if r.URL.Path == "/api2/account/info/" && r.Method == http.MethodGet {
		m.mu.Lock()
		status := m.forceQuotaStatus
		used := m.usedBytesLocked()
		total := m.totalBytes
		m.mu.Unlock()
		if status != 0 {
			http.Error(w, "forced error", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{
			"usage": used,
			"total": total,
		})
		return
	}

	prefix := "/api2/repos/" + m.repoID
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, "repo not found", http.StatusNotFound)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, prefix)

	switch sub {
	case "/file/detail/":
		m.handleFileDetail(w, r)
	case "/dir/":
		m.handleDir(w, r)
	case "/file/":
		m.handleFile(w, r)
	case "/upload-link/":
		m.handleUploadLink(w, r)
	default:
		http.Error(w, "unknown endpoint", http.StatusNotFound)
	}
}

func (m *mockSeafileServer) handleFileDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	key := normRepoKey(r.URL.Query().Get("p"))
	m.mu.Lock()
	n, ok := m.nodes[key]
	m.mu.Unlock()
	if !ok || n.isDir {
		http.Error(w, `{"error_msg":"File not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":    n.id,
		"name":  path.Base(key),
		"size":  len(n.data),
		"mtime": n.modTime.Unix(),
		"type":  "file",
	})
}

func (m *mockSeafileServer) handleDir(w http.ResponseWriter, r *http.Request) {
	key := normRepoKey(r.URL.Query().Get("p"))

	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		n, ok := m.nodes[key]
		if !ok || !n.isDir {
			m.mu.Unlock()
			http.Error(w, `{"error_msg":"Dir not found"}`, http.StatusNotFound)
			return
		}
		items := make([]map[string]any, 0)
		for k, child := range m.nodes {
			if k == "" || k == key {
				continue
			}
			parent := path.Dir(k)
			if parent == "." {
				parent = ""
			}
			if parent != key {
				continue
			}
			typ := "file"
			size := int64(len(child.data))
			if child.isDir {
				typ = "dir"
				size = 0
			}
			items = append(items, map[string]any{
				"id":    child.id,
				"type":  typ,
				"name":  path.Base(k),
				"size":  size,
				"mtime": child.modTime.Unix(),
			})
		}
		if extras, ok := m.extraItems[key]; ok {
			items = append(items, extras...)
		}
		m.mu.Unlock()

		sort.Slice(items, func(i, j int) bool {
			return items[i]["name"].(string) < items[j]["name"].(string)
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(items)

	case http.MethodPost:
		_ = r.ParseForm()
		op := r.FormValue("operation")
		switch op {
		case "mkdir":
			m.mu.Lock()
			if existing, ok := m.nodes[key]; ok {
				ret400 := m.mkdirReturns400
				m.mu.Unlock()
				if !existing.isDir {
					http.Error(w, "conflict with file", http.StatusConflict)
					return
				}
				if ret400 {
					http.Error(w, "already exists", http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusCreated)
				return
			}
			parent := path.Dir(key)
			if parent == "." {
				parent = ""
			}
			if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
				m.mu.Unlock()
				http.Error(w, "parent missing", http.StatusNotFound)
				return
			}
			m.nodes[key] = &sfNode{
				id:      m.allocIDLocked("dir"),
				isDir:   true,
				modTime: time.Now().UTC(),
			}
			m.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case "move":
			m.handleMoveOp(w, key, true, r.FormValue("dst_repo"), r.FormValue("dst_dir"))
		case "rename":
			m.handleRenameOp(w, key, true, r.FormValue("newname"))
		default:
			http.Error(w, "unknown operation", http.StatusBadRequest)
		}

	case http.MethodDelete:
		m.mu.Lock()
		n, ok := m.nodes[key]
		if !ok || !n.isDir {
			m.mu.Unlock()
			http.Error(w, "dir not found", http.StatusNotFound)
			return
		}
		prefix := key + "/"
		for k := range m.nodes {
			if k == key || strings.HasPrefix(k, prefix) {
				delete(m.nodes, k)
			}
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
}

func (m *mockSeafileServer) handleFile(w http.ResponseWriter, r *http.Request) {
	key := normRepoKey(r.URL.Query().Get("p"))

	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		n, ok := m.nodes[key]
		if !ok || n.isDir {
			m.mu.Unlock()
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		tok := m.allocIDLocked("dl")
		m.dlLinks[tok] = key
		m.mu.Unlock()

		dlURL := fmt.Sprintf("%s/seafhttp/files/%s/%s", m.storageSrv.URL, tok, path.Base(key))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(dlURL)

	case http.MethodPost:
		_ = r.ParseForm()
		switch r.FormValue("operation") {
		case "move":
			m.handleMoveOp(w, key, false, r.FormValue("dst_repo"), r.FormValue("dst_dir"))
		case "rename":
			m.handleRenameOp(w, key, false, r.FormValue("newname"))
		default:
			http.Error(w, "unknown operation", http.StatusBadRequest)
		}

	case http.MethodDelete:
		m.mu.Lock()
		n, ok := m.nodes[key]
		if !ok || n.isDir {
			m.mu.Unlock()
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		delete(m.nodes, key)
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
}

func (m *mockSeafileServer) handleUploadLink(w http.ResponseWriter, r *http.Request) {
	parentKey := normRepoKey(r.URL.Query().Get("p"))
	m.mu.Lock()
	if n, ok := m.nodes[parentKey]; !ok || !n.isDir {
		m.mu.Unlock()
		http.Error(w, "parent dir not found", http.StatusNotFound)
		return
	}
	tok := m.allocIDLocked("up")
	m.upLinks[tok] = parentKey
	m.mu.Unlock()

	upURL := fmt.Sprintf("%s/seafhttp/upload-api/%s", m.storageSrv.URL, tok)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(upURL)
}

func (m *mockSeafileServer) handleMoveOp(w http.ResponseWriter, srcKey string, expectDir bool, dstRepo, dstDir string) {
	if dstRepo != m.repoID {
		http.Error(w, "repo mismatch", http.StatusBadRequest)
		return
	}
	dstParent := normRepoKey(dstDir)
	m.mu.Lock()
	defer m.mu.Unlock()

	srcNode, ok := m.nodes[srcKey]
	if !ok || srcNode.isDir != expectDir {
		http.Error(w, "source not found", http.StatusNotFound)
		return
	}
	if pNode, ok := m.nodes[dstParent]; !ok || !pNode.isDir {
		http.Error(w, "dst_dir not found", http.StatusNotFound)
		return
	}
	base := path.Base(srcKey)
	dstKey := base
	if dstParent != "" {
		dstKey = dstParent + "/" + base
	}
	m.moveNodeLocked(srcKey, dstKey)
	w.WriteHeader(http.StatusOK)
}

func (m *mockSeafileServer) handleRenameOp(w http.ResponseWriter, srcKey string, expectDir bool, newName string) {
	if newName == "" || strings.Contains(newName, "/") {
		http.Error(w, "invalid newname", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRenameTarget != "" && newName == m.failRenameTarget {
		http.Error(w, "forced rename failure", http.StatusInternalServerError)
		return
	}

	srcNode, ok := m.nodes[srcKey]
	if !ok || srcNode.isDir != expectDir {
		http.Error(w, "source not found", http.StatusNotFound)
		return
	}
	parent := path.Dir(srcKey)
	dstKey := newName
	if parent != "." && parent != "" {
		dstKey = parent + "/" + newName
	}
	m.moveNodeLocked(srcKey, dstKey)
	w.WriteHeader(http.StatusOK)
}

func (m *mockSeafileServer) moveNodeLocked(srcKey, dstKey string) {
	srcNode := m.nodes[srcKey]
	if !srcNode.isDir {
		m.nodes[dstKey] = srcNode
		delete(m.nodes, srcKey)
		return
	}
	prefix := srcKey + "/"
	moved := make(map[string]*sfNode)
	for k, v := range m.nodes {
		if k == srcKey {
			moved[dstKey] = v
			delete(m.nodes, k)
		} else if strings.HasPrefix(k, prefix) {
			moved[dstKey+"/"+strings.TrimPrefix(k, prefix)] = v
			delete(m.nodes, k)
		}
	}
	for k, v := range moved {
		m.nodes[k] = v
	}
}

func (m *mockSeafileServer) serveStorage(w http.ResponseWriter, r *http.Request) {
	// CRITICAL SECURITY INVARIANT: Authorization header MUST NEVER be sent to signed URLs.
	if r.Header.Get("Authorization") != "" {
		m.authLeakedToStorage.Store(true)
		http.Error(w, "Authorization header leaked to storage URL!", http.StatusBadRequest)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/seafhttp/files/") && r.Method == http.MethodGet {
		m.storageDownloads.Add(1)
		rest := strings.TrimPrefix(r.URL.Path, "/seafhttp/files/")
		tok, _, _ := strings.Cut(rest, "/")
		m.mu.Lock()
		key, ok := m.dlLinks[tok]
		var data []byte
		if ok {
			if n, exists := m.nodes[key]; exists && !n.isDir {
				data = append([]byte(nil), n.data...)
			} else {
				ok = false
			}
		}
		ignoreRange := m.ignoreRange
		m.mu.Unlock()
		if !ok {
			http.Error(w, "download token invalid", http.StatusNotFound)
			return
		}

		rng := r.Header.Get("Range")
		if rng != "" && !ignoreRange && strings.HasPrefix(rng, "bytes=") {
			spec := strings.TrimPrefix(rng, "bytes=")
			startStr, _, _ := strings.Cut(spec, "-")
			start, err := strconv.ParseInt(startStr, 10, 64)
			if err != nil || start < 0 || start >= int64(len(data)) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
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
		return
	}

	if strings.HasPrefix(r.URL.Path, "/seafhttp/upload-api/") && r.Method == http.MethodPost {
		m.storageUploads.Add(1)
		m.mu.Lock()
		forced := m.forceUploadStatus
		m.mu.Unlock()
		if forced != 0 {
			http.Error(w, "forced upload error", forced)
			return
		}

		tok := strings.TrimPrefix(r.URL.Path, "/seafhttp/upload-api/")
		m.mu.Lock()
		_, ok := m.upLinks[tok]
		m.mu.Unlock()
		if !ok {
			http.Error(w, "upload token invalid", http.StatusNotFound)
			return
		}

		if err := r.ParseMultipartForm(32 << 20); err != nil {
			http.Error(w, "bad multipart: "+err.Error(), http.StatusBadRequest)
			return
		}
		parentDir := normRepoKey(r.FormValue("parent_dir"))
		if r.FormValue("replace") != "1" || r.FormValue("ret-json") != "1" {
			http.Error(w, "expected replace=1 and ret-json=1", http.StatusBadRequest)
			return
		}

		fh, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "missing file field", http.StatusBadRequest)
			return
		}
		defer fh.Close()
		payload, err := io.ReadAll(fh)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}

		fullKey := header.Filename
		if parentDir != "" {
			fullKey = parentDir + "/" + header.Filename
		}

		m.mu.Lock()
		id := m.allocIDLocked("file")
		m.nodes[fullKey] = &sfNode{
			id:      id,
			isDir:   false,
			data:    payload,
			modTime: time.Now().UTC(),
		}
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"name": header.Filename, "id": id, "size": len(payload)},
		})
		return
	}

	http.Error(w, "unknown storage route", http.StatusNotFound)
}

// --- Tests ---

func TestSeafile_ContractSuite(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-1234", "secret-token-xyz", "admin@nas.local", "pass123")

	p, err := seafile.New(provider.EndpointConfig{
		ID:   "ep-sf-1",
		Name: "Home Seafile",
		Kind: domain.ProviderSeafile,
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-1234",
		},
	}, domain.EndpointCredentials{AccessToken: "secret-token-xyz"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ID() != "ep-sf-1" {
		t.Fatalf("ID() = %q; want ep-sf-1", p.ID())
	}
	if p.Kind() != domain.ProviderSeafile {
		t.Fatalf("Kind() = %q; want %q", p.Kind(), domain.ProviderSeafile)
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	providertest.RunContractSuite(t, p)

	if srv.authLeakedToStorage.Load() {
		t.Fatal("SECURITY FAILURE: Authorization token was leaked to signed storage URL")
	}
	if srv.storageUploads.Load() == 0 || srv.storageDownloads.Load() == 0 {
		t.Fatalf("expected uploads and downloads to hit storage server, got up=%d dl=%d",
			srv.storageUploads.Load(), srv.storageDownloads.Load())
	}
}

func TestSeafile_ConstructorValidationAndAllowedHosts(t *testing.T) {
	tr := &testTransport{rt: &http.Transport{}}

	cases := []struct {
		name      string
		cfg       provider.EndpointConfig
		creds     domain.EndpointCredentials
		transport provider.NetTransport
		wantErr   error
	}{
		{
			name:      "nil transport",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "r1"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: nil,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "nil HTTPClient from transport",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "r1"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: &testTransport{returnNil: true},
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "missing base_url",
			cfg:       provider.EndpointConfig{Config: map[string]string{"repo_id": "r1"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "invalid scheme",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "ftp://sf.example.com", "repo_id": "r1"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "missing hostname",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https:///path", "repo_id": "r1"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "missing repo_id",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "repo_id traversal",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "../other"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "repo_id control char",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "r1\n"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "invalid root_prefix",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "r1", "root_prefix": "../bad"}},
			creds:     domain.EndpointCredentials{AccessToken: "tok"},
			transport: tr,
			wantErr:   domain.ErrPathTraversal,
		},
		{
			name:      "missing credentials",
			cfg:       provider.EndpointConfig{Config: map[string]string{"base_url": "https://sf.example.com", "repo_id": "r1"}},
			creds:     domain.EndpointCredentials{},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := seafile.New(tc.cfg, tc.creds, tc.transport)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() err = %v; want %v", err, tc.wantErr)
			}
		})
	}

	hostTests := []struct {
		baseURL string
		want    string
	}{
		{"https://seafile.example.com", "seafile.example.com:443"},
		{"http://seafile.local", "seafile.local:80"},
		{"https://192.168.1.20:8443/sub/", "192.168.1.20:8443"},
	}
	for _, ht := range hostTests {
		p, err := seafile.New(provider.EndpointConfig{
			ID: "ep-host",
			Config: map[string]string{
				"base_url": ht.baseURL,
				"repo_id":  "abc-123",
			},
		}, domain.EndpointCredentials{AccessToken: "tok"}, tr)
		if err != nil {
			t.Fatalf("New(%s) error = %v", ht.baseURL, err)
		}
		if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != ht.want {
			t.Fatalf("AllowedHosts(%s) = %v; want [%s]", ht.baseURL, hosts, ht.want)
		}
	}
}

func TestSeafile_AuthTokenLogin(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-auth", "minted-token-999", "user@home.lan", "s3cr3t")
	ctx := context.Background()

	// Valid username+password exchanges for token once and caches it.
	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-auth-ok",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-auth",
			"username": "user@home.lan",
		},
	}, domain.EndpointCredentials{Password: "s3cr3t"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping() with username/password login error = %v", err)
	}
	if _, err := p.Put(ctx, "hello.txt", bytes.NewReader([]byte("abc")), 3, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put() after login error = %v", err)
	}
	if srv.authTokenCalls.Load() != 1 {
		t.Fatalf("expected /api2/auth-token/ called once (cached), got %d", srv.authTokenCalls.Load())
	}
	if srv.authLeakedToStorage.Load() {
		t.Fatal("token leaked to storage server after /api2/auth-token/ login")
	}

	// Wrong password must fail.
	badP, err := seafile.New(provider.EndpointConfig{
		ID: "ep-auth-bad",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-auth",
			"username": "user@home.lan",
		},
	}, domain.EndpointCredentials{Password: "wrong"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := badP.Ping(ctx); err == nil {
		t.Fatal("expected error for invalid Seafile password")
	}
}

func TestSeafile_RangeReadAndFallback(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-range", "tok-r", "u", "p")
	ctx := context.Background()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-range",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-range",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-r"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	payload := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if _, err := p.Put(ctx, "кириллица/данные.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// 206 Partial Content
	rc, st, err := p.Open(ctx, "кириллица/данные.bin", 20)
	if err != nil {
		t.Fatalf("Open(offset=20) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "UVWXYZ" || st.Size != 26 {
		t.Fatalf("Range 206 got %q size=%d; want UVWXYZ size=26", got, st.Size)
	}

	// 416 at/beyond EOF returns empty reader cleanly.
	rcEOF, _, err := p.Open(ctx, "кириллица/данные.bin", 26)
	if err != nil {
		t.Fatalf("Open(offset=26) error = %v", err)
	}
	eofBytes, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofBytes) != 0 {
		t.Fatalf("expected 0 bytes at EOF, got %q", eofBytes)
	}

	// 200 OK fallback (server ignores Range header) skips offset bytes.
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc200, _, err := p.Open(ctx, "кириллица/данные.bin", 23)
	if err != nil {
		t.Fatalf("Open(200 fallback offset=23) error = %v", err)
	}
	got200, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(got200) != "XYZ" {
		t.Fatalf("200 fallback got %q; want XYZ", got200)
	}

	// Invalid open arguments.
	if _, _, err := p.Open(ctx, "кириллица/данные.bin", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "кириллица", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	if srv.authLeakedToStorage.Load() {
		t.Fatal("Authorization leaked during Range reads")
	}
}

func TestSeafile_DeleteNonEmptyGuardAndMove(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-ops", "tok-ops", "u", "p")
	ctx := context.Background()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-ops",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-ops",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-ops"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	_, _ = p.Put(ctx, "alpha/отчёт.txt", bytes.NewReader([]byte("v1")), 2, provider.PutOptions{Overwrite: true})

	// Non-empty directory delete without recursive MUST return ErrInvalidInput.
	if err := p.Delete(ctx, "alpha", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty, false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "missing", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v; want ErrNotFound", err)
	}

	// Move: pure rename in same directory.
	if err := p.Move(ctx, "alpha/отчёт.txt", "alpha/переименован.txt"); err != nil {
		t.Fatalf("Move same-dir rename error = %v", err)
	}
	// Move: pure cross-dir move (auto-creates parent).
	if err := p.Move(ctx, "alpha/переименован.txt", "beta/sub/переименован.txt"); err != nil {
		t.Fatalf("Move cross-dir error = %v", err)
	}
	// Move: combined cross-dir move + rename.
	if err := p.Move(ctx, "beta/sub/переименован.txt", "gamma/final.txt"); err != nil {
		t.Fatalf("Move + rename error = %v", err)
	}
	// Move to self is a no-op.
	if err := p.Move(ctx, "gamma/final.txt", "gamma/final.txt"); err != nil {
		t.Fatalf("self Move error = %v", err)
	}
	// Directory move + rename.
	if err := p.Move(ctx, "gamma", "archive/gamma_moved"); err != nil {
		t.Fatalf("Move dir error = %v", err)
	}
	st, err := p.Stat(ctx, "archive/gamma_moved/final.txt")
	if err != nil || st.Size != 2 {
		t.Fatalf("Stat after dir move got st=%+v err=%v", st, err)
	}

	// Now alpha is empty -> Delete(alpha, false) succeeds!
	if err := p.Delete(ctx, "alpha", false); err != nil {
		t.Fatalf("Delete(empty dir, false) error = %v", err)
	}
	// Delete non-empty dir with recursive=true succeeds!
	if err := p.Delete(ctx, "archive", true); err != nil {
		t.Fatalf("Delete(non-empty, true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "archive"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}

	// Invalid move inputs.
	if err := p.Move(ctx, "", "a"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "nonexistent", "dest"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move nonexistent err = %v; want ErrNotFound", err)
	}
}

func TestSeafile_RootPrefixSecurityQuotaAndErrors(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-sec", "tok-sec", "u", "p")
	ctx := context.Background()

	// Pre-create root_prefix directory and configure 400-on-existing mkdir behavior.
	srv.mu.Lock()
	srv.nodes["vault"] = &sfNode{id: "dir-vault", isDir: true, modTime: time.Now().UTC()}
	srv.mkdirReturns400 = true
	srv.extraItems["vault"] = []map[string]any{
		{"id": "bad1", "type": "symlink", "name": "link.txt", "size": 10, "mtime": 1700000000},
		{"id": "bad2", "type": "file", "name": "../escape.txt", "size": 10, "mtime": 1700000000},
		{"id": "bad3", "type": "file", "name": "CON.txt", "size": 10, "mtime": 1700000000},
		{"id": "bad4", "type": "file", "name": "a/b.txt", "size": 10, "mtime": 1700000000},
	}
	srv.mu.Unlock()

	p, err := seafile.New(provider.EndpointConfig{
		ID:       "ep-sec",
		RootPath: "/vault/",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-sec",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-sec"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	// Stat root with root_prefix.
	rootSt, err := p.Stat(ctx, "")
	if err != nil || !rootSt.IsDir || rootSt.Path != "" {
		t.Fatalf("Stat root got st=%+v err=%v", rootSt, err)
	}

	// Put under root_prefix, verify Overwrite=false, SHA256 mismatch cleanup, and nil reader / empty path.
	if _, err := p.Put(ctx, "", bytes.NewReader(nil), 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}

	body := []byte("scoped data")
	sum := sha256.Sum256(body)
	if _, err := p.Put(ctx, "deep/sub/ok.txt", bytes.NewReader(body), int64(len(body)), provider.PutOptions{
		Overwrite:      false,
		ExpectedSHA256: hex.EncodeToString(sum[:]),
	}); err != nil {
		t.Fatalf("Put scoped file error = %v", err)
	}
	if _, err := p.Put(ctx, "deep/sub/ok.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put overwrite=false err = %v; want ErrAlreadyExists", err)
	}
	if _, err := p.Put(ctx, "deep/bad.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "deep/bad.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected mismatched upload to be cleaned up, Stat err = %v", err)
	}

	// List must skip symlinks and invalid/hostile names, and honor MaxDepth.
	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = e.Path
	}
	want := []string{"deep", "deep/sub"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("List(MaxDepth=2) = %v; want %v", got, want)
	}

	// Quota with Seafile unlimited sentinel (total = -2).
	srv.mu.Lock()
	srv.totalBytes = -2
	srv.mu.Unlock()
	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(unlimited) error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 || q.UsedBytes != int64(len(body)) {
		t.Fatalf("unexpected unlimited quota: %+v", q)
	}

	// HTTP error status mapping (507 Insufficient Storage, 403 Forbidden).
	srv.mu.Lock()
	srv.forceUploadStatus = http.StatusInsufficientStorage
	srv.mu.Unlock()
	if _, err := p.Put(ctx, "quota_fail.txt", bytes.NewReader([]byte("data")), 4, provider.PutOptions{Overwrite: true}); !errors.Is(err, seafile.ErrInsufficientStorage) {
		t.Fatalf("Put 507 err = %v; want ErrInsufficientStorage", err)
	}
	srv.mu.Lock()
	srv.forceUploadStatus = 0
	srv.forceQuotaStatus = http.StatusForbidden
	srv.mu.Unlock()
	_, err = p.Quota(ctx)
	if !errors.Is(err, seafile.ErrForbidden) {
		t.Fatalf("Quota 403 err = %v; want ErrForbidden", err)
	}
	if err.Error() == "" {
		t.Fatal("HTTPError.Error() returned empty string")
	}
	srv.mu.Lock()
	srv.forceQuotaStatus = 0
	srv.mu.Unlock()

	// Traversal & empty-path edge cases.
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll('') error = %v", err)
	}
	if err := p.MkdirAll(ctx, "../escape"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("MkdirAll traversal err = %v", err)
	}
	if err := p.Delete(ctx, "../escape", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete traversal err = %v", err)
	}
	if err := p.Move(ctx, "../escape", "ok"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move src traversal err = %v", err)
	}
	if err := p.Move(ctx, "ok", "../escape"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move dst traversal err = %v", err)
	}
	if _, _, err := p.Open(ctx, "../escape", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open traversal err = %v", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open missing err = %v", err)
	}
	if _, err := p.List(ctx, "../escape", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List traversal err = %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Put(canceled, "c.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled err = %v; want context.Canceled", err)
	}
}

// --- Audit Regression Tests ---

func TestSeafile_PreCommitExpectedSHA256PreservesExistingFile(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-sha", "tok-sha", "u", "p")
	ctx := context.Background()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-sha",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-sha",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-sha"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	// Create original file.
	if _, err := p.Put(ctx, "protected.txt", bytes.NewReader([]byte("original-v1")), 11, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("initial Put error = %v", err)
	}

	// Attempt overwrite with wrong ExpectedSHA256 -> must abort BEFORE multipart close so original remains untouched!
	_, err = p.Put(ctx, "protected.txt", bytes.NewReader([]byte("corrupt-v2")), 10, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}

	rc, _, err := p.Open(ctx, "protected.txt", 0)
	if err != nil {
		t.Fatalf("Open(protected.txt) after aborted overwrite error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "original-v1" {
		t.Fatalf("pre-existing file overwritten/corrupted: got %q; want original-v1", got)
	}

	// Early 507 on large upload must not be masked by io.ErrClosedPipe.
	srv.mu.Lock()
	srv.forceUploadStatus = http.StatusInsufficientStorage
	srv.mu.Unlock()
	big := bytes.Repeat([]byte("S"), 2<<20)
	_, upErr := p.Put(ctx, "big.bin", bytes.NewReader(big), int64(len(big)), provider.PutOptions{Overwrite: true})
	if !errors.Is(upErr, seafile.ErrInsufficientStorage) || errors.Is(upErr, io.ErrClosedPipe) {
		t.Fatalf("Put(early 507) err = %v; want ErrInsufficientStorage (not closed pipe)", upErr)
	}
}

func TestSeafile_CrossDirMoveSameBasenameNoCollisionAndMkdir409OnFile(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-mv", "tok-mv", "u", "p")
	ctx := context.Background()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-mv",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-mv",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-mv"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	// Create src/common.txt AND an unrelated dst/common.txt that must NOT be clobbered.
	if _, err := p.Put(ctx, "src/common.txt", bytes.NewReader([]byte("from-src")), 8, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put src error = %v", err)
	}
	if _, err := p.Put(ctx, "dst/common.txt", bytes.NewReader([]byte("bystander")), 9, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put bystander error = %v", err)
	}

	if err := p.Move(ctx, "src/common.txt", "dst/renamed.txt"); err != nil {
		t.Fatalf("Move(cross-dir + rename) error = %v", err)
	}

	// Verify bystander dst/common.txt is completely intact!
	rc1, _, err := p.Open(ctx, "dst/common.txt", 0)
	if err != nil {
		t.Fatalf("Open(bystander) error = %v", err)
	}
	got1, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	if string(got1) != "bystander" {
		t.Fatalf("bystander dst/common.txt clobbered! got %q; want bystander", got1)
	}

	// Verify moved file dst/renamed.txt has source data and src/common.txt is gone.
	rc2, _, err := p.Open(ctx, "dst/renamed.txt", 0)
	if err != nil {
		t.Fatalf("Open(moved) error = %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "from-src" {
		t.Fatalf("moved file content = %q; want from-src", got2)
	}
	if _, err := p.Stat(ctx, "src/common.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("src/common.txt should not exist after Move, Stat err = %v", err)
	}

	// MkdirAll through an existing file (HTTP 409) must return ErrAlreadyExists.
	if err := p.MkdirAll(ctx, "dst/common.txt/child"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll(409 on file) err = %v; want ErrAlreadyExists", err)
	}

	// Cross-dir Move + Rename rollback when final rename fails -> original source restored intact.
	if _, err := p.Put(ctx, "src/rollback.txt", bytes.NewReader([]byte("keep-orig")), 9, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put rollback.txt error = %v", err)
	}
	srv.mu.Lock()
	srv.failRenameTarget = "boom.txt"
	srv.mu.Unlock()
	if err := p.Move(ctx, "src/rollback.txt", "dst/boom.txt"); err == nil {
		t.Fatal("expected Move to fail on forced final rename error")
	}
	srv.mu.Lock()
	srv.failRenameTarget = ""
	srv.mu.Unlock()
	rcRb, _, err := p.Open(ctx, "src/rollback.txt", 0)
	if err != nil {
		t.Fatalf("expected src/rollback.txt restored after failed Move, Open error = %v", err)
	}
	gotRb, _ := io.ReadAll(rcRb)
	_ = rcRb.Close()
	if string(gotRb) != "keep-orig" {
		t.Fatalf("restored src/rollback.txt content = %q; want keep-orig", gotRb)
	}
}

func TestSeafile_TokenRefreshOn401(t *testing.T) {
	srv := newMockSeafileServer(t, "repo-401", "tok-v1", "alice@seafile.local", "secret-pw")
	ctx := context.Background()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-401",
		Config: map[string]string{
			"base_url": srv.apiSrv.URL,
			"repo_id":  "repo-401",
			"username": "alice@seafile.local",
		},
	}, domain.EndpointCredentials{Password: "secret-pw"}, srv.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	// Initial call mints tok-v1.
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("initial Ping error = %v", err)
	}
	if srv.authTokenCalls.Load() != 1 {
		t.Fatalf("authTokenCalls = %d; want 1", srv.authTokenCalls.Load())
	}

	// Rotate server token so cached tok-v1 gets HTTP 401 -> must refresh once to tok-v2 and succeed!
	srv.mu.Lock()
	srv.token = "tok-v2"
	srv.mu.Unlock()

	if _, err := p.Quota(ctx); err != nil {
		t.Fatalf("Quota after token rotation failed: %v", err)
	}
	if srv.authTokenCalls.Load() != 2 {
		t.Fatalf("authTokenCalls after 401 refresh = %d; want 2", srv.authTokenCalls.Load())
	}
}

func TestSeafile_HTTPSDowngradeRejected(t *testing.T) {
	ctx := context.Background()
	var plainStorageHits atomic.Int32
	plainStorage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainStorageHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainStorage.Close()

	tlsAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/file/detail/"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "f1", "name": "a.txt", "size": 5, "mtime": 1700000000, "type": "file"})
		case strings.HasSuffix(r.URL.Path, "/file/"):
			// Return insecure http:// download URL from https:// API!
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(plainStorage.URL + "/seafhttp/files/dl1/a.txt")
		case strings.HasSuffix(r.URL.Path, "/upload-link/"):
			// Return insecure http:// upload URL from https:// API!
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(plainStorage.URL + "/seafhttp/upload-api/up1")
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer tlsAPI.Close()

	p, err := seafile.New(provider.EndpointConfig{
		ID: "ep-tls",
		Config: map[string]string{
			"base_url": tlsAPI.URL,
			"repo_id":  "repo-tls",
		},
	}, domain.EndpointCredentials{AccessToken: "tok-tls"}, &testTransport{rt: tlsAPI.Client().Transport})
	if err != nil {
		t.Fatalf("New(TLS) error = %v", err)
	}
	defer p.Close()

	if _, _, err := p.Open(ctx, "a.txt", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(HTTPS->HTTP downgrade) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "b.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(HTTPS->HTTP downgrade) err = %v; want ErrInvalidInput", err)
	}
	if plainStorageHits.Load() != 0 {
		t.Fatalf("plain HTTP storage server was contacted %d times despite HTTPS downgrade guard!", plainStorageHits.Load())
	}
}
