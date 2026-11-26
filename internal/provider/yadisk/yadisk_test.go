package yadisk_test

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
	"github.com/PXSYS13/clouddock/internal/provider/yadisk"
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

type ydNode struct {
	isDir      bool
	data       []byte
	sha256     string
	md5        string
	modTime    time.Time
	resourceID string
	mimeType   string
}

type asyncOp struct {
	pollsRemaining int
	fail           bool
	exec           func()
	executed       bool
}

type mockYaDiskServer struct {
	mu          sync.Mutex
	apiSrv      *httptest.Server
	storageSrv  *httptest.Server
	token       string
	totalSpace  int64
	trashSize   int64
	nodes       map[string]*ydNode
	pendingUp   map[string]string // token -> diskPath
	pendingDown map[string]string // token -> diskPath
	ops         map[string]*asyncOp
	nextID      int

	authLeakedToStorage atomic.Bool
	storageUploads      atomic.Int64
	storageDownloads    atomic.Int64
	listRequests        atomic.Int64
	lastPermanently     string

	asyncDelete     bool
	asyncDeleteFail bool
	asyncMove       bool
	force507        bool
	injectBadPath   string
	ignoreRange     bool
	failStatOnce    bool
	upperRootInList bool
}

func newMockYaDiskServer(t *testing.T, token string) *mockYaDiskServer {
	t.Helper()
	m := &mockYaDiskServer{
		token:       token,
		totalSpace:  100 << 30,
		trashSize:   4096,
		nodes:       map[string]*ydNode{"": {isDir: true, modTime: time.Now().UTC(), resourceID: "root-id"}},
		pendingUp:   make(map[string]string),
		pendingDown: make(map[string]string),
		ops:         make(map[string]*asyncOp),
	}
	m.storageSrv = httptest.NewServer(http.HandlerFunc(m.serveStorage))
	m.apiSrv = httptest.NewServer(http.HandlerFunc(m.serveAPI))
	t.Cleanup(func() {
		m.apiSrv.Close()
		m.storageSrv.Close()
	})
	return m
}

func (m *mockYaDiskServer) transport() provider.NetTransport {
	return &testTransport{rt: &http.Transport{}}
}

func (m *mockYaDiskServer) baseURL() string {
	return m.apiSrv.URL + "/v1/disk"
}

func (m *mockYaDiskServer) serveStorage(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		m.authLeakedToStorage.Store(true)
		writeJSONError(w, http.StatusBadRequest, "AuthHeaderForbidden", "OAuth header must never be sent to storage href")
		return
	}

	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/upload/"):
		m.storageUploads.Add(1)
		tok := strings.TrimPrefix(r.URL.Path, "/upload/")
		m.mu.Lock()
		if m.force507 {
			m.mu.Unlock()
			writeJSONError(w, http.StatusInsufficientStorage, "DiskResourceInsufficientStorageError", "quota exceeded")
			return
		}
		targetKey, ok := m.pendingUp[tok]
		delete(m.pendingUp, tok)
		m.mu.Unlock()
		if !ok {
			writeJSONError(w, http.StatusGone, "UploadLinkExpired", "invalid upload token")
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ReadError", err.Error())
			return
		}
		s256 := sha256.Sum256(data)
		sMD5 := md5.Sum(data)
		m.mu.Lock()
		m.nextID++
		m.nodes[targetKey] = &ydNode{
			isDir:      false,
			data:       data,
			sha256:     hex.EncodeToString(s256[:]),
			md5:        hex.EncodeToString(sMD5[:]),
			modTime:    time.Now().UTC().Truncate(time.Second),
			resourceID: fmt.Sprintf("res-%d", m.nextID),
			mimeType:   r.Header.Get("Content-Type"),
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusCreated)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/download/"):
		m.storageDownloads.Add(1)
		tok := strings.TrimPrefix(r.URL.Path, "/download/")
		m.mu.Lock()
		targetKey, ok := m.pendingDown[tok]
		node := m.nodes[targetKey]
		ignoreRng := m.ignoreRange
		m.mu.Unlock()
		if !ok || node == nil || node.isDir {
			writeJSONError(w, http.StatusNotFound, "DiskNotFoundError", "not found")
			return
		}
		if rng := r.Header.Get("Range"); !ignoreRng && strings.HasPrefix(rng, "bytes=") {
			startStr, _, _ := strings.Cut(strings.TrimPrefix(rng, "bytes="), "-")
			offset, err := strconv.ParseInt(startStr, 10, 64)
			if err != nil || offset < 0 || offset >= int64(len(node.data)) {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			slice := node.data[offset:]
			w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(node.data)-1, len(node.data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(node.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(node.data)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (m *mockYaDiskServer) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "OAuth "+m.token {
		writeJSONError(w, http.StatusUnauthorized, "UnauthorizedError", "invalid oauth token")
		return
	}

	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/v1/disk/" || r.URL.Path == "/v1/disk"):
		m.handleDiskInfo(w)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/disk/resources":
		m.handleGetResource(w, r)
	case r.Method == http.MethodPut && r.URL.Path == "/v1/disk/resources":
		m.handleMkdir(w, r)
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/disk/resources":
		m.handleDelete(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/disk/resources/download":
		m.handleDownloadLink(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/disk/resources/upload":
		m.handleUploadLink(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/disk/resources/move":
		m.handleMove(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/disk/operations/"):
		m.handleOperation(w, strings.TrimPrefix(r.URL.Path, "/v1/disk/operations/"))
	default:
		writeJSONError(w, http.StatusNotFound, "NotFoundError", "unknown endpoint")
	}
}

func (m *mockYaDiskServer) handleDiskInfo(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.isDir {
			used += int64(len(n.data))
		}
	}
	payload := map[string]any{
		"total_space": m.totalSpace,
		"used_space":  used,
		"trash_size":  m.trashSize,
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, payload)
}

func (m *mockYaDiskServer) handleGetResource(w http.ResponseWriter, r *http.Request) {
	key := normalizeMockDiskPath(r.URL.Query().Get("path"))
	limit := 20
	if l := r.URL.Query().Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v >= 0 {
			limit = v
		}
	}
	offset := 0
	if o := r.URL.Query().Get("offset"); o != "" {
		if v, err := strconv.Atoi(o); err == nil && v >= 0 {
			offset = v
		}
	}
	if limit > 0 {
		m.listRequests.Add(1)
	}

	m.mu.Lock()
	if limit == 0 && m.failStatOnce {
		m.failStatOnce = false
		m.mu.Unlock()
		writeJSONError(w, http.StatusInternalServerError, "InternalError", "injected stat failure")
		return
	}
	node, ok := m.nodes[key]
	if !ok {
		m.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "DiskNotFoundError", "resource not found")
		return
	}
	out := nodeToJSON(key, node)
	if node.isDir && limit > 0 {
		prefix := ""
		if key != "" {
			prefix = key + "/"
		}
		var childKeys []string
		for k := range m.nodes {
			if k == "" || k == key {
				continue
			}
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			rest := strings.TrimPrefix(k, prefix)
			if strings.Contains(rest, "/") {
				continue
			}
			childKeys = append(childKeys, k)
		}
		sort.Strings(childKeys)

		items := make([]map[string]any, 0)
		for _, ck := range childKeys {
			itemJSON := nodeToJSON(ck, m.nodes[ck])
			if m.upperRootInList && strings.HasPrefix(itemJSON["path"].(string), "disk:/") {
				rest := strings.TrimPrefix(itemJSON["path"].(string), "disk:/")
				if first, tail, ok := strings.Cut(rest, "/"); ok {
					itemJSON["path"] = "disk:/" + strings.ToUpper(first) + "/" + tail
				}
			}
			items = append(items, itemJSON)
		}
		if m.injectBadPath != "" {
			items = append(items, map[string]any{
				"name": "evil.txt",
				"path": m.injectBadPath,
				"type": "file",
				"size": 1,
			})
		}
		total := len(items)
		end := offset + limit
		if offset > total {
			offset = total
		}
		if end > total {
			end = total
		}
		out["_embedded"] = map[string]any{
			"items":  items[offset:end],
			"limit":  limit,
			"offset": offset,
			"path":   "disk:/" + key,
			"total":  total,
		}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (m *mockYaDiskServer) handleMkdir(w http.ResponseWriter, r *http.Request) {
	key := normalizeMockDiskPath(r.URL.Query().Get("path"))
	if key == "" {
		writeJSONError(w, http.StatusConflict, "DiskPathPointsToExistentDirectoryError", "root exists")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.nodes[key]; exists {
		writeJSONError(w, http.StatusConflict, "DiskPathPointsToExistentDirectoryError", "already exists")
		return
	}
	parent := path.Dir(key)
	if parent == "." {
		parent = ""
	}
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		writeJSONError(w, http.StatusConflict, "DiskPathDoesntExistsError", "parent dir missing")
		return
	}
	m.nextID++
	m.nodes[key] = &ydNode{
		isDir:      true,
		modTime:    time.Now().UTC().Truncate(time.Second),
		resourceID: fmt.Sprintf("dir-%d", m.nextID),
	}
	writeJSON(w, http.StatusCreated, map[string]any{"href": m.baseURL() + "/resources?path=disk:/" + key})
}

func (m *mockYaDiskServer) handleUploadLink(w http.ResponseWriter, r *http.Request) {
	key := normalizeMockDiskPath(r.URL.Query().Get("path"))
	overwrite := r.URL.Query().Get("overwrite") == "true"

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.force507 {
		writeJSONError(w, http.StatusInsufficientStorage, "DiskResourceInsufficientStorageError", "not enough space")
		return
	}
	parent := path.Dir(key)
	if parent == "." {
		parent = ""
	}
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		writeJSONError(w, http.StatusConflict, "DiskPathDoesntExistsError", "parent directory does not exist")
		return
	}
	if _, exists := m.nodes[key]; exists && !overwrite {
		writeJSONError(w, http.StatusConflict, "DiskResourceAlreadyExistsError", "file already exists")
		return
	}
	m.nextID++
	tok := fmt.Sprintf("up-%d", m.nextID)
	m.pendingUp[tok] = key
	writeJSON(w, http.StatusOK, map[string]any{
		"href":      m.storageSrv.URL + "/upload/" + tok,
		"method":    "PUT",
		"templated": false,
	})
}

func (m *mockYaDiskServer) handleDownloadLink(w http.ResponseWriter, r *http.Request) {
	key := normalizeMockDiskPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	defer m.mu.Unlock()
	node, ok := m.nodes[key]
	if !ok || node.isDir {
		writeJSONError(w, http.StatusNotFound, "DiskNotFoundError", "file not found")
		return
	}
	m.nextID++
	tok := fmt.Sprintf("dl-%d", m.nextID)
	m.pendingDown[tok] = key
	writeJSON(w, http.StatusOK, map[string]any{
		"href":      m.storageSrv.URL + "/download/" + tok,
		"method":    "GET",
		"templated": false,
	})
}

func (m *mockYaDiskServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	key := normalizeMockDiskPath(r.URL.Query().Get("path"))
	perm := r.URL.Query().Get("permanently")

	m.mu.Lock()
	m.lastPermanently = perm
	if _, ok := m.nodes[key]; !ok {
		m.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "DiskNotFoundError", "not found")
		return
	}
	doDelete := func() {
		prefix := key + "/"
		for k := range m.nodes {
			if k == key || strings.HasPrefix(k, prefix) {
				delete(m.nodes, k)
			}
		}
	}
	if m.asyncDelete {
		m.nextID++
		opID := fmt.Sprintf("op-del-%d", m.nextID)
		m.ops[opID] = &asyncOp{
			pollsRemaining: 2,
			fail:           m.asyncDeleteFail,
			exec:           doDelete,
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]any{
			"href":   m.baseURL() + "/operations/" + opID,
			"method": "GET",
		})
		return
	}
	doDelete()
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockYaDiskServer) handleMove(w http.ResponseWriter, r *http.Request) {
	src := normalizeMockDiskPath(r.URL.Query().Get("from"))
	dst := normalizeMockDiskPath(r.URL.Query().Get("path"))

	m.mu.Lock()
	if _, ok := m.nodes[src]; !ok {
		m.mu.Unlock()
		writeJSONError(w, http.StatusNotFound, "DiskNotFoundError", "source not found")
		return
	}
	doMove := func() {
		srcNode := m.nodes[src]
		if srcNode == nil {
			return
		}
		m.nodes[dst] = srcNode
		delete(m.nodes, src)
	}
	if m.asyncMove {
		m.nextID++
		opID := fmt.Sprintf("op-mv-%d", m.nextID)
		m.ops[opID] = &asyncOp{
			pollsRemaining: 1,
			exec:           doMove,
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]any{
			"href":   m.baseURL() + "/operations/" + opID,
			"method": "GET",
		})
		return
	}
	doMove()
	m.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"href": m.baseURL() + "/resources?path=disk:/" + dst})
}

func (m *mockYaDiskServer) handleOperation(w http.ResponseWriter, opID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op, ok := m.ops[opID]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "NotFoundError", "operation not found")
		return
	}
	if op.pollsRemaining > 0 {
		op.pollsRemaining--
		writeJSON(w, http.StatusOK, map[string]string{"status": "in-progress"})
		return
	}
	if op.fail {
		writeJSON(w, http.StatusOK, map[string]string{"status": "failed"})
		return
	}
	if !op.executed && op.exec != nil {
		op.exec()
		op.executed = true
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "success"})
}

func normalizeMockDiskPath(raw string) string {
	s := strings.TrimPrefix(raw, "disk:")
	s = strings.TrimPrefix(s, "/")
	s = strings.TrimSuffix(s, "/")
	return s
}

func nodeToJSON(key string, n *ydNode) map[string]any {
	typ := "file"
	if n.isDir {
		typ = "dir"
	}
	name := ""
	if key != "" {
		name = path.Base(key)
	}
	diskPath := "disk:/"
	if key != "" {
		diskPath = "disk:/" + key
	}
	return map[string]any{
		"name":        name,
		"path":        diskPath,
		"type":        typ,
		"size":        len(n.data),
		"modified":    n.modTime.UTC().Format(time.RFC3339),
		"sha256":      n.sha256,
		"md5":         n.md5,
		"mime_type":   n.mimeType,
		"resource_id": n.resourceID,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": msg,
	})
}

func newTestProvider(t *testing.T, srv *mockYaDiskServer, extraCfg map[string]string) provider.StorageProvider {
	t.Helper()
	cfg := map[string]string{
		"base_url": srv.baseURL(),
	}
	for k, v := range extraCfg {
		cfg[k] = v
	}
	p, err := yadisk.New(
		provider.EndpointConfig{
			ID:     "ep-yd-1",
			Name:   "Test YaDisk",
			Kind:   domain.ProviderYaDisk,
			Config: cfg,
		},
		domain.EndpointCredentials{AccessToken: srv.token},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("yadisk.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestContractSuite(t *testing.T) {
	t.Parallel()
	srv := newMockYaDiskServer(t, "oauth-secret-token-123")
	p := newTestProvider(t, srv, nil)

	if p.ID() != "ep-yd-1" || p.Kind() != domain.ProviderYaDisk {
		t.Fatalf("unexpected identity: %s %s", p.ID(), p.Kind())
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.NativeHashes) != 2 || caps.NativeHashes[0] != domain.HashSHA256 || caps.NativeHashes[1] != domain.HashMD5 {
		t.Fatalf("NativeHashes = %v; want [sha256 md5]", caps.NativeHashes)
	}

	providertest.RunContractSuite(t, p)

	if srv.authLeakedToStorage.Load() {
		t.Fatal("SECURITY VIOLATION: OAuth Authorization header was sent to signed storage href!")
	}
	if srv.storageUploads.Load() == 0 || srv.storageDownloads.Load() == 0 {
		t.Fatalf("expected upload/download requests on storage server, got up=%d down=%d",
			srv.storageUploads.Load(), srv.storageDownloads.Load())
	}

	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != 100<<30 || q.TrashBytes != 4096 {
		t.Fatalf("unexpected Quota: %+v", q)
	}
}

func TestNoOAuthHeaderOnSignedHrefsAndRangeRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockYaDiskServer(t, "top-secret-oauth-token")
	p := newTestProvider(t, srv, nil)

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	want256 := sha256.Sum256(payload)
	wantMD5 := md5.Sum(payload)

	entry, err := p.Put(ctx, "nested/auto/created/file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:   true,
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != hex.EncodeToString(want256[:]) || entry.Hashes.MD5 != hex.EncodeToString(wantMD5[:]) {
		t.Fatalf("Put native hashes mismatch: %+v", entry.Hashes)
	}
	if entry.Hashes.NativeAlgo != domain.HashSHA256 {
		t.Fatalf("NativeAlgo = %q; want sha256", entry.Hashes.NativeAlgo)
	}

	// Range read with offset > 0.
	rc, st, err := p.Open(ctx, "nested/auto/created/file.bin", 10)
	if err != nil {
		t.Fatalf("Open range error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload[10:]) {
		t.Fatalf("Range download = %q; want %q", got, payload[10:])
	}
	if st.Hashes.SHA256 != hex.EncodeToString(want256[:]) {
		t.Fatalf("Open entry SHA256 = %q", st.Hashes.SHA256)
	}

	// Offset past EOF returns empty reader.
	rcEOF, _, err := p.Open(ctx, "nested/auto/created/file.bin", int64(len(payload)+5))
	if err != nil {
		t.Fatalf("Open past EOF error = %v", err)
	}
	empty, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(empty) != 0 {
		t.Fatalf("expected 0 bytes past EOF, got %d", len(empty))
	}

	if srv.authLeakedToStorage.Load() {
		t.Fatal("Authorization header leaked to storage server")
	}
}

func TestOffsetPaginationNativeHashesAndRecursiveBFS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockYaDiskServer(t, "tok-page")
	p := newTestProvider(t, srv, map[string]string{"page_limit": "2"})

	files := []string{
		"f1.txt",
		"f2.txt",
		"f3.txt",
		"f4.txt",
		"f5.txt",
		"sub1/a.txt",
		"sub1/deep/b.txt",
	}
	hashesByPath := make(map[string]string)
	for _, f := range files {
		data := []byte("data-for-" + f)
		s := sha256.Sum256(data)
		hashesByPath[f] = hex.EncodeToString(s[:])
		if _, err := p.Put(ctx, f, bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%q) error = %v", f, err)
		}
	}

	// Non-recursive listing of root has 6 items (f1..f5 + sub1) -> with page_limit=2 must issue 3 requests.
	srv.listRequests.Store(0)
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List root error = %v", err)
	}
	if len(top) != 6 {
		t.Fatalf("List root len = %d; want 6; got %+v", len(top), top)
	}
	if srv.listRequests.Load() != 3 {
		t.Fatalf("expected 3 paginated requests for 6 items with limit=2, got %d", srv.listRequests.Load())
	}

	// Recursive BFS finds all files + dirs and preserves native sha256 & md5.
	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	foundFiles := 0
	for _, e := range all {
		if !e.IsDir {
			foundFiles++
			if want := hashesByPath[e.Path]; e.Hashes.SHA256 != want {
				t.Errorf("List entry %q SHA256 = %q; want %q", e.Path, e.Hashes.SHA256, want)
			}
			if e.Hashes.MD5 == "" {
				t.Errorf("List entry %q missing native MD5", e.Path)
			}
		}
	}
	if foundFiles != len(files) {
		t.Fatalf("recursive list files = %d; want %d", foundFiles, len(files))
	}

	// MaxDepth=2 excludes sub1/deep/b.txt (depth 3).
	d2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range d2 {
		if e.Path == "sub1/deep/b.txt" {
			t.Fatalf("MaxDepth=2 must not return %q", e.Path)
		}
	}
}

func TestAsyncDeleteAndMovePolling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockYaDiskServer(t, "tok-async")
	p := newTestProvider(t, srv, map[string]string{
		"permanently": "true",
		"root_prefix": "clouddock/sync",
	})

	if _, err := p.Put(ctx, "notes/plan.txt", strings.NewReader("v1"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Async 202 Move.
	srv.mu.Lock()
	srv.asyncMove = true
	srv.mu.Unlock()
	if err := p.Move(ctx, "notes/plan.txt", "archive/plan-moved.txt"); err != nil {
		t.Fatalf("async Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "notes/plan.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat old path err = %v; want ErrNotFound", err)
	}
	if _, err := p.Stat(ctx, "archive/plan-moved.txt"); err != nil {
		t.Fatalf("Stat moved path error = %v", err)
	}

	// Async 202 Delete succeeding after 2 in-progress polls.
	srv.mu.Lock()
	srv.asyncDelete = true
	srv.mu.Unlock()
	if err := p.Delete(ctx, "archive/plan-moved.txt", false); err != nil {
		t.Fatalf("async Delete error = %v", err)
	}
	srv.mu.Lock()
	perm := srv.lastPermanently
	srv.mu.Unlock()
	if perm != "true" {
		t.Fatalf("expected permanently=true on DELETE, got %q", perm)
	}
	if _, err := p.Stat(ctx, "archive/plan-moved.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after async Delete err = %v; want ErrNotFound", err)
	}

	// Async 202 Delete transitioning to "failed".
	if _, err := p.Put(ctx, "fail-del.txt", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	srv.mu.Lock()
	srv.asyncDeleteFail = true
	srv.mu.Unlock()
	if err := p.Delete(ctx, "fail-del.txt", false); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("expected async operation failed error, got %v", err)
	}
}

func TestErrorHandlingAllowedHostsAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockYaDiskServer(t, "valid-token")

	// 1. 401 Unauthorized.
	badAuth, err := yadisk.New(
		provider.EndpointConfig{
			ID:     "ep-401",
			Kind:   domain.ProviderYaDisk,
			Config: map[string]string{"base_url": srv.baseURL()},
		},
		domain.EndpointCredentials{AccessToken: "wrong-token"},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("yadisk.New error = %v", err)
	}
	defer badAuth.Close()

	err = badAuth.Ping(ctx)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("Ping with wrong token = %v; want 401 error", err)
	}
	if strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("error leaked access token: %v", err)
	}

	// 2. 404 Not Found, 409 Overwrite=false, sync Move, root Stat/MkdirAll, and invalid inputs.
	p := newTestProvider(t, srv, nil)
	if stRoot, err := p.Stat(ctx, ""); err != nil || !stRoot.IsDir || stRoot.Path != "" {
		t.Fatalf("Stat root = %+v, err = %v; want root dir", stRoot, err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll root error = %v", err)
	}
	if _, err := p.Stat(ctx, "missing.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat missing err = %v; want ErrNotFound", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing err = %v; want ErrNotFound", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put root err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "nil.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "dst.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "exist.txt", strings.NewReader("a"), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put initial error = %v", err)
	}
	if _, err := p.Put(ctx, "exist.txt", strings.NewReader("b"), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}
	if _, err := p.Put(ctx, "badsha.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true, ExpectedSHA256: strings.Repeat("0", 64)}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put ExpectedSHA256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.List(ctx, "exist.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List file err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "dir-for-open"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, _, err := p.Open(ctx, "dir-for-open", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "exist.txt", "moved-sync/exist2.txt"); err != nil {
		t.Fatalf("sync Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "moved-sync/exist2.txt"); err != nil {
		t.Fatalf("Stat after sync Move error = %v", err)
	}

	// 3. 507 Insufficient Storage.
	srv.mu.Lock()
	srv.force507 = true
	srv.mu.Unlock()
	if _, err := p.Put(ctx, "big.bin", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true}); err == nil || !strings.Contains(err.Error(), "507") {
		t.Fatalf("Put under 507 = %v; want 507 error", err)
	}
	srv.mu.Lock()
	srv.force507 = false
	srv.mu.Unlock()

	// 4. Malicious path returned by API listing must be skipped safely without aborting the walk.
	srv.mu.Lock()
	srv.injectBadPath = "disk:/docs/../../escape.txt"
	srv.mu.Unlock()
	listed, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List with traversal path should skip invalid entry, got err = %v", err)
	}
	for _, e := range listed {
		if strings.Contains(e.Path, "..") || strings.Contains(e.Path, "escape") {
			t.Fatalf("hostile path leaked into List output: %+v", e)
		}
	}
	srv.mu.Lock()
	srv.injectBadPath = ""
	srv.mu.Unlock()

	// 4b. Put when post-upload Stat fails must leave Hashes.SHA256 empty (never return unconfirmed client hash).
	srv.mu.Lock()
	srv.failStatOnce = true
	srv.mu.Unlock()
	unconfirmed, err := p.Put(ctx, "no-stat.bin", strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put with failing post-Stat error = %v", err)
	}
	if unconfirmed.Hashes.SHA256 != "" || unconfirmed.Hashes.NativeHash != "" {
		t.Fatalf("expected empty hashes when post-upload Stat fails, got %+v", unconfirmed.Hashes)
	}

	// 4c. Non-recursive Delete rejects non-empty directory; empty dir and recursive=true succeed.
	if err := p.Delete(ctx, "moved-sync", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dir-for-open", false); err != nil {
		t.Fatalf("Delete(empty dir, recursive=false) error = %v", err)
	}
	if err := p.Delete(ctx, "moved-sync", true); err != nil {
		t.Fatalf("Delete(non-empty dir, recursive=true) error = %v", err)
	}

	// 4d. Open(offset > 0) with 200 OK fallback discards offset bytes.
	if _, err := p.Put(ctx, "range200.txt", strings.NewReader("0123456789XYZ"), 13, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put range200.txt error = %v", err)
	}
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc200, _, err := p.Open(ctx, "range200.txt", 10)
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()
	if err != nil {
		t.Fatalf("Open 200 fallback error = %v", err)
	}
	gotTail, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(gotTail) != "XYZ" {
		t.Fatalf("Open 200 fallback = %q; want XYZ", gotTail)
	}

	// 4e. Case-insensitive root_prefix matching in fromDiskPath during List.
	pCase := newTestProvider(t, srv, map[string]string{"root_prefix": "backup"})
	if _, err := pCase.Put(ctx, "note.txt", strings.NewReader("ok"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put case root_prefix error = %v", err)
	}
	srv.mu.Lock()
	srv.upperRootInList = true
	srv.mu.Unlock()
	caseEntries, err := pCase.List(ctx, "", provider.ListOptions{Recursive: false})
	srv.mu.Lock()
	srv.upperRootInList = false
	srv.mu.Unlock()
	if err != nil || len(caseEntries) != 1 || caseEntries[0].Path != "note.txt" {
		t.Fatalf("case-insensitive rootPrefix List = %+v, err = %v; want [note.txt]", caseEntries, err)
	}

	// 5. AllowedHosts for default Yandex Disk vs custom test base_url.
	defaultProd, err := yadisk.New(
		provider.EndpointConfig{ID: "ep-prod", Kind: domain.ProviderYaDisk, Config: map[string]string{}},
		domain.EndpointCredentials{AccessToken: "tok"},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("yadisk.New default error = %v", err)
	}
	defer defaultProd.Close()
	prodHosts := defaultProd.AllowedHosts()
	wantProd := []string{
		"cloud-api.yandex.net:443",
		"oauth.yandex.ru:443",
		"downloader.disk.yandex.ru:443",
		"*.disk.yandex.net:443",
		"*.dst.yandex.net:443",
		"*.storage.yandex.net:443",
	}
	if len(prodHosts) != len(wantProd) {
		t.Fatalf("default AllowedHosts = %v; want %v", prodHosts, wantProd)
	}
	for i := range wantProd {
		if prodHosts[i] != wantProd[i] {
			t.Fatalf("default AllowedHosts[%d] = %q; want %q", i, prodHosts[i], wantProd[i])
		}
	}
	customHosts := p.AllowedHosts()
	if len(customHosts) != 1 || !strings.HasPrefix(customHosts[0], "127.0.0.1:") {
		t.Fatalf("custom AllowedHosts = %v; want single loopback host:port", customHosts)
	}

	// 6. Constructor validation errors.
	badCases := []struct {
		name      string
		cfg       map[string]string
		creds     domain.EndpointCredentials
		transport provider.NetTransport
	}{
		{"nil transport", map[string]string{}, domain.EndpointCredentials{AccessToken: "t"}, nil},
		{"missing token", map[string]string{}, domain.EndpointCredentials{}, srv.transport()},
		{"bad base_url", map[string]string{"base_url": "ftp://bad"}, domain.EndpointCredentials{AccessToken: "t"}, srv.transport()},
		{"bad root_prefix", map[string]string{"root_prefix": "../escape"}, domain.EndpointCredentials{AccessToken: "t"}, srv.transport()},
		{"bad permanently", map[string]string{"permanently": "nope"}, domain.EndpointCredentials{AccessToken: "t"}, srv.transport()},
		{"bad page_limit", map[string]string{"page_limit": "0"}, domain.EndpointCredentials{AccessToken: "t"}, srv.transport()},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := yadisk.New(provider.EndpointConfig{ID: "x", Kind: domain.ProviderYaDisk, Config: tc.cfg}, tc.creds, tc.transport); err == nil {
				t.Fatalf("expected error for case %q", tc.name)
			}
		})
	}
}
