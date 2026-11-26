package koofr_test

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
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/koofr"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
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

type mockNode struct {
	isDir       bool
	data        []byte
	md5         string
	modifiedMs  int64
	contentType string
}

type mockKoofrServer struct {
	mu          sync.Mutex
	srv         *httptest.Server
	mountID     string
	expectUser  string
	expectPass  string
	expectToken string
	spaceTotal  int64
	nodes       map[string]*mockNode // canonical path without leading slash; "" is root
	ignoreRange bool
	mountsCalls atomic.Int32
	noPrimary   bool
}

func newMockKoofrServer(t *testing.T) *mockKoofrServer {
	t.Helper()
	m := &mockKoofrServer{
		mountID:     "mnt-primary-1",
		expectUser:  "alice@koofr.example",
		expectPass:  "app-secret-pass",
		expectToken: "koofr-bearer-token-123",
		spaceTotal:  100 << 30,
		nodes: map[string]*mockNode{
			"": {isDir: true, modifiedMs: time.Now().UTC().UnixMilli()},
		},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockKoofrServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockKoofrServer) checkAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ") == m.expectToken
	}
	u, p, ok := r.BasicAuth()
	return ok && u == m.expectUser && p == m.expectPass
}

func (m *mockKoofrServer) serve(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(r) {
		writeErr(w, http.StatusUnauthorized, "Unauthorized", "invalid credentials")
		return
	}

	if r.Method == http.MethodGet && r.URL.Path == "/api/v2/mounts" {
		m.handleMounts(w)
		return
	}

	apiPrefix := "/api/v2/mounts/" + m.mountID + "/files/"
	contentPrefix := "/content/api/v2/mounts/" + m.mountID + "/files/"

	switch {
	case r.Method == http.MethodGet && r.URL.Path == apiPrefix+"info":
		m.handleInfo(w, r)
	case r.Method == http.MethodGet && r.URL.Path == apiPrefix+"list":
		m.handleList(w, r)
	case r.Method == http.MethodPost && r.URL.Path == apiPrefix+"folder":
		m.handleFolder(w, r)
	case r.Method == http.MethodDelete && r.URL.Path == apiPrefix+"remove":
		m.handleRemove(w, r)
	case r.Method == http.MethodPut && r.URL.Path == apiPrefix+"move":
		m.handleMove(w, r)
	case r.Method == http.MethodGet && r.URL.Path == contentPrefix+"get":
		m.handleGet(w, r)
	case r.Method == http.MethodPost && r.URL.Path == contentPrefix+"put":
		m.handlePut(w, r)
	default:
		writeErr(w, http.StatusNotFound, "NotFound", "unknown route "+r.URL.Path)
	}
}

func (m *mockKoofrServer) handleMounts(w http.ResponseWriter) {
	m.mountsCalls.Add(1)
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.isDir {
			used += int64(len(n.data))
		}
	}
	total := m.spaceTotal
	noPrimary := m.noPrimary
	m.mu.Unlock()

	mounts := []map[string]any{
		{
			"id":         "mnt-secondary-ro",
			"name":       "Shared ReadOnly",
			"type":       "import",
			"isPrimary":  false,
			"online":     true,
			"canWrite":   false,
			"spaceTotal": total,
			"spaceUsed":  0,
		},
		{
			"id":         m.mountID,
			"name":       "Koofr",
			"type":       "device",
			"isPrimary":  !noPrimary,
			"online":     true,
			"canWrite":   true,
			"spaceTotal": total,
			"spaceUsed":  used,
		},
	}
	writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
}

func normalizeKoofrPath(raw string) string {
	trimmed := strings.TrimPrefix(raw, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	return trimmed
}

func (m *mockKoofrServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	key := normalizeKoofrPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	n, ok := m.nodes[key]
	m.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "NotFound", "file not found")
		return
	}
	writeJSON(w, http.StatusOK, nodeToJSON(key, n))
}

func (m *mockKoofrServer) handleList(w http.ResponseWriter, r *http.Request) {
	key := normalizeKoofrPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, ok := m.nodes[key]
	if !ok {
		writeErr(w, http.StatusNotFound, "NotFound", "directory not found")
		return
	}
	if !dir.isDir {
		writeErr(w, http.StatusBadRequest, "InvalidPath", "target is not a directory")
		return
	}

	prefix := ""
	if key != "" {
		prefix = key + "/"
	}
	keys := make([]string, 0)
	for k := range m.nodes {
		if k == "" || k == key {
			continue
		}
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if strings.ContainsRune(rest, '/') {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	files := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		files = append(files, nodeToJSON(k, m.nodes[k]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

func (m *mockKoofrServer) handleFolder(w http.ResponseWriter, r *http.Request) {
	parentKey := normalizeKoofrPath(r.URL.Query().Get("path"))
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		writeErr(w, http.StatusBadRequest, "BadRequest", "missing folder name")
		return
	}

	target := body.Name
	if parentKey != "" {
		target = parentKey + "/" + body.Name
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	parent, ok := m.nodes[parentKey]
	if !ok || !parent.isDir {
		writeErr(w, http.StatusNotFound, "NotFound", "parent not found")
		return
	}
	if _, exists := m.nodes[target]; exists {
		writeErr(w, http.StatusConflict, "AlreadyExists", "already exists")
		return
	}
	m.nodes[target] = &mockNode{
		isDir:      true,
		modifiedMs: time.Now().UTC().UnixMilli(),
	}
	w.WriteHeader(http.StatusCreated)
}

func (m *mockKoofrServer) handleRemove(w http.ResponseWriter, r *http.Request) {
	key := normalizeKoofrPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[key]
	if !ok || key == "" {
		writeErr(w, http.StatusNotFound, "NotFound", "not found")
		return
	}
	if n.isDir {
		prefix := key + "/"
		for k := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				delete(m.nodes, k)
			}
		}
	}
	delete(m.nodes, key)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockKoofrServer) handleMove(w http.ResponseWriter, r *http.Request) {
	srcKey := normalizeKoofrPath(r.URL.Query().Get("path"))
	var body struct {
		To string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.To == "" {
		writeErr(w, http.StatusBadRequest, "BadRequest", "missing destination")
		return
	}
	dstKey := normalizeKoofrPath(body.To)

	m.mu.Lock()
	defer m.mu.Unlock()
	srcNode, ok := m.nodes[srcKey]
	if !ok {
		writeErr(w, http.StatusNotFound, "NotFound", "source not found")
		return
	}
	dstParent := ""
	if idx := strings.LastIndex(dstKey, "/"); idx >= 0 {
		dstParent = dstKey[:idx]
	}
	if p, ok := m.nodes[dstParent]; !ok || !p.isDir {
		writeErr(w, http.StatusNotFound, "NotFound", "destination parent not found")
		return
	}

	if srcNode.isDir {
		prefix := srcKey + "/"
		toMove := make(map[string]*mockNode)
		for k, v := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				toMove[dstKey+"/"+strings.TrimPrefix(k, prefix)] = v
				delete(m.nodes, k)
			}
		}
		for k, v := range toMove {
			m.nodes[k] = v
		}
	}
	m.nodes[dstKey] = srcNode
	delete(m.nodes, srcKey)
	w.WriteHeader(http.StatusOK)
}

func (m *mockKoofrServer) handleGet(w http.ResponseWriter, r *http.Request) {
	key := normalizeKoofrPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	n, ok := m.nodes[key]
	ignoreRange := m.ignoreRange
	var data []byte
	if ok && !n.isDir {
		data = bytes.Clone(n.data)
	}
	m.mu.Unlock()

	if !ok || n.isDir {
		writeErr(w, http.StatusNotFound, "NotFound", "file not found")
		return
	}

	if rng := r.Header.Get("Range"); !ignoreRange && strings.HasPrefix(rng, "bytes=") {
		startStr, _, _ := strings.Cut(strings.TrimPrefix(rng, "bytes="), "-")
		offset, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || offset < 0 || offset >= int64(len(data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := data[offset:]
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(data)-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockKoofrServer) handlePut(w http.ResponseWriter, r *http.Request) {
	parentKey := normalizeKoofrPath(r.URL.Query().Get("path"))
	filename := r.URL.Query().Get("filename")
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if filename == "" {
		writeErr(w, http.StatusBadRequest, "BadRequest", "missing filename")
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BadMultipart", err.Error())
		return
	}
	part, err := mr.NextPart()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BadPart", err.Error())
		return
	}
	data, err := io.ReadAll(part)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ReadError", err.Error())
		return
	}
	// Ensure closing multipart boundary is present (detect aborted uploads).
	if _, nextErr := mr.NextPart(); !errors.Is(nextErr, io.EOF) {
		writeErr(w, http.StatusBadRequest, "TruncatedMultipart", "missing closing boundary")
		return
	}

	target := filename
	if parentKey != "" {
		target = parentKey + "/" + filename
	}

	modMs := time.Now().UTC().UnixMilli()
	if rawMod := r.URL.Query().Get("modified"); rawMod != "" {
		if parsed, parseErr := strconv.ParseInt(rawMod, 10, 64); parseErr == nil && parsed > 0 {
			modMs = parsed
		}
	}

	sum := md5.Sum(data)
	node := &mockNode{
		isDir:       false,
		data:        data,
		md5:         hex.EncodeToString(sum[:]),
		modifiedMs:  modMs,
		contentType: "application/octet-stream",
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.nodes[parentKey]; !ok || !p.isDir {
		writeErr(w, http.StatusNotFound, "NotFound", "parent not found")
		return
	}
	if _, exists := m.nodes[target]; exists && !overwrite {
		writeErr(w, http.StatusConflict, "AlreadyExists", "file exists")
		return
	}
	m.nodes[target] = node
	writeJSON(w, http.StatusOK, nodeToJSON(target, node))
}

func nodeToJSON(key string, n *mockNode) map[string]any {
	typ := "file"
	var size int64
	if n.isDir {
		typ = "dir"
	} else {
		size = int64(len(n.data))
	}
	name := ""
	if key != "" {
		name = path.Base(key)
	}
	return map[string]any{
		"name":        name,
		"type":        typ,
		"modified":    n.modifiedMs,
		"size":        size,
		"contentType": n.contentType,
		"hash":        n.md5,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

func newTestKoofr(t *testing.T, srv *mockKoofrServer, cfgExtra map[string]string, creds domain.EndpointCredentials) provider.StorageProvider {
	t.Helper()
	cfg := map[string]string{
		"base_url": srv.srv.URL,
		"username": srv.expectUser,
	}
	for k, v := range cfgExtra {
		cfg[k] = v
	}
	p, err := koofr.New(
		provider.EndpointConfig{
			ID:     "koofr-1",
			Name:   "Koofr Test",
			Kind:   domain.ProviderKoofr,
			Config: cfg,
		},
		creds,
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("koofr.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestKoofrContractSuite(t *testing.T) {
	srv := newMockKoofrServer(t)
	p := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: srv.expectPass})
	providertest.RunContractSuite(t, p)
}

func TestKoofrAutoMountDiscovery(t *testing.T) {
	ctx := context.Background()
	srv := newMockKoofrServer(t)

	// Omit mount_id -> discovers primary mount automatically and caches it.
	p := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: srv.expectPass})
	if err := p.MkdirAll(ctx, "auto"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, err := p.Stat(ctx, "auto"); err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if srv.mountsCalls.Load() != 1 {
		t.Fatalf("mountsCalls = %d; want 1 (cached mount_id)", srv.mountsCalls.Load())
	}

	// Fallback when no mount has isPrimary=true -> picks online writable mount.
	srv.noPrimary = true
	p2 := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: srv.expectPass})
	if err := p2.Ping(ctx); err != nil {
		t.Fatalf("Ping(fallback mount) error = %v", err)
	}

	// Unknown explicit mount_id -> ErrNotFound on Quota/Ping.
	pBad := newTestKoofr(t, srv, map[string]string{"mount_id": "non-existent-mnt"}, domain.EndpointCredentials{Password: srv.expectPass})
	if err := pBad.Ping(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Ping(bad mount_id) err = %v; want ErrNotFound", err)
	}
}

func TestKoofrBasicAndBearerAuth(t *testing.T) {
	ctx := context.Background()
	srv := newMockKoofrServer(t)

	// Bearer token auth (without username/password).
	pBearer, err := koofr.New(
		provider.EndpointConfig{
			ID:     "koofr-bearer",
			Kind:   domain.ProviderKoofr,
			Config: map[string]string{"base_url": srv.srv.URL},
		},
		domain.EndpointCredentials{AccessToken: srv.expectToken},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("New(bearer) error = %v", err)
	}
	defer pBearer.Close()
	if err := pBearer.Ping(ctx); err != nil {
		t.Fatalf("Ping(bearer) error = %v", err)
	}

	// Wrong Basic password -> fails.
	pWrong := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: "wrong-pass"})
	if err := pWrong.Ping(ctx); err == nil {
		t.Fatal("expected Ping with wrong password to fail")
	}
}

func TestKoofrQuota(t *testing.T) {
	ctx := context.Background()
	srv := newMockKoofrServer(t)
	srv.spaceTotal = 10000
	p := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: srv.expectPass})

	data := bytes.Repeat([]byte("K"), 2500)
	if _, err := p.Put(ctx, "q.bin", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota error = %v", err)
	}
	if q.TotalBytes != 10000 || q.UsedBytes != 2500 || q.FreeBytes != 7500 {
		t.Fatalf("Quota = %+v; want total=10000 used=2500 free=7500", q)
	}

	srv.spaceTotal = 0
	q2, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(unknown) error = %v", err)
	}
	if q2.TotalBytes != -1 || q2.FreeBytes != -1 {
		t.Fatalf("Quota(unknown) = %+v; want TotalBytes=-1 FreeBytes=-1", q2)
	}
}

func TestKoofrCyrillicRangeMoveAndDeleteGuard(t *testing.T) {
	ctx := context.Background()
	srv := newMockKoofrServer(t)
	p := newTestKoofr(t, srv, map[string]string{"root_prefix": "облако/бэкап"}, domain.EndpointCredentials{Password: srv.expectPass})

	payload := []byte("Привет Koofr! 0123456789abcdefghijklmnopqrstuvwxyz")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	rel := "документы/2026/годовой отчёт.txt"
	ent, err := p.Put(ctx, rel, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantHex,
		ModTime:        time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Put(cyrillic) error = %v", err)
	}
	if ent.Hashes.SHA256 != wantHex || ent.Hashes.MD5 == "" {
		t.Fatalf("expected SHA256 and native MD5 hashes; got %+v", ent.Hashes)
	}

	// Overwrite=false refuses existing file.
	if _, err := p.Put(ctx, rel, bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// ExpectedSHA256 mismatch aborts upload cleanly.
	if _, err := p.Put(ctx, "документы/2026/bad.txt", bytes.NewReader([]byte("corrupt")), 7, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(bad sha256) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "документы/2026/bad.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("bad upload should not be stored; Stat err = %v", err)
	}

	// Range read (206 Partial Content).
	rc, _, err := p.Open(ctx, rel, 14)
	if err != nil {
		t.Fatalf("Open(range 206) error = %v", err)
	}
	got206, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got206, payload[14:]) {
		t.Fatalf("range 206 mismatch: got %q want %q err=%v", got206, payload[14:], err)
	}

	// Range read with 200 OK fallback (server ignores Range header).
	srv.ignoreRange = true
	rc2, _, err := p.Open(ctx, rel, 14)
	if err != nil {
		t.Fatalf("Open(200 fallback) error = %v", err)
	}
	got200, err := io.ReadAll(rc2)
	_ = rc2.Close()
	if err != nil || !bytes.Equal(got200, payload[14:]) {
		t.Fatalf("200 fallback mismatch: got %q want %q err=%v", got200, payload[14:], err)
	}

	// Range read past EOF -> 416 returns empty reader.
	srv.ignoreRange = false
	rc3, _, err := p.Open(ctx, rel, int64(len(payload)+10))
	if err != nil {
		t.Fatalf("Open(past EOF) error = %v", err)
	}
	gotEOF, _ := io.ReadAll(rc3)
	_ = rc3.Close()
	if len(gotEOF) != 0 {
		t.Fatalf("expected empty read past EOF; got %d bytes", len(gotEOF))
	}

	// Move across Cyrillic directories.
	dst := "архив/итог.txt"
	if err := p.Move(ctx, rel, dst); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, rel); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("src still exists after move: err=%v", err)
	}
	if st, err := p.Stat(ctx, dst); err != nil || st.Size != int64(len(payload)) {
		t.Fatalf("dst Stat = %+v err=%v", st, err)
	}

	// Non-empty directory Delete(recursive=false) MUST fail with ErrInvalidInput.
	if err := p.Delete(ctx, "архив", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty, false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "архив", true); err != nil {
		t.Fatalf("Delete(non-empty, true) error = %v", err)
	}
	if _, err := p.Stat(ctx, dst); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("dst should be gone after recursive delete; err=%v", err)
	}
}

func TestKoofrConstructorAndAllowedHosts(t *testing.T) {
	tr := &testTransport{rt: &http.Transport{}}
	validCreds := domain.EndpointCredentials{Password: "pw"}
	validCfg := provider.EndpointConfig{
		ID:     "koofr-id",
		Kind:   domain.ProviderKoofr,
		Config: map[string]string{"username": "u@example.com"},
	}

	if _, err := koofr.New(validCfg, validCreds, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil transport) err = %v; want ErrInvalidInput", err)
	}
	if _, err := koofr.New(validCfg, validCreds, &testTransport{returnNil: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil client) err = %v; want ErrInvalidInput", err)
	}
	if _, err := koofr.New(provider.EndpointConfig{ID: "x", Config: map[string]string{}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(no auth) err = %v; want ErrInvalidInput", err)
	}
	badURL := provider.EndpointConfig{ID: "x", Config: map[string]string{"username": "u", "base_url": "ftp://bad"}}
	if _, err := koofr.New(badURL, validCreds, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(bad url) err = %v; want ErrInvalidInput", err)
	}
	badRoot := provider.EndpointConfig{ID: "x", Config: map[string]string{"username": "u", "root_prefix": "../escape"}}
	if _, err := koofr.New(badRoot, validCreds, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("New(bad root) err = %v; want ErrPathTraversal", err)
	}

	p, err := koofr.New(validCfg, validCreds, tr)
	if err != nil {
		t.Fatalf("New(default) error = %v", err)
	}
	defer p.Close()
	if p.ID() != "koofr-id" || p.Kind() != domain.ProviderKoofr {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	if !reflect.DeepEqual(p.AllowedHosts(), []string{"app.koofr.net:443"}) {
		t.Fatalf("AllowedHosts() = %v; want [app.koofr.net:443]", p.AllowedHosts())
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	pCustom, err := koofr.New(
		provider.EndpointConfig{
			ID:     "koofr-http",
			Config: map[string]string{"base_url": "http://koofr.local:8080", "username": "u"},
		},
		validCreds,
		tr,
	)
	if err != nil {
		t.Fatalf("New(custom) error = %v", err)
	}
	defer pCustom.Close()
	if !reflect.DeepEqual(pCustom.AllowedHosts(), []string{"koofr.local:8080"}) {
		t.Fatalf("custom AllowedHosts() = %v; want [koofr.local:8080]", pCustom.AllowedHosts())
	}
}

// --- Audit Regression Tests ---

func TestKoofrPutEarlyHTTPErrorNotMaskedByClosedPipe(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name       string
		statusCode int
		code       string
		wantErr    error
		wantSubstr string
	}{
		{
			name:       "early 409 conflict",
			statusCode: http.StatusConflict,
			code:       "AlreadyExists",
			wantErr:    domain.ErrAlreadyExists,
		},
		{
			name:       "early 403 forbidden",
			statusCode: http.StatusForbidden,
			code:       "Forbidden",
			wantSubstr: "HTTP 403",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v2/mounts" {
					writeJSON(w, http.StatusOK, map[string]any{
						"mounts": []map[string]any{{"id": "m1", "isPrimary": true, "online": true, "canWrite": true}},
					})
					return
				}
				if strings.HasSuffix(r.URL.Path, "/files/put") {
					// Reject immediately WITHOUT draining request body so client pipe closes with io.ErrClosedPipe!
					writeErr(w, tc.statusCode, tc.code, "rejected early")
					return
				}
				writeErr(w, http.StatusNotFound, "NotFound", "missing")
			}))
			defer srv.Close()

			p, err := koofr.New(
				provider.EndpointConfig{
					ID:     "koofr-early",
					Kind:   domain.ProviderKoofr,
					Config: map[string]string{"base_url": srv.URL, "mount_id": "m1"},
				},
				domain.EndpointCredentials{AccessToken: "tok"},
				&testTransport{rt: srv.Client().Transport},
			)
			if err != nil {
				t.Fatalf("koofr.New() error = %v", err)
			}
			defer p.Close()

			// Stream a large payload so the pipe writer is actively blocked when server replies early.
			big := bytes.Repeat([]byte("Z"), 2<<20)
			_, putErr := p.Put(ctx, "file.bin", bytes.NewReader(big), int64(len(big)), provider.PutOptions{Overwrite: true})
			if putErr == nil {
				t.Fatal("expected Put error, got nil")
			}
			if errors.Is(putErr, io.ErrClosedPipe) {
				t.Fatalf("Put masked HTTP %d with io.ErrClosedPipe: %v", tc.statusCode, putErr)
			}
			if tc.wantErr != nil && !errors.Is(putErr, tc.wantErr) {
				t.Fatalf("Put err = %v; want %v", putErr, tc.wantErr)
			}
			if tc.wantSubstr != "" && !strings.Contains(putErr.Error(), tc.wantSubstr) {
				t.Fatalf("Put err = %v; want substring %q", putErr, tc.wantSubstr)
			}
		})
	}
}

func TestKoofrMoveMissingSourceNoOrphanDirsAndMkdir409StatError(t *testing.T) {
	ctx := context.Background()
	srv := newMockKoofrServer(t)
	p := newTestKoofr(t, srv, nil, domain.EndpointCredentials{Password: srv.expectPass})

	// Moving a nonexistent file must fail with ErrNotFound WITHOUT creating target parent directories.
	if err := p.Move(ctx, "does-not-exist.txt", "orphan/sub/dst.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move(missing) err = %v; want ErrNotFound", err)
	}
	if _, err := p.Stat(ctx, "orphan"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move(missing) created orphan target dir! Stat(orphan) err = %v", err)
	}

	// Moving an existing file to itself is a no-op.
	if _, err := p.Put(ctx, "stay.txt", bytes.NewReader([]byte("ok")), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.Move(ctx, "stay.txt", "stay.txt"); err != nil {
		t.Fatalf("Move(self) error = %v", err)
	}

	// mkdirFullRel on HTTP 409 must propagate statPath error instead of swallowing it.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/files/folder"):
			writeErr(w, http.StatusConflict, "AlreadyExists", "conflict")
		case strings.HasSuffix(r.URL.Path, "/files/info"):
			writeErr(w, http.StatusInternalServerError, "ServerError", "stat boom")
		default:
			writeErr(w, http.StatusNotFound, "NotFound", "unknown")
		}
	}))
	defer errSrv.Close()

	pErr, err := koofr.New(
		provider.EndpointConfig{
			ID:     "koofr-409",
			Kind:   domain.ProviderKoofr,
			Config: map[string]string{"base_url": errSrv.URL, "mount_id": "m1"},
		},
		domain.EndpointCredentials{AccessToken: "tok"},
		&testTransport{rt: errSrv.Client().Transport},
	)
	if err != nil {
		t.Fatalf("koofr.New() error = %v", err)
	}
	defer pErr.Close()

	if err := pErr.MkdirAll(ctx, "dir/sub"); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("MkdirAll(409 + stat 500) err = %v; want HTTP 500 error", err)
	}
}

func TestKoofrListRejectsHostileChildNames(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/files/list") {
			writeJSON(w, http.StatusOK, map[string]any{
				"files": []map[string]any{
					{"name": "good.txt", "type": "file", "size": 4, "modified": 1700000000000},
					{"name": "../escape.txt", "type": "file", "size": 4},
					{"name": "nested/slash.txt", "type": "file", "size": 4},
					{"name": `back\slash.txt`, "type": "file", "size": 4},
					{"name": ".", "type": "dir"},
					{"name": "..", "type": "dir"},
					{"name": "CON.txt", "type": "file", "size": 4},
				},
			})
			return
		}
		writeErr(w, http.StatusNotFound, "NotFound", "missing")
	}))
	defer srv.Close()

	p, err := koofr.New(
		provider.EndpointConfig{
			ID:     "koofr-hostile",
			Kind:   domain.ProviderKoofr,
			Config: map[string]string{"base_url": srv.URL, "mount_id": "m1"},
		},
		domain.EndpointCredentials{AccessToken: "tok"},
		&testTransport{rt: srv.Client().Transport},
	)
	if err != nil {
		t.Fatalf("koofr.New() error = %v", err)
	}
	defer p.Close()

	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "good.txt" {
		t.Fatalf("List() = %+v; want only [good.txt]", entries)
	}
}
