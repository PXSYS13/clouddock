package hidrive

import (
	"bytes"
	"context"
	"crypto/sha1"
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
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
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

type mockHiDriveNode struct {
	id      string
	typ     string // "dir" or "file"
	data    []byte
	mtime   int64
	chash   string
	hostile []hidriveMeta // optional injected hostile/extra members when listing this dir
}

type mockHiDriveServer struct {
	t   *testing.T
	srv *httptest.Server

	mu           sync.Mutex
	nextID       int
	nodes        map[string]*mockHiDriveNode
	validToken   string
	refreshToken string
	clientID     string
	clientSecret string
	tokenSeq     int
	spaceTotal   int64
	ignoreRange  bool
	failRefresh  bool

	refreshCalls atomic.Int64
	moveCalls    atomic.Int64
}

func newMockHiDriveServer(t *testing.T) *mockHiDriveServer {
	t.Helper()
	m := &mockHiDriveServer{
		t:            t,
		nextID:       1,
		nodes:        make(map[string]*mockHiDriveNode),
		validToken:   "hd-access-1",
		refreshToken: "hd-refresh-1",
		clientID:     "hd-client-id",
		clientSecret: "hd-client-secret",
		tokenSeq:     1,
		spaceTotal:   50 << 30,
	}
	now := time.Now().UTC().Unix()
	m.nodes["/"] = &mockHiDriveNode{id: "root", typ: "dir", mtime: now}
	m.nodes["/users"] = &mockHiDriveNode{id: "d-users", typ: "dir", mtime: now}
	m.nodes["/users/me"] = &mockHiDriveNode{id: "d-me", typ: "dir", mtime: now}

	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockHiDriveServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockHiDriveServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url": m.srv.URL + "/2.1",
		"token_url":    m.srv.URL + "/oauth2/token",
		"client_id":    m.clientID,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	c := domain.EndpointCredentials{
		AccessToken:  m.validToken,
		RefreshToken: m.refreshToken,
		ClientSecret: m.clientSecret,
		TokenExpiry:  time.Now().Add(time.Hour).Unix(),
	}
	if creds != nil {
		c = *creds
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-hidrive-test",
		Name:   "HiDrive Test",
		Kind:   domain.ProviderHiDrive,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func (m *mockHiDriveServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" {
		m.handleToken(w, r)
		return
	}
	if !m.checkAuth(r) {
		writeHiDriveError(w, http.StatusUnauthorized, "401", "unauthorized")
		return
	}

	switch {
	case r.URL.Path == "/2.1/user/me" && r.Method == http.MethodGet:
		m.handleUserMe(w)
	case r.URL.Path == "/2.1/meta" && r.Method == http.MethodGet:
		m.handleMeta(w, r)
	case r.URL.Path == "/2.1/dir":
		m.handleDir(w, r)
	case r.URL.Path == "/2.1/file":
		m.handleFile(w, r)
	case r.URL.Path == "/2.1/file/move" && r.Method == http.MethodPost:
		m.handleMove(w, r, "file")
	case r.URL.Path == "/2.1/dir/move" && r.Method == http.MethodPost:
		m.handleMove(w, r, "dir")
	default:
		writeHiDriveError(w, http.StatusNotFound, "404", "unknown endpoint "+r.URL.Path)
	}
}

func (m *mockHiDriveServer) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	want := "Bearer " + m.validToken
	m.mu.Unlock()
	return r.Header.Get("Authorization") == want
}

func (m *mockHiDriveServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "invalid_request"})
		return
	}
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRefresh {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_grant",
			"error_description": "refresh token revoked",
		})
		return
	}
	if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != m.refreshToken {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_grant",
			"error_description": "invalid refresh token",
		})
		return
	}
	if m.clientID != "" && r.Form.Get("client_id") != m.clientID {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if m.clientSecret != "" && r.Form.Get("client_secret") != m.clientSecret {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}

	m.refreshCalls.Add(1)
	m.tokenSeq++
	m.validToken = fmt.Sprintf("hd-access-%d", m.tokenSeq)
	m.refreshToken = fmt.Sprintf("hd-refresh-%d", m.tokenSeq)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  m.validToken,
		"refresh_token": m.refreshToken,
		"expires_in":    3600,
		"token_type":    "Bearer",
	})
}

func (m *mockHiDriveServer) handleUserMe(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if n.typ == "file" {
			used += int64(len(n.data))
		}
	}
	total := m.spaceTotal
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, userMeResponse{
		Account:    "hidrive-user",
		SpaceTotal: total,
		SpaceUsed:  used,
	})
}

func (m *mockHiDriveServer) handleMeta(w http.ResponseWriter, r *http.Request) {
	p := normalizeMockPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	node, ok := m.nodes[p]
	m.mu.Unlock()
	if !ok {
		writeHiDriveError(w, http.StatusNotFound, "404", "not found: "+p)
		return
	}
	writeJSON(w, http.StatusOK, m.nodeToMeta(p, node))
}

func (m *mockHiDriveServer) handleDir(w http.ResponseWriter, r *http.Request) {
	p := normalizeMockPath(r.URL.Query().Get("path"))
	m.mu.Lock()
	defer m.mu.Unlock()

	switch r.Method {
	case http.MethodGet:
		node, ok := m.nodes[p]
		if !ok {
			writeHiDriveError(w, http.StatusNotFound, "404", "dir not found: "+p)
			return
		}
		if node.typ != "dir" {
			writeHiDriveError(w, http.StatusBadRequest, "400", "not a directory: "+p)
			return
		}
		members := make([]hidriveMeta, 0)
		for np, child := range m.nodes {
			if np == p {
				continue
			}
			if mockParent(np) == p {
				members = append(members, m.nodeToMeta(np, child))
			}
		}
		sort.Slice(members, func(i, j int) bool { return members[i].Name < members[j].Name })
		members = append(members, node.hostile...)

		writeJSON(w, http.StatusOK, hidriveDirResponse{
			ID:      node.id,
			Name:    mockBase(p),
			Type:    "dir",
			Members: members,
		})

	case http.MethodPost:
		if _, exists := m.nodes[p]; exists {
			writeHiDriveError(w, http.StatusConflict, "409", "already exists: "+p)
			return
		}
		parent := mockParent(p)
		parentNode, parentOK := m.nodes[parent]
		if !parentOK || parentNode.typ != "dir" {
			writeHiDriveError(w, http.StatusNotFound, "404", "parent dir missing: "+parent)
			return
		}
		m.nextID++
		node := &mockHiDriveNode{
			id:    fmt.Sprintf("dir-%d", m.nextID),
			typ:   "dir",
			mtime: time.Now().UTC().Unix(),
		}
		m.nodes[p] = node
		writeJSON(w, http.StatusCreated, m.nodeToMeta(p, node))

	case http.MethodDelete:
		node, ok := m.nodes[p]
		if !ok {
			writeHiDriveError(w, http.StatusNotFound, "404", "dir not found: "+p)
			return
		}
		if node.typ != "dir" {
			writeHiDriveError(w, http.StatusBadRequest, "400", "not a dir")
			return
		}
		recursive := r.URL.Query().Get("recursive") == "true"
		prefix := p + "/"
		if p == "/" {
			prefix = "/"
		}
		hasChildren := false
		for np := range m.nodes {
			if np != p && strings.HasPrefix(np, prefix) {
				hasChildren = true
				break
			}
		}
		if hasChildren && !recursive {
			writeHiDriveError(w, http.StatusBadRequest, "400", "directory not empty")
			return
		}
		for np := range m.nodes {
			if np == p || (recursive && strings.HasPrefix(np, prefix)) {
				delete(m.nodes, np)
			}
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeHiDriveError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
	}
}

func (m *mockHiDriveServer) handleFile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p := normalizeMockPath(r.URL.Query().Get("path"))
		m.mu.Lock()
		node, ok := m.nodes[p]
		ignoreRange := m.ignoreRange
		var data []byte
		if ok {
			data = append([]byte(nil), node.data...)
		}
		m.mu.Unlock()

		if !ok {
			writeHiDriveError(w, http.StatusNotFound, "404", "file not found")
			return
		}
		if node.typ != "file" {
			writeHiDriveError(w, http.StatusBadRequest, "400", "is a directory")
			return
		}

		rangeHdr := r.Header.Get("Range")
		if rangeHdr != "" && !ignoreRange {
			var start int64
			if _, err := fmt.Sscanf(rangeHdr, "bytes=%d-", &start); err != nil || start < 0 {
				writeHiDriveError(w, http.StatusRequestedRangeNotSatisfiable, "416", "invalid range")
				return
			}
			if start >= int64(len(data)) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
				writeHiDriveError(w, http.StatusRequestedRangeNotSatisfiable, "416", "range past EOF")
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

	case http.MethodPost:
		dir := normalizeMockPath(r.URL.Query().Get("dir"))
		name := r.URL.Query().Get("name")
		onExist := r.URL.Query().Get("on_exist")
		if name == "" || strings.Contains(name, "/") {
			writeHiDriveError(w, http.StatusBadRequest, "400", "invalid file name")
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			// Client aborted stream (e.g., SHA-256 mismatch); do NOT commit or overwrite.
			writeHiDriveError(w, http.StatusBadRequest, "400", "upload aborted: "+err.Error())
			return
		}

		targetPath := path.Join(dir, name)
		m.mu.Lock()
		defer m.mu.Unlock()

		dirNode, dirOK := m.nodes[dir]
		if !dirOK || dirNode.typ != "dir" {
			writeHiDriveError(w, http.StatusNotFound, "404", "parent dir missing: "+dir)
			return
		}
		if existing, exists := m.nodes[targetPath]; exists {
			if existing.typ == "dir" {
				writeHiDriveError(w, http.StatusConflict, "409", "destination is a directory")
				return
			}
			if onExist == "fail" {
				writeHiDriveError(w, http.StatusConflict, "409", "file already exists")
				return
			}
		}

		mtime := time.Now().UTC().Unix()
		if rawMT := r.URL.Query().Get("mtime"); rawMT != "" {
			if v, parseErr := strconv.ParseInt(rawMT, 10, 64); parseErr == nil && v > 0 {
				mtime = v
			}
		}
		sum := sha1.Sum(data)
		m.nextID++
		node := &mockHiDriveNode{
			id:    fmt.Sprintf("file-%d", m.nextID),
			typ:   "file",
			data:  data,
			mtime: mtime,
			chash: hex.EncodeToString(sum[:]),
		}
		m.nodes[targetPath] = node
		writeJSON(w, http.StatusCreated, m.nodeToMeta(targetPath, node))

	case http.MethodDelete:
		p := normalizeMockPath(r.URL.Query().Get("path"))
		m.mu.Lock()
		defer m.mu.Unlock()
		node, ok := m.nodes[p]
		if !ok {
			writeHiDriveError(w, http.StatusNotFound, "404", "file not found")
			return
		}
		if node.typ != "file" {
			writeHiDriveError(w, http.StatusBadRequest, "400", "not a file")
			return
		}
		delete(m.nodes, p)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeHiDriveError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
	}
}

func (m *mockHiDriveServer) handleMove(w http.ResponseWriter, r *http.Request, expectType string) {
	src := normalizeMockPath(r.URL.Query().Get("src"))
	dst := normalizeMockPath(r.URL.Query().Get("dst"))
	onExist := r.URL.Query().Get("on_exist")

	m.mu.Lock()
	defer m.mu.Unlock()

	srcNode, ok := m.nodes[src]
	if !ok {
		writeHiDriveError(w, http.StatusNotFound, "404", "src not found")
		return
	}
	if srcNode.typ != expectType {
		writeHiDriveError(w, http.StatusBadRequest, "400", "type mismatch on move")
		return
	}
	dstParent := mockParent(dst)
	if dp, okParent := m.nodes[dstParent]; !okParent || dp.typ != "dir" {
		writeHiDriveError(w, http.StatusNotFound, "404", "dst parent missing")
		return
	}
	if _, dstExists := m.nodes[dst]; dstExists && onExist != "overwrite" {
		writeHiDriveError(w, http.StatusConflict, "409", "dst exists")
		return
	}

	m.moveCalls.Add(1)
	if expectType == "file" {
		m.nodes[dst] = srcNode
		delete(m.nodes, src)
		writeJSON(w, http.StatusOK, m.nodeToMeta(dst, srcNode))
		return
	}

	srcPrefix := src + "/"
	toMove := make(map[string]*mockHiDriveNode)
	for np, n := range m.nodes {
		if np == src || strings.HasPrefix(np, srcPrefix) {
			toMove[np] = n
		}
	}
	for np := range toMove {
		delete(m.nodes, np)
	}
	for np, n := range toMove {
		newPath := dst + strings.TrimPrefix(np, src)
		m.nodes[newPath] = n
	}
	writeJSON(w, http.StatusOK, m.nodeToMeta(dst, srcNode))
}

func (m *mockHiDriveServer) nodeToMeta(p string, n *mockHiDriveNode) hidriveMeta {
	return hidriveMeta{
		ID:    n.id,
		Name:  mockBase(p),
		Type:  n.typ,
		Size:  int64(len(n.data)),
		MTime: n.mtime,
		CHash: n.chash,
		Path:  p,
	}
}

func normalizeMockPath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	return "/" + strings.Trim(p, "/")
}

func mockParent(p string) string {
	if p == "/" {
		return ""
	}
	d := path.Dir(p)
	if d == "." {
		return "/"
	}
	return d
}

func mockBase(p string) string {
	if p == "/" {
		return ""
	}
	return path.Base(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeHiDriveError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"code": code,
		"msg":  msg,
	})
}

func TestHiDriveContractSuite(t *testing.T) {
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, nil, nil)
	providertest.RunContractSuite(t, p)
}

func TestHiDriveContractSuite_WithRootPrefix(t *testing.T) {
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, map[string]string{
		"root_prefix": "users/me",
	}, nil)
	providertest.RunContractSuite(t, p)
}

func TestHiDriveOAuthRefreshAnd401Retry(t *testing.T) {
	ctx := context.Background()

	t.Run("ProactiveRefreshWithin30sSkew", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		p := m.newProvider(t, nil, &domain.EndpointCredentials{
			AccessToken:  "stale-access",
			RefreshToken: m.refreshToken,
			ClientSecret: m.clientSecret,
			TokenExpiry:  time.Now().Add(10 * time.Second).Unix(), // inside 30s skew
		})

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping with expiring token error = %v", err)
		}
		if got := m.refreshCalls.Load(); got != 1 {
			t.Fatalf("refreshCalls = %d; want 1", got)
		}
	})

	t.Run("401RetryAndErrorPropagation", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		p := m.newProvider(t, nil, nil)

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("initial Ping error = %v", err)
		}

		// Server rotates token -> client gets 401 -> refreshes once -> succeeds.
		m.mu.Lock()
		m.validToken = "server-rotated-token"
		m.mu.Unlock()

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping after 401 refresh error = %v", err)
		}
		if got := m.refreshCalls.Load(); got != 1 {
			t.Fatalf("refreshCalls = %d; want 1", got)
		}

		// Now fail refresh endpoint and invalidate token -> refresh error must propagate.
		m.mu.Lock()
		m.validToken = "server-rotated-again"
		m.failRefresh = true
		m.mu.Unlock()

		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "refresh token revoked") {
			t.Fatalf("expected propagated refresh error, got %v", err)
		}
	})

	t.Run("401WithoutRefreshTokenFails", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		p := m.newProvider(t, nil, &domain.EndpointCredentials{
			AccessToken: "wrong-token",
		})
		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "refresh_token") {
			t.Fatalf("expected direct HTTP 401 error without refresh masking, got %v", err)
		}
		if got := m.refreshCalls.Load(); got != 0 {
			t.Fatalf("refreshCalls = %d; want 0 in static token mode", got)
		}
	})
}

func TestHiDriveQuota(t *testing.T) {
	ctx := context.Background()
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, nil, nil)

	payload := bytes.Repeat([]byte("H"), 4096)
	if _, err := p.Put(ctx, "quota.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != 50<<30 || q.UsedBytes != 4096 || q.FreeBytes != (50<<30)-4096 {
		t.Fatalf("Quota() = %+v; unexpected values", q)
	}

	// Unlimited / unknown quota when space_total <= 0
	m.mu.Lock()
	m.spaceTotal = 0
	m.mu.Unlock()
	q2, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() unlimited error = %v", err)
	}
	if q2.TotalBytes != -1 || q2.FreeBytes != -1 || q2.UsedBytes != 4096 {
		t.Fatalf("Quota() unlimited = %+v", q2)
	}
}

func TestHiDriveStatListDepthAndHostileNames(t *testing.T) {
	ctx := context.Background()
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, nil, nil)

	payload := []byte("кириллица и sha1 chash")
	wantSHA1 := sha1.Sum(payload)
	if _, err := p.Put(ctx, "каталог/вложенный/отчёт.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	st, err := p.Stat(ctx, "каталог/вложенный/отчёт.txt")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if st.IsDir || st.Hashes.NativeAlgo != domain.HashSHA1 || st.Hashes.NativeHash != hex.EncodeToString(wantSHA1[:]) {
		t.Fatalf("unexpected Stat entry: %+v", st)
	}

	// Inject hostile member names and symlink into root listing.
	m.mu.Lock()
	m.nodes["/"].hostile = []hidriveMeta{
		{ID: "bad1", Name: "../escape.txt", Type: "file", Size: 10},
		{ID: "bad2", Name: "sub/injected.txt", Type: "file", Size: 10},
		{ID: "bad3", Name: `bad\name.txt`, Type: "file", Size: 10},
		{ID: "bad4", Name: "CON.txt", Type: "file", Size: 10},
		{ID: "bad5", Name: "symlink-entry", Type: "symlink", Size: 0},
	}
	m.mu.Unlock()

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 0})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	for _, e := range all {
		if strings.Contains(e.Path, "..") || strings.Contains(e.Path, "injected") || strings.Contains(e.Path, "CON") || strings.Contains(e.Path, "symlink") {
			t.Fatalf("hostile entry leaked into List: %+v", e)
		}
	}

	// Verify MaxDepth=1 returns only immediate children of "каталог"
	depth1, err := p.List(ctx, "каталог", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List MaxDepth=1 error = %v", err)
	}
	if len(depth1) != 1 || depth1[0].Path != "каталог/вложенный" {
		t.Fatalf("List MaxDepth=1 = %+v; want [каталог/вложенный]", depth1)
	}

	// Verify MaxDepth=2 includes file inside "каталог/вложенный"
	depth2, err := p.List(ctx, "каталог", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	if len(depth2) != 2 {
		t.Fatalf("List MaxDepth=2 = %+v; want 2 entries", depth2)
	}

	// Verify MaxDepth < 0 is unlimited
	negDepth, err := p.List(ctx, "каталог", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil {
		t.Fatalf("List MaxDepth=-1 error = %v", err)
	}
	if len(negDepth) != 2 {
		t.Fatalf("List MaxDepth=-1 = %+v; want 2 entries", negDepth)
	}
}

func TestHiDriveOpenRange200And416(t *testing.T) {
	ctx := context.Background()
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, nil, nil)

	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if _, err := p.Put(ctx, "media/видео.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Reject negative offset, root open, and dir open
	if _, _, err := p.Open(ctx, "media/видео.bin", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(-1) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "media", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}

	// 206 Partial Content
	rc, entry, err := p.Open(ctx, "media/видео.bin", 10)
	if err != nil {
		t.Fatalf("Open(10) 206 error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "ABCDEFGHIJKLMNOPQRSTUVWXYZ" || entry.Size != int64(len(payload)) {
		t.Fatalf("Open(10) got %q size=%d", got, entry.Size)
	}

	// 416 Past-EOF returns empty ReadCloser
	rcEOF, entryEOF, err := p.Open(ctx, "media/видео.bin", int64(len(payload))+100)
	if err != nil {
		t.Fatalf("Open past EOF error = %v", err)
	}
	gotEOF, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(gotEOF) != 0 || entryEOF.Size != int64(len(payload)) {
		t.Fatalf("Open past EOF got %d bytes, size=%d", len(gotEOF), entryEOF.Size)
	}

	// 200 OK skip fallback
	m.mu.Lock()
	m.ignoreRange = true
	m.mu.Unlock()
	rc200, _, err := p.Open(ctx, "media/видео.bin", 12)
	if err != nil {
		t.Fatalf("Open(12) 200 fallback error = %v", err)
	}
	got200, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(got200) != string(payload[12:]) {
		t.Fatalf("Open(12) 200 fallback got %q; want %q", got200, payload[12:])
	}
}

func TestHiDrivePutIntegrityStreamingAndMkdirConflict(t *testing.T) {
	ctx := context.Background()
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, map[string]string{
		"upload_buffer_limit": "64",
	}, nil)

	// Buffered path: ExpectedSHA256 mismatch aborts before uploading
	orig := []byte("original-safe-content")
	if _, err := p.Put(ctx, "safe.txt", bytes.NewReader(orig), int64(len(orig)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put orig error = %v", err)
	}
	_, err := p.Put(ctx, "safe.txt", strings.NewReader("corrupted"), 9, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("buffered Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}

	// Streaming path (> 64 bytes): ExpectedSHA256 mismatch aborts chunked upload BEFORE commit!
	streamBad := bytes.Repeat([]byte("X"), 256)
	_, err = p.Put(ctx, "safe.txt", bytes.NewReader(streamBad), int64(len(streamBad)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("1", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("streaming Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}
	// Verify original file was NOT overwritten!
	rc, _, err := p.Open(ctx, "safe.txt", 0)
	if err != nil {
		t.Fatalf("Open safe.txt after failed puts error = %v", err)
	}
	gotSafe, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotSafe, orig) {
		t.Fatalf("safe.txt was overwritten! got %q want %q", gotSafe, orig)
	}

	// Streaming path (> 64 bytes): valid SHA-256 succeeds
	streamGood := bytes.Repeat([]byte("HIDRIVE-STREAM-"), 20) // 300 bytes
	goodSum := sha256.Sum256(streamGood)
	ent, err := p.Put(ctx, "deep/nested/stream.bin", bytes.NewReader(streamGood), -1, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(goodSum[:]),
	})
	if err != nil {
		t.Fatalf("streaming Put valid error = %v", err)
	}
	if ent.Size != int64(len(streamGood)) || ent.Hashes.SHA256 != hex.EncodeToString(goodSum[:]) {
		t.Fatalf("unexpected streaming Put entry: %+v", ent)
	}

	// Overwrite=false returns ErrAlreadyExists
	if _, err := p.Put(ctx, "safe.txt", strings.NewReader("new"), 3, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// MkdirAll 409 Conflict: idempotent on existing dir, fails on existing file
	if err := p.MkdirAll(ctx, "deep/nested"); err != nil {
		t.Fatalf("MkdirAll idempotent 409 error = %v", err)
	}
	if err := p.MkdirAll(ctx, "safe.txt/child"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll over existing file err = %v; want ErrAlreadyExists", err)
	}
}

func TestHiDriveDeleteAndMove(t *testing.T) {
	ctx := context.Background()
	m := newMockHiDriveServer(t)
	p := m.newProvider(t, map[string]string{
		"root_prefix": "users/me",
	}, nil)

	// Refuse root delete
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root recursive err = %v; want ErrInvalidInput", err)
	}

	if _, err := p.Put(ctx, "проекты/2026/план.txt", strings.NewReader("v1"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Refuse non-empty directory delete when recursive=false
	if err := p.Delete(ctx, "проекты", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty dir err = %v; want ErrInvalidInput", err)
	}

	// Move file into new nested directory
	if err := p.Move(ctx, "проекты/2026/план.txt", "архив/новый/план-финал.txt"); err != nil {
		t.Fatalf("Move file error = %v", err)
	}
	if _, err := p.Stat(ctx, "проекты/2026/план.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("source file should be gone, err = %v", err)
	}
	if _, err := p.Stat(ctx, "архив/новый/план-финал.txt"); err != nil {
		t.Fatalf("moved file stat error = %v", err)
	}

	// Move directory into itself rejected
	if err := p.Move(ctx, "архив", "архив/внутрь"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move dir into itself err = %v; want ErrInvalidInput", err)
	}

	// Move entire directory
	if err := p.Move(ctx, "архив", "готово/архив2"); err != nil {
		t.Fatalf("Move dir error = %v", err)
	}
	if _, err := p.Stat(ctx, "готово/архив2/новый/план-финал.txt"); err != nil {
		t.Fatalf("moved dir child stat error = %v", err)
	}
	if m.moveCalls.Load() < 2 {
		t.Fatalf("expected >= 2 move calls, got %d", m.moveCalls.Load())
	}

	// Delete empty dir succeeds with recursive=false
	if err := p.Delete(ctx, "проекты/2026", false); err != nil {
		t.Fatalf("Delete empty dir error = %v", err)
	}
	// Delete non-empty tree succeeds with recursive=true
	if err := p.Delete(ctx, "готово", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "готово/архив2/новый/план-финал.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted tree child still exists: %v", err)
	}
}

func TestHiDriveConstructorValidationAndAllowedHosts(t *testing.T) {
	m := newMockHiDriveServer(t)
	tr := m.transport()
	validCreds := domain.EndpointCredentials{AccessToken: "tok"}

	// Default AllowedHosts
	pDef, err := New(provider.EndpointConfig{
		ID:   "ep-hd-default",
		Kind: domain.ProviderHiDrive,
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New default error = %v", err)
	}
	defer func() { _ = pDef.Close() }()

	if pDef.ID() != "ep-hd-default" || pDef.Kind() != domain.ProviderHiDrive {
		t.Fatalf("ID/Kind mismatch: %q %q", pDef.ID(), pDef.Kind())
	}
	wantDefaultHosts := []string{"api.hidrive.strato.com:443", "my.hidrive.com:443"}
	if !reflect.DeepEqual(pDef.AllowedHosts(), wantDefaultHosts) {
		t.Fatalf("default AllowedHosts() = %v; want %v", pDef.AllowedHosts(), wantDefaultHosts)
	}
	caps := pDef.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Custom AllowedHosts
	pCustom, err := New(provider.EndpointConfig{
		ID:   "ep-hd-custom",
		Kind: domain.ProviderHiDrive,
		Config: map[string]string{
			"api_base_url": "https://api.custom.local:8443/2.1",
			"token_url":    "https://auth.custom.local:9443/oauth2/token",
		},
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New custom error = %v", err)
	}
	defer func() { _ = pCustom.Close() }()
	wantCustomHosts := []string{"api.custom.local:8443", "auth.custom.local:9443"}
	if !reflect.DeepEqual(pCustom.AllowedHosts(), wantCustomHosts) {
		t.Fatalf("custom AllowedHosts() = %v; want %v", pCustom.AllowedHosts(), wantCustomHosts)
	}

	invalidCases := []struct {
		name  string
		cfg   map[string]string
		creds domain.EndpointCredentials
		tr    provider.NetTransport
	}{
		{"nil transport", nil, validCreds, nil},
		{"missing tokens", nil, domain.EndpointCredentials{}, tr},
		{"bad api_base_url scheme", map[string]string{"api_base_url": "ftp://bad.host"}, validCreds, tr},
		{"api_base_url userinfo", map[string]string{"api_base_url": "https://u:p@api.hidrive.strato.com/2.1"}, validCreds, tr},
		{"bad token_url", map[string]string{"token_url": "://bad"}, validCreds, tr},
		{"bad root_prefix", map[string]string{"root_prefix": "../escape"}, validCreds, tr},
		{"bad upload_buffer_limit", map[string]string{"upload_buffer_limit": "0"}, validCreds, tr},
		{"upload_buffer_limit exceeds cap", map[string]string{"upload_buffer_limit": strconv.FormatInt((64<<20)+1, 10)}, validCreds, tr},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(provider.EndpointConfig{ID: "ep", Kind: domain.ProviderHiDrive, Config: tc.cfg}, tc.creds, tc.tr)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Exact upper cap (64 MiB) must be accepted.
	pCap, err := New(provider.EndpointConfig{
		ID:     "ep-hd-cap",
		Kind:   domain.ProviderHiDrive,
		Config: map[string]string{"upload_buffer_limit": strconv.FormatInt(64<<20, 10)},
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New at exact upload_buffer_limit cap error = %v", err)
	}
	_ = pCap.Close()
}

func TestHiDriveRemediationRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("PutRejectsCorruptJSONBody", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodPost {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id": "truncated-json`)
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-hd-badjson",
			Kind: domain.ProviderHiDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/2.1",
				"token_url":    srv.URL + "/oauth2/token",
			},
		}, domain.EndpointCredentials{AccessToken: m.validToken}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		if _, err := p.Put(ctx, "corrupt.txt", strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true}); err == nil {
			t.Fatal("expected JSON decode error on corrupt 2xx Put body, got nil")
		}
	})

	t.Run("PutCHashMismatchDeletesRemoteFile", func(t *testing.T) {
		var deletedPath atomic.Value
		deletedPath.Store("")

		m := newMockHiDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodPost {
				data, _ := io.ReadAll(r.Body)
				writeJSON(w, http.StatusCreated, hidriveMeta{
					ID:    "f-corrupt",
					Name:  r.URL.Query().Get("name"),
					Type:  "file",
					Size:  int64(len(data)),
					CHash: strings.Repeat("0", 40),
				})
				return
			}
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodDelete {
				deletedPath.Store(r.URL.Query().Get("path"))
				w.WriteHeader(http.StatusNoContent)
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-hd-chash",
			Kind: domain.ProviderHiDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/2.1",
				"token_url":    srv.URL + "/oauth2/token",
			},
		}, domain.EndpointCredentials{AccessToken: m.validToken}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		_, putErr := p.Put(ctx, "bad-chash.bin", strings.NewReader("hello"), 5, provider.PutOptions{Overwrite: true})
		if !errors.Is(putErr, domain.ErrInvalidInput) || !strings.Contains(putErr.Error(), "chash") {
			t.Fatalf("expected chash integrity error, got %v", putErr)
		}
		if got := deletedPath.Load().(string); got != "/bad-chash.bin" {
			t.Fatalf("expected best-effort delete of /bad-chash.bin, got %q", got)
		}
	})

	t.Run("PutSizeMismatchReturnsError", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodPost {
				_, _ = io.Copy(io.Discard, r.Body)
				writeJSON(w, http.StatusCreated, hidriveMeta{
					ID:   "f-zero",
					Name: r.URL.Query().Get("name"),
					Type: "file",
					Size: 0, // server stored 0 bytes for non-empty upload
				})
				return
			}
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-hd-size",
			Kind: domain.ProviderHiDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/2.1",
				"token_url":    srv.URL + "/oauth2/token",
			},
		}, domain.EndpointCredentials{AccessToken: m.validToken}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		_, putErr := p.Put(ctx, "short.bin", strings.NewReader("non-empty"), 9, provider.PutOptions{Overwrite: true})
		if !errors.Is(putErr, domain.ErrInvalidInput) || !strings.Contains(putErr.Error(), "size mismatch") {
			t.Fatalf("expected size mismatch error, got %v", putErr)
		}
	})

	t.Run("MapHiDriveErrorScrubsURLQueries", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Status:     "403 Forbidden",
			Body:       io.NopCloser(strings.NewReader(`{"code":"403","msg":"denied https://api.hidrive.strato.com/2.1/file?access_token=SECRET_HD_TOK"}`)),
		}
		err := mapHiDriveError("open", resp)
		if strings.Contains(err.Error(), "SECRET_HD_TOK") || strings.Contains(err.Error(), "access_token") {
			t.Fatalf("mapHiDriveError leaked query secret: %v", err)
		}
	})

	t.Run("Open200OKSkipPrematureEOF", func(t *testing.T) {
		m := newMockHiDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/2.1/meta" {
				writeJSON(w, http.StatusOK, hidriveMeta{ID: "f1", Name: "trunc.bin", Type: "file", Size: 100})
				return
			}
			if r.URL.Path == "/2.1/file" && r.Method == http.MethodGet {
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
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-hd-trunc",
			Kind: domain.ProviderHiDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/2.1",
				"token_url":    srv.URL + "/oauth2/token",
			},
		}, domain.EndpointCredentials{AccessToken: m.validToken}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		_, _, openErr := p.Open(ctx, "trunc.bin", 50)
		if !errors.Is(openErr, io.ErrUnexpectedEOF) {
			t.Fatalf("Open 200-OK premature EOF err = %v; want io.ErrUnexpectedEOF", openErr)
		}
	})
}
