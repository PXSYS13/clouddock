package gdrive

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
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

type mockDriveNode struct {
	id        string
	name      string
	mimeType  string
	parentID  string
	data      []byte
	modTime   time.Time
	md5Hex    string
	sha256Hex string
	trashed   bool
}

type mockDriveServer struct {
	t   *testing.T
	srv *httptest.Server

	mu           sync.Mutex
	nextID       int
	nodes        map[string]*mockDriveNode
	validToken   string
	refreshToken string
	clientID     string
	clientSecret string
	quotaLimit   int64
	quotaTrash   int64
	maxPageSize  int
	tokenCounter int

	refreshCalls     atomic.Int64
	createUploads    atomic.Int64
	patchUploads     atomic.Int64
	listPageRequests atomic.Int64
	movePatchCalls   atomic.Int64
	lastMoveQuery    url.Values
}

func newMockDriveServer(t *testing.T) *mockDriveServer {
	t.Helper()
	m := &mockDriveServer{
		t:            t,
		nodes:        make(map[string]*mockDriveNode),
		validToken:   "access-token-1",
		refreshToken: "refresh-token-valid",
		clientID:     "test-client-id",
		clientSecret: "test-client-secret",
		quotaLimit:   10 << 30,
		quotaTrash:   4096,
		maxPageSize:  100,
		tokenCounter: 1,
	}
	m.nodes["root"] = &mockDriveNode{
		id:       "root",
		name:     "My Drive",
		mimeType: mimeFolder,
		modTime:  time.Now().UTC(),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockDriveServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockDriveServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url":    m.srv.URL + "/drive/v3",
		"upload_base_url": m.srv.URL + "/upload/drive/v3",
		"token_url":       m.srv.URL + "/oauth2/token",
		"client_id":       m.clientID,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	c := domain.EndpointCredentials{
		AccessToken:  m.validToken,
		RefreshToken: m.refreshToken,
		ClientSecret: m.clientSecret,
	}
	if creds != nil {
		c = *creds
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-gdrive-test",
		Name:   "Google Drive Test",
		Kind:   domain.ProviderGDrive,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return p.(*Provider)
}

func (m *mockDriveServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" && r.Method == http.MethodPost {
		m.handleToken(w, r)
		return
	}

	if !m.checkAuth(r) {
		writeDriveError(w, http.StatusUnauthorized, "Invalid Credentials")
		return
	}

	switch {
	case r.URL.Path == "/drive/v3/about" && r.Method == http.MethodGet:
		m.handleAbout(w)
	case r.URL.Path == "/drive/v3/files" && r.Method == http.MethodGet:
		m.handleList(w, r)
	case r.URL.Path == "/drive/v3/files" && r.Method == http.MethodPost:
		m.handleCreateMetadata(w, r)
	case r.URL.Path == "/upload/drive/v3/files" && r.Method == http.MethodPost:
		m.handleMultipartUpload(w, r, "")
	case strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files/") && r.Method == http.MethodPatch:
		id := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files/")
		m.handleMultipartUpload(w, r, id)
	case strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		switch r.Method {
		case http.MethodGet:
			m.handleGetFile(w, r, id)
		case http.MethodPatch:
			m.handlePatchMetadata(w, r, id)
		case http.MethodDelete:
			m.handleDelete(w, id)
		default:
			writeDriveError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeDriveError(w, http.StatusNotFound, "unknown endpoint "+r.URL.Path)
	}
}

func (m *mockDriveServer) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	want := "Bearer " + m.validToken
	m.mu.Unlock()
	return r.Header.Get("Authorization") == want
}

func (m *mockDriveServer) handleToken(w http.ResponseWriter, r *http.Request) {
	m.refreshCalls.Add(1)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.FormValue("grant_type") != "refresh_token" ||
		r.FormValue("refresh_token") != m.refreshToken ||
		r.FormValue("client_id") != m.clientID ||
		r.FormValue("client_secret") != m.clientSecret {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "bad refresh credentials",
		})
		return
	}
	m.tokenCounter++
	m.validToken = fmt.Sprintf("access-token-%d", m.tokenCounter)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": m.validToken,
		"expires_in":   3600,
		"token_type":   "Bearer",
	})
}

func (m *mockDriveServer) handleAbout(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.trashed && n.mimeType != mimeFolder {
			used += int64(len(n.data))
		}
	}
	limit := m.quotaLimit
	trash := m.quotaTrash
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"storageQuota": map[string]string{
			"limit":             strconv.FormatInt(limit, 10),
			"usage":             strconv.FormatInt(used, 10),
			"usageInDrive":      strconv.FormatInt(used, 10),
			"usageInDriveTrash": strconv.FormatInt(trash, 10),
		},
	})
}

func (m *mockDriveServer) handleList(w http.ResponseWriter, r *http.Request) {
	m.listPageRequests.Add(1)
	q := r.URL.Query().Get("q")
	parentID, nameFilter, hasName, err := parseMockDriveQuery(q)
	if err != nil {
		writeDriveError(w, http.StatusBadRequest, err.Error())
		return
	}

	pageSize := 100
	if ps := r.URL.Query().Get("pageSize"); ps != "" {
		if v, err := strconv.Atoi(ps); err == nil && v > 0 {
			pageSize = v
		}
	}

	m.mu.Lock()
	if m.maxPageSize > 0 && pageSize > m.maxPageSize {
		pageSize = m.maxPageSize
	}
	matched := make([]*mockDriveNode, 0)
	for _, n := range m.nodes {
		if n.trashed || n.id == "root" {
			continue
		}
		if parentID != "" && n.parentID != parentID {
			continue
		}
		if hasName && n.name != nameFilter {
			continue
		}
		matched = append(matched, n)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].id < matched[j].id })

	start := 0
	if tok := r.URL.Query().Get("pageToken"); tok != "" {
		start, _ = strconv.Atoi(tok)
	}
	end := min(start+pageSize, len(matched))
	var nextToken string
	if end < len(matched) {
		nextToken = strconv.Itoa(end)
	}
	pageFiles := make([]map[string]any, 0, max(end-start, 0))
	for i := start; i < end; i++ {
		pageFiles = append(pageFiles, nodeToDriveJSON(matched[i]))
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"nextPageToken": nextToken,
		"files":         pageFiles,
	})
}

func (m *mockDriveServer) handleCreateMetadata(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string   `json:"name"`
		MimeType string   `json:"mimeType"`
		Parents  []string `json:"parents"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeDriveError(w, http.StatusBadRequest, "invalid json")
		return
	}
	parentID := "root"
	if len(body.Parents) > 0 {
		parentID = body.Parents[0]
	}

	m.mu.Lock()
	m.nextID++
	node := &mockDriveNode{
		id:       fmt.Sprintf("node-%04d", m.nextID),
		name:     body.Name,
		mimeType: body.MimeType,
		parentID: parentID,
		modTime:  time.Now().UTC(),
	}
	m.nodes[node.id] = node
	resp := nodeToDriveJSON(node)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockDriveServer) handleMultipartUpload(w http.ResponseWriter, r *http.Request, existingID string) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/related" || params["boundary"] == "" {
		writeDriveError(w, http.StatusBadRequest, "expected multipart/related")
		return
	}

	mr := multipart.NewReader(r.Body, params["boundary"])
	metaPart, err := mr.NextPart()
	if err != nil {
		writeDriveError(w, http.StatusBadRequest, "missing metadata part")
		return
	}
	var meta struct {
		Name         string   `json:"name"`
		Parents      []string `json:"parents"`
		ModifiedTime string   `json:"modifiedTime"`
	}
	if err := json.NewDecoder(metaPart).Decode(&meta); err != nil {
		writeDriveError(w, http.StatusBadRequest, "bad metadata json")
		return
	}

	mediaPart, err := mr.NextPart()
	if err != nil {
		writeDriveError(w, http.StatusBadRequest, "missing media part")
		return
	}
	data, err := io.ReadAll(mediaPart)
	if err != nil {
		writeDriveError(w, http.StatusBadRequest, "read media failed")
		return
	}

	md5Sum := md5.Sum(data)
	shaSum := sha256.Sum256(data)
	modTime := time.Now().UTC()
	if meta.ModifiedTime != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, meta.ModifiedTime); err == nil {
			modTime = parsed.UTC()
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if existingID != "" {
		m.patchUploads.Add(1)
		if len(meta.Parents) > 0 {
			writeDriveError(w, http.StatusBadRequest, "parents not allowed in PATCH body")
			return
		}
		node, ok := m.nodes[existingID]
		if !ok || node.trashed {
			writeDriveError(w, http.StatusNotFound, "file not found")
			return
		}
		if meta.Name != "" {
			node.name = meta.Name
		}
		node.data = bytes.Clone(data)
		node.modTime = modTime
		node.md5Hex = hex.EncodeToString(md5Sum[:])
		node.sha256Hex = hex.EncodeToString(shaSum[:])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nodeToDriveJSON(node))
		return
	}

	m.createUploads.Add(1)
	parentID := "root"
	if len(meta.Parents) > 0 {
		parentID = meta.Parents[0]
	}
	m.nextID++
	node := &mockDriveNode{
		id:        fmt.Sprintf("node-%04d", m.nextID),
		name:      meta.Name,
		mimeType:  "application/octet-stream",
		parentID:  parentID,
		data:      bytes.Clone(data),
		modTime:   modTime,
		md5Hex:    hex.EncodeToString(md5Sum[:]),
		sha256Hex: hex.EncodeToString(shaSum[:]),
	}
	m.nodes[node.id] = node
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodeToDriveJSON(node))
}

func (m *mockDriveServer) handleGetFile(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	node, ok := m.nodes[id]
	if !ok || node.trashed {
		m.mu.Unlock()
		writeDriveError(w, http.StatusNotFound, "file not found")
		return
	}
	data := bytes.Clone(node.data)
	respJSON := nodeToDriveJSON(node)
	m.mu.Unlock()

	if r.URL.Query().Get("alt") != "media" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respJSON)
		return
	}

	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		spec := strings.TrimPrefix(rng, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		start, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || start < 0 || start >= int64(len(data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := data[start:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(data)-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockDriveServer) handlePatchMetadata(w http.ResponseWriter, r *http.Request, id string) {
	m.movePatchCalls.Add(1)
	var body struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastMoveQuery = r.URL.Query()
	node, ok := m.nodes[id]
	if !ok || node.trashed {
		writeDriveError(w, http.StatusNotFound, "file not found")
		return
	}
	if addP := r.URL.Query().Get("addParents"); addP != "" {
		node.parentID = strings.Split(addP, ",")[0]
	}
	if body.Name != "" {
		node.name = body.Name
	}
	node.modTime = time.Now().UTC()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodeToDriveJSON(node))
}

func (m *mockDriveServer) handleDelete(w http.ResponseWriter, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[id]; !ok {
		writeDriveError(w, http.StatusNotFound, "file not found")
		return
	}
	// Delete node and any descendants recursively (mirrors Drive DELETE).
	toDelete := []string{id}
	for len(toDelete) > 0 {
		cur := toDelete[0]
		toDelete = toDelete[1:]
		for cid, n := range m.nodes {
			if n.parentID == cur {
				toDelete = append(toDelete, cid)
			}
		}
		delete(m.nodes, cur)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockDriveServer) injectRawNode(parentID, name, mimeType string, data []byte) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	md5Sum := md5.Sum(data)
	shaSum := sha256.Sum256(data)
	node := &mockDriveNode{
		id:        fmt.Sprintf("inj-%04d", m.nextID),
		name:      name,
		mimeType:  mimeType,
		parentID:  parentID,
		data:      bytes.Clone(data),
		modTime:   time.Now().UTC(),
		md5Hex:    hex.EncodeToString(md5Sum[:]),
		sha256Hex: hex.EncodeToString(shaSum[:]),
	}
	m.nodes[node.id] = node
	return node.id
}

func nodeToDriveJSON(n *mockDriveNode) map[string]any {
	out := map[string]any{
		"id":           n.id,
		"name":         n.name,
		"mimeType":     n.mimeType,
		"modifiedTime": n.modTime.UTC().Format(time.RFC3339Nano),
	}
	if n.parentID != "" {
		out["parents"] = []string{n.parentID}
	}
	if n.mimeType != mimeFolder && n.mimeType != mimeShortcut {
		out["size"] = strconv.Itoa(len(n.data))
		out["md5Checksum"] = n.md5Hex
		out["sha256Checksum"] = n.sha256Hex
	}
	return out
}

func writeDriveError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    status,
			"message": msg,
		},
	})
}

// parseMockDriveQuery parses `'parent' in parents [and name = 'escaped'] and trashed = false`.
func parseMockDriveQuery(q string) (parentID, name string, hasName bool, err error) {
	extractQuoted := func(s string) (string, string, error) {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "'") {
			return "", "", fmt.Errorf("expected opening quote in %q", s)
		}
		var sb strings.Builder
		escaped := false
		for i := 1; i < len(s); i++ {
			c := s[i]
			if escaped {
				sb.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '\'' {
				return sb.String(), s[i+1:], nil
			}
			sb.WriteByte(c)
		}
		return "", "", fmt.Errorf("unterminated quote in %q", s)
	}

	parentID, rest, err := extractQuoted(q)
	if err != nil {
		return "", "", false, err
	}
	const inParents = " in parents"
	if !strings.HasPrefix(rest, inParents) {
		return "", "", false, fmt.Errorf("expected 'in parents' in %q", q)
	}
	rest = rest[len(inParents):]

	const namePrefix = " and name = "
	if strings.HasPrefix(rest, namePrefix) {
		rest = rest[len(namePrefix):]
		name, rest, err = extractQuoted(rest)
		if err != nil {
			return "", "", false, err
		}
		hasName = true
	}
	if strings.TrimSpace(rest) != "and trashed = false" {
		return "", "", false, fmt.Errorf("unexpected trailing query %q", rest)
	}
	return parentID, name, hasName, nil
}

func TestContractSuite(t *testing.T) {
	srv := newMockDriveServer(t)
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	if p.ID() != "ep-gdrive-test" {
		t.Fatalf("ID() = %q; want ep-gdrive-test", p.ID())
	}
	if p.Kind() != domain.ProviderGDrive {
		t.Fatalf("Kind() = %q; want gdrive", p.Kind())
	}

	providertest.RunContractSuite(t, p)
}

func TestOAuth2AutoRefreshOn401AndExpiry(t *testing.T) {
	srv := newMockDriveServer(t)
	ctx := context.Background()

	// 1. Reactive 401 refresh: client holds stale token while server expects newer one.
	p := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "stale-token",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
	})
	defer p.Close()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping with 401 auto-refresh failed: %v", err)
	}
	if got := srv.refreshCalls.Load(); got != 1 {
		t.Fatalf("refreshCalls = %d; want 1", got)
	}

	// Simulate server invalidating current token again before Put (tests 401 retry on multipart upload).
	srv.mu.Lock()
	srv.validToken = "server-rotated-token"
	srv.mu.Unlock()

	payload := []byte("upload after 401 refresh")
	entry, err := p.Put(ctx, "after-refresh.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put after 401 failed: %v", err)
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("entry.Size = %d; want %d", entry.Size, len(payload))
	}
	if got := srv.refreshCalls.Load(); got != 2 {
		t.Fatalf("refreshCalls = %d; want 2", got)
	}

	// 2. Proactive refresh when TokenExpiry is already in the past.
	pExpired := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "expired-local-token",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
		TokenExpiry:  time.Now().Add(-time.Minute).Unix(),
	})
	defer pExpired.Close()

	if _, err := pExpired.Quota(ctx); err != nil {
		t.Fatalf("Quota with expired token failed: %v", err)
	}
	if got := srv.refreshCalls.Load(); got != 3 {
		t.Fatalf("refreshCalls = %d; want 3", got)
	}
}

func TestPaginationNextPageToken(t *testing.T) {
	srv := newMockDriveServer(t)
	srv.maxPageSize = 2
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("batch/file-%02d.txt", i)
		data := []byte(fmt.Sprintf("content-%d", i))
		if _, err := p.Put(ctx, name, bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
	}

	srv.listPageRequests.Store(0)
	entries, err := p.List(ctx, "batch", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("len(entries) = %d; want 5", len(entries))
	}
	if pages := srv.listPageRequests.Load(); pages < 3 {
		t.Fatalf("listPageRequests = %d; want >= 3 for 5 items with pageSize=2", pages)
	}
	for i, e := range entries {
		want := fmt.Sprintf("batch/file-%02d.txt", i+1)
		if e.Path != want {
			t.Errorf("entries[%d].Path = %q; want %q", i, e.Path, want)
		}
	}
}

func TestOverwriteInPlaceUsesPATCH(t *testing.T) {
	srv := newMockDriveServer(t)
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	ctx := context.Background()
	v1 := []byte("version one")
	e1, err := p.Put(ctx, "notes/plan.txt", bytes.NewReader(v1), int64(len(v1)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put v1 error = %v", err)
	}
	if srv.createUploads.Load() != 1 || srv.patchUploads.Load() != 0 {
		t.Fatalf("after v1: creates=%d patches=%d; want 1, 0", srv.createUploads.Load(), srv.patchUploads.Load())
	}

	// Overwrite: false must return ErrAlreadyExists.
	if _, err := p.Put(ctx, "notes/plan.txt", bytes.NewReader(v1), int64(len(v1)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// Overwrite: true must use PATCH and preserve NativeID.
	v2 := []byte("version two updated payload")
	sum256 := sha256.Sum256(v2)
	sumMD5 := md5.Sum(v2)
	e2, err := p.Put(ctx, "notes/plan.txt", bytes.NewReader(v2), int64(len(v2)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(sum256[:]),
	})
	if err != nil {
		t.Fatalf("Put v2 error = %v", err)
	}
	if srv.createUploads.Load() != 1 || srv.patchUploads.Load() != 1 {
		t.Fatalf("after v2: creates=%d patches=%d; want 1, 1", srv.createUploads.Load(), srv.patchUploads.Load())
	}
	if e2.NativeID != e1.NativeID {
		t.Fatalf("NativeID changed on overwrite: got %q want %q", e2.NativeID, e1.NativeID)
	}
	if e2.Hashes.MD5 != hex.EncodeToString(sumMD5[:]) || e2.Hashes.SHA256 != hex.EncodeToString(sum256[:]) {
		t.Fatalf("unexpected hashes: %+v", e2.Hashes)
	}
}

func TestSpecialQuotesInNames(t *testing.T) {
	if got := escapeDriveQueryValue(`a\b'c\'d`); got != `a\\b\'c\\\'d` {
		t.Fatalf("escapeDriveQueryValue = %q; want %q", got, `a\\b\'c\\\'d`)
	}

	srv := newMockDriveServer(t)
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	ctx := context.Background()
	target := "O'Brien's docs/it's a 'test'.txt"
	data := []byte("quoted filename payload")

	if _, err := p.Put(ctx, target, bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put quoted name error = %v", err)
	}

	// Clear cache to force full q-filter resolution with escaped quotes.
	p.cache.Clear()

	st, err := p.Stat(ctx, target)
	if err != nil {
		t.Fatalf("Stat quoted name error = %v", err)
	}
	if st.Path != target || st.Size != int64(len(data)) {
		t.Fatalf("Stat unexpected: %+v", st)
	}

	rc, _, err := p.Open(ctx, target, 7)
	if err != nil {
		t.Fatalf("Open(offset=7) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != string(data[7:]) {
		t.Fatalf("Range read = %q; want %q", got, data[7:])
	}
}

func TestHostileRemoteFilenamesAndShortcutsSkipped(t *testing.T) {
	srv := newMockDriveServer(t)
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	srv.injectRawNode("root", "../evil", "application/octet-stream", []byte("bad"))
	srv.injectRawNode("root", "dir/escape.txt", "application/octet-stream", []byte("bad"))
	srv.injectRawNode("root", "CON.txt", "application/octet-stream", []byte("bad"))
	srv.injectRawNode("root", "shortcut-file", mimeShortcut, nil)
	srv.injectRawNode("root", "safe.txt", "text/plain", []byte("good"))

	entries, err := p.List(context.Background(), "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "safe.txt" {
		t.Fatalf("List() = %+v; want only [safe.txt]", entries)
	}
}

func TestMoveDeleteAndCacheInvalidation(t *testing.T) {
	srv := newMockDriveServer(t)
	p := srv.newProvider(t, map[string]string{"root_prefix": "CloudDock"}, nil)
	defer p.Close()

	ctx := context.Background()
	data := []byte("movable payload")
	e, err := p.Put(ctx, "src/old.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}

	if err := p.Move(ctx, "src/old.txt", "dst/new.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if srv.movePatchCalls.Load() != 1 {
		t.Fatalf("movePatchCalls = %d; want 1", srv.movePatchCalls.Load())
	}
	if srv.lastMoveQuery.Get("addParents") == "" || srv.lastMoveQuery.Get("removeParents") == "" {
		t.Fatalf("expected addParents and removeParents query params, got %v", srv.lastMoveQuery)
	}

	if _, err := p.Stat(ctx, "src/old.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(old) = %v; want ErrNotFound", err)
	}
	moved, err := p.Stat(ctx, "dst/new.txt")
	if err != nil {
		t.Fatalf("Stat(new) error = %v", err)
	}
	if moved.NativeID != e.NativeID {
		t.Fatalf("moved NativeID = %q; want %q", moved.NativeID, e.NativeID)
	}

	// Non-recursive delete of non-empty folder must fail; recursive delete succeeds.
	if err := p.Delete(ctx, "dst", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty, recursive=false) = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "dst", true); err != nil {
		t.Fatalf("Delete(recursive=true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "dst/new.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete = %v; want ErrNotFound", err)
	}

	// Move onto an existing destination file must delete the collision so no duplicate siblings remain.
	srcPayload := []byte("fresh source payload")
	oldPayload := []byte("stale destination collision")
	srcEntry, err := p.Put(ctx, "collide/src.txt", bytes.NewReader(srcPayload), int64(len(srcPayload)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put collide/src.txt error = %v", err)
	}
	if _, err := p.Put(ctx, "target/dest.txt", bytes.NewReader(oldPayload), int64(len(oldPayload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put target/dest.txt error = %v", err)
	}
	if err := p.Move(ctx, "collide/src.txt", "target/dest.txt"); err != nil {
		t.Fatalf("Move over existing file error = %v", err)
	}

	entries, err := p.List(ctx, "target", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List(target) error = %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "target/dest.txt" || entries[0].NativeID != srcEntry.NativeID {
		t.Fatalf("expected single replaced file with moved NativeID %q, got %+v", srcEntry.NativeID, entries)
	}
	rc, _, err := p.Open(ctx, "target/dest.txt", 0)
	if err != nil {
		t.Fatalf("Open(target/dest.txt) error = %v", err)
	}
	gotContent, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotContent, srcPayload) {
		t.Fatalf("replaced content = %q; want %q", gotContent, srcPayload)
	}

	// Move onto an existing folder must fail with ErrAlreadyExists without deleting the folder.
	if err := p.MkdirAll(ctx, "target/existing-folder"); err != nil {
		t.Fatalf("MkdirAll target/existing-folder error = %v", err)
	}
	if err := p.Move(ctx, "target/dest.txt", "target/existing-folder"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Move onto existing folder err = %v; want ErrAlreadyExists", err)
	}
	if st, err := p.Stat(ctx, "target/existing-folder"); err != nil || !st.IsDir {
		t.Fatalf("existing folder should remain intact, got %+v, %v", st, err)
	}
}

func TestAllowedHostsAndValidation(t *testing.T) {
	srv := newMockDriveServer(t)

	// Nil transport must be rejected.
	if _, err := New(provider.EndpointConfig{ID: "x"}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil transport) err = %v; want ErrInvalidInput", err)
	}

	// Default URLs expose Google production hosts.
	prod, err := New(provider.EndpointConfig{ID: "prod"}, domain.EndpointCredentials{AccessToken: "tok"}, srv.transport())
	if err != nil {
		t.Fatalf("New(prod) error = %v", err)
	}
	defer prod.Close()

	wantProd := []string{
		"www.googleapis.com:443",
		"oauth2.googleapis.com:443",
		"accounts.google.com:443",
		"*.googleusercontent.com:443",
	}
	if got := prod.AllowedHosts(); !reflect.DeepEqual(got, wantProd) {
		t.Fatalf("AllowedHosts(prod) = %v; want %v", got, wantProd)
	}

	// Overridden test server URL exposes custom host:port.
	custom := srv.newProvider(t, nil, nil)
	defer custom.Close()
	u, _ := url.Parse(srv.srv.URL)
	wantCustom := []string{u.Host}
	if got := custom.AllowedHosts(); !reflect.DeepEqual(got, wantCustom) {
		t.Fatalf("AllowedHosts(custom) = %v; want %v", got, wantCustom)
	}
}

func TestEdgeCasesAndConcurrentRefresh(t *testing.T) {
	srv := newMockDriveServer(t)
	srv.quotaLimit = 0 // Unlimited Workspace drive -> TotalBytes = -1.
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	ctx := context.Background()

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(unlimited) error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 {
		t.Fatalf("unlimited quota = %+v; want TotalBytes=-1 FreeBytes=-1", q)
	}

	// Root Stat & MkdirAll("") & invalid argument checks.
	rootEntry, err := p.Stat(ctx, "")
	if err != nil || !rootEntry.IsDir {
		t.Fatalf("Stat(root) = %+v, %v; want root dir", rootEntry, err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll('') error = %v", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "a.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(offset=-1) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "b.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v; want ErrInvalidInput", err)
	}

	// Upload nested files and verify MaxDepth + Open offset >= size + Open on folder + stale cache recovery.
	if _, err := p.Put(ctx, "tree/lvl1/lvl2/deep.txt", bytes.NewReader([]byte("deep")), 4, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put deep error = %v", err)
	}
	shallow, err := p.List(ctx, "tree", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(MaxDepth=1) error = %v", err)
	}
	if len(shallow) != 1 || shallow[0].Path != "tree/lvl1" {
		t.Fatalf("List(MaxDepth=1) = %+v; want [tree/lvl1]", shallow)
	}

	// Open with offset >= size returns empty reader cleanly.
	rcEOF, _, err := p.Open(ctx, "tree/lvl1/lvl2/deep.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset>=size) error = %v", err)
	}
	tail, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(tail) != 0 {
		t.Fatalf("expected empty read past EOF, got %q", tail)
	}

	// Open on directory fails with ErrInvalidInput.
	if _, _, err := p.Open(ctx, "tree/lvl1", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(dir) err = %v; want ErrInvalidInput", err)
	}

	// Same-path Move is a no-op; rename in same folder updates name without addParents.
	if err := p.Move(ctx, "tree/lvl1/lvl2/deep.txt", "tree/lvl1/lvl2/deep.txt"); err != nil {
		t.Fatalf("Move(same) error = %v", err)
	}
	if err := p.Move(ctx, "tree/lvl1/lvl2/deep.txt", "tree/lvl1/lvl2/renamed.txt"); err != nil {
		t.Fatalf("Move(rename) error = %v", err)
	}

	// Stale cache self-healing: delete externally on mock server, Stat must return ErrNotFound.
	srv.mu.Lock()
	for id, n := range srv.nodes {
		if n.name == "renamed.txt" {
			delete(srv.nodes, id)
		}
	}
	srv.mu.Unlock()
	if _, err := p.Stat(ctx, "tree/lvl1/lvl2/renamed.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(externally deleted) err = %v; want ErrNotFound", err)
	}

	// Concurrent 401 triggers singleflight refresh (only 1 refresh call across N goroutines).
	srv.mu.Lock()
	srv.validToken = "concurrent-rotated-token"
	srv.mu.Unlock()
	beforeRefreshes := srv.refreshCalls.Load()

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- p.Ping(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent Ping failed: %v", e)
		}
	}
	if delta := srv.refreshCalls.Load() - beforeRefreshes; delta != 1 {
		t.Fatalf("concurrent 401 refresh count = %d; want 1", delta)
	}
}
