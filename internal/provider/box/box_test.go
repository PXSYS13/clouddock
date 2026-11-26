package box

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
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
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

type mockBoxNode struct {
	id             string
	typ            string // "file" | "folder" | "web_link"
	name           string
	parentID       string
	data           []byte
	modTime        time.Time
	contentModTime time.Time
	sha1Hex        string
	etag           string
}

type mockBoxServer struct {
	t   *testing.T
	srv *httptest.Server

	mu              sync.Mutex
	nextID          int
	nodes           map[string]*mockBoxNode
	validToken      string
	refreshToken    string
	clientID        string
	clientSecret    string
	spaceAmount     int64
	maxPageSize     int
	tokenCounter    int
	ignoreRange     bool
	omitConflictCtx bool
	singleConflict  bool

	lastFilePartHeaders http.Header
	corruptSHA1Once     atomic.Bool

	refreshCalls     atomic.Int64
	createUploads    atomic.Int64
	overwriteUploads atomic.Int64
	partOrderErrors  atomic.Int64
	listPageCalls    atomic.Int64
	deleteCalls      atomic.Int64
	movePutCalls     atomic.Int64
}

func newMockBoxServer(t *testing.T) *mockBoxServer {
	t.Helper()
	m := &mockBoxServer{
		t:            t,
		nodes:        make(map[string]*mockBoxNode),
		validToken:   "box-access-1",
		refreshToken: "box-refresh-1",
		clientID:     "box-client-id",
		clientSecret: "box-client-secret",
		spaceAmount:  10 << 30,
		maxPageSize:  100,
		tokenCounter: 1,
	}
	m.nodes["0"] = &mockBoxNode{
		id:      "0",
		typ:     "folder",
		name:    "All Files",
		modTime: time.Now().UTC(),
		etag:    "0",
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockBoxServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockBoxServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url":    m.srv.URL + "/2.0",
		"upload_base_url": m.srv.URL + "/upload/2.0",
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
		TokenExpiry:  time.Now().Add(time.Hour).Unix(),
	}
	if creds != nil {
		c = *creds
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-box-test",
		Name:   "Box Test",
		Kind:   domain.ProviderBox,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func (m *mockBoxServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" {
		m.handleToken(w, r)
		return
	}

	if !m.checkAuth(r) {
		writeBoxError(w, http.StatusUnauthorized, "unauthorized", "invalid token", nil)
		return
	}

	p := r.URL.Path
	switch {
	case p == "/2.0/users/me" && r.Method == http.MethodGet:
		m.handleUsersMe(w)
	case p == "/2.0/folders" && r.Method == http.MethodPost:
		m.handleCreateFolder(w, r)
	case strings.HasPrefix(p, "/2.0/folders/"):
		m.handleFoldersRoute(w, r, strings.TrimPrefix(p, "/2.0/folders/"))
	case strings.HasPrefix(p, "/2.0/files/"):
		m.handleFilesRoute(w, r, strings.TrimPrefix(p, "/2.0/files/"))
	case p == "/upload/2.0/files/content" && r.Method == http.MethodPost:
		m.handleUpload(w, r, "")
	case strings.HasPrefix(p, "/upload/2.0/files/") && strings.HasSuffix(p, "/content") && r.Method == http.MethodPost:
		fileID := strings.TrimSuffix(strings.TrimPrefix(p, "/upload/2.0/files/"), "/content")
		m.handleUpload(w, r, fileID)
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "unknown route "+p, nil)
	}
}

func (m *mockBoxServer) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	want := "Bearer " + m.validToken
	m.mu.Unlock()
	return r.Header.Get("Authorization") == want
}

func (m *mockBoxServer) handleToken(w http.ResponseWriter, r *http.Request) {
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
	if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != m.refreshToken {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_grant",
			"error_description": "refresh token invalid or already used",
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
	m.tokenCounter++
	m.validToken = fmt.Sprintf("box-access-%d", m.tokenCounter)
	m.refreshToken = fmt.Sprintf("box-refresh-%d", m.tokenCounter)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  m.validToken,
		"refresh_token": m.refreshToken,
		"expires_in":    3600,
		"token_type":    "bearer",
	})
}

func (m *mockBoxServer) handleUsersMe(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if n.typ == "file" {
			used += int64(len(n.data))
		}
	}
	total := m.spaceAmount
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, userMeResponse{
		ID:          "user-1",
		SpaceAmount: total,
		SpaceUsed:   used,
	})
}

func (m *mockBoxServer) handleFoldersRoute(w http.ResponseWriter, r *http.Request, tail string) {
	if strings.HasSuffix(tail, "/items") && r.Method == http.MethodGet {
		folderID := strings.TrimSuffix(tail, "/items")
		m.handleListFolderItems(w, r, folderID)
		return
	}
	folderID := tail
	switch r.Method {
	case http.MethodGet:
		m.handleGetItem(w, r, folderID, "folder")
	case http.MethodDelete:
		m.handleDeleteFolder(w, r, folderID)
	case http.MethodPut:
		m.handleUpdateItem(w, r, folderID, "folder")
	default:
		writeBoxError(w, http.StatusMethodNotAllowed, "method_not_allowed", "unsupported method", nil)
	}
}

func (m *mockBoxServer) handleFilesRoute(w http.ResponseWriter, r *http.Request, tail string) {
	if strings.HasSuffix(tail, "/content") && r.Method == http.MethodGet {
		fileID := strings.TrimSuffix(tail, "/content")
		m.handleDownloadFile(w, r, fileID)
		return
	}
	fileID := tail
	switch r.Method {
	case http.MethodGet:
		m.handleGetItem(w, r, fileID, "file")
	case http.MethodDelete:
		m.handleDeleteFile(w, fileID)
	case http.MethodPut:
		m.handleUpdateItem(w, r, fileID, "file")
	default:
		writeBoxError(w, http.StatusMethodNotAllowed, "method_not_allowed", "unsupported method", nil)
	}
}

func (m *mockBoxServer) nodeToBoxItemLocked(n *mockBoxNode, fields string) boxItem {
	item := boxItem{
		Type:       n.typ,
		ID:         n.id,
		Name:       n.name,
		ModifiedAt: n.modTime.UTC().Format(time.RFC3339),
		ETag:       n.etag,
	}
	if !n.contentModTime.IsZero() && strings.Contains(fields, "content_modified_at") {
		item.ContentModifiedAt = n.contentModTime.UTC().Format(time.RFC3339)
	}
	if n.typ == "file" {
		item.Size = int64(len(n.data))
		item.SHA1 = n.sha1Hex
	}
	if n.parentID != "" {
		item.Parent = &struct {
			ID   string `json:"id"`
			Type string `json:"type"`
			Name string `json:"name"`
		}{ID: n.parentID, Type: "folder"}
	}
	return item
}

func (m *mockBoxServer) findChildLocked(parentID, name string) *mockBoxNode {
	for _, n := range m.nodes {
		if n.parentID == parentID && strings.EqualFold(n.name, name) {
			return n
		}
	}
	return nil
}

func (m *mockBoxServer) handleGetItem(w http.ResponseWriter, r *http.Request, id, wantType string) {
	fields := r.URL.Query().Get("fields")
	m.mu.Lock()
	n, ok := m.nodes[id]
	var item boxItem
	if ok && n.typ == wantType {
		item = m.nodeToBoxItemLocked(n, fields)
	} else {
		ok = false
	}
	m.mu.Unlock()
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", "item not found", nil)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (m *mockBoxServer) handleListFolderItems(w http.ResponseWriter, r *http.Request, folderID string) {
	m.listPageCalls.Add(1)
	fields := r.URL.Query().Get("fields")
	m.mu.Lock()
	folder, ok := m.nodes[folderID]
	if !ok || folder.typ != "folder" {
		m.mu.Unlock()
		writeBoxError(w, http.StatusNotFound, "not_found", "folder not found", nil)
		return
	}
	children := make([]*mockBoxNode, 0)
	for _, n := range m.nodes {
		if n.parentID == folderID {
			children = append(children, n)
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].name < children[j].name })

	limit := m.maxPageSize
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if v, err := strconv.Atoi(lStr); err == nil && v > 0 && v < limit {
			limit = v
		}
	}
	offset := 0
	if oStr := r.URL.Query().Get("offset"); oStr != "" {
		if v, err := strconv.Atoi(oStr); err == nil && v >= 0 {
			offset = v
		}
	}
	total := len(children)
	start := min(offset, total)
	end := min(start+limit, total)
	entries := make([]boxItem, 0, end-start)
	for i := start; i < end; i++ {
		entries = append(entries, m.nodeToBoxItemLocked(children[i], fields))
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, boxItemCollection{
		TotalCount: total,
		Entries:    entries,
		Offset:     offset,
		Limit:      limit,
	})
}

func (m *mockBoxServer) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	fields := r.URL.Query().Get("fields")
	var req struct {
		Name   string `json:"name"`
		Parent struct {
			ID string `json:"id"`
		} `json:"parent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.Parent.ID == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "invalid folder payload", nil)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	parent, ok := m.nodes[req.Parent.ID]
	if !ok || parent.typ != "folder" {
		writeBoxError(w, http.StatusNotFound, "not_found", "parent folder not found", nil)
		return
	}
	if existing := m.findChildLocked(parent.id, req.Name); existing != nil {
		var ctxInfo any
		if !m.omitConflictCtx {
			item := m.nodeToBoxItemLocked(existing, fields)
			if m.singleConflict {
				ctxInfo = map[string]any{"conflicts": item}
			} else {
				ctxInfo = map[string]any{"conflicts": []boxItem{item}}
			}
		}
		writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists", ctxInfo)
		return
	}

	m.nextID++
	id := strconv.Itoa(1000 + m.nextID)
	node := &mockBoxNode{
		id:       id,
		typ:      "folder",
		name:     req.Name,
		parentID: parent.id,
		modTime:  time.Now().UTC(),
		etag:     "1",
	}
	m.nodes[id] = node
	writeJSON(w, http.StatusCreated, m.nodeToBoxItemLocked(node, fields))
}

func (m *mockBoxServer) handleDownloadFile(w http.ResponseWriter, r *http.Request, fileID string) {
	m.mu.Lock()
	n, ok := m.nodes[fileID]
	if !ok || n.typ != "file" {
		m.mu.Unlock()
		writeBoxError(w, http.StatusNotFound, "not_found", "file not found", nil)
		return
	}
	data := append([]byte(nil), n.data...)
	ignoreRange := m.ignoreRange
	m.mu.Unlock()

	if rangeHdr := r.Header.Get("Range"); rangeHdr != "" && !ignoreRange {
		if strings.HasPrefix(rangeHdr, "bytes=") && strings.HasSuffix(rangeHdr, "-") {
			startStr := strings.TrimSuffix(strings.TrimPrefix(rangeHdr, "bytes="), "-")
			start, err := strconv.Atoi(startStr)
			if err == nil && start >= 0 {
				if start >= len(data) {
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
		}
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockBoxServer) handleUpload(w http.ResponseWriter, r *http.Request, overwriteID string) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "expected multipart/form-data", nil)
		return
	}

	mr := multipart.NewReader(r.Body, params["boundary"])

	// Enforce Box's strict requirement: "attributes" part MUST appear before "file" part.
	part1, err := mr.NextPart()
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "missing first multipart part: "+err.Error(), nil)
		return
	}
	if part1.FormName() != "attributes" {
		m.partOrderErrors.Add(1)
		writeBoxError(w, http.StatusBadRequest, "bad_request", "first multipart part must be attributes, got "+part1.FormName(), nil)
		return
	}
	attrsBytes, err := io.ReadAll(part1)
	_ = part1.Close()
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "read attributes: "+err.Error(), nil)
		return
	}

	var attrs struct {
		Name              string `json:"name"`
		ContentModifiedAt string `json:"content_modified_at"`
		Parent            *struct {
			ID string `json:"id"`
		} `json:"parent"`
	}
	if err := json.Unmarshal(attrsBytes, &attrs); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "invalid attributes JSON: "+err.Error(), nil)
		return
	}

	part2, err := mr.NextPart()
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "missing file multipart part: "+err.Error(), nil)
		return
	}
	if part2.FormName() != "file" {
		m.partOrderErrors.Add(1)
		writeBoxError(w, http.StatusBadRequest, "bad_request", "second multipart part must be file, got "+part2.FormName(), nil)
		return
	}
	filePartHdrs := make(http.Header)
	for k, v := range part2.Header {
		filePartHdrs[k] = append([]string(nil), v...)
	}
	fileData, err := io.ReadAll(part2)
	_ = part2.Close()
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "incomplete file upload: "+err.Error(), nil)
		return
	}
	// Ensure closing multipart boundary was received cleanly (detect aborted uploads).
	if _, eofErr := mr.NextPart(); !errors.Is(eofErr, io.EOF) {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "truncated or trailing multipart payload", nil)
		return
	}

	fields := r.URL.Query().Get("fields")
	now := time.Now().UTC()
	var contentMod time.Time
	if attrs.ContentModifiedAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339, attrs.ContentModifiedAt); parseErr == nil {
			contentMod = parsed.UTC()
		}
	}
	sum := sha1.Sum(fileData)
	sha1Hex := hex.EncodeToString(sum[:])

	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastFilePartHeaders = filePartHdrs

	if overwriteID != "" {
		m.overwriteUploads.Add(1)
		existing, ok := m.nodes[overwriteID]
		if !ok || existing.typ != "file" {
			writeBoxError(w, http.StatusNotFound, "not_found", "file not found for version upload", nil)
			return
		}
		if attrs.Name != "" {
			existing.name = attrs.Name
		}
		existing.data = append([]byte(nil), fileData...)
		existing.modTime = now
		existing.contentModTime = contentMod
		existing.sha1Hex = sha1Hex
		existing.etag = strconv.FormatInt(time.Now().UnixNano(), 10)
		writeJSON(w, http.StatusCreated, boxItemCollection{
			TotalCount: 1,
			Entries:    []boxItem{m.nodeToBoxItemLocked(existing, fields)},
		})
		return
	}

	m.createUploads.Add(1)
	if attrs.Parent == nil || attrs.Parent.ID == "" || attrs.Name == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "name and parent.id required", nil)
		return
	}
	parent, ok := m.nodes[attrs.Parent.ID]
	if !ok || parent.typ != "folder" {
		writeBoxError(w, http.StatusNotFound, "not_found", "parent folder not found", nil)
		return
	}
	if existing := m.findChildLocked(parent.id, attrs.Name); existing != nil {
		writeBoxError(w, http.StatusConflict, "item_name_in_use", "file already exists", map[string]any{
			"conflicts": m.nodeToBoxItemLocked(existing, fields),
		})
		return
	}

	m.nextID++
	id := strconv.Itoa(2000 + m.nextID)
	node := &mockBoxNode{
		id:             id,
		typ:            "file",
		name:           attrs.Name,
		parentID:       parent.id,
		data:           append([]byte(nil), fileData...),
		modTime:        now,
		contentModTime: contentMod,
		sha1Hex:        sha1Hex,
		etag:           "1",
	}
	m.nodes[id] = node
	respItem := m.nodeToBoxItemLocked(node, fields)
	if m.corruptSHA1Once.Swap(false) {
		respItem.SHA1 = strings.Repeat("0", 40)
	}
	writeJSON(w, http.StatusCreated, boxItemCollection{
		TotalCount: 1,
		Entries:    []boxItem{respItem},
	})
}

func (m *mockBoxServer) handleDeleteFile(w http.ResponseWriter, fileID string) {
	m.deleteCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[fileID]
	if !ok || n.typ != "file" {
		writeBoxError(w, http.StatusNotFound, "not_found", "file not found", nil)
		return
	}
	delete(m.nodes, fileID)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockBoxServer) handleDeleteFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	m.deleteCalls.Add(1)
	recursive := r.URL.Query().Get("recursive") == "true"
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[folderID]
	if !ok || n.typ != "folder" {
		writeBoxError(w, http.StatusNotFound, "not_found", "folder not found", nil)
		return
	}
	hasChildren := false
	for _, child := range m.nodes {
		if child.parentID == folderID {
			hasChildren = true
			break
		}
	}
	if hasChildren && !recursive {
		writeBoxError(w, http.StatusBadRequest, "folder_not_empty", "Folder is not empty", nil)
		return
	}
	m.deleteSubtreeLocked(folderID)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockBoxServer) deleteSubtreeLocked(id string) {
	for childID, n := range m.nodes {
		if n.parentID == id {
			m.deleteSubtreeLocked(childID)
		}
	}
	delete(m.nodes, id)
}

func (m *mockBoxServer) handleUpdateItem(w http.ResponseWriter, r *http.Request, id, wantType string) {
	m.movePutCalls.Add(1)
	var req struct {
		Name   string `json:"name"`
		Parent *struct {
			ID string `json:"id"`
		} `json:"parent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[id]
	if !ok || n.typ != wantType {
		writeBoxError(w, http.StatusNotFound, "not_found", "item not found", nil)
		return
	}
	targetParentID := n.parentID
	if req.Parent != nil && req.Parent.ID != "" {
		parent, exists := m.nodes[req.Parent.ID]
		if !exists || parent.typ != "folder" {
			writeBoxError(w, http.StatusNotFound, "not_found", "destination folder not found", nil)
			return
		}
		targetParentID = parent.id
	}
	targetName := n.name
	if req.Name != "" {
		targetName = req.Name
	}
	if existing := m.findChildLocked(targetParentID, targetName); existing != nil && existing.id != n.id {
		writeBoxError(w, http.StatusConflict, "item_name_in_use", "name collision", nil)
		return
	}
	n.parentID = targetParentID
	n.name = targetName
	n.modTime = time.Now().UTC()
	writeJSON(w, http.StatusOK, m.nodeToBoxItemLocked(n, r.URL.Query().Get("fields")))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeBoxError(w http.ResponseWriter, status int, code, msg string, ctxInfo any) {
	payload := map[string]any{
		"type":    "error",
		"status":  status,
		"code":    code,
		"message": msg,
	}
	if ctxInfo != nil {
		payload["context_info"] = ctxInfo
	}
	writeJSON(w, status, payload)
}

func TestBoxContractSuite(t *testing.T) {
	srv := newMockBoxServer(t)
	p := srv.newProvider(t, nil, nil)
	providertest.RunContractSuite(t, p)
	if srv.partOrderErrors.Load() != 0 {
		t.Fatalf("multipart part order violated %d times", srv.partOrderErrors.Load())
	}
}

func TestBoxMultipartOrderOverwriteAndSHA1(t *testing.T) {
	srv := newMockBoxServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	v1 := []byte("box payload version 1")
	v1SHA1 := sha1.Sum(v1)
	v1SHA256 := sha256.Sum256(v1)
	mod := time.Date(2026, 7, 15, 8, 0, 0, 0, time.UTC)

	e1, err := p.Put(ctx, "reports/q1.txt", bytes.NewReader(v1), int64(len(v1)), provider.PutOptions{
		ModTime:        mod,
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(v1SHA256[:]),
	})
	if err != nil {
		t.Fatalf("Put v1 error = %v", err)
	}
	if srv.createUploads.Load() != 1 || srv.overwriteUploads.Load() != 0 {
		t.Fatalf("uploads create=%d overwrite=%d; want 1/0", srv.createUploads.Load(), srv.overwriteUploads.Load())
	}
	if e1.Hashes.NativeAlgo != domain.HashSHA1 || e1.Hashes.NativeHash != hex.EncodeToString(v1SHA1[:]) {
		t.Fatalf("v1 native hash = %+v; want sha1=%x", e1.Hashes, v1SHA1)
	}
	if e1.Hashes.SHA256 != hex.EncodeToString(v1SHA256[:]) {
		t.Fatalf("v1 sha256 = %q; want %x", e1.Hashes.SHA256, v1SHA256)
	}

	// Overwrite=false returns ErrAlreadyExists.
	if _, err := p.Put(ctx, "reports/q1.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put conflict err = %v; want ErrAlreadyExists", err)
	}

	// Overwrite=true hits POST /files/{id}/content and preserves file ID.
	v2 := []byte("box payload version 2 updated")
	v2SHA1 := sha1.Sum(v2)
	e2, err := p.Put(ctx, "reports/q1.txt", bytes.NewReader(v2), int64(len(v2)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put v2 overwrite error = %v", err)
	}
	if srv.overwriteUploads.Load() != 1 {
		t.Fatalf("overwriteUploads = %d; want 1", srv.overwriteUploads.Load())
	}
	if e2.NativeID != e1.NativeID {
		t.Fatalf("overwrite changed NativeID: got %q want %q", e2.NativeID, e1.NativeID)
	}
	if e2.Hashes.NativeHash != hex.EncodeToString(v2SHA1[:]) {
		t.Fatalf("v2 sha1 = %q; want %x", e2.Hashes.NativeHash, v2SHA1)
	}
	if srv.partOrderErrors.Load() != 0 {
		t.Fatalf("multipart part order violated %d times", srv.partOrderErrors.Load())
	}

	// SHA-256 mismatch aborts before commit and returns ErrInvalidInput.
	if _, err := p.Put(ctx, "reports/corrupt.txt", bytes.NewReader([]byte("bad")), 3, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad sha256 err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "reports/corrupt.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupt upload should not have been committed; Stat err = %v", err)
	}

	// Uploading over an existing directory fails with ErrAlreadyExists.
	if _, err := p.Put(ctx, "reports", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put over folder err = %v; want ErrAlreadyExists", err)
	}
}

func TestBoxPaginationHostileNamesAndRecursiveList(t *testing.T) {
	srv := newMockBoxServer(t)
	srv.maxPageSize = 2
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "sub/e.txt", "sub/deep/f.txt"} {
		if _, err := p.Put(ctx, name, bytes.NewReader([]byte(name)), int64(len(name)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
	}

	// Inject hostile remote names and a web_link directly into root folder "0".
	srv.mu.Lock()
	for _, bad := range []string{"../escape", "NUL", "slash/name", "back\\name"} {
		srv.nextID++
		id := fmt.Sprintf("hostile-%d", srv.nextID)
		srv.nodes[id] = &mockBoxNode{
			id:       id,
			typ:      "file",
			name:     bad,
			parentID: "0",
			data:     []byte("evil"),
			modTime:  time.Now().UTC(),
		}
	}
	srv.nextID++
	srv.nodes["weblink-1"] = &mockBoxNode{
		id:       "weblink-1",
		typ:      "web_link",
		name:     "bookmark",
		parentID: "0",
		modTime:  time.Now().UTC(),
	}
	srv.mu.Unlock()

	beforePages := srv.listPageCalls.Load()
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List top error = %v", err)
	}
	if srv.listPageCalls.Load()-beforePages < 3 {
		t.Fatalf("expected multi-page offset pagination, got %d calls", srv.listPageCalls.Load()-beforePages)
	}
	var topPaths []string
	for _, e := range top {
		topPaths = append(topPaths, e.Path)
	}
	wantTop := []string{"a.txt", "b.txt", "c.txt", "d.txt", "sub"}
	if !reflect.DeepEqual(topPaths, wantTop) {
		t.Fatalf("top paths = %v; want %v", topPaths, wantTop)
	}

	depth2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range depth2 {
		if e.Path == "sub/deep/f.txt" {
			t.Fatalf("MaxDepth=2 unexpectedly included %s", e.Path)
		}
	}

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	foundDeep := false
	for _, e := range all {
		if e.Path == "sub/deep/f.txt" {
			foundDeep = true
		}
	}
	if !foundDeep {
		t.Fatalf("recursive list missing sub/deep/f.txt: %+v", all)
	}

	// Listing a file returns ErrInvalidInput.
	if _, err := p.List(ctx, "a.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List file err = %v; want ErrInvalidInput", err)
	}
}

func TestBoxOAuth2RefreshAndTokenRotation(t *testing.T) {
	srv := newMockBoxServer(t)
	ctx := context.Background()

	// 1. Expired token refreshes proactively.
	pExp := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "expired-tok",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
		TokenExpiry:  time.Now().Add(-time.Minute).Unix(),
	})
	if err := pExp.Ping(ctx); err != nil {
		t.Fatalf("Ping with expired token error = %v", err)
	}
	if srv.refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d; want 1", srv.refreshCalls.Load())
	}

	// 2. Concurrent 401 responses coalesce into a single refresh and rotate refresh_token.
	srv.mu.Lock()
	rotatedRefresh := srv.refreshToken
	srv.mu.Unlock()
	p401 := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "revoked-tok",
		RefreshToken: rotatedRefresh,
		ClientSecret: srv.clientSecret,
		TokenExpiry:  time.Now().Add(time.Hour).Unix(),
	})

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- p401.Ping(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Ping after 401 error = %v", err)
		}
	}
	if srv.refreshCalls.Load() != 2 {
		t.Fatalf("expected coalesced refresh (total=2), got %d", srv.refreshCalls.Load())
	}

	// 3. Subsequent forced refresh succeeds using the rotated refresh_token from step 2.
	srv.mu.Lock()
	srv.validToken = "server-rotated-again"
	srv.mu.Unlock()
	if err := p401.Ping(ctx); err != nil {
		t.Fatalf("Ping after second rotation error = %v", err)
	}
	if srv.refreshCalls.Load() != 3 {
		t.Fatalf("refreshCalls = %d; want 3", srv.refreshCalls.Load())
	}
}

func TestBoxMkdirAllConflictsAndCacheInvalidation(t *testing.T) {
	srv := newMockBoxServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	if err := p.MkdirAll(ctx, "a/b"); err != nil {
		t.Fatalf("MkdirAll(a/b) error = %v", err)
	}

	// Clear cache and re-run MkdirAll to exercise 409 item_name_in_use with array conflicts.
	p.cache.Invalidate("")
	if err := p.MkdirAll(ctx, "a/b"); err != nil {
		t.Fatalf("MkdirAll idempotent (array conflict) error = %v", err)
	}

	// Exercise single-object context_info.conflicts.
	p.cache.Invalidate("")
	srv.mu.Lock()
	srv.singleConflict = true
	srv.mu.Unlock()
	if err := p.MkdirAll(ctx, "a/b"); err != nil {
		t.Fatalf("MkdirAll idempotent (single conflict) error = %v", err)
	}

	// Exercise missing context_info fallback to findChild.
	p.cache.Invalidate("")
	srv.mu.Lock()
	srv.singleConflict = false
	srv.omitConflictCtx = true
	srv.mu.Unlock()
	if err := p.MkdirAll(ctx, "a/b"); err != nil {
		t.Fatalf("MkdirAll idempotent (fallback findChild) error = %v", err)
	}
	srv.mu.Lock()
	srv.omitConflictCtx = false
	srv.mu.Unlock()

	// MkdirAll over existing file returns ErrAlreadyExists.
	if _, err := p.Put(ctx, "a/file.txt", bytes.NewReader([]byte("hi")), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	p.cache.Invalidate("")
	if err := p.MkdirAll(ctx, "a/file.txt"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll over file err = %v; want ErrAlreadyExists", err)
	}

	// Stale cache recovery: delete externally on server, Stat should invalidate and return ErrNotFound.
	st, err := p.Stat(ctx, "a/file.txt")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	srv.mu.Lock()
	delete(srv.nodes, st.NativeID)
	srv.mu.Unlock()
	if _, err := p.Stat(ctx, "a/file.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after external delete err = %v; want ErrNotFound", err)
	}
}

func TestBoxDeleteNonEmptyRefusalMoveAndQuota(t *testing.T) {
	srv := newMockBoxServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	payload := []byte("quota-and-move-content")
	if _, err := p.Put(ctx, "work/doc.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Quota reflects space_amount and space_used.
	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota error = %v", err)
	}
	if q.TotalBytes != 10<<30 || q.UsedBytes != int64(len(payload)) || q.FreeBytes != (10<<30)-int64(len(payload)) {
		t.Fatalf("unexpected quota: %+v", q)
	}

	// Non-empty folder delete with recursive=false MUST fail with ErrInvalidInput without issuing DELETE.
	beforeDel := srv.deleteCalls.Load()
	if err := p.Delete(ctx, "work", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty folder err = %v; want ErrInvalidInput", err)
	}
	if srv.deleteCalls.Load() != beforeDel {
		t.Fatal("DELETE HTTP call should not have been made for non-empty dir when recursive=false")
	}

	// Move file to another nested folder + rename.
	if err := p.Move(ctx, "work/doc.txt", "archive/2026/renamed.txt"); err != nil {
		t.Fatalf("Move file error = %v", err)
	}
	if srv.movePutCalls.Load() != 1 {
		t.Fatalf("movePutCalls = %d; want 1", srv.movePutCalls.Load())
	}
	if _, err := p.Stat(ctx, "work/doc.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path should be gone; err = %v", err)
	}
	if st, err := p.Stat(ctx, "archive/2026/renamed.txt"); err != nil || st.Size != int64(len(payload)) {
		t.Fatalf("moved file stat = %+v, err = %v", st, err)
	}

	// Move folder.
	if err := p.Move(ctx, "archive/2026", "archive/2027"); err != nil {
		t.Fatalf("Move folder error = %v", err)
	}
	if _, err := p.Stat(ctx, "archive/2027/renamed.txt"); err != nil {
		t.Fatalf("file inside moved folder missing: %v", err)
	}
	// Self-move is a no-op.
	if err := p.Move(ctx, "archive/2027/renamed.txt", "archive/2027/renamed.txt"); err != nil {
		t.Fatalf("self Move error = %v", err)
	}

	// Now "work" is empty, so non-recursive Delete succeeds.
	if err := p.Delete(ctx, "work", false); err != nil {
		t.Fatalf("Delete empty folder error = %v", err)
	}

	// Recursive delete removes non-empty folder tree.
	if err := p.Delete(ctx, "archive", true); err != nil {
		t.Fatalf("Delete recursive folder error = %v", err)
	}
	if _, err := p.Stat(ctx, "archive"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("archive should be deleted; err = %v", err)
	}

	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
}

func TestBoxOpenRangeAnd200Fallback(t *testing.T) {
	srv := newMockBoxServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	content := []byte("0123456789abcdef")
	if _, err := p.Put(ctx, "range.bin", bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// 206 Partial Content.
	rc, entry, err := p.Open(ctx, "range.bin", 6)
	if err != nil {
		t.Fatalf("Open(offset=6) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "6789abcdef" || entry.Size != int64(len(content)) {
		t.Fatalf("range read got %q size=%d; want 6789abcdef", got, entry.Size)
	}

	// 416 at EOF returns empty reader.
	rcEOF, _, err := p.Open(ctx, "range.bin", int64(len(content)))
	if err != nil {
		t.Fatalf("Open(offset=len) error = %v", err)
	}
	gotEOF, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(gotEOF) != 0 {
		t.Fatalf("EOF read len = %d; want 0", len(gotEOF))
	}

	// 200 OK skip fallback when Range is ignored.
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc200, _, err := p.Open(ctx, "range.bin", 10)
	if err != nil {
		t.Fatalf("Open 200 fallback error = %v", err)
	}
	got200, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(got200) != "abcdef" {
		t.Fatalf("200 fallback got %q; want abcdef", got200)
	}

	// Validation errors.
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "range.bin", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "adir"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, _, err := p.Open(ctx, "adir", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open folder err = %v; want ErrInvalidInput", err)
	}
}

func TestBoxConfigAllowedHostsAndRootPrefix(t *testing.T) {
	srv := newMockBoxServer(t)
	tr := srv.transport()

	defProv, err := New(provider.EndpointConfig{ID: "box-def", Kind: domain.ProviderBox}, domain.EndpointCredentials{AccessToken: "t"}, tr)
	if err != nil {
		t.Fatalf("New default error = %v", err)
	}
	defer defProv.Close()

	wantHosts := []string{
		"api.box.com:443",
		"upload.box.com:443",
		"dl.boxcloud.com:443",
		"*.boxcloud.com:443",
	}
	if !reflect.DeepEqual(defProv.AllowedHosts(), wantHosts) {
		t.Fatalf("default AllowedHosts = %v; want %v", defProv.AllowedHosts(), wantHosts)
	}
	if defProv.ID() != "box-def" || defProv.Kind() != domain.ProviderBox {
		t.Fatalf("unexpected ID/Kind: %s/%s", defProv.ID(), defProv.Kind())
	}
	caps := defProv.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || len(caps.NativeHashes) != 1 || caps.NativeHashes[0] != domain.HashSHA1 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Custom host override + root_prefix.
	pPref := srv.newProvider(t, map[string]string{"root_prefix": "backup/pc1"}, nil)
	if len(pPref.AllowedHosts()) != 1 {
		t.Fatalf("custom AllowedHosts = %v; want 1 host", pPref.AllowedHosts())
	}
	ctx := context.Background()
	if _, err := pPref.Put(ctx, "notes.txt", bytes.NewReader([]byte("scoped")), 6, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put with root_prefix error = %v", err)
	}
	pRaw := srv.newProvider(t, nil, nil)
	if st, err := pRaw.Stat(ctx, "backup/pc1/notes.txt"); err != nil || st.Size != 6 {
		t.Fatalf("expected file under root_prefix; st=%+v err=%v", st, err)
	}
	if st, err := pRaw.Stat(ctx, ""); err != nil || !st.IsDir || st.NativeID != "0" {
		t.Fatalf("Stat root unexpected: st=%+v err=%v", st, err)
	}

	// Validation errors.
	if _, err := New(provider.EndpointConfig{ID: "x"}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil transport err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"api_base_url": "ftp://bad"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad api_base_url err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"root_prefix": "../evil"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("bad root_prefix err = %v; want ErrPathTraversal", err)
	}
	if _, err := pRaw.Put(ctx, "", bytes.NewReader([]byte("x")), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := pRaw.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}
	if err := pRaw.Move(ctx, "", "b.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if err := pRaw.Move(ctx, "missing.txt", "b.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing err = %v; want ErrNotFound", err)
	}
	if err := pRaw.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll root err = %v; want nil", err)
	}
}

func TestBoxAuditRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("content_modified_at_round_trip", func(t *testing.T) {
		srv := newMockBoxServer(t)
		p := srv.newProvider(t, nil, nil)

		wantMod := time.Date(2020, 4, 5, 6, 7, 8, 0, time.UTC)
		e, err := p.Put(ctx, "hist/report.txt", bytes.NewReader([]byte("data")), 4, provider.PutOptions{
			Overwrite: true,
			ModTime:   wantMod,
		})
		if err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if !e.ModTime.Equal(wantMod) {
			t.Fatalf("Put ModTime = %v; want %v", e.ModTime, wantMod)
		}

		st, err := p.Stat(ctx, "hist/report.txt")
		if err != nil {
			t.Fatalf("Stat error = %v", err)
		}
		if !st.ModTime.Equal(wantMod) {
			t.Fatalf("Stat ModTime = %v; want %v", st.ModTime, wantMod)
		}

		items, err := p.List(ctx, "hist", provider.ListOptions{})
		if err != nil || len(items) != 1 {
			t.Fatalf("List = (%+v, %v); want 1 item", items, err)
		}
		if !items[0].ModTime.Equal(wantMod) {
			t.Fatalf("List ModTime = %v; want %v", items[0].ModTime, wantMod)
		}
	})

	t.Run("stale_folder_cache_recovery_on_404", func(t *testing.T) {
		srv := newMockBoxServer(t)
		p := srv.newProvider(t, nil, nil)

		if _, err := p.Put(ctx, "team/sub/doc.txt", bytes.NewReader([]byte("v1")), 2, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("initial Put error = %v", err)
		}

		// Externally delete "team" subtree and recreate it with brand new folder/file IDs.
		srv.mu.Lock()
		teamNode := srv.findChildLocked("0", "team")
		srv.deleteSubtreeLocked(teamNode.id)
		srv.nodes["new-team"] = &mockBoxNode{id: "new-team", typ: "folder", name: "team", parentID: "0", modTime: time.Now().UTC(), etag: "1"}
		srv.nodes["new-sub"] = &mockBoxNode{id: "new-sub", typ: "folder", name: "sub", parentID: "new-team", modTime: time.Now().UTC(), etag: "1"}
		v2 := []byte("v2-recreated")
		sum1 := sha1.Sum(v2)
		srv.nodes["new-doc"] = &mockBoxNode{id: "new-doc", typ: "file", name: "doc.txt", parentID: "new-sub", data: v2, sha1Hex: hex.EncodeToString(sum1[:]), modTime: time.Now().UTC(), etag: "1"}
		srv.mu.Unlock()

		// Stat must recover despite both "team/sub/doc.txt" AND parent "team"/"team/sub" having stale IDs in cache!
		st, err := p.Stat(ctx, "team/sub/doc.txt")
		if err != nil {
			t.Fatalf("Stat after stale parent recreation error = %v", err)
		}
		if st.NativeID != "new-doc" || st.Size != int64(len(v2)) {
			t.Fatalf("Stat returned %+v; want new-doc size %d", st, len(v2))
		}

		// Now delete "team/sub" externally so cached parent folder ID for Put is 404, then Put must recover!
		srv.mu.Lock()
		srv.deleteSubtreeLocked("new-sub")
		srv.mu.Unlock()

		if _, err := p.Put(ctx, "team/sub/fresh.txt", bytes.NewReader([]byte("ok")), 2, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put after stale parent delete error = %v", err)
		}

		// Also delete "team" externally and call MkdirAll("team/another") -> ensureFolderPath must recover!
		srv.mu.Lock()
		srv.deleteSubtreeLocked("new-team")
		srv.mu.Unlock()

		if err := p.MkdirAll(ctx, "team/another"); err != nil {
			t.Fatalf("MkdirAll after stale ancestor delete error = %v", err)
		}
	})

	t.Run("crlf_content_type_sanitized_and_sha1_verified", func(t *testing.T) {
		srv := newMockBoxServer(t)
		p := srv.newProvider(t, nil, nil)

		if _, err := p.Put(ctx, "safe.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{
			Overwrite:   true,
			ContentType: "text/plain\r\nX-Injected: evil",
		}); err != nil {
			t.Fatalf("Put with CRLF ContentType error = %v", err)
		}
		srv.mu.Lock()
		hdrs := srv.lastFilePartHeaders
		srv.mu.Unlock()
		if got := hdrs.Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("sanitized Content-Type = %q; want application/octet-stream", got)
		}
		if injected := hdrs.Get("X-Injected"); injected != "" {
			t.Fatalf("CRLF header injection leaked X-Injected=%q", injected)
		}

		// Server SHA-1 mismatch must fail Put with ErrInvalidInput.
		srv.corruptSHA1Once.Store(true)
		if _, err := p.Put(ctx, "corrupt-sha1.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Put with mismatched server SHA-1 err = %v; want ErrInvalidInput", err)
		}
	})
}
