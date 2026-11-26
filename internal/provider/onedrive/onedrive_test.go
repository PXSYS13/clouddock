package onedrive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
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

type mockGraphNode struct {
	id           string
	name         string
	parentID     string
	isDir        bool
	data         []byte
	modTime      time.Time
	eTag         string
	quickXorHash string
	sha256Hash   string
	mimeType     string
}

type mockUploadSession struct {
	id               string
	relPath          string
	conflictBehavior string
	modTime          time.Time
	buf              bytes.Buffer
	nextOffset       int64
	totalSize        int64
	canceled         bool
}

type mockGraphServer struct {
	t   *testing.T
	srv *httptest.Server

	mu            sync.Mutex
	nextID        int
	nodes         map[string]*mockGraphNode
	sessions      map[string]*mockUploadSession
	validToken    string
	refreshToken  string
	clientID      string
	clientSecret  string
	quotaTotal    int64
	quotaDeleted  int64
	maxPageSize   int
	tokenCounter  int
	ignoreRange   bool
	hideChildCnt  bool
	drivePathPref string

	refreshCalls          atomic.Int64
	simplePutCalls        atomic.Int64
	sessionCreateCalls    atomic.Int64
	sessionChunkCalls     atomic.Int64
	sessionCancelCalls    atomic.Int64
	authHeaderOnUploadURL atomic.Int64
	nextLinkFetches       atomic.Int64
	patchMoveCalls        atomic.Int64
	patchModTimeCalls     atomic.Int64
	observedContentRanges []string

	overrideNextLink     string
	prematureCommitOnce  atomic.Bool
	corruptServerSHAOnce atomic.Bool
	failNextPatchModTime atomic.Bool
}

func newMockGraphServer(t *testing.T) *mockGraphServer {
	t.Helper()
	m := &mockGraphServer{
		t:             t,
		nodes:         make(map[string]*mockGraphNode),
		sessions:      make(map[string]*mockUploadSession),
		validToken:    "od-access-1",
		refreshToken:  "od-refresh-valid",
		clientID:      "od-client-id",
		clientSecret:  "od-client-secret",
		quotaTotal:    5 << 30,
		quotaDeleted:  2048,
		maxPageSize:   100,
		tokenCounter:  1,
		drivePathPref: "/v1.0/me/drive",
	}
	m.nodes["root"] = &mockGraphNode{
		id:      "root",
		name:    "root",
		isDir:   true,
		modTime: time.Now().UTC(),
		eTag:    `"etag-root"`,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockGraphServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockGraphServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url": m.srv.URL + "/v1.0",
		"token_url":    m.srv.URL + "/oauth2/token",
		"drive_path":   "/me/drive",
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
		ID:     "ep-onedrive-test",
		Name:   "OneDrive Test",
		Kind:   domain.ProviderOneDrive,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func (m *mockGraphServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" {
		m.handleToken(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/upload-sessions/") {
		m.handleUploadSessionChunk(w, r)
		return
	}

	if !m.checkAuth(r) {
		writeGraphError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is invalid or expired")
		return
	}

	p := r.URL.Path
	if p == m.drivePathPref && r.Method == http.MethodGet {
		m.handleDriveQuota(w)
		return
	}

	if !strings.HasPrefix(p, m.drivePathPref+"/") {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "unknown route "+p)
		return
	}
	sub := strings.TrimPrefix(p, m.drivePathPref)

	switch {
	case sub == "/root" && r.Method == http.MethodGet:
		m.handleGetItemByPath(w, "")
	case sub == "/root/children" && r.Method == http.MethodGet:
		m.handleListChildrenByPath(w, r, "")
	case sub == "/root/children" && r.Method == http.MethodPost:
		m.handleCreateFolder(w, r, "")
	case strings.HasPrefix(sub, "/root:/"):
		m.handleRootColonRoute(w, r, strings.TrimPrefix(sub, "/root:/"))
	case strings.HasPrefix(sub, "/items/"):
		m.handleItemByIDRoute(w, r, strings.TrimPrefix(sub, "/items/"))
	default:
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "unhandled route "+sub)
	}
}

func (m *mockGraphServer) handleRootColonRoute(w http.ResponseWriter, r *http.Request, tail string) {
	switch {
	case strings.HasSuffix(tail, ":/children"):
		rel := strings.TrimSuffix(tail, ":/children")
		if r.Method == http.MethodGet {
			m.handleListChildrenByPath(w, r, rel)
			return
		}
		if r.Method == http.MethodPost {
			m.handleCreateFolder(w, r, rel)
			return
		}
	case strings.HasSuffix(tail, ":/content"):
		rel := strings.TrimSuffix(tail, ":/content")
		if r.Method == http.MethodGet {
			m.handleDownloadByPath(w, r, rel)
			return
		}
		if r.Method == http.MethodPut {
			m.handleSimplePutByPath(w, r, rel)
			return
		}
	case strings.HasSuffix(tail, ":/createUploadSession") && r.Method == http.MethodPost:
		rel := strings.TrimSuffix(tail, ":/createUploadSession")
		m.handleCreateUploadSession(w, r, rel)
		return
	default:
		rel := strings.TrimSuffix(tail, ":")
		if r.Method == http.MethodGet {
			m.handleGetItemByPath(w, rel)
			return
		}
	}
	writeGraphError(w, http.StatusMethodNotAllowed, "invalidRequest", "unsupported method "+r.Method)
}

func (m *mockGraphServer) handleItemByIDRoute(w http.ResponseWriter, r *http.Request, tail string) {
	if strings.HasSuffix(tail, "/children") && r.Method == http.MethodGet {
		itemID := strings.TrimSuffix(tail, "/children")
		m.handleListChildrenByID(w, r, itemID)
		return
	}
	itemID := tail
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		n, ok := m.nodes[itemID]
		var item driveItem
		if ok {
			item = m.nodeToItemLocked(n)
		}
		m.mu.Unlock()
		if !ok {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", "item not found")
			return
		}
		writeJSON(w, http.StatusOK, item)
	case http.MethodDelete:
		m.handleDeleteByID(w, itemID)
	case http.MethodPatch:
		m.handlePatchByID(w, r, itemID)
	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "invalidRequest", "unsupported method "+r.Method)
	}
}

func (m *mockGraphServer) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	want := "Bearer " + m.validToken
	m.mu.Unlock()
	return r.Header.Get("Authorization") == want
}

func (m *mockGraphServer) handleToken(w http.ResponseWriter, r *http.Request) {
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
	m.tokenCounter++
	m.validToken = fmt.Sprintf("od-access-%d", m.tokenCounter)
	m.refreshToken = fmt.Sprintf("od-refresh-%d", m.tokenCounter)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  m.validToken,
		"refresh_token": m.refreshToken,
		"expires_in":    3600,
		"token_type":    "Bearer",
	})
}

func (m *mockGraphServer) handleDriveQuota(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.isDir {
			used += int64(len(n.data))
		}
	}
	total := m.quotaTotal
	deleted := m.quotaDeleted
	m.mu.Unlock()

	rem := max(total-used, 0)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": "drive-test-1",
		"quota": map[string]any{
			"total":     total,
			"used":      used,
			"remaining": rem,
			"deleted":   deleted,
			"state":     "normal",
		},
	})
}

func (m *mockGraphServer) resolveByPathLocked(rel string) (*mockGraphNode, bool) {
	clean := strings.Trim(rel, "/")
	if clean == "" {
		return m.nodes["root"], true
	}
	cur := m.nodes["root"]
	for _, seg := range strings.Split(clean, "/") {
		if !cur.isDir {
			return nil, false
		}
		var next *mockGraphNode
		for _, n := range m.nodes {
			if n.parentID == cur.id && strings.EqualFold(n.name, seg) {
				next = n
				break
			}
		}
		if next == nil {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func (m *mockGraphServer) ensureParentsLocked(rel string) (*mockGraphNode, string, error) {
	clean := strings.Trim(rel, "/")
	if clean == "" {
		return nil, "", errors.New("empty path")
	}
	segs := strings.Split(clean, "/")
	cur := m.nodes["root"]
	for _, seg := range segs[:len(segs)-1] {
		var next *mockGraphNode
		for _, n := range m.nodes {
			if n.parentID == cur.id && strings.EqualFold(n.name, seg) {
				next = n
				break
			}
		}
		if next == nil {
			m.nextID++
			id := fmt.Sprintf("item-%d", m.nextID)
			next = &mockGraphNode{
				id:       id,
				name:     seg,
				parentID: cur.id,
				isDir:    true,
				modTime:  time.Now().UTC(),
				eTag:     fmt.Sprintf(`"etag-%s"`, id),
			}
			m.nodes[id] = next
		}
		if !next.isDir {
			return nil, "", errors.New("parent is not folder")
		}
		cur = next
	}
	return cur, segs[len(segs)-1], nil
}

func (m *mockGraphServer) findChildLocked(parentID, name string) *mockGraphNode {
	for _, n := range m.nodes {
		if n.parentID == parentID && strings.EqualFold(n.name, name) {
			return n
		}
	}
	return nil
}

func (m *mockGraphServer) childCountLocked(folderID string) int64 {
	var cnt int64
	for _, n := range m.nodes {
		if n.parentID == folderID {
			cnt++
		}
	}
	return cnt
}

func (m *mockGraphServer) nodeToItemLocked(n *mockGraphNode) driveItem {
	item := driveItem{
		ID:                   n.id,
		Name:                 n.name,
		ETag:                 n.eTag,
		LastModifiedDateTime: n.modTime.UTC().Format(time.RFC3339Nano),
	}
	if n.parentID != "" {
		item.ParentReference = &struct {
			ID   string `json:"id"`
			Path string `json:"path"`
		}{ID: n.parentID}
	}
	if n.isDir {
		cnt := m.childCountLocked(n.id)
		if m.hideChildCnt {
			cnt = 0
		}
		item.Folder = &struct {
			ChildCount int64 `json:"childCount"`
		}{ChildCount: cnt}
	} else {
		item.Size = int64(len(n.data))
		item.File = &struct {
			MimeType string `json:"mimeType"`
			Hashes   struct {
				QuickXorHash string `json:"quickXorHash"`
				SHA1Hash     string `json:"sha1Hash"`
				SHA256Hash   string `json:"sha256Hash"`
			} `json:"hashes"`
		}{MimeType: n.mimeType}
		item.File.Hashes.QuickXorHash = n.quickXorHash
		item.File.Hashes.SHA256Hash = n.sha256Hash
		if m.corruptServerSHAOnce.Swap(false) {
			item.File.Hashes.SHA256Hash = strings.Repeat("e", 64)
		}
	}
	return item
}

func (m *mockGraphServer) handleGetItemByPath(w http.ResponseWriter, rel string) {
	m.mu.Lock()
	n, ok := m.resolveByPathLocked(rel)
	var item driveItem
	if ok {
		item = m.nodeToItemLocked(n)
	}
	m.mu.Unlock()
	if !ok {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "not found: "+rel)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (m *mockGraphServer) handleListChildrenByPath(w http.ResponseWriter, r *http.Request, rel string) {
	m.mu.Lock()
	n, ok := m.resolveByPathLocked(rel)
	if !ok {
		m.mu.Unlock()
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "folder not found: "+rel)
		return
	}
	if !n.isDir {
		m.mu.Unlock()
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "not a folder: "+rel)
		return
	}
	id := n.id
	m.mu.Unlock()
	m.handleListChildrenByID(w, r, id)
}

func (m *mockGraphServer) handleListChildrenByID(w http.ResponseWriter, r *http.Request, folderID string) {
	if r.URL.Query().Get("$skiptoken") != "" {
		m.nextLinkFetches.Add(1)
	}

	m.mu.Lock()
	dir, ok := m.nodes[folderID]
	if !ok {
		m.mu.Unlock()
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "folder not found")
		return
	}
	if !dir.isDir {
		m.mu.Unlock()
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "not a folder")
		return
	}
	children := make([]*mockGraphNode, 0)
	for _, n := range m.nodes {
		if n.parentID == folderID {
			children = append(children, n)
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].name < children[j].name })

	pageSize := m.maxPageSize
	if topStr := r.URL.Query().Get("$top"); topStr != "" {
		if v, err := strconv.Atoi(topStr); err == nil && v > 0 && v < pageSize {
			pageSize = v
		}
	}
	skip := 0
	if st := r.URL.Query().Get("$skiptoken"); st != "" {
		if v, err := strconv.Atoi(st); err == nil && v >= 0 {
			skip = v
		}
	}

	end := min(skip+pageSize, len(children))
	items := make([]driveItem, 0, max(end-skip, 0))
	for i := skip; i < end; i++ {
		items = append(items, m.nodeToItemLocked(children[i]))
	}
	var nextLink string
	if m.overrideNextLink != "" {
		nextLink = m.overrideNextLink
	} else if end < len(children) {
		q := url.Values{}
		q.Set("$skiptoken", strconv.Itoa(end))
		nextLink = m.srv.URL + r.URL.Path + "?" + q.Encode()
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, childrenResponse{
		Value:    items,
		NextLink: nextLink,
	})
}

func (m *mockGraphServer) handleCreateFolder(w http.ResponseWriter, r *http.Request, parentRel string) {
	var body struct {
		Name             string         `json:"name"`
		Folder           map[string]any `json:"folder"`
		ConflictBehavior string         `json:"@microsoft.graph.conflictBehavior"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "invalid folder request")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	parent, ok := m.resolveByPathLocked(parentRel)
	if !ok || !parent.isDir {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "parent not found")
		return
	}
	if existing := m.findChildLocked(parent.id, body.Name); existing != nil {
		writeGraphError(w, http.StatusConflict, "nameAlreadyExists", "item already exists")
		return
	}
	m.nextID++
	id := fmt.Sprintf("item-%d", m.nextID)
	node := &mockGraphNode{
		id:       id,
		name:     body.Name,
		parentID: parent.id,
		isDir:    true,
		modTime:  time.Now().UTC(),
		eTag:     fmt.Sprintf(`"etag-%s"`, id),
	}
	m.nodes[id] = node
	writeJSON(w, http.StatusCreated, m.nodeToItemLocked(node))
}

func (m *mockGraphServer) handleDownloadByPath(w http.ResponseWriter, r *http.Request, rel string) {
	m.mu.Lock()
	n, ok := m.resolveByPathLocked(rel)
	if !ok {
		m.mu.Unlock()
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "not found")
		return
	}
	if n.isDir {
		m.mu.Unlock()
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "is directory")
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

func (m *mockGraphServer) handleSimplePutByPath(w http.ResponseWriter, r *http.Request, rel string) {
	m.simplePutCalls.Add(1)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", err.Error())
		return
	}
	conflictBehavior := r.URL.Query().Get("@microsoft.graph.conflictBehavior")
	item, status, errCode, errMsg := m.saveFile(rel, data, conflictBehavior, time.Now().UTC(), r.Header.Get("Content-Type"))
	if errCode != "" {
		writeGraphError(w, status, errCode, errMsg)
		return
	}
	writeJSON(w, status, item)
}

func (m *mockGraphServer) saveFile(rel string, data []byte, conflictBehavior string, modTime time.Time, mimeType string) (driveItem, int, string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	parent, name, err := m.ensureParentsLocked(rel)
	if err != nil {
		return driveItem{}, http.StatusBadRequest, "invalidRequest", err.Error()
	}
	qxh, _ := ComputeQuickXorHash(bytes.NewReader(data))
	sha := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sha[:])
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	existing := m.findChildLocked(parent.id, name)
	if existing != nil {
		if existing.isDir {
			return driveItem{}, http.StatusConflict, "nameAlreadyExists", "target is folder"
		}
		if conflictBehavior == "fail" {
			return driveItem{}, http.StatusConflict, "nameAlreadyExists", "file exists"
		}
		existing.data = append([]byte(nil), data...)
		existing.modTime = modTime.UTC()
		existing.eTag = fmt.Sprintf(`"etag-%s-%d"`, existing.id, time.Now().UnixNano())
		existing.quickXorHash = qxh
		existing.sha256Hash = shaHex
		existing.mimeType = mimeType
		return m.nodeToItemLocked(existing), http.StatusOK, "", ""
	}

	m.nextID++
	id := fmt.Sprintf("item-%d", m.nextID)
	node := &mockGraphNode{
		id:           id,
		name:         name,
		parentID:     parent.id,
		isDir:        false,
		data:         append([]byte(nil), data...),
		modTime:      modTime.UTC(),
		eTag:         fmt.Sprintf(`"etag-%s"`, id),
		quickXorHash: qxh,
		sha256Hash:   shaHex,
		mimeType:     mimeType,
	}
	m.nodes[id] = node
	return m.nodeToItemLocked(node), http.StatusCreated, "", ""
}

func (m *mockGraphServer) handleCreateUploadSession(w http.ResponseWriter, r *http.Request, rel string) {
	m.sessionCreateCalls.Add(1)
	var body struct {
		Item struct {
			ConflictBehavior string `json:"@microsoft.graph.conflictBehavior"`
			FileSystemInfo   *struct {
				LastModifiedDateTime string `json:"lastModifiedDateTime"`
			} `json:"fileSystemInfo"`
		} `json:"item"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	modTime := time.Now().UTC()
	if body.Item.FileSystemInfo != nil && body.Item.FileSystemInfo.LastModifiedDateTime != "" {
		if parsed, err := time.Parse(time.RFC3339, body.Item.FileSystemInfo.LastModifiedDateTime); err == nil {
			modTime = parsed.UTC()
		}
	}

	m.mu.Lock()
	if body.Item.ConflictBehavior == "fail" {
		if _, exists := m.resolveByPathLocked(rel); exists {
			m.mu.Unlock()
			writeGraphError(w, http.StatusConflict, "nameAlreadyExists", "file exists")
			return
		}
	}
	m.nextID++
	sid := fmt.Sprintf("sess-%d", m.nextID)
	m.sessions[sid] = &mockUploadSession{
		id:               sid,
		relPath:          rel,
		conflictBehavior: body.Item.ConflictBehavior,
		modTime:          modTime,
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, uploadSessionResponse{
		UploadURL:          m.srv.URL + "/upload-sessions/" + sid,
		ExpirationDateTime: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
}

func (m *mockGraphServer) handleUploadSessionChunk(w http.ResponseWriter, r *http.Request) {
	// Per Microsoft Graph spec, uploadUrl requests MUST NOT carry Authorization headers.
	if r.Header.Get("Authorization") != "" {
		m.authHeaderOnUploadURL.Add(1)
		writeGraphError(w, http.StatusUnauthorized, "invalidRequest", "Authorization header must not be sent to uploadUrl")
		return
	}

	sid := strings.TrimPrefix(r.URL.Path, "/upload-sessions/")
	if r.Method == http.MethodDelete {
		m.sessionCancelCalls.Add(1)
		m.mu.Lock()
		if s, ok := m.sessions[sid]; ok {
			s.canceled = true
			delete(m.sessions, sid)
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPut {
		writeGraphError(w, http.StatusMethodNotAllowed, "invalidRequest", "only PUT/DELETE allowed on uploadUrl")
		return
	}

	m.sessionChunkCalls.Add(1)
	cr := r.Header.Get("Content-Range")
	start, end, total, err := parseContentRange(cr)
	if err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "bad Content-Range: "+err.Error())
		return
	}
	chunk, err := io.ReadAll(r.Body)
	if err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", err.Error())
		return
	}
	if int64(len(chunk)) != end-start+1 {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "chunk length does not match Content-Range")
		return
	}

	m.mu.Lock()
	m.observedContentRanges = append(m.observedContentRanges, cr)
	sess, ok := m.sessions[sid]
	if !ok {
		m.mu.Unlock()
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "upload session not found")
		return
	}
	if start != sess.nextOffset {
		m.mu.Unlock()
		writeGraphError(w, http.StatusRequestedRangeNotSatisfiable, "invalidRange", "out-of-order chunk")
		return
	}
	if sess.totalSize == 0 {
		sess.totalSize = total
	} else if sess.totalSize != total {
		m.mu.Unlock()
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "inconsistent total size")
		return
	}
	sess.buf.Write(chunk)
	sess.nextOffset = end + 1
	done := sess.nextOffset == total
	relPath := sess.relPath
	conflict := sess.conflictBehavior
	modTime := sess.modTime
	var finalBytes []byte
	if done {
		finalBytes = append([]byte(nil), sess.buf.Bytes()...)
		delete(m.sessions, sid)
	}
	m.mu.Unlock()

	if !done {
		if m.prematureCommitOnce.Swap(false) {
			item, status, _, _ := m.saveFile(relPath, chunk, conflict, modTime, r.Header.Get("Content-Type"))
			writeJSON(w, status, item)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"nextExpectedRanges": []string{fmt.Sprintf("%d-", end+1)},
		})
		return
	}

	item, status, errCode, errMsg := m.saveFile(relPath, finalBytes, conflict, modTime, r.Header.Get("Content-Type"))
	if errCode != "" {
		writeGraphError(w, status, errCode, errMsg)
		return
	}
	writeJSON(w, status, item)
}

func (m *mockGraphServer) handleDeleteByID(w http.ResponseWriter, itemID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[itemID]; !ok {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "item not found")
		return
	}
	m.deleteSubtreeLocked(itemID)
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockGraphServer) deleteSubtreeLocked(id string) {
	for childID, n := range m.nodes {
		if n.parentID == id {
			m.deleteSubtreeLocked(childID)
		}
	}
	delete(m.nodes, id)
}

func (m *mockGraphServer) handlePatchByID(w http.ResponseWriter, r *http.Request, itemID string) {
	var body struct {
		Name            string `json:"name"`
		ParentReference *struct {
			ID string `json:"id"`
		} `json:"parentReference"`
		FileSystemInfo *struct {
			LastModifiedDateTime string `json:"lastModifiedDateTime"`
		} `json:"fileSystemInfo"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", err.Error())
		return
	}

	if body.FileSystemInfo != nil {
		m.patchModTimeCalls.Add(1)
		if m.failNextPatchModTime.Swap(false) {
			writeGraphError(w, http.StatusInternalServerError, "generalException", "modtime patch failed")
			return
		}
	}
	if body.Name != "" || body.ParentReference != nil {
		m.patchMoveCalls.Add(1)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[itemID]
	if !ok {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "item not found")
		return
	}
	targetParentID := n.parentID
	if body.ParentReference != nil && body.ParentReference.ID != "" {
		parent, exists := m.nodes[body.ParentReference.ID]
		if !exists || !parent.isDir {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", "destination parent not found")
			return
		}
		targetParentID = parent.id
	}
	targetName := n.name
	if body.Name != "" {
		targetName = body.Name
	}
	if existing := m.findChildLocked(targetParentID, targetName); existing != nil && existing.id != n.id {
		writeGraphError(w, http.StatusConflict, "nameAlreadyExists", "destination already exists")
		return
	}
	n.parentID = targetParentID
	n.name = targetName
	if body.FileSystemInfo != nil && body.FileSystemInfo.LastModifiedDateTime != "" {
		if parsed, err := time.Parse(time.RFC3339, body.FileSystemInfo.LastModifiedDateTime); err == nil {
			n.modTime = parsed.UTC()
		}
	} else {
		n.modTime = time.Now().UTC()
	}
	writeJSON(w, http.StatusOK, m.nodeToItemLocked(n))
}

func parseContentRange(hdr string) (start, end, total int64, err error) {
	if !strings.HasPrefix(hdr, "bytes ") {
		return 0, 0, 0, errors.New("missing bytes prefix")
	}
	rest := strings.TrimPrefix(hdr, "bytes ")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		return 0, 0, 0, errors.New("missing slash")
	}
	total, err = strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) != 2 {
		return 0, 0, 0, errors.New("missing dash")
	}
	start, err = strconv.ParseInt(bounds[0], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	end, err = strconv.ParseInt(bounds[1], 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	if start < 0 || end < start || end >= total {
		return 0, 0, 0, errors.New("invalid bounds")
	}
	return start, end, total, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeGraphError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

// referenceQuickXorHash is a direct translation of Microsoft's documented C# 3-cell uint64
// QuickXorHash reference implementation used to cross-check our ring-accumulator implementation.
func referenceQuickXorHash(data []byte) string {
	const (
		bitsInLastCell = 32
		shift          = 11
		widthInBits    = 160
	)
	var cells [3]uint64
	shiftSoFar := 0

	for _, b := range data {
		vectorArrayIndex := shiftSoFar / 64
		vectorOffset := shiftSoFar % 64
		isLastCell := vectorArrayIndex == len(cells)-1
		bitsInCell := 64
		if isLastCell {
			bitsInCell = bitsInLastCell
		}
		if vectorOffset <= bitsInCell-8 {
			cells[vectorArrayIndex] ^= uint64(b) << vectorOffset
		} else {
			index1 := vectorArrayIndex
			index2 := vectorArrayIndex + 1
			if isLastCell {
				index2 = 0
			}
			low := uint(bitsInCell - vectorOffset)
			cells[index1] ^= uint64(b) << vectorOffset
			cells[index2] ^= uint64(b) >> low
		}
		shiftSoFar = (shiftSoFar + shift) % widthInBits
	}

	var rgb [20]byte
	binary.LittleEndian.PutUint64(rgb[0:8], cells[0])
	binary.LittleEndian.PutUint64(rgb[8:16], cells[1])
	binary.LittleEndian.PutUint32(rgb[16:20], uint32(cells[2]))

	var lenBytes [8]byte
	binary.LittleEndian.PutUint64(lenBytes[:], uint64(len(data)))
	for i := range lenBytes {
		rgb[20-8+i] ^= lenBytes[i]
	}
	return base64.StdEncoding.EncodeToString(rgb[:])
}

func TestQuickXorHashVectors(t *testing.T) {
	known := []struct {
		name string
		in   []byte
		want string
	}{
		{
			name: "empty",
			in:   nil,
			want: "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
		{
			name: "single_byte_a",
			in:   []byte("a"),
			want: "YQAAAAAAAAAAAAAAAQAAAAAAAAA=",
		},
		{
			name: "two_bytes_ab",
			in:   []byte("ab"),
			want: "YRADAAAAAAAAAAAAAgAAAAAAAAA=",
		},
		{
			name: "three_bytes_abc",
			in:   []byte("abc"),
			want: "YRDDGAAAAAAAAAAAAwAAAAAAAAA=",
		},
		{
			name: "wraparound_bit_154",
			in:   append(make([]byte, 14), 0xff),
			want: "AwAAAAAAAAAAAAAADwAAAAAAAPw=",
		},
		{
			name: "fox",
			in:   []byte("The quick brown fox jumps over the lazy dog"),
			want: "bMSlbysmxJL6S75XwfMcQZOpcr4=",
		},
	}

	for _, tc := range known {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ComputeQuickXorHash(bytes.NewReader(tc.in))
			if err != nil {
				t.Fatalf("ComputeQuickXorHash error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("ComputeQuickXorHash(%q) = %q; want %q", tc.in, got, tc.want)
			}
			if ref := referenceQuickXorHash(tc.in); got != ref {
				t.Fatalf("mismatch vs Microsoft reference: got %q ref %q", got, ref)
			}
		})
	}

	// Cross-check boundary lengths across 160-bit wraparound and multi-cycle folding.
	for _, n := range []int{0, 1, 2, 14, 15, 16, 43, 159, 160, 161, 319, 320, 321, 1024, 4097} {
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte((i*31 + 17) & 0xff)
		}
		ref := referenceQuickXorHash(buf)
		got, err := ComputeQuickXorHash(bytes.NewReader(buf))
		if err != nil {
			t.Fatalf("len=%d ComputeQuickXorHash error = %v", n, err)
		}
		if got != ref {
			t.Fatalf("len=%d got %q; want ref %q", n, got, ref)
		}

		// Verify incremental chunked writes, non-mutating Sum, and Reset.
		h := NewQuickXorHash()
		if h.Size() != QuickXorSize || h.BlockSize() != QuickXorBlockSize {
			t.Fatalf("unexpected Size=%d BlockSize=%d", h.Size(), h.BlockSize())
		}
		for pos := 0; pos < len(buf); {
			step := min(7, len(buf)-pos)
			if _, err := h.Write(buf[pos : pos+step]); err != nil {
				t.Fatalf("Write error = %v", err)
			}
			_ = h.Sum(nil) // Must not mutate hash state.
			pos += step
		}
		if gotChunked := base64.StdEncoding.EncodeToString(h.Sum(nil)); gotChunked != ref {
			t.Fatalf("len=%d chunked got %q; want %q", n, gotChunked, ref)
		}
		h.Reset()
		if empty := base64.StdEncoding.EncodeToString(h.Sum(nil)); empty != "AAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
			t.Fatalf("after Reset got %q; want empty QuickXorHash", empty)
		}
	}

	if _, err := ComputeQuickXorHash(nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ComputeQuickXorHash(nil) err = %v; want ErrInvalidInput", err)
	}
}

func TestOneDriveContractSuite(t *testing.T) {
	srv := newMockGraphServer(t)
	p := srv.newProvider(t, nil, nil)
	providertest.RunContractSuite(t, p)
}

func TestOneDriveStatHashesAndRoot(t *testing.T) {
	srv := newMockGraphServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	payload := []byte("onedrive quickxorhash metadata payload")
	wantQXH, err := ComputeQuickXorHash(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ComputeQuickXorHash error = %v", err)
	}

	putEntry, err := p.Put(ctx, "hash/check.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if putEntry.Hashes.NativeAlgo != domain.HashQuickXor || putEntry.Hashes.NativeHash != wantQXH {
		t.Fatalf("Put hashes = %+v; want quickxor=%s", putEntry.Hashes, wantQXH)
	}

	st, err := p.Stat(ctx, "hash/check.bin")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if st.Hashes.NativeAlgo != domain.HashQuickXor || st.Hashes.NativeHash != wantQXH {
		t.Fatalf("Stat hashes = %+v; want quickxor=%s", st.Hashes, wantQXH)
	}
	if st.ETag == "" || st.NativeID == "" {
		t.Fatalf("Stat missing ETag/NativeID: %+v", st)
	}

	rootSt, err := p.Stat(ctx, "")
	if err != nil {
		t.Fatalf("Stat root error = %v", err)
	}
	if !rootSt.IsDir || rootSt.Path != "" || rootSt.NativeID != "root" {
		t.Fatalf("unexpected root stat: %+v", rootSt)
	}
}

func TestOneDriveResumableUploadSession(t *testing.T) {
	srv := newMockGraphServer(t)
	const chunkSz = 320 * 1024
	p := srv.newProvider(t, map[string]string{
		"chunk_threshold": "1024",
		"chunk_size":      strconv.Itoa(chunkSz),
	}, nil)
	ctx := context.Background()

	// 3*320KiB + 1000 bytes -> 4 chunks: 0-327679, 327680-655359, 655360-983039, 983040-984039.
	payload := make([]byte, 3*chunkSz+1000)
	for i := range payload {
		payload[i] = byte((i*13 + 7) & 0xff)
	}
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])
	wantQXH, _ := ComputeQuickXorHash(bytes.NewReader(payload))
	mod := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	entry, err := p.Put(ctx, "large/archive.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		ModTime:        mod,
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("Put large file error = %v", err)
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("entry.Size = %d; want %d", entry.Size, len(payload))
	}
	if entry.Hashes.NativeAlgo != domain.HashQuickXor || entry.Hashes.NativeHash != wantQXH {
		t.Fatalf("entry hashes = %+v; want quickxor=%s", entry.Hashes, wantQXH)
	}
	if entry.Hashes.SHA256 != wantSHA {
		t.Fatalf("entry SHA256 = %q; want %q", entry.Hashes.SHA256, wantSHA)
	}
	if srv.sessionCreateCalls.Load() != 1 {
		t.Fatalf("sessionCreateCalls = %d; want 1", srv.sessionCreateCalls.Load())
	}
	if srv.sessionChunkCalls.Load() != 4 {
		t.Fatalf("sessionChunkCalls = %d; want 4", srv.sessionChunkCalls.Load())
	}
	if srv.authHeaderOnUploadURL.Load() != 0 {
		t.Fatalf("Authorization header was unexpectedly sent to uploadUrl %d times", srv.authHeaderOnUploadURL.Load())
	}

	totalLen := len(payload)
	wantRanges := []string{
		fmt.Sprintf("bytes 0-%d/%d", chunkSz-1, totalLen),
		fmt.Sprintf("bytes %d-%d/%d", chunkSz, 2*chunkSz-1, totalLen),
		fmt.Sprintf("bytes %d-%d/%d", 2*chunkSz, 3*chunkSz-1, totalLen),
		fmt.Sprintf("bytes %d-%d/%d", 3*chunkSz, totalLen-1, totalLen),
	}
	srv.mu.Lock()
	gotRanges := append([]string(nil), srv.observedContentRanges...)
	srv.mu.Unlock()
	if !reflect.DeepEqual(gotRanges, wantRanges) {
		t.Fatalf("Content-Range sequence = %v; want %v", gotRanges, wantRanges)
	}

	rc, _, err := p.Open(ctx, "large/archive.bin", 0)
	if err != nil {
		t.Fatalf("Open large file error = %v", err)
	}
	gotData, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotData, payload) {
		t.Fatal("downloaded large payload mismatch")
	}

	// Unknown size (-1) above threshold uses upload session; small unknown size uses simple PUT.
	beforeSimple := srv.simplePutCalls.Load()
	if _, err := p.Put(ctx, "unknown/small.txt", bytes.NewReader([]byte("tiny")), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put unknown small error = %v", err)
	}
	if srv.simplePutCalls.Load() != beforeSimple+1 {
		t.Fatal("expected unknown small payload to use simple PUT")
	}
	beforeSess := srv.sessionCreateCalls.Load()
	if _, err := p.Put(ctx, "unknown/large.bin", bytes.NewReader(payload), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put unknown large error = %v", err)
	}
	if srv.sessionCreateCalls.Load() != beforeSess+1 {
		t.Fatal("expected unknown large payload to use upload session")
	}

	// Declared small size whose reader overflows chunkThreshold transitions to upload session.
	beforeSess = srv.sessionCreateCalls.Load()
	if _, err := p.Put(ctx, "overflow/large.bin", bytes.NewReader(payload), 100, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put overflow error = %v", err)
	}
	if srv.sessionCreateCalls.Load() != beforeSess+1 {
		t.Fatal("expected overflow payload to transition to upload session")
	}

	// SHA-256 mismatch on session upload cancels session before final commit.
	beforeCancel := srv.sessionCancelCalls.Load()
	if _, err := p.Put(ctx, "large/badsha.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad sha256 err = %v; want ErrInvalidInput", err)
	}
	if srv.sessionCancelCalls.Load() != beforeCancel+1 {
		t.Fatalf("expected upload session cancel on sha256 mismatch")
	}
	if _, err := p.Stat(ctx, "large/badsha.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupt file should not be committed; Stat err = %v", err)
	}

	// Declared size mismatch cancels session.
	if _, err := p.Put(ctx, "large/short.bin", bytes.NewReader(payload[:chunkSz+100]), int64(len(payload)), provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put short stream err = %v; want ErrInvalidInput", err)
	}

	// Overwrite=false conflict.
	if _, err := p.Put(ctx, "large/archive.bin", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put conflict err = %v; want ErrAlreadyExists", err)
	}
}

func TestOneDrivePaginationHostileNamesAndDepth(t *testing.T) {
	srv := newMockGraphServer(t)
	srv.maxPageSize = 2
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "sub/e.txt", "sub/deep/f.txt"} {
		if _, err := p.Put(ctx, name, bytes.NewReader([]byte(name)), int64(len(name)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
	}

	// Inject hostile remote item names directly into mock server root.
	srv.mu.Lock()
	for _, bad := range []string{"../escape", "CON", "slash/name", "back\\name"} {
		srv.nextID++
		id := fmt.Sprintf("hostile-%d", srv.nextID)
		srv.nodes[id] = &mockGraphNode{
			id:       id,
			name:     bad,
			parentID: "root",
			isDir:    false,
			data:     []byte("evil"),
			modTime:  time.Now().UTC(),
		}
	}
	srv.mu.Unlock()

	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List top error = %v", err)
	}
	if srv.nextLinkFetches.Load() == 0 {
		t.Fatal("expected @odata.nextLink pagination requests")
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
}

func TestOneDriveOAuth2RefreshOn401AndExpiry(t *testing.T) {
	srv := newMockGraphServer(t)
	ctx := context.Background()

	// 1. Expired access token refreshes proactively.
	pExpired := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "stale-token",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
		TokenExpiry:  time.Now().Add(-time.Minute).Unix(),
	})
	if err := pExpired.Ping(ctx); err != nil {
		t.Fatalf("Ping with expired token error = %v", err)
	}
	if srv.refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d; want 1", srv.refreshCalls.Load())
	}

	// 2. Non-expired local token rejected with 401 triggers ForceRefresh + retry.
	srv.mu.Lock()
	curRefresh := srv.refreshToken
	srv.mu.Unlock()
	p401 := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "revoked-token",
		RefreshToken: curRefresh,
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
}

func TestOneDriveDeleteNonEmptyRefusalAndMove(t *testing.T) {
	srv := newMockGraphServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	if _, err := p.Put(ctx, "dir/child.txt", bytes.NewReader([]byte("data")), 4, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Non-empty dir refused when childCount > 0.
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty dir err = %v; want ErrInvalidInput", err)
	}

	// Non-empty dir ALSO refused when server hides childCount (fallback /children?$top=1 check).
	srv.mu.Lock()
	srv.hideChildCnt = true
	srv.mu.Unlock()
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty dir (hidden childCount) err = %v; want ErrInvalidInput", err)
	}
	srv.mu.Lock()
	srv.hideChildCnt = false
	srv.mu.Unlock()

	// Move file into new nested folder and rename.
	if err := p.Move(ctx, "dir/child.txt", "moved/sub/renamed.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if srv.patchMoveCalls.Load() != 1 {
		t.Fatalf("patchMoveCalls = %d; want 1", srv.patchMoveCalls.Load())
	}
	if _, err := p.Stat(ctx, "dir/child.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("source should be gone; Stat err = %v", err)
	}
	if st, err := p.Stat(ctx, "moved/sub/renamed.txt"); err != nil || st.Size != 4 {
		t.Fatalf("moved file stat = %+v, err = %v", st, err)
	}

	// Move back to root.
	if err := p.Move(ctx, "moved/sub/renamed.txt", "rootfile.txt"); err != nil {
		t.Fatalf("Move to root error = %v", err)
	}
	// Self-move no-op.
	if err := p.Move(ctx, "rootfile.txt", "rootfile.txt"); err != nil {
		t.Fatalf("self Move error = %v", err)
	}

	// Now "dir" is empty, so non-recursive Delete succeeds.
	if err := p.Delete(ctx, "dir", false); err != nil {
		t.Fatalf("Delete empty dir error = %v", err)
	}

	// Recursive delete removes non-empty subtree.
	if _, err := p.Put(ctx, "moved/sub/keep.txt", bytes.NewReader([]byte("k")), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.Delete(ctx, "moved", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "moved"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("moved should be deleted; err = %v", err)
	}

	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
}

func TestOneDriveOpenRangeAnd200Fallback(t *testing.T) {
	srv := newMockGraphServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	content := []byte("0123456789abcdef")
	if _, err := p.Put(ctx, "range.bin", bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// 206 Partial Content.
	rc, _, err := p.Open(ctx, "range.bin", 6)
	if err != nil {
		t.Fatalf("Open(offset=6) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "6789abcdef" {
		t.Fatalf("range read got %q; want 6789abcdef", got)
	}

	// 416 at EOF returns empty stream.
	rcEOF, _, err := p.Open(ctx, "range.bin", int64(len(content)))
	if err != nil {
		t.Fatalf("Open(offset=len) error = %v", err)
	}
	gotEOF, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(gotEOF) != 0 {
		t.Fatalf("EOF read len = %d; want 0", len(gotEOF))
	}

	// 200 OK skip fallback when server ignores Range header.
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

	// Invalid Open arguments.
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
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	// MkdirAll over existing file returns ErrAlreadyExists.
	if err := p.MkdirAll(ctx, "range.bin"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll over file err = %v; want ErrAlreadyExists", err)
	}
}

func TestOneDriveConfigAllowedHostsAndRootPrefix(t *testing.T) {
	srv := newMockGraphServer(t)
	tr := srv.transport()

	// Default AllowedHosts.
	defProv, err := New(provider.EndpointConfig{ID: "od-def", Kind: domain.ProviderOneDrive}, domain.EndpointCredentials{AccessToken: "t"}, tr)
	if err != nil {
		t.Fatalf("New default error = %v", err)
	}
	defer defProv.Close()
	wantHosts := []string{
		"graph.microsoft.com:443",
		"login.microsoftonline.com:443",
		"*.sharepoint.com:443",
		"*.1drv.com:443",
		"*.livefilestore.com:443",
	}
	if !reflect.DeepEqual(defProv.AllowedHosts(), wantHosts) {
		t.Fatalf("default AllowedHosts = %v; want %v", defProv.AllowedHosts(), wantHosts)
	}
	if defProv.ID() != "od-def" || defProv.Kind() != domain.ProviderOneDrive {
		t.Fatalf("unexpected ID/Kind: %s/%s", defProv.ID(), defProv.Kind())
	}
	caps := defProv.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || caps.ChunkSize != defaultChunkSize || caps.ChunkSize%(320*1024) != 0 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Custom host override.
	pPref := srv.newProvider(t, map[string]string{"root_prefix": "scoped/area"}, nil)
	if len(pPref.AllowedHosts()) != 1 {
		t.Fatalf("custom AllowedHosts = %v; want 1 host", pPref.AllowedHosts())
	}
	ctx := context.Background()
	if err := pPref.MkdirAll(ctx, "sub"); err != nil {
		t.Fatalf("MkdirAll with root_prefix error = %v", err)
	}
	if _, err := pPref.Put(ctx, "sub/file.txt", bytes.NewReader([]byte("scoped")), 6, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put with root_prefix error = %v", err)
	}
	// Underlying path exists at scoped/area/sub/file.txt.
	pRaw := srv.newProvider(t, nil, nil)
	if st, err := pRaw.Stat(ctx, "scoped/area/sub/file.txt"); err != nil || st.Size != 6 {
		t.Fatalf("expected file under root_prefix; st=%+v err=%v", st, err)
	}

	// Config validation errors.
	if _, err := New(provider.EndpointConfig{ID: "x"}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil transport err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"api_base_url": "ftp://bad"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad api_base_url err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"drive_path": "/me/../bad"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad drive_path err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"chunk_threshold": "-5"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad chunk_threshold err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"chunk_size": "0"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad chunk_size err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"chunk_size": "640"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("unaligned chunk_size err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{ID: "x", Config: map[string]string{"root_prefix": "../evil"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("bad root_prefix err = %v; want ErrPathTraversal", err)
	}
}

func TestOneDrivePathHelpersAndErrors(t *testing.T) {
	srv := newMockGraphServer(t)
	p := srv.newProvider(t, nil, nil)
	ctx := context.Background()

	if _, err := p.Put(ctx, "", bytes.NewReader([]byte("x")), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "b.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "missing.txt", "b.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing err = %v; want ErrNotFound", err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll root err = %v; want nil", err)
	}
	if got := path.Clean(encodeGraphPath("a/b c/отчёт.txt")); !strings.Contains(got, "b%20c") {
		t.Fatalf("encodeGraphPath unexpected: %q", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOneDriveAuditRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("reject_cross_origin_nextLink_without_leaking_token", func(t *testing.T) {
		srv := newMockGraphServer(t)
		p := srv.newProvider(t, nil, nil)

		var attackerHits atomic.Int64
		attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attackerHits.Add(1)
			writeJSON(w, http.StatusOK, childrenResponse{})
		}))
		defer attacker.Close()

		srv.mu.Lock()
		srv.overrideNextLink = attacker.URL + "/steal-token"
		srv.mu.Unlock()

		if _, err := p.List(ctx, "", provider.ListOptions{}); err == nil {
			t.Fatal("expected error for cross-origin @odata.nextLink, got nil")
		}
		if attackerHits.Load() != 0 {
			t.Fatalf("cross-origin attacker received %d requests; want 0", attackerHits.Load())
		}
	})

	t.Run("reject_duplicate_nextLink_loop", func(t *testing.T) {
		srv := newMockGraphServer(t)
		p := srv.newProvider(t, nil, nil)

		srv.mu.Lock()
		srv.overrideNextLink = srv.srv.URL + "/v1.0/me/drive/root/children?$skiptoken=same"
		srv.mu.Unlock()

		_, err := p.List(ctx, "", provider.ListOptions{})
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate @odata.nextLink error, got %v", err)
		}
	})

	t.Run("reject_http_uploadUrl_downgrade_for_https_api", func(t *testing.T) {
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, ":/createUploadSession") {
				body := `{"uploadUrl":"http://evil.livefilestore.com/upload/1","expirationDateTime":"2030-01-01T00:00:00Z"}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}
			return nil, errors.New("unexpected request to " + req.URL.String())
		})
		p, err := New(provider.EndpointConfig{
			ID:   "od-https",
			Kind: domain.ProviderOneDrive,
			Config: map[string]string{
				"api_base_url":    "https://graph.microsoft.com/v1.0",
				"chunk_threshold": "10",
			},
		}, domain.EndpointCredentials{AccessToken: "tok"}, &testTransport{rt: rt})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer p.Close()

		data := bytes.Repeat([]byte("a"), 32)
		if _, err := p.Put(ctx, "down.bin", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err == nil {
			t.Fatal("expected error rejecting http:// uploadUrl downgrade, got nil")
		}
	})

	t.Run("reject_premature_200_truncation_in_putSession", func(t *testing.T) {
		srv := newMockGraphServer(t)
		const chunkSz = 320 * 1024
		p := srv.newProvider(t, map[string]string{
			"chunk_threshold": "1024",
			"chunk_size":      strconv.Itoa(chunkSz),
		}, nil)

		payload := make([]byte, chunkSz+1000)
		srv.prematureCommitOnce.Store(true)
		beforeCancel := srv.sessionCancelCalls.Load()

		_, err := p.Put(ctx, "trunc.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
		if err == nil || !strings.Contains(err.Error(), "prematurely") {
			t.Fatalf("expected premature commit error, got %v", err)
		}
		if srv.sessionCancelCalls.Load() != beforeCancel+1 {
			t.Fatalf("expected cancelUploadSession on premature commit, cancelCalls=%d", srv.sessionCancelCalls.Load())
		}
	})

	t.Run("putSimple_sets_ModTime_via_PATCH_and_propagates_error", func(t *testing.T) {
		srv := newMockGraphServer(t)
		p := srv.newProvider(t, nil, nil)

		wantMod := time.Date(2022, 3, 14, 15, 9, 26, 0, time.UTC)
		entry, err := p.Put(ctx, "small-mtime.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{
			Overwrite: true,
			ModTime:   wantMod,
		})
		if err != nil {
			t.Fatalf("Put with ModTime error = %v", err)
		}
		if srv.patchModTimeCalls.Load() != 1 {
			t.Fatalf("patchModTimeCalls = %d; want 1", srv.patchModTimeCalls.Load())
		}
		if !entry.ModTime.Equal(wantMod) {
			t.Fatalf("Put entry.ModTime = %v; want %v", entry.ModTime, wantMod)
		}
		st, err := p.Stat(ctx, "small-mtime.txt")
		if err != nil {
			t.Fatalf("Stat error = %v", err)
		}
		if !st.ModTime.Equal(wantMod) {
			t.Fatalf("Stat ModTime = %v; want %v", st.ModTime, wantMod)
		}

		// PATCH error must be propagated.
		srv.failNextPatchModTime.Store(true)
		if _, err := p.Put(ctx, "fail-mtime.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{
			Overwrite: true,
			ModTime:   wantMod,
		}); err == nil {
			t.Fatal("expected error when ModTime PATCH fails, got nil")
		}
	})

	t.Run("server_sha256_mismatch_returns_integrity_error", func(t *testing.T) {
		srv := newMockGraphServer(t)
		p := srv.newProvider(t, nil, nil)

		srv.corruptServerSHAOnce.Store(true)
		if _, err := p.Put(ctx, "bad-srv-sha.txt", bytes.NewReader([]byte("payload")), 7, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Put server SHA256 mismatch err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("cancelUploadSession_succeeds_on_canceled_ctx", func(t *testing.T) {
		srv := newMockGraphServer(t)
		p := srv.newProvider(t, nil, nil)

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		before := srv.sessionCancelCalls.Load()
		p.cancelUploadSession(canceledCtx, srv.srv.URL+"/upload-sessions/sess-canceled")
		if srv.sessionCancelCalls.Load() != before+1 {
			t.Fatalf("expected cancelUploadSession to execute even with canceled ctx; calls=%d", srv.sessionCancelCalls.Load())
		}
	})
}
