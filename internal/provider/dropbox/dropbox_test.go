package dropbox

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

type mockDBXNode struct {
	id          string
	pathDisplay string
	isDir       bool
	data        []byte
	modTime     time.Time
	rev         string
	contentHash string
}

type mockUploadSession struct {
	buf bytes.Buffer
}

type mockListCursor struct {
	entries []dbxMetadata
	pos     int
}

type mockDropboxServer struct {
	t   *testing.T
	srv *httptest.Server

	mu           sync.Mutex
	nextID       int
	nodes        map[string]*mockDBXNode // keyed by strings.ToLower(pathDisplay)
	sessions     map[string]*mockUploadSession
	cursors      map[string]*mockListCursor
	validToken   string
	refreshToken string
	clientID     string
	clientSecret string
	allocated    int64
	maxPageSize  int
	tokenCounter int

	refreshCalls      atomic.Int64
	singleUploads     atomic.Int64
	sessionStarts     atomic.Int64
	sessionAppends    atomic.Int64
	sessionFinishes   atomic.Int64
	continueCalls     atomic.Int64
	nonASCIIArgErrors atomic.Int64
}

func newMockDropboxServer(t *testing.T) *mockDropboxServer {
	t.Helper()
	m := &mockDropboxServer{
		t:            t,
		nodes:        make(map[string]*mockDBXNode),
		sessions:     make(map[string]*mockUploadSession),
		cursors:      make(map[string]*mockListCursor),
		validToken:   "dbx-access-1",
		refreshToken: "dbx-refresh-valid",
		clientID:     "dbx-client-id",
		clientSecret: "dbx-client-secret",
		allocated:    20 << 30,
		maxPageSize:  100,
		tokenCounter: 1,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockDropboxServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockDropboxServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url":     m.srv.URL + "/2",
		"content_base_url": m.srv.URL + "/content/2",
		"token_url":        m.srv.URL + "/oauth2/token",
		"client_id":        m.clientID,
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
		ID:     "ep-dropbox-test",
		Name:   "Dropbox Test",
		Kind:   domain.ProviderDropbox,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return p.(*Provider)
}

func (m *mockDropboxServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth2/token" && r.Method == http.MethodPost {
		m.handleToken(w, r)
		return
	}

	if !m.checkAuth(r) {
		writeDBXError(w, http.StatusUnauthorized, "invalid_access_token/.")
		return
	}

	if arg := r.Header.Get("Dropbox-API-Arg"); arg != "" {
		for i := 0; i < len(arg); i++ {
			if arg[i] > 0x7f {
				m.nonASCIIArgErrors.Add(1)
				writeDBXError(w, http.StatusBadRequest, "non-ASCII byte in Dropbox-API-Arg header")
				return
			}
		}
	}

	switch r.URL.Path {
	case "/2/users/get_space_usage":
		m.handleSpaceUsage(w)
	case "/2/files/get_metadata":
		m.handleGetMetadata(w, r)
	case "/2/files/list_folder":
		m.handleListFolder(w, r)
	case "/2/files/list_folder/continue":
		m.handleListFolderContinue(w, r)
	case "/2/files/create_folder_v2":
		m.handleCreateFolder(w, r)
	case "/2/files/delete_v2":
		m.handleDelete(w, r)
	case "/2/files/move_v2":
		m.handleMove(w, r)
	case "/content/2/files/download":
		m.handleDownload(w, r)
	case "/content/2/files/upload":
		m.handleUpload(w, r)
	case "/content/2/files/upload_session/start":
		m.handleSessionStart(w, r)
	case "/content/2/files/upload_session/append_v2":
		m.handleSessionAppend(w, r)
	case "/content/2/files/upload_session/finish":
		m.handleSessionFinish(w, r)
	default:
		writeDBXError(w, http.StatusNotFound, "unknown route "+r.URL.Path)
	}
}

func (m *mockDropboxServer) checkAuth(r *http.Request) bool {
	m.mu.Lock()
	want := "Bearer " + m.validToken
	m.mu.Unlock()
	return r.Header.Get("Authorization") == want
}

func (m *mockDropboxServer) handleToken(w http.ResponseWriter, r *http.Request) {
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
	m.validToken = fmt.Sprintf("dbx-access-%d", m.tokenCounter)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": m.validToken,
		"expires_in":   14400,
		"token_type":   "bearer",
	})
}

func (m *mockDropboxServer) handleSpaceUsage(w http.ResponseWriter) {
	m.mu.Lock()
	var used int64
	for _, n := range m.nodes {
		if !n.isDir {
			used += int64(len(n.data))
		}
	}
	alloc := m.allocated
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"used": used,
		"allocation": map[string]any{
			".tag":      "individual",
			"allocated": alloc,
		},
	})
}

func (m *mockDropboxServer) handleGetMetadata(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}
	m.mu.Lock()
	n, ok := m.nodes[strings.ToLower(req.Path)]
	var meta dbxMetadata
	if ok {
		meta = nodeToDBXMeta(n)
	}
	m.mu.Unlock()

	if !ok {
		writeDBXError(w, http.StatusConflict, "path/not_found/.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

func (m *mockDropboxServer) handleListFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Recursive bool   `json:"recursive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}
	key := strings.ToLower(req.Path)

	m.mu.Lock()
	defer m.mu.Unlock()
	if key != "" {
		dirNode, ok := m.nodes[key]
		if !ok {
			writeDBXError(w, http.StatusConflict, "path/not_found/.")
			return
		}
		if !dirNode.isDir {
			writeDBXError(w, http.StatusConflict, "path/not_folder/.")
			return
		}
	}

	prefix := key + "/"
	if key == "" {
		prefix = "/"
	}

	matched := make([]dbxMetadata, 0)
	for k, n := range m.nodes {
		if req.Recursive && key != "" && k == key {
			// Real Dropbox includes the listed directory itself in recursive responses.
			matched = append(matched, nodeToDBXMeta(n))
			continue
		}
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if !req.Recursive && strings.Contains(rest, "/") {
			continue
		}
		matched = append(matched, nodeToDBXMeta(n))
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].PathLower < matched[j].PathLower })

	pageSize := m.maxPageSize
	if pageSize <= 0 {
		pageSize = len(matched)
	}
	end := min(pageSize, len(matched))
	hasMore := end < len(matched)

	m.nextID++
	cursorID := fmt.Sprintf("cur-%04d", m.nextID)
	if hasMore {
		m.cursors[cursorID] = &mockListCursor{entries: matched, pos: end}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(listFolderResponse{
		Entries: matched[:end],
		Cursor:  cursorID,
		HasMore: hasMore,
	})
}

func (m *mockDropboxServer) handleListFolderContinue(w http.ResponseWriter, r *http.Request) {
	m.continueCalls.Add(1)
	var req struct {
		Cursor string `json:"cursor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.cursors[req.Cursor]
	if !ok {
		writeDBXError(w, http.StatusConflict, "reset/.")
		return
	}
	start := cur.pos
	end := min(start+m.maxPageSize, len(cur.entries))
	cur.pos = end
	hasMore := end < len(cur.entries)
	if !hasMore {
		delete(m.cursors, req.Cursor)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(listFolderResponse{
		Entries: cur.entries[start:end],
		Cursor:  req.Cursor,
		HasMore: hasMore,
	})
}

func (m *mockDropboxServer) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}
	key := strings.ToLower(req.Path)

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.nodes[key]; ok {
		if existing.isDir {
			writeDBXError(w, http.StatusConflict, "path/conflict/folder/.")
		} else {
			writeDBXError(w, http.StatusConflict, "path/conflict/file/.")
		}
		return
	}
	m.ensureParentsLocked(req.Path)
	m.nextID++
	node := &mockDBXNode{
		id:          fmt.Sprintf("id:%04d", m.nextID),
		pathDisplay: req.Path,
		isDir:       true,
		modTime:     time.Now().UTC(),
	}
	m.nodes[key] = node
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"metadata": nodeToDBXMeta(node)})
}

func (m *mockDropboxServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}
	key := strings.ToLower(req.Path)

	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.nodes[key]
	if !ok {
		writeDBXError(w, http.StatusConflict, "path_lookup/not_found/.")
		return
	}
	meta := nodeToDBXMeta(target)
	prefix := key + "/"
	for k := range m.nodes {
		if k == key || strings.HasPrefix(k, prefix) {
			delete(m.nodes, k)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"metadata": meta})
}

func (m *mockDropboxServer) handleMove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FromPath string `json:"from_path"`
		ToPath   string `json:"to_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeDBXError(w, http.StatusBadRequest, "bad json")
		return
	}
	fromKey := strings.ToLower(req.FromPath)
	toKey := strings.ToLower(req.ToPath)

	m.mu.Lock()
	defer m.mu.Unlock()
	src, ok := m.nodes[fromKey]
	if !ok {
		writeDBXError(w, http.StatusConflict, "from_lookup/not_found/.")
		return
	}
	if _, exists := m.nodes[toKey]; exists {
		writeDBXError(w, http.StatusConflict, "to/conflict/file/.")
		return
	}
	m.ensureParentsLocked(req.ToPath)

	cp := *src
	cp.pathDisplay = req.ToPath
	m.nodes[toKey] = &cp
	delete(m.nodes, fromKey)

	if src.isDir {
		prefix := fromKey + "/"
		toMove := make([]*mockDBXNode, 0)
		for k, n := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				toMove = append(toMove, n)
				delete(m.nodes, k)
			}
		}
		for _, n := range toMove {
			suffix := n.pathDisplay[len(req.FromPath):]
			n.pathDisplay = req.ToPath + suffix
			m.nodes[strings.ToLower(n.pathDisplay)] = n
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"metadata": nodeToDBXMeta(&cp)})
}

func (m *mockDropboxServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	var arg struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg); err != nil {
		writeDBXError(w, http.StatusBadRequest, "invalid Dropbox-API-Arg")
		return
	}
	key := strings.ToLower(arg.Path)

	m.mu.Lock()
	node, ok := m.nodes[key]
	if !ok || node.isDir {
		m.mu.Unlock()
		writeDBXError(w, http.StatusConflict, "path/not_found/.")
		return
	}
	data := bytes.Clone(node.data)
	meta := nodeToDBXMeta(node)
	m.mu.Unlock()

	metaHeader, _ := encodeDropboxAPIArg(meta)
	w.Header().Set("Dropbox-API-Result", metaHeader)

	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		spec := strings.TrimPrefix(rng, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		start, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || start < 0 || start >= int64(len(data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[start:])
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockDropboxServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	m.singleUploads.Add(1)
	var commit commitInfo
	if err := json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &commit); err != nil {
		writeDBXError(w, http.StatusBadRequest, "invalid Dropbox-API-Arg")
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeDBXError(w, http.StatusBadRequest, "read error")
		return
	}
	m.commitUpload(w, commit, data)
}

func (m *mockDropboxServer) handleSessionStart(w http.ResponseWriter, r *http.Request) {
	m.sessionStarts.Add(1)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeDBXError(w, http.StatusBadRequest, "read error")
		return
	}

	m.mu.Lock()
	m.nextID++
	sid := fmt.Sprintf("sess-%04d", m.nextID)
	sess := &mockUploadSession{}
	_, _ = sess.buf.Write(data)
	m.sessions[sid] = sess
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(uploadSessionStartResult{SessionID: sid})
}

func (m *mockDropboxServer) handleSessionAppend(w http.ResponseWriter, r *http.Request) {
	m.sessionAppends.Add(1)
	var arg uploadSessionAppendArg
	if err := json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg); err != nil {
		writeDBXError(w, http.StatusBadRequest, "invalid Dropbox-API-Arg")
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeDBXError(w, http.StatusBadRequest, "read error")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[arg.Cursor.SessionID]
	if !ok {
		writeDBXError(w, http.StatusConflict, "not_found/.")
		return
	}
	if int64(sess.buf.Len()) != arg.Cursor.Offset {
		writeDBXError(w, http.StatusConflict, fmt.Sprintf("incorrect_offset/%d", sess.buf.Len()))
		return
	}
	_, _ = sess.buf.Write(data)
	w.WriteHeader(http.StatusOK)
}

func (m *mockDropboxServer) handleSessionFinish(w http.ResponseWriter, r *http.Request) {
	m.sessionFinishes.Add(1)
	var arg uploadSessionFinishArg
	if err := json.Unmarshal([]byte(r.Header.Get("Dropbox-API-Arg")), &arg); err != nil {
		writeDBXError(w, http.StatusBadRequest, "invalid Dropbox-API-Arg")
		return
	}
	tail, err := io.ReadAll(r.Body)
	if err != nil {
		writeDBXError(w, http.StatusBadRequest, "read error")
		return
	}

	m.mu.Lock()
	sess, ok := m.sessions[arg.Cursor.SessionID]
	if !ok {
		m.mu.Unlock()
		writeDBXError(w, http.StatusConflict, "lookup_failed/not_found/.")
		return
	}
	if int64(sess.buf.Len()) != arg.Cursor.Offset {
		got := sess.buf.Len()
		m.mu.Unlock()
		writeDBXError(w, http.StatusConflict, fmt.Sprintf("lookup_failed/incorrect_offset/%d", got))
		return
	}
	_, _ = sess.buf.Write(tail)
	fullData := bytes.Clone(sess.buf.Bytes())
	delete(m.sessions, arg.Cursor.SessionID)
	m.mu.Unlock()

	m.commitUpload(w, arg.Commit, fullData)
}

func (m *mockDropboxServer) commitUpload(w http.ResponseWriter, commit commitInfo, data []byte) {
	hash, err := ComputeContentHash(bytes.NewReader(data))
	if err != nil {
		writeDBXError(w, http.StatusInternalServerError, err.Error())
		return
	}
	modTime := time.Now().UTC().Truncate(time.Second)
	if commit.ClientModified != "" {
		if parsed, err := time.Parse(time.RFC3339, commit.ClientModified); err == nil {
			modTime = parsed.UTC()
		}
	}

	key := strings.ToLower(commit.Path)
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.nodes[key]; ok {
		if existing.isDir {
			writeDBXError(w, http.StatusConflict, "path/conflict/folder/.")
			return
		}
		if commit.Mode == "add" {
			writeDBXError(w, http.StatusConflict, "path/conflict/file/.")
			return
		}
	}

	m.ensureParentsLocked(commit.Path)
	m.nextID++
	node := &mockDBXNode{
		id:          fmt.Sprintf("id:%04d", m.nextID),
		pathDisplay: commit.Path,
		isDir:       false,
		data:        bytes.Clone(data),
		modTime:     modTime,
		rev:         fmt.Sprintf("rev%06d", m.nextID),
		contentHash: hash,
	}
	m.nodes[key] = node
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodeToDBXMeta(node))
}

func (m *mockDropboxServer) ensureParentsLocked(dbxPath string) {
	trimmed := strings.TrimPrefix(dbxPath, "/")
	parts := strings.Split(trimmed, "/")
	for i := 1; i < len(parts); i++ {
		dirPath := "/" + strings.Join(parts[:i], "/")
		k := strings.ToLower(dirPath)
		if _, ok := m.nodes[k]; !ok {
			m.nextID++
			m.nodes[k] = &mockDBXNode{
				id:          fmt.Sprintf("id:%04d", m.nextID),
				pathDisplay: dirPath,
				isDir:       true,
				modTime:     time.Now().UTC(),
			}
		}
	}
}

func (m *mockDropboxServer) injectRawNode(pathDisplay string, isDir bool, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	hash, _ := ComputeContentHash(bytes.NewReader(data))
	m.nodes[strings.ToLower(pathDisplay)] = &mockDBXNode{
		id:          fmt.Sprintf("inj:%04d", m.nextID),
		pathDisplay: pathDisplay,
		isDir:       isDir,
		data:        bytes.Clone(data),
		modTime:     time.Now().UTC(),
		rev:         fmt.Sprintf("rev%06d", m.nextID),
		contentHash: hash,
	}
}

func nodeToDBXMeta(n *mockDBXNode) dbxMetadata {
	tag := "file"
	if n.isDir {
		tag = "folder"
	}
	ts := n.modTime.UTC().Format(time.RFC3339)
	return dbxMetadata{
		Tag:            tag,
		ID:             n.id,
		Name:           path.Base(n.pathDisplay),
		PathLower:      strings.ToLower(n.pathDisplay),
		PathDisplay:    n.pathDisplay,
		ClientModified: ts,
		ServerModified: ts,
		Rev:            n.rev,
		Size:           int64(len(n.data)),
		ContentHash:    n.contentHash,
	}
}

func writeDBXError(w http.ResponseWriter, status int, summary string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error_summary": summary,
	})
}

type trickleReader struct {
	data []byte
	step int
	pos  int
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := min(len(p), r.step, len(r.data)-r.pos)
	copy(p[:n], r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

func TestContractSuite(t *testing.T) {
	srv := newMockDropboxServer(t)
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	if p.ID() != "ep-dropbox-test" {
		t.Fatalf("ID() = %q; want ep-dropbox-test", p.ID())
	}
	if p.Kind() != domain.ProviderDropbox {
		t.Fatalf("Kind() = %q; want dropbox", p.Kind())
	}

	providertest.RunContractSuite(t, p)

	if srv.nonASCIIArgErrors.Load() != 0 {
		t.Fatalf("nonASCIIArgErrors = %d; want 0 (Cyrillic must be \\uXXXX escaped)", srv.nonASCIIArgErrors.Load())
	}
}

func TestEncodeDropboxAPIArgASCII(t *testing.T) {
	tests := []string{
		"/plain/file.txt",
		"/docs/2026/отчёт.txt",
		"/日本語/ファイル.bin",
		"/emoji/backup_🚀_2026.tar",
	}

	for _, in := range tests {
		encoded, err := encodeDropboxAPIArg(map[string]string{"path": in})
		if err != nil {
			t.Fatalf("encodeDropboxAPIArg(%q) error = %v", in, err)
		}
		for i := 0; i < len(encoded); i++ {
			if encoded[i] > 0x7f {
				t.Fatalf("encoded arg for %q contains non-ASCII byte 0x%02x: %q", in, encoded[i], encoded)
			}
		}
		var decoded map[string]string
		if err := json.Unmarshal([]byte(encoded), &decoded); err != nil {
			t.Fatalf("json.Unmarshal(%q) error = %v", encoded, err)
		}
		if decoded["path"] != in {
			t.Fatalf("round-trip path = %q; want %q", decoded["path"], in)
		}
	}
}

func TestComputeContentHash(t *testing.T) {
	// Official empty-file vector: SHA-256 of empty concatenation.
	const wantEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	gotEmpty, err := ComputeContentHash(bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("ComputeContentHash(empty) error = %v", err)
	}
	if gotEmpty != wantEmpty {
		t.Fatalf("empty content_hash = %s; want %s", gotEmpty, wantEmpty)
	}

	// Single-block known vector: SHA-256(SHA-256("hello world")).
	b0 := sha256.Sum256([]byte("hello world"))
	wantHello := sha256.Sum256(b0[:])
	gotHello, err := ComputeContentHash(strings.NewReader("hello world"))
	if err != nil {
		t.Fatalf("ComputeContentHash(hello) error = %v", err)
	}
	if gotHello != hex.EncodeToString(wantHello[:]) {
		t.Fatalf("hello content_hash = %s; want %s", gotHello, hex.EncodeToString(wantHello[:]))
	}

	// Multi-block vector: 5 MiB (4 MiB block 0 + 1 MiB block 1), read via trickle reader.
	block0Data := bytes.Repeat([]byte{0x41}, 4*1024*1024)
	block1Data := bytes.Repeat([]byte{0x42}, 1*1024*1024)
	fullData := append(bytes.Clone(block0Data), block1Data...)

	h0 := sha256.Sum256(block0Data)
	h1 := sha256.Sum256(block1Data)
	concat := append(h0[:], h1[:]...)
	wantMulti := sha256.Sum256(concat)

	gotMulti, err := ComputeContentHash(&trickleReader{data: fullData, step: 4093})
	if err != nil {
		t.Fatalf("ComputeContentHash(5MiB) error = %v", err)
	}
	if gotMulti != hex.EncodeToString(wantMulti[:]) {
		t.Fatalf("5MiB content_hash = %s; want %s", gotMulti, hex.EncodeToString(wantMulti[:]))
	}

	// Exact 4 MiB boundary (must not produce an extra empty block).
	wantExact := sha256.Sum256(h0[:])
	gotExact, err := ComputeContentHash(bytes.NewReader(block0Data))
	if err != nil {
		t.Fatalf("ComputeContentHash(4MiB) error = %v", err)
	}
	if gotExact != hex.EncodeToString(wantExact[:]) {
		t.Fatalf("4MiB content_hash = %s; want %s", gotExact, hex.EncodeToString(wantExact[:]))
	}

	if _, err := ComputeContentHash(nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ComputeContentHash(nil) err = %v; want ErrInvalidInput", err)
	}
}

func TestListFolderContinuePaginationAndHostileSkip(t *testing.T) {
	srv := newMockDropboxServer(t)
	srv.maxPageSize = 2
	p := srv.newProvider(t, nil, nil)
	defer p.Close()

	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("archive/item-%02d.bin", i)
		payload := []byte(fmt.Sprintf("item-%d", i))
		if _, err := p.Put(ctx, name, bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", name, err)
		}
	}
	// Inject hostile remote entries that must be filtered out safely.
	srv.injectRawNode("/archive/../evil.txt", false, []byte("bad"))
	srv.injectRawNode("/archive/CON.txt", false, []byte("bad"))

	entries, err := p.List(ctx, "archive", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("len(entries) = %d; want 5 (got %+v)", len(entries), entries)
	}
	if srv.continueCalls.Load() < 2 {
		t.Fatalf("continueCalls = %d; want >= 2", srv.continueCalls.Load())
	}
}

func TestUploadSessionChunking(t *testing.T) {
	srv := newMockDropboxServer(t)
	p := srv.newProvider(t, map[string]string{
		"upload_chunk_size": "1024",
	}, nil)
	defer p.Close()

	ctx := context.Background()

	// 1. Small payload (<= chunkSize) uses single POST /files/upload.
	small := bytes.Repeat([]byte("S"), 512)
	eSmall, err := p.Put(ctx, "chunks/small.bin", bytes.NewReader(small), int64(len(small)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put(small) error = %v", err)
	}
	if srv.singleUploads.Load() != 1 || srv.sessionStarts.Load() != 0 {
		t.Fatalf("small upload: single=%d start=%d; want 1, 0", srv.singleUploads.Load(), srv.sessionStarts.Load())
	}
	wantSmallHash, _ := ComputeContentHash(bytes.NewReader(small))
	if eSmall.Hashes.NativeAlgo != domain.HashDropbox || eSmall.Hashes.NativeHash != wantSmallHash {
		t.Fatalf("small hashes = %+v; want dropbox %s", eSmall.Hashes, wantSmallHash)
	}

	// 2. Large payload (3500 bytes = 1024 + 1024 + 1024 + 428) uses start -> append_v2 x2 -> finish.
	large := make([]byte, 3500)
	for i := range large {
		large[i] = byte(i % 251)
	}
	eLarge, err := p.Put(ctx, "chunks/отчёт_large.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put(large) error = %v", err)
	}
	if srv.sessionStarts.Load() != 1 || srv.sessionAppends.Load() != 2 || srv.sessionFinishes.Load() != 1 {
		t.Fatalf("session counts: start=%d append=%d finish=%d; want 1, 2, 1",
			srv.sessionStarts.Load(), srv.sessionAppends.Load(), srv.sessionFinishes.Load())
	}
	wantLargeHash, _ := ComputeContentHash(bytes.NewReader(large))
	if eLarge.Hashes.NativeHash != wantLargeHash || eLarge.Size != int64(len(large)) {
		t.Fatalf("large entry unexpected: %+v", eLarge)
	}

	rc, dlEntry, err := p.Open(ctx, "chunks/отчёт_large.bin", 0)
	if err != nil {
		t.Fatalf("Open(large) error = %v", err)
	}
	gotLarge, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotLarge, large) {
		t.Fatalf("downloaded large payload mismatch (len %d vs %d)", len(gotLarge), len(large))
	}
	if dlEntry.Hashes.NativeHash != wantLargeHash {
		t.Fatalf("Open entry hash = %q; want %q", dlEntry.Hashes.NativeHash, wantLargeHash)
	}

	// 3. Exact chunk multiple (2048 bytes = 1024 start + 1024 append + 0 finish).
	exact := bytes.Repeat([]byte("E"), 2048)
	if _, err := p.Put(ctx, "chunks/exact.bin", bytes.NewReader(exact), int64(len(exact)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(exact) error = %v", err)
	}
	rcExact, _, err := p.Open(ctx, "chunks/exact.bin", 0)
	if err != nil {
		t.Fatalf("Open(exact) error = %v", err)
	}
	gotExact, _ := io.ReadAll(rcExact)
	_ = rcExact.Close()
	if !bytes.Equal(gotExact, exact) {
		t.Fatalf("exact multiple payload mismatch")
	}

	if srv.nonASCIIArgErrors.Load() != 0 {
		t.Fatalf("nonASCIIArgErrors = %d; want 0", srv.nonASCIIArgErrors.Load())
	}
}

func TestOAuthRefresh(t *testing.T) {
	srv := newMockDropboxServer(t)
	ctx := context.Background()

	// Reactive 401 refresh + retry.
	p := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "stale-dbx-token",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
	})
	defer p.Close()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping with 401 refresh failed: %v", err)
	}
	if srv.refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d; want 1", srv.refreshCalls.Load())
	}

	// Proactive refresh when expired.
	pExp := srv.newProvider(t, nil, &domain.EndpointCredentials{
		AccessToken:  "expired-dbx-token",
		RefreshToken: srv.refreshToken,
		ClientSecret: srv.clientSecret,
		TokenExpiry:  time.Now().Add(-time.Minute).Unix(),
	})
	defer pExp.Close()

	if _, err := pExp.Quota(ctx); err != nil {
		t.Fatalf("Quota with expired token failed: %v", err)
	}
	if srv.refreshCalls.Load() != 2 {
		t.Fatalf("refreshCalls = %d; want 2", srv.refreshCalls.Load())
	}
}

func TestNotFoundConflictRangeMoveAndRootPrefix(t *testing.T) {
	srv := newMockDropboxServer(t)
	p := srv.newProvider(t, map[string]string{"root_prefix": "CloudDock"}, nil)
	defer p.Close()

	ctx := context.Background()

	// path/not_found maps to domain.ErrNotFound.
	if _, err := p.Stat(ctx, "does/not/exist.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(missing) err = %v; want ErrNotFound", err)
	}

	// MkdirAll ignores path/conflict/folder on repeat calls.
	if err := p.MkdirAll(ctx, "docs/sub"); err != nil {
		t.Fatalf("MkdirAll 1st error = %v", err)
	}
	if err := p.MkdirAll(ctx, "docs/sub"); err != nil {
		t.Fatalf("MkdirAll 2nd (conflict/folder) error = %v", err)
	}

	data := []byte("0123456789abcdef")
	if _, err := p.Put(ctx, "docs/sub/data.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: false}); err != nil {
		t.Fatalf("Put initial error = %v", err)
	}
	// Overwrite=false on existing file maps path/conflict/file -> ErrAlreadyExists.
	if _, err := p.Put(ctx, "docs/sub/data.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// Range read with offset > 0.
	rc, _, err := p.Open(ctx, "docs/sub/data.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	gotRange, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotRange) != "abcdef" {
		t.Fatalf("Range read = %q; want abcdef", gotRange)
	}

	// Move across directories.
	if err := p.Move(ctx, "docs/sub/data.txt", "moved/renamed.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "docs/sub/data.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(old) after Move = %v; want ErrNotFound", err)
	}
	st, err := p.Stat(ctx, "moved/renamed.txt")
	if err != nil {
		t.Fatalf("Stat(new) error = %v", err)
	}
	if st.Path != "moved/renamed.txt" || st.Hashes.NativeAlgo != domain.HashDropbox {
		t.Fatalf("Stat(new) unexpected: %+v", st)
	}
}

func TestAllowedHostsAndValidation(t *testing.T) {
	srv := newMockDropboxServer(t)

	if _, err := New(provider.EndpointConfig{ID: "x"}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(nil transport) err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{
		ID:     "x",
		Config: map[string]string{"upload_chunk_size": "0"},
	}, domain.EndpointCredentials{}, srv.transport()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("New(chunk=0) err = %v; want ErrInvalidInput", err)
	}

	prod, err := New(provider.EndpointConfig{ID: "prod"}, domain.EndpointCredentials{AccessToken: "tok"}, srv.transport())
	if err != nil {
		t.Fatalf("New(prod) error = %v", err)
	}
	defer prod.Close()

	wantProd := []string{
		"api.dropboxapi.com:443",
		"content.dropboxapi.com:443",
		"www.dropbox.com:443",
	}
	if got := prod.AllowedHosts(); !reflect.DeepEqual(got, wantProd) {
		t.Fatalf("AllowedHosts(prod) = %v; want %v", got, wantProd)
	}

	custom := srv.newProvider(t, nil, nil)
	defer custom.Close()
	u, _ := url.Parse(srv.srv.URL)
	wantCustom := []string{u.Host}
	if got := custom.AllowedHosts(); !reflect.DeepEqual(got, wantCustom) {
		t.Fatalf("AllowedHosts(custom) = %v; want %v", got, wantCustom)
	}
}

func TestEdgeCasesUnknownSizeAndConcurrentRefresh(t *testing.T) {
	srv := newMockDropboxServer(t)
	srv.allocated = 0 // Unknown allocation -> TotalBytes = -1.
	p := srv.newProvider(t, map[string]string{
		"upload_chunk_size": "512",
	}, nil)
	defer p.Close()

	ctx := context.Background()

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota(unknown) error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 {
		t.Fatalf("unknown quota = %+v; want TotalBytes=-1 FreeBytes=-1", q)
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
	if _, _, err := p.Open(ctx, "x.txt", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(offset=-5) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "dst.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v; want ErrInvalidInput", err)
	}

	// Unknown size (-1): small stream uses single upload, large stream uses upload session.
	smallUnknown := []byte("small-unknown-stream")
	if _, err := p.Put(ctx, "stream/small.txt", bytes.NewReader(smallUnknown), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(size=-1, small) error = %v", err)
	}
	if srv.singleUploads.Load() != 1 || srv.sessionStarts.Load() != 0 {
		t.Fatalf("unknown small: single=%d start=%d; want 1, 0", srv.singleUploads.Load(), srv.sessionStarts.Load())
	}

	largeUnknown := bytes.Repeat([]byte("U"), 1300)
	if _, err := p.Put(ctx, "stream/large.bin", bytes.NewReader(largeUnknown), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(size=-1, large) error = %v", err)
	}
	if srv.sessionStarts.Load() != 1 || srv.sessionAppends.Load() != 1 || srv.sessionFinishes.Load() != 1 {
		t.Fatalf("unknown large: start=%d append=%d finish=%d; want 1, 1, 1",
			srv.sessionStarts.Load(), srv.sessionAppends.Load(), srv.sessionFinishes.Load())
	}

	// Range read past EOF returns empty body cleanly.
	rcEOF, _, err := p.Open(ctx, "stream/small.txt", 999)
	if err != nil {
		t.Fatalf("Open(offset>=size) error = %v", err)
	}
	tail, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(tail) != 0 {
		t.Fatalf("expected empty read past EOF, got %q", tail)
	}

	// MaxDepth filtering on recursive List + case-insensitive directory match.
	if _, err := p.Put(ctx, "Tree/L1/L2/file.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put nested error = %v", err)
	}
	shallow, err := p.List(ctx, "tree", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(tree, MaxDepth=1) error = %v", err)
	}
	if len(shallow) != 1 || shallow[0].Path != "Tree/L1" {
		t.Fatalf("List(MaxDepth=1) = %+v; want [Tree/L1]", shallow)
	}

	// Concurrent 401 singleflight refresh.
	srv.mu.Lock()
	srv.validToken = "dbx-concurrent-rotated"
	srv.mu.Unlock()
	before := srv.refreshCalls.Load()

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
	if delta := srv.refreshCalls.Load() - before; delta != 1 {
		t.Fatalf("concurrent 401 refresh count = %d; want 1", delta)
	}

	// Non-recursive Delete rejects non-empty folder; empty folder and recursive=true succeed.
	if err := p.Delete(ctx, "Tree", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty folder, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "EmptyFolder"); err != nil {
		t.Fatalf("MkdirAll EmptyFolder error = %v", err)
	}
	if err := p.Delete(ctx, "EmptyFolder", false); err != nil {
		t.Fatalf("Delete(empty folder, recursive=false) error = %v", err)
	}
	if err := p.Delete(ctx, "Tree", true); err != nil {
		t.Fatalf("Delete(non-empty folder, recursive=true) error = %v", err)
	}

	// Put ExpectedSHA256 verification for both single-shot and chunked session uploads.
	singleData := []byte("single-shot verified payload")
	singleSum := sha256.Sum256(singleData)
	singleHex := hex.EncodeToString(singleSum[:])
	eSingle, err := p.Put(ctx, "verify/single-ok.bin", bytes.NewReader(singleData), int64(len(singleData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: singleHex,
	})
	if err != nil {
		t.Fatalf("Put single matching SHA256 error = %v", err)
	}
	if eSingle.Hashes.SHA256 != singleHex {
		t.Fatalf("single entry SHA256 = %q; want %q", eSingle.Hashes.SHA256, singleHex)
	}
	if _, err := p.Put(ctx, "verify/single-bad.bin", bytes.NewReader(singleData), int64(len(singleData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put single bad SHA256 err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "verify/single-bad.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("single-bad.bin should not exist after mismatch, Stat err = %v", err)
	}

	chunkData := bytes.Repeat([]byte("C"), 1500) // > upload_chunk_size (512) -> chunked session
	chunkSum := sha256.Sum256(chunkData)
	chunkHex := hex.EncodeToString(chunkSum[:])
	eChunk, err := p.Put(ctx, "verify/chunk-ok.bin", bytes.NewReader(chunkData), int64(len(chunkData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: chunkHex,
	})
	if err != nil {
		t.Fatalf("Put chunked matching SHA256 error = %v", err)
	}
	if eChunk.Hashes.SHA256 != chunkHex {
		t.Fatalf("chunked entry SHA256 = %q; want %q", eChunk.Hashes.SHA256, chunkHex)
	}
	if _, err := p.Put(ctx, "verify/chunk-bad.bin", bytes.NewReader(chunkData), int64(len(chunkData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put chunked bad SHA256 err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "verify/chunk-bad.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("chunk-bad.bin should not exist after mismatch, Stat err = %v", err)
	}
}
