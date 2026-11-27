package opendrive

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
	"reflect"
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type mockFolder struct {
	id       string
	name     string
	parentID string
	created  int64
	modified int64
}

type mockFile struct {
	id       string
	name     string
	parentID string
	data     []byte
	modified int64
	md5Hex   string
}

type mockUpload struct {
	fileID       string
	folderID     string
	fileName     string
	tempLocation string
	overwriteID  string
	chunks       map[int64][]byte
	totalSize    int64
}

type mockOpenDriveServer struct {
	t   *testing.T
	srv *httptest.Server

	mu            sync.Mutex
	nextID        int
	username      string
	password      string
	validSession  string
	sessionSeq    int
	folders       map[string]*mockFolder
	files         map[string]*mockFile
	uploads       map[string]*mockUpload
	extraHostile  map[string][]odFileItem
	extraBadDirs  map[string][]odFolderItem
	ignoreRange   bool
	rejectOpenEx  bool
	corruptMD5    bool
	stringNumbers bool

	loginCalls       atomic.Int64
	createFileCalls  atomic.Int64
	uploadChunkCalls atomic.Int64
	closeUploadCalls atomic.Int64
	deleteFileCalls  atomic.Int64
	deleteDirCalls   atomic.Int64
	moveFileCalls    atomic.Int64
	renameFileCalls  atomic.Int64
	moveDirCalls     atomic.Int64
	renameDirCalls   atomic.Int64
}

func newMockOpenDriveServer(t *testing.T) *mockOpenDriveServer {
	t.Helper()
	m := &mockOpenDriveServer{
		t:            t,
		username:     "alice@example.com",
		password:     "super-secret-password",
		folders:      make(map[string]*mockFolder),
		files:        make(map[string]*mockFile),
		uploads:      make(map[string]*mockUpload),
		extraHostile: make(map[string][]odFileItem),
		extraBadDirs: make(map[string][]odFolderItem),
	}
	now := time.Now().UTC().Unix()
	m.folders["0"] = &mockFolder{
		id:       "0",
		name:     "Root",
		parentID: "",
		created:  now,
		modified: now,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockOpenDriveServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"api_base_url": m.srv.URL + "/api/v1",
		"username":     m.username,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	c := domain.EndpointCredentials{Password: m.password}
	if creds != nil {
		c = *creds
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-od-test",
		Name:   "OpenDrive Test",
		Kind:   domain.ProviderOpenDrive,
		Config: cfgMap,
	}, c, &testTransport{rt: m.srv.Client().Transport})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func (m *mockOpenDriveServer) nextIDLocked(prefix string) string {
	m.nextID++
	return fmt.Sprintf("%s_%d", prefix, m.nextID)
}

func (m *mockOpenDriveServer) validSIDLocked(sid string) bool {
	return sid != "" && sid == m.validSession
}

func (m *mockOpenDriveServer) rotateSession() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionSeq++
	m.validSession = fmt.Sprintf("od-rotated-sid-%d", m.sessionSeq)
	return m.validSession
}

func (m *mockOpenDriveServer) handle(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/api/v1")
	switch {
	case p == "/session/login.json" && r.Method == http.MethodPost:
		m.handleLogin(w, r)
	case strings.HasPrefix(p, "/folder/list.json/") && r.Method == http.MethodGet:
		m.handleFolderList(w, r, strings.TrimPrefix(p, "/folder/list.json/"))
	case p == "/folder.json" && r.Method == http.MethodPost:
		m.handleCreateFolder(w, r)
	case p == "/folder/remove.json" && r.Method == http.MethodPost:
		m.handleRemoveFolder(w, r)
	case p == "/folder/move_copy.json" && r.Method == http.MethodPost:
		m.handleMoveFolder(w, r)
	case p == "/folder/rename.json" && r.Method == http.MethodPost:
		m.handleRenameFolder(w, r)
	case strings.HasPrefix(p, "/file.json/") && r.Method == http.MethodDelete:
		m.handleDeleteFile(w, r, strings.TrimPrefix(p, "/file.json/"))
	case p == "/file/move_copy.json" && r.Method == http.MethodPost:
		m.handleMoveFile(w, r)
	case p == "/file/rename.json" && r.Method == http.MethodPost:
		m.handleRenameFile(w, r)
	case strings.HasPrefix(p, "/download/file.json/") && r.Method == http.MethodGet:
		m.handleDownloadFile(w, r, strings.TrimPrefix(p, "/download/file.json/"))
	case p == "/upload/create_file.json" && r.Method == http.MethodPost:
		m.handleCreateUploadFile(w, r)
	case p == "/upload/upload_file_chunk.json" && r.Method == http.MethodPost:
		m.handleUploadChunk(w, r)
	case p == "/upload/close_file_upload.json" && r.Method == http.MethodPost:
		m.handleCloseUploadFile(w, r)
	default:
		writeODError(w, http.StatusNotFound, "unknown endpoint: "+p)
	}
}

func (m *mockOpenDriveServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	m.loginCalls.Add(1)
	var req struct {
		Username string `json:"username"`
		Passwd   string `json:"passwd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeODError(w, http.StatusBadRequest, "bad login json")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.Username != m.username || req.Passwd != m.password {
		writeODError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	m.sessionSeq++
	m.validSession = fmt.Sprintf("SECRET_OD_SESSION_%d", m.sessionSeq)
	writeJSON(w, http.StatusOK, map[string]any{
		"SessionID": m.validSession,
		"UserName":  req.Username,
	})
}

func (m *mockOpenDriveServer) handleFolderList(w http.ResponseWriter, _ *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	if len(parts) != 2 {
		writeODError(w, http.StatusBadRequest, "bad folder list path")
		return
	}
	sid, folderID := parts[0], parts[1]

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(sid) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	dir, ok := m.folders[folderID]
	if !ok {
		writeODError(w, http.StatusNotFound, "folder not found")
		return
	}

	var dirs []any
	for _, f := range m.folders {
		if f.parentID == folderID {
			if m.stringNumbers {
				dirs = append(dirs, map[string]any{
					"FolderID":     f.id,
					"Name":         f.name,
					"DateCreated":  strconv.FormatInt(f.created, 10),
					"DateModified": strconv.FormatInt(f.modified, 10),
				})
			} else {
				dirs = append(dirs, map[string]any{
					"FolderID":     f.id,
					"Name":         f.name,
					"DateCreated":  f.created,
					"DateModified": f.modified,
				})
			}
		}
	}
	for _, bad := range m.extraBadDirs[folderID] {
		dirs = append(dirs, bad)
	}

	var files []any
	for _, f := range m.files {
		if f.parentID == folderID {
			if m.stringNumbers {
				files = append(files, map[string]any{
					"FileId":       f.id,
					"Name":         f.name,
					"Size":         strconv.Itoa(len(f.data)),
					"DateModified": strconv.FormatInt(f.modified, 10),
					"FileHash":     f.md5Hex,
				})
			} else {
				files = append(files, map[string]any{
					"FileId":       f.id,
					"Name":         f.name,
					"Size":         len(f.data),
					"DateModified": f.modified,
					"FileHash":     f.md5Hex,
				})
			}
		}
	}
	for _, bad := range m.extraHostile[folderID] {
		files = append(files, bad)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"DirUpdateTime":  dir.modified,
		"Name":           dir.name,
		"ParentFolderID": dir.parentID,
		"Folders":        dirs,
		"Files":          files,
	})
}

func (m *mockOpenDriveServer) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID       string `json:"session_id"`
		FolderName      string `json:"folder_name"`
		FolderSubParent string `json:"folder_sub_parent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	if _, ok := m.folders[body.FolderSubParent]; !ok {
		writeODError(w, http.StatusNotFound, "parent folder not found")
		return
	}
	for _, f := range m.folders {
		if f.parentID == body.FolderSubParent && strings.EqualFold(f.name, body.FolderName) {
			writeODError(w, http.StatusConflict, "folder already exists")
			return
		}
	}
	for _, f := range m.files {
		if f.parentID == body.FolderSubParent && strings.EqualFold(f.name, body.FolderName) {
			writeODError(w, http.StatusConflict, "file with same name exists")
			return
		}
	}
	now := time.Now().UTC().Unix()
	id := m.nextIDLocked("dir")
	f := &mockFolder{
		id:       id,
		name:     body.FolderName,
		parentID: body.FolderSubParent,
		created:  now,
		modified: now,
	}
	m.folders[id] = f
	writeJSON(w, http.StatusOK, map[string]any{
		"FolderID":     f.id,
		"Name":         f.name,
		"DateCreated":  f.created,
		"DateModified": f.modified,
	})
}

func (m *mockOpenDriveServer) handleRemoveFolder(w http.ResponseWriter, r *http.Request) {
	m.deleteDirCalls.Add(1)
	var body struct {
		SessionID string `json:"session_id"`
		FolderID  string `json:"folder_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	if _, ok := m.folders[body.FolderID]; !ok {
		writeODError(w, http.StatusNotFound, "folder not found")
		return
	}
	m.deleteSubtreeLocked(body.FolderID)
	writeJSON(w, http.StatusOK, map[string]any{"DirUpdateTime": time.Now().UTC().Unix()})
}

func (m *mockOpenDriveServer) deleteSubtreeLocked(folderID string) {
	for id, f := range m.files {
		if f.parentID == folderID {
			delete(m.files, id)
		}
	}
	var childDirs []string
	for id, d := range m.folders {
		if d.parentID == folderID {
			childDirs = append(childDirs, id)
		}
	}
	for _, cid := range childDirs {
		m.deleteSubtreeLocked(cid)
	}
	delete(m.folders, folderID)
}

func (m *mockOpenDriveServer) handleDeleteFile(w http.ResponseWriter, _ *http.Request, tail string) {
	m.deleteFileCalls.Add(1)
	parts := strings.Split(tail, "/")
	if len(parts) != 2 {
		writeODError(w, http.StatusBadRequest, "bad delete file path")
		return
	}
	sid, fileID := parts[0], parts[1]

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(sid) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	if _, ok := m.files[fileID]; !ok {
		writeODError(w, http.StatusNotFound, "file not found")
		return
	}
	delete(m.files, fileID)
	writeJSON(w, http.StatusOK, map[string]any{"DirUpdateTime": time.Now().UTC().Unix()})
}

func (m *mockOpenDriveServer) handleMoveFile(w http.ResponseWriter, r *http.Request) {
	m.moveFileCalls.Add(1)
	var body struct {
		SessionID   string `json:"session_id"`
		SrcFileID   string `json:"src_file_id"`
		DstFolderID string `json:"dst_folder_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	f, ok := m.files[body.SrcFileID]
	if !ok {
		writeODError(w, http.StatusNotFound, "file not found")
		return
	}
	if _, ok := m.folders[body.DstFolderID]; !ok {
		writeODError(w, http.StatusNotFound, "dst folder not found")
		return
	}
	// Overwrite existing file with same name in destination if present.
	for id, other := range m.files {
		if id != f.id && other.parentID == body.DstFolderID && strings.EqualFold(other.name, f.name) {
			delete(m.files, id)
		}
	}
	f.parentID = body.DstFolderID
	writeJSON(w, http.StatusOK, map[string]any{"FileId": f.id})
}

func (m *mockOpenDriveServer) handleRenameFile(w http.ResponseWriter, r *http.Request) {
	m.renameFileCalls.Add(1)
	var body struct {
		SessionID   string `json:"session_id"`
		FileID      string `json:"file_id"`
		NewFileName string `json:"new_file_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	f, ok := m.files[body.FileID]
	if !ok {
		writeODError(w, http.StatusNotFound, "file not found")
		return
	}
	f.name = body.NewFileName
	writeJSON(w, http.StatusOK, map[string]any{"FileId": f.id, "Name": f.name})
}

func (m *mockOpenDriveServer) handleMoveFolder(w http.ResponseWriter, r *http.Request) {
	m.moveDirCalls.Add(1)
	var body struct {
		SessionID   string `json:"session_id"`
		FolderID    string `json:"folder_id"`
		DstFolderID string `json:"dst_folder_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	d, ok := m.folders[body.FolderID]
	if !ok {
		writeODError(w, http.StatusNotFound, "folder not found")
		return
	}
	if _, ok := m.folders[body.DstFolderID]; !ok {
		writeODError(w, http.StatusNotFound, "dst folder not found")
		return
	}
	d.parentID = body.DstFolderID
	writeJSON(w, http.StatusOK, map[string]any{"FolderID": d.id})
}

func (m *mockOpenDriveServer) handleRenameFolder(w http.ResponseWriter, r *http.Request) {
	m.renameDirCalls.Add(1)
	var body struct {
		SessionID  string `json:"session_id"`
		FolderID   string `json:"folder_id"`
		FolderName string `json:"folder_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad json")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	d, ok := m.folders[body.FolderID]
	if !ok {
		writeODError(w, http.StatusNotFound, "folder not found")
		return
	}
	d.name = body.FolderName
	writeJSON(w, http.StatusOK, map[string]any{"FolderID": d.id, "Name": d.name})
}

func (m *mockOpenDriveServer) handleDownloadFile(w http.ResponseWriter, r *http.Request, fileID string) {
	sid := r.URL.Query().Get("session_id")
	m.mu.Lock()
	if !m.validSIDLocked(sid) {
		m.mu.Unlock()
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	f, ok := m.files[fileID]
	if !ok {
		m.mu.Unlock()
		writeODError(w, http.StatusNotFound, "file not found")
		return
	}
	data := append([]byte(nil), f.data...)
	ignoreRange := m.ignoreRange
	m.mu.Unlock()

	rng := r.Header.Get("Range")
	if rng != "" && !ignoreRange {
		if after, ok := strings.CutPrefix(rng, "bytes="); ok {
			startStr := strings.Split(after, "-")[0]
			start, err := strconv.ParseInt(startStr, 10, 64)
			if err == nil {
				if start >= int64(len(data)) {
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
		}
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (m *mockOpenDriveServer) handleCreateUploadFile(w http.ResponseWriter, r *http.Request) {
	m.createFileCalls.Add(1)
	var body struct {
		SessionID    string `json:"session_id"`
		FolderID     string `json:"folder_id"`
		FileName     string `json:"file_name"`
		FileSize     int64  `json:"file_size"`
		OpenIfExists int    `json:"open_if_exists"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad create_file json")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	if _, ok := m.folders[body.FolderID]; !ok {
		writeODError(w, http.StatusNotFound, "folder not found")
		return
	}
	var existingID string
	for id, f := range m.files {
		if f.parentID == body.FolderID && strings.EqualFold(f.name, body.FileName) {
			existingID = id
			break
		}
	}
	if existingID != "" && (body.OpenIfExists == 0 || m.rejectOpenEx) {
		writeODError(w, http.StatusConflict, "file already exists")
		return
	}

	fileID := existingID
	if fileID == "" {
		fileID = m.nextIDLocked("file")
	}
	tempLoc := m.nextIDLocked("tmp")
	m.uploads[tempLoc] = &mockUpload{
		fileID:       fileID,
		folderID:     body.FolderID,
		fileName:     body.FileName,
		tempLocation: tempLoc,
		overwriteID:  existingID,
		chunks:       make(map[int64][]byte),
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"FileId":       fileID,
		"TempLocation": tempLoc,
	})
}

func (m *mockOpenDriveServer) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	m.uploadChunkCalls.Add(1)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeODError(w, http.StatusBadRequest, "bad multipart form")
		return
	}
	sid := r.FormValue("session_id")
	fileID := r.FormValue("file_id")
	tempLoc := r.FormValue("temp_location")
	offset, err := strconv.ParseInt(r.FormValue("chunk_offset"), 10, 64)
	if err != nil {
		writeODError(w, http.StatusBadRequest, "bad chunk_offset")
		return
	}
	chunkSize, err := strconv.ParseInt(r.FormValue("chunk_size"), 10, 64)
	if err != nil {
		writeODError(w, http.StatusBadRequest, "bad chunk_size")
		return
	}
	fh, _, err := r.FormFile("file_data")
	if err != nil {
		writeODError(w, http.StatusBadRequest, "missing file_data")
		return
	}
	defer fh.Close()
	chunkBytes, err := io.ReadAll(fh)
	if err != nil {
		writeODError(w, http.StatusBadRequest, "read file_data")
		return
	}
	if int64(len(chunkBytes)) != chunkSize {
		writeODError(w, http.StatusBadRequest, "chunk_size mismatch")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(sid) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	up, ok := m.uploads[tempLoc]
	if !ok || up.fileID != fileID {
		writeODError(w, http.StatusNotFound, "upload session not found")
		return
	}
	up.chunks[offset] = chunkBytes
	if end := offset + int64(len(chunkBytes)); end > up.totalSize {
		up.totalSize = end
	}
	writeJSON(w, http.StatusOK, map[string]any{"TotalWritten": len(chunkBytes)})
}

func (m *mockOpenDriveServer) handleCloseUploadFile(w http.ResponseWriter, r *http.Request) {
	m.closeUploadCalls.Add(1)
	var body struct {
		SessionID    string `json:"session_id"`
		FileID       string `json:"file_id"`
		TempLocation string `json:"temp_location"`
		FileSize     int64  `json:"file_size"`
		FileTime     int64  `json:"file_time"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeODError(w, http.StatusBadRequest, "bad close json")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.validSIDLocked(body.SessionID) {
		writeODError(w, http.StatusUnauthorized, "session expired")
		return
	}
	up, ok := m.uploads[body.TempLocation]
	if !ok || up.fileID != body.FileID {
		writeODError(w, http.StatusNotFound, "upload session not found")
		return
	}
	if body.FileSize != up.totalSize {
		writeODError(w, http.StatusBadRequest, "file_size mismatch")
		return
	}

	assembled := make([]byte, body.FileSize)
	for off, chunk := range up.chunks {
		copy(assembled[off:], chunk)
	}
	sum := md5.Sum(assembled)
	md5Hex := hex.EncodeToString(sum[:])
	if m.corruptMD5 {
		md5Hex = "00000000000000000000000000000000"
	}
	mod := body.FileTime
	if mod <= 0 {
		mod = time.Now().UTC().Unix()
	}
	m.files[up.fileID] = &mockFile{
		id:       up.fileID,
		name:     up.fileName,
		parentID: up.folderID,
		data:     assembled,
		modified: mod,
		md5Hex:   md5Hex,
	}
	delete(m.uploads, body.TempLocation)

	writeJSON(w, http.StatusOK, map[string]any{
		"FileId":       up.fileID,
		"Name":         up.fileName,
		"Size":         len(assembled),
		"DateModified": mod,
		"FileHash":     md5Hex,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeODError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    status,
			"message": msg,
		},
	})
}

func TestOpenDriveContractSuite(t *testing.T) {
	srv := newMockOpenDriveServer(t)
	p := srv.newProvider(t, nil, nil)
	providertest.RunContractSuite(t, p)

	if p.ID() != "ep-od-test" {
		t.Fatalf("ID() = %q; want ep-od-test", p.ID())
	}
	if p.Kind() != domain.ProviderOpenDrive {
		t.Fatalf("Kind() = %q; want %q", p.Kind(), domain.ProviderOpenDrive)
	}
	caps := p.Capabilities()
	if caps.SupportsQuota {
		t.Fatal("SupportsQuota must be false")
	}
	if !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 || q.UsedBytes != 0 {
		t.Fatalf("Quota() = %+v; want TotalBytes=-1 FreeBytes=-1 UsedBytes=0", q)
	}
}

func TestOpenDriveNewValidationAndAllowedHosts(t *testing.T) {
	tr := &testTransport{rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	})}
	validCreds := domain.EndpointCredentials{Password: "pw"}

	// Default AllowedHosts
	pDef, err := New(provider.EndpointConfig{
		ID:     "od-default",
		Kind:   domain.ProviderOpenDrive,
		Config: map[string]string{"username": "u"},
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New(default) error = %v", err)
	}
	wantHosts := []string{"dev.opendrive.com:443", "*.opendrive.com:443"}
	if !reflect.DeepEqual(pDef.AllowedHosts(), wantHosts) {
		t.Fatalf("AllowedHosts() = %v; want %v", pDef.AllowedHosts(), wantHosts)
	}

	// Custom host:port AllowedHosts
	pCustom, err := New(provider.EndpointConfig{
		ID:   "od-custom",
		Kind: domain.ProviderOpenDrive,
		Config: map[string]string{
			"api_base_url": "http://od.local:8443/api/v1/",
			"username":     "u",
		},
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New(custom) error = %v", err)
	}
	if got := pCustom.AllowedHosts(); !reflect.DeepEqual(got, []string{"od.local:8443"}) {
		t.Fatalf("custom AllowedHosts() = %v; want [od.local:8443]", got)
	}

	cases := []struct {
		name  string
		cfg   provider.EndpointConfig
		creds domain.EndpointCredentials
		tr    provider.NetTransport
	}{
		{"nil transport", provider.EndpointConfig{Config: map[string]string{"username": "u"}}, validCreds, nil},
		{"missing username", provider.EndpointConfig{Config: map[string]string{}}, validCreds, tr},
		{"missing password", provider.EndpointConfig{Config: map[string]string{"username": "u"}}, domain.EndpointCredentials{}, tr},
		{"bad scheme", provider.EndpointConfig{Config: map[string]string{"username": "u", "api_base_url": "ftp://dev.opendrive.com"}}, validCreds, tr},
		{"userinfo in api_base_url", provider.EndpointConfig{Config: map[string]string{"username": "u", "api_base_url": "https://user:pass@dev.opendrive.com/api/v1"}}, validCreds, tr},
		{"bad root_folder_id", provider.EndpointConfig{Config: map[string]string{"username": "u", "root_folder_id": "../bad"}}, validCreds, tr},
		{"bad root_prefix", provider.EndpointConfig{Config: map[string]string{"username": "u", "root_prefix": "../escape"}}, validCreds, tr},
		{"bad chunk_size zero", provider.EndpointConfig{Config: map[string]string{"username": "u", "chunk_size": "0"}}, validCreds, tr},
		{"bad chunk_size text", provider.EndpointConfig{Config: map[string]string{"username": "u", "chunk_size": "abc"}}, validCreds, tr},
		{"bad chunk_size huge", provider.EndpointConfig{Config: map[string]string{"username": "u", "chunk_size": "999999999999"}}, validCreds, tr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg, tc.creds, tc.tr); err == nil {
				t.Fatalf("New(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestOpenDrive401SessionRelogin(t *testing.T) {
	ctx := context.Background()
	srv := newMockOpenDriveServer(t)
	p := srv.newProvider(t, nil, nil)

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("initial Ping error = %v", err)
	}
	if srv.loginCalls.Load() != 1 {
		t.Fatalf("loginCalls = %d; want 1", srv.loginCalls.Load())
	}

	// Expire current session on server; next call must transparently re-login once and succeed.
	srv.rotateSession()

	data := []byte("relogin payload")
	if _, err := p.Put(ctx, "after-relogin.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put after 401 error = %v", err)
	}
	if srv.loginCalls.Load() != 2 {
		t.Fatalf("loginCalls after first rotation = %d; want 2", srv.loginCalls.Load())
	}

	// Expire again right before Open download (query session_id).
	srv.rotateSession()
	rc, _, err := p.Open(ctx, "after-relogin.txt", 0)
	if err != nil {
		t.Fatalf("Open after 401 error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("Open data = %q; want %q", got, data)
	}
	if srv.loginCalls.Load() != 3 {
		t.Fatalf("loginCalls after Open rotation = %d; want 3", srv.loginCalls.Load())
	}
}

func TestOpenDriveSanitizeURLErrorStripsSessionID(t *testing.T) {
	ctx := context.Background()
	const secretSID = "ULTRA_SECRET_OPENDRIVE_SID_999"

	// 1. Direct unit check on sanitizeSessionErr for query-embedded and path-embedded session IDs.
	qErr := &url.Error{
		Op:  "Get",
		URL: "https://dev.opendrive.com/api/v1/download/file.json/file_1?session_id=" + secretSID,
		Err: context.DeadlineExceeded,
	}
	gotQ := sanitizeSessionErr(qErr, secretSID)
	if strings.Contains(gotQ.Error(), secretSID) || strings.Contains(gotQ.Error(), "session_id=") {
		t.Fatalf("query session_id leaked: %v", gotQ)
	}
	if !errors.Is(gotQ, context.DeadlineExceeded) {
		t.Fatalf("Unwrap broken for query error: %v", gotQ)
	}

	pErr := &url.Error{
		Op:  "Get",
		URL: "https://dev.opendrive.com/api/v1/folder/list.json/" + secretSID + "/0",
		Err: domain.ErrNetGuardBlocked,
	}
	gotP := sanitizeSessionErr(pErr, secretSID)
	if strings.Contains(gotP.Error(), secretSID) {
		t.Fatalf("path session_id leaked: %v", gotP)
	}
	if !errors.Is(gotP, domain.ErrNetGuardBlocked) {
		t.Fatalf("Unwrap broken for path error: %v", gotP)
	}

	// 2. End-to-end provider Open network error: login & list succeed, download fails at transport layer.
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/session/login.json"):
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"SessionID":"` + secretSID + `"}`)),
			}, nil
		case strings.Contains(req.URL.Path, "/folder/list.json/"):
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"Files":[{"FileId":"f42","Name":"secret.bin","Size":10,"DateModified":1700000000}]}`)),
			}, nil
		case strings.Contains(req.URL.Path, "/download/file.json/"):
			return nil, errors.New("connection reset by peer")
		default:
			return nil, errors.New("unexpected route")
		}
	})

	p, err := New(provider.EndpointConfig{
		ID:   "ep-od-leak",
		Kind: domain.ProviderOpenDrive,
		Config: map[string]string{
			"api_base_url": "https://dev.opendrive.com/api/v1",
			"username":     "alice",
		},
	}, domain.EndpointCredentials{Password: "pw"}, &testTransport{rt: rt})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer p.Close()

	_, _, openErr := p.Open(ctx, "secret.bin", 0)
	if openErr == nil {
		t.Fatal("Open expected network error, got nil")
	}
	if strings.Contains(openErr.Error(), secretSID) || strings.Contains(openErr.Error(), "session_id=") {
		t.Fatalf("Open network error leaked session_id: %v", openErr)
	}
}

func TestOpenDriveStaleCache404Recovery(t *testing.T) {
	ctx := context.Background()
	srv := newMockOpenDriveServer(t)
	p := srv.newProvider(t, nil, nil)

	payload := []byte("cached content v1")
	if _, err := p.Put(ctx, "team/sub/doc.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	// Warm cache.
	if _, err := p.Stat(ctx, "team/sub/doc.txt"); err != nil {
		t.Fatalf("initial Stat error = %v", err)
	}

	// Simulate remote recreation with brand-new IDs behind the provider's back (stale pathCache!).
	srv.mu.Lock()
	srv.deleteSubtreeLocked(func() string {
		for id, d := range srv.folders {
			if d.parentID == "0" && d.name == "team" {
				return id
			}
		}
		return ""
	}())
	now := time.Now().UTC().Unix()
	newTeam := &mockFolder{id: "dir_recreated_team", name: "team", parentID: "0", created: now, modified: now}
	newSub := &mockFolder{id: "dir_recreated_sub", name: "sub", parentID: newTeam.id, created: now, modified: now}
	newData := []byte("recreated remotely v2")
	sum := md5.Sum(newData)
	newFile := &mockFile{id: "file_recreated_doc", name: "doc.txt", parentID: newSub.id, data: newData, modified: now, md5Hex: hex.EncodeToString(sum[:])}
	srv.folders[newTeam.id] = newTeam
	srv.folders[newSub.id] = newSub
	srv.files[newFile.id] = newFile
	srv.mu.Unlock()

	// Stat must auto-invalidate stale cache, walk from root, and return the new file ID.
	st, err := p.Stat(ctx, "team/sub/doc.txt")
	if err != nil {
		t.Fatalf("Stat after remote recreation error = %v", err)
	}
	if st.NativeID != "file_recreated_doc" || st.Size != int64(len(newData)) {
		t.Fatalf("Stat after recovery = %+v; want NativeID=file_recreated_doc", st)
	}

	// Poison folder cache specifically and verify List recovers on 404.
	p.cache.Set("team/sub", cachedNode{id: "stale_folder_999", isDir: true, parentID: "stale_parent_888"})
	entries, err := p.List(ctx, "team/sub", provider.ListOptions{})
	if err != nil {
		t.Fatalf("List with stale folder cache error = %v", err)
	}
	if len(entries) != 1 || entries[0].NativeID != "file_recreated_doc" {
		t.Fatalf("List recovery entries = %+v", entries)
	}

	// Poison file cache and verify Open recovers on 404.
	p.cache.Set("team/sub/doc.txt", cachedNode{id: "stale_file_999", isDir: false, parentID: newSub.id})
	rc, _, err := p.Open(ctx, "team/sub/doc.txt", 0)
	if err != nil {
		t.Fatalf("Open with stale file cache error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, newData) {
		t.Fatalf("Open recovered content = %q; want %q", got, newData)
	}

	// Poison parent folder cache and verify Put + Move + Delete recover cleanly.
	p.cache.Set("team/sub", cachedNode{id: "stale_dir_put", isDir: true, parentID: "0"})
	extra := []byte("second file")
	if _, err := p.Put(ctx, "team/sub/other.txt", bytes.NewReader(extra), int64(len(extra)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put with stale parent cache error = %v", err)
	}
	p.cache.Set("team/sub/other.txt", cachedNode{id: "stale_file_mv", isDir: false, parentID: "stale_dir_mv"})
	if err := p.Move(ctx, "team/sub/other.txt", "team/moved.txt"); err != nil {
		t.Fatalf("Move with stale cache error = %v", err)
	}
	p.cache.Set("team/moved.txt", cachedNode{id: "stale_file_del", isDir: false, parentID: "stale_dir_del"})
	if err := p.Delete(ctx, "team/moved.txt", false); err != nil {
		t.Fatalf("Delete with stale cache error = %v", err)
	}
}

func TestOpenDriveMultiChunkUploadAndPreCloseSHA256Abort(t *testing.T) {
	ctx := context.Background()
	srv := newMockOpenDriveServer(t)
	// Small chunk size (32 bytes) to force multi-chunk upload.
	p := srv.newProvider(t, map[string]string{"chunk_size": "32"}, nil)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 7) // 112 bytes -> 4 chunks (32+32+32+16)
	sum256 := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum256[:])
	sumMD5 := md5.Sum(payload)
	wantMD5 := hex.EncodeToString(sumMD5[:])

	entry, err := p.Put(ctx, "chunks/multi.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("multi-chunk Put error = %v", err)
	}
	if srv.uploadChunkCalls.Load() != 4 {
		t.Fatalf("uploadChunkCalls = %d; want 4", srv.uploadChunkCalls.Load())
	}
	if srv.closeUploadCalls.Load() != 1 {
		t.Fatalf("closeUploadCalls = %d; want 1", srv.closeUploadCalls.Load())
	}
	if entry.Hashes.SHA256 != wantSHA || entry.Hashes.MD5 != wantMD5 || entry.Hashes.NativeAlgo != domain.HashMD5 {
		t.Fatalf("entry hashes = %+v; want sha256=%s md5=%s", entry.Hashes, wantSHA, wantMD5)
	}

	// Verify downloaded content matches.
	rc, _, err := p.Open(ctx, "chunks/multi.bin", 0)
	if err != nil {
		t.Fatalf("Open multi.bin error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("multi-chunk content mismatch: len=%d want=%d", len(got), len(payload))
	}

	// Corrupt stream: ExpectedSHA256 mismatch MUST abort BEFORE close_file_upload.json is called!
	beforeClose := srv.closeUploadCalls.Load()
	_, err = p.Put(ctx, "chunks/corrupt.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("corrupt Put err = %v; want ErrInvalidInput", err)
	}
	if srv.closeUploadCalls.Load() != beforeClose {
		t.Fatalf("close_file_upload.json was called on corrupt stream! before=%d after=%d", beforeClose, srv.closeUploadCalls.Load())
	}
	if _, stErr := p.Stat(ctx, "chunks/corrupt.bin"); !errors.Is(stErr, domain.ErrNotFound) {
		t.Fatalf("corrupt file must not exist after pre-close abort; Stat err = %v", stErr)
	}

	// Oversized stream (declared size smaller than stream) must also abort before close.
	_, err = p.Put(ctx, "chunks/oversized.bin", bytes.NewReader(payload), 10, provider.PutOptions{Overwrite: true})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("oversized Put err = %v; want ErrInvalidInput", err)
	}
	if srv.closeUploadCalls.Load() != beforeClose {
		t.Fatalf("close_file_upload.json called on oversized stream")
	}

	// Zero-byte file upload + unknown size (-1) upload + Overwrite=false + fallback delete-and-create on 409.
	if _, err := p.Put(ctx, "chunks/empty.bin", bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: false}); err != nil {
		t.Fatalf("empty Put error = %v", err)
	}
	if _, err := p.Put(ctx, "chunks/empty.bin", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	srv.mu.Lock()
	srv.rejectOpenEx = true
	srv.mu.Unlock()
	if _, err := p.Put(ctx, "chunks/empty.bin", bytes.NewReader([]byte("replaced")), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put Overwrite=true 409 fallback error = %v", err)
	}
	if srv.deleteFileCalls.Load() == 0 {
		t.Fatal("expected delete fallback on 409 during overwrite")
	}

	// Server returning corrupted MD5 must be caught.
	srv.mu.Lock()
	srv.corruptMD5 = true
	srv.mu.Unlock()
	if _, err := p.Put(ctx, "chunks/badmd5.bin", bytes.NewReader([]byte("abc")), 3, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad server MD5 err = %v; want ErrInvalidInput", err)
	}
}

func TestOpenDriveDeleteMoveOpenRangeAndHostileNames(t *testing.T) {
	ctx := context.Background()
	srv := newMockOpenDriveServer(t)
	srv.stringNumbers = true // verify flexInt64 handles string-encoded numbers
	p := srv.newProvider(t, nil, nil)

	if err := p.MkdirAll(ctx, "alpha/beta/gamma"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	data := []byte("0123456789ABCDEFGHIJ")
	if _, err := p.Put(ctx, "alpha/beta/file.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Non-empty directory delete refused when recursive=false.
	if err := p.Delete(ctx, "alpha", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty !recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}

	// Open Range (206), 416 past-EOF, 200 OK skip fallback, negative offset, opening directory/root.
	rc, _, err := p.Open(ctx, "alpha/beta/file.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	part, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(part) != "ABCDEFGHIJ" {
		t.Fatalf("Range read = %q; want ABCDEFGHIJ", part)
	}

	rcEOF, _, err := p.Open(ctx, "alpha/beta/file.txt", 999)
	if err != nil {
		t.Fatalf("Open(past-EOF) error = %v", err)
	}
	eofBytes, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofBytes) != 0 {
		t.Fatalf("past-EOF read = %q; want empty", eofBytes)
	}

	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rcSkip, _, err := p.Open(ctx, "alpha/beta/file.txt", 15)
	if err != nil {
		t.Fatalf("Open(200 skip fallback) error = %v", err)
	}
	skipped, _ := io.ReadAll(rcSkip)
	_ = rcSkip.Close()
	if string(skipped) != "FGHIJ" {
		t.Fatalf("200 skip read = %q; want FGHIJ", skipped)
	}

	if _, _, err := p.Open(ctx, "alpha/beta/file.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(negative offset) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "alpha/beta", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(dir) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}

	// Move: same-parent rename, cross-parent move+rename (file and folder), self-descendant refusal.
	if err := p.Move(ctx, "alpha/beta/file.txt", "alpha/beta/renamed.txt"); err != nil {
		t.Fatalf("Move rename file error = %v", err)
	}
	if err := p.Move(ctx, "alpha/beta/renamed.txt", "dest/final.txt"); err != nil {
		t.Fatalf("Move cross-parent file error = %v", err)
	}
	if _, err := p.Stat(ctx, "dest/final.txt"); err != nil {
		t.Fatalf("Stat moved file error = %v", err)
	}
	if err := p.Move(ctx, "alpha/beta", "alpha/beta_renamed"); err != nil {
		t.Fatalf("Move rename folder error = %v", err)
	}
	if err := p.Move(ctx, "alpha/beta_renamed", "dest/moved_dir"); err != nil {
		t.Fatalf("Move cross-parent folder error = %v", err)
	}
	if _, err := p.Stat(ctx, "dest/moved_dir/gamma"); err != nil {
		t.Fatalf("Stat inside moved folder error = %v", err)
	}
	if err := p.Move(ctx, "dest", "dest/inside"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move into descendant err = %v; want ErrInvalidInput", err)
	}

	// Inject hostile names into root listing and verify List filters them all out.
	srv.mu.Lock()
	srv.extraHostile["0"] = []odFileItem{
		{FileID: "bad1", Name: "../escape.txt", Size: 1},
		{FileID: "bad2", Name: "sub/slash.txt", Size: 1},
		{FileID: "bad3", Name: `win\backslash.txt`, Size: 1},
		{FileID: "bad4", Name: "CON.txt", Size: 1},
		{FileID: "bad5", Name: "trailing.", Size: 1},
	}
	srv.extraBadDirs["0"] = []odFolderItem{
		{FolderID: "bdir1", Name: ".."},
		{FolderID: "bdir2", Name: "bad/dir"},
	}
	srv.mu.Unlock()

	entriesDepth1, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(MaxDepth=1) error = %v", err)
	}
	for _, e := range entriesDepth1 {
		if strings.Contains(e.Path, "/") {
			t.Fatalf("MaxDepth=1 returned nested entry %q", e.Path)
		}
		if strings.Contains(e.Name, "..") || strings.Contains(e.Name, "CON") {
			t.Fatalf("hostile name leaked into List: %+v", e)
		}
	}

	entriesUnlimited, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 0})
	if err != nil {
		t.Fatalf("List(MaxDepth=0) error = %v", err)
	}
	foundDeep := false
	for _, e := range entriesUnlimited {
		if e.Path == "dest/moved_dir/gamma" {
			foundDeep = true
		}
	}
	if !foundDeep {
		t.Fatalf("MaxDepth=0 missed deep entry dest/moved_dir/gamma; got %+v", entriesUnlimited)
	}

	// Recursive delete of non-empty folder succeeds.
	if err := p.Delete(ctx, "dest", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "dest"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}
}

func TestOpenDriveRootPrefixEdgeCasesAndFlexInt64(t *testing.T) {
	ctx := context.Background()
	srv := newMockOpenDriveServer(t)

	// Setup root_prefix scoped provider.
	p := srv.newProvider(t, map[string]string{"root_prefix": "scoped/app"}, nil)
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll empty error = %v", err)
	}
	if _, err := p.Put(ctx, "nested/item.txt", bytes.NewReader([]byte("scoped-data")), 11, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put scoped error = %v", err)
	}

	// Stat root on scoped provider.
	stRoot, err := p.Stat(ctx, "")
	if err != nil || !stRoot.IsDir || stRoot.Path != "" {
		t.Fatalf("Stat scoped root = (%+v, %v)", stRoot, err)
	}

	// List on a file returns ErrInvalidInput.
	if _, err := p.List(ctx, "nested/item.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List on file err = %v; want ErrInvalidInput", err)
	}

	// Put targeting an existing directory returns ErrAlreadyExists.
	if _, err := p.Put(ctx, "nested", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put onto dir err = %v; want ErrAlreadyExists", err)
	}

	// Put with nil reader or empty path returns ErrInvalidInput.
	if _, err := p.Put(ctx, "", bytes.NewReader([]byte("x")), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}

	// Move no-op (same src and dst) and invalid empty paths.
	if err := p.Move(ctx, "nested/item.txt", "nested/item.txt"); err != nil {
		t.Fatalf("Move same path error = %v", err)
	}
	if err := p.Move(ctx, "", "nested/item.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}

	// Bad credentials -> ErrUnauthorized.
	pBad := srv.newProvider(t, nil, &domain.EndpointCredentials{Password: "wrong-pw"})
	if err := pBad.Ping(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Ping bad creds err = %v; want ErrUnauthorized", err)
	}

	// flexInt64 edge cases: null, empty string, float string, float number, int.
	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{`null`, 0},
		{`""`, 0},
		{`"12345"`, 12345},
		{`"1700000000.5"`, 1700000000},
		{`1700000000.9`, 1700000000},
		{`42`, 42},
	} {
		var v flexInt64
		if err := json.Unmarshal([]byte(tc.raw), &v); err != nil {
			t.Fatalf("flexInt64(%s) error = %v", tc.raw, err)
		}
		if int64(v) != tc.want {
			t.Fatalf("flexInt64(%s) = %d; want %d", tc.raw, v, tc.want)
		}
	}
}

func TestOpenDriveRemediationRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("PutShortReadAbortsBeforeClose", func(t *testing.T) {
		srv := newMockOpenDriveServer(t)
		p := srv.newProvider(t, nil, nil)

		beforeClose := srv.closeUploadCalls.Load()
		_, err := p.Put(ctx, "short.bin", bytes.NewReader([]byte("abc")), 10, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, domain.ErrInvalidInput) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("short read Put err = %v; want ErrInvalidInput + io.ErrUnexpectedEOF", err)
		}
		if srv.closeUploadCalls.Load() != beforeClose {
			t.Fatalf("closeUploadFile was called on short read! before=%d after=%d", beforeClose, srv.closeUploadCalls.Load())
		}
		if _, stErr := p.Stat(ctx, "short.bin"); !errors.Is(stErr, domain.ErrNotFound) {
			t.Fatalf("short read file must not be committed; Stat err = %v", stErr)
		}
	})

	t.Run("DoJSONWithSessionRejectsEmpty200Body", func(t *testing.T) {
		m := newMockOpenDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/upload/create_file.json") {
				w.WriteHeader(http.StatusOK) // empty body!
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-od-emptyjson",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/api/v1",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		_, putErr := p.Put(ctx, "empty-resp.bin", strings.NewReader("hi"), 2, provider.PutOptions{Overwrite: true})
		if !errors.Is(putErr, io.EOF) {
			t.Fatalf("expected EOF decode error on empty 200 JSON body, got %v", putErr)
		}
	})

	t.Run("PostCloseMD5AndSizeMismatchCleanupAndJoinError", func(t *testing.T) {
		// 1. Corrupt MD5 -> best-effort deleteFileByID removes corrupt file.
		srv := newMockOpenDriveServer(t)
		srv.corruptMD5 = true
		p := srv.newProvider(t, nil, nil)

		beforeDel := srv.deleteFileCalls.Load()
		_, err := p.Put(ctx, "badmd5.bin", strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true})
		if !errors.Is(err, domain.ErrInvalidInput) || !strings.Contains(err.Error(), "md5") {
			t.Fatalf("corrupt MD5 err = %v; want ErrInvalidInput md5", err)
		}
		if srv.deleteFileCalls.Load() != beforeDel+1 {
			t.Fatalf("expected cleanup deleteFileByID call, before=%d after=%d", beforeDel, srv.deleteFileCalls.Load())
		}
		if _, stErr := p.Stat(ctx, "badmd5.bin"); !errors.Is(stErr, domain.ErrNotFound) {
			t.Fatalf("corrupt file was not deleted after MD5 mismatch, Stat err = %v", stErr)
		}

		// 2. Server size mismatch + failing cleanup delete -> both errors joined!
		m2 := newMockOpenDriveServer(t)
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/upload/close_file_upload.json") {
				writeJSON(w, http.StatusOK, map[string]any{
					"FileId":   "file_badsize",
					"Name":     "badsize.bin",
					"Size":     0,
					"FileHash": "",
				})
				return
			}
			if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/file.json/") {
				writeODError(w, http.StatusInternalServerError, "cleanup delete failed")
				return
			}
			m2.handle(w, r)
		}))
		t.Cleanup(srv2.Close)

		p2, err := New(provider.EndpointConfig{
			ID:   "ep-od-badsize",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv2.URL + "/api/v1",
				"username":     m2.username,
			},
		}, domain.EndpointCredentials{Password: m2.password}, &testTransport{rt: srv2.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p2.Close() }()

		_, sizeErr := p2.Put(ctx, "badsize.bin", strings.NewReader("non-empty"), 9, provider.PutOptions{Overwrite: true})
		if !errors.Is(sizeErr, domain.ErrInvalidInput) || !strings.Contains(sizeErr.Error(), "size mismatch") {
			t.Fatalf("expected size mismatch error, got %v", sizeErr)
		}
		if !strings.Contains(sizeErr.Error(), "cleanup delete failed") {
			t.Fatalf("expected joined cleanup delete error, got %v", sizeErr)
		}
	})

	t.Run("MoveCrossFolderRenameDoesNotClobberUnrelatedSiblingAndHandlesCollisions", func(t *testing.T) {
		srv := newMockOpenDriveServer(t)
		p := srv.newProvider(t, nil, nil)

		// Setup: dirA/a.txt ("fromA") and unrelated dirB/a.txt ("keepB").
		if _, err := p.Put(ctx, "dirA/a.txt", strings.NewReader("fromA"), 5, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put dirA/a.txt: %v", err)
		}
		if _, err := p.Put(ctx, "dirB/a.txt", strings.NewReader("keepB"), 5, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put dirB/a.txt: %v", err)
		}

		// Move dirA/a.txt -> dirB/b.txt MUST NOT overwrite dirB/a.txt!
		if err := p.Move(ctx, "dirA/a.txt", "dirB/b.txt"); err != nil {
			t.Fatalf("Move dirA/a.txt -> dirB/b.txt error = %v", err)
		}

		rcKeep, _, err := p.Open(ctx, "dirB/a.txt", 0)
		if err != nil {
			t.Fatalf("Open dirB/a.txt error = %v (was clobbered!)", err)
		}
		gotKeep, _ := io.ReadAll(rcKeep)
		_ = rcKeep.Close()
		if string(gotKeep) != "keepB" {
			t.Fatalf("dirB/a.txt content = %q; want keepB", gotKeep)
		}

		rcMoved, _, err := p.Open(ctx, "dirB/b.txt", 0)
		if err != nil {
			t.Fatalf("Open dirB/b.txt error = %v", err)
		}
		gotMoved, _ := io.ReadAll(rcMoved)
		_ = rcMoved.Close()
		if string(gotMoved) != "fromA" {
			t.Fatalf("dirB/b.txt content = %q; want fromA", gotMoved)
		}

		// Directory move+rename must also guard against destination directory collision.
		if err := p.MkdirAll(ctx, "srcTree/sub"); err != nil {
			t.Fatalf("MkdirAll srcTree/sub: %v", err)
		}
		if err := p.MkdirAll(ctx, "dstTree/existing"); err != nil {
			t.Fatalf("MkdirAll dstTree/existing: %v", err)
		}
		if err := p.Move(ctx, "srcTree/sub", "dstTree/existing"); !errors.Is(err, domain.ErrAlreadyExists) {
			t.Fatalf("Move dir onto existing dir err = %v; want ErrAlreadyExists", err)
		}
		// File move onto existing directory must also fail with ErrAlreadyExists.
		if err := p.Move(ctx, "dirB/b.txt", "dstTree/existing"); !errors.Is(err, domain.ErrAlreadyExists) {
			t.Fatalf("Move file onto existing dir err = %v; want ErrAlreadyExists", err)
		}
		// Move same path when source is missing must return ErrNotFound.
		if err := p.Move(ctx, "does-not-exist.txt", "does-not-exist.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Move missing same path err = %v; want ErrNotFound", err)
		}
	})

	t.Run("MoveTracksMovedIDAcross404RetryAndInvalidatesCacheOnFailure", func(t *testing.T) {
		var renameCalls atomic.Int64
		m := newMockOpenDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/file/rename.json") {
				n := renameCalls.Add(1)
				// Call 1 = temp rename in srcParent (succeed); Call 2 = final rename in dstParent -> inject 404 once!
				if n == 2 {
					writeODError(w, http.StatusNotFound, "transient rename 404")
					return
				}
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		pRaw, err := New(provider.EndpointConfig{
			ID:   "ep-od-mvretry",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/api/v1",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		p := pRaw.(*Provider)
		defer func() { _ = p.Close() }()

		if _, err := p.Put(ctx, "a/file.txt", strings.NewReader("mv-data"), 7, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if err := p.MkdirAll(ctx, "b"); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		// Should succeed on retry by tracking already-moved itemID in dstParent!
		if err := p.Move(ctx, "a/file.txt", "b/renamed.txt"); err != nil {
			t.Fatalf("Move across 404 rename retry error = %v", err)
		}
		if _, err := p.Stat(ctx, "b/renamed.txt"); err != nil {
			t.Fatalf("Stat b/renamed.txt after retry error = %v", err)
		}
		if m.moveFileCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 move_copy call (no double move), got %d", m.moveFileCalls.Load())
		}

		// Non-404 rename failure must roll back AND invalidate cache.
		var failFinalRename atomic.Bool
		m2 := newMockOpenDriveServer(t)
		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/file/rename.json") && failFinalRename.Load() {
				var body struct {
					NewFileName string `json:"new_file_name"`
				}
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &body)
				r.Body = io.NopCloser(bytes.NewReader(raw))
				if body.NewFileName == "fail.txt" {
					writeODError(w, http.StatusInternalServerError, "rename 500")
					return
				}
			}
			m2.handle(w, r)
		}))
		t.Cleanup(srv2.Close)

		p2Raw, err := New(provider.EndpointConfig{
			ID:   "ep-od-mvfail",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv2.URL + "/api/v1",
				"username":     m2.username,
			},
		}, domain.EndpointCredentials{Password: m2.password}, &testTransport{rt: srv2.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		p2 := p2Raw.(*Provider)
		defer func() { _ = p2.Close() }()

		if _, err := p2.Put(ctx, "src/orig.txt", strings.NewReader("orig"), 4, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if err := p2.MkdirAll(ctx, "dst"); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		failFinalRename.Store(true)
		if err := p2.Move(ctx, "src/orig.txt", "dst/fail.txt"); err == nil {
			t.Fatal("expected Move error on 500 rename, got nil")
		}
		// Cache must have been invalidated on moveErr.
		if _, cached := p2.cache.Get("src/orig.txt"); cached {
			t.Fatal("expected src/orig.txt cache entry invalidated on move error")
		}
		// Rollback must have restored src/orig.txt!
		if _, err := p2.Stat(ctx, "src/orig.txt"); err != nil {
			t.Fatalf("expected rollback to restore src/orig.txt, Stat err = %v", err)
		}
	})

	t.Run("PathCacheCaseInsensitive", func(t *testing.T) {
		c := newPathCache()
		c.Set("Docs/Report.TXT", cachedNode{id: "f1", isDir: false, parentID: "d1"})
		got, ok := c.Get("docs/report.txt")
		if !ok || got.id != "f1" {
			t.Fatalf("case-insensitive Get = (%+v, %v); want f1", got, ok)
		}
		c.Invalidate("DOCS")
		if _, still := c.Get("Docs/Report.TXT"); still {
			t.Fatal("case-insensitive Invalidate failed to evict child entry")
		}
	})

	t.Run("MapOpenDriveErrorRedactsActiveSessionID", func(t *testing.T) {
		m := newMockOpenDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/folder/list.json/") {
				m.mu.Lock()
				sid := m.validSession
				m.mu.Unlock()
				writeODError(w, http.StatusForbidden, "denied for session "+sid+" at https://dev.opendrive.com/api/v1/download/file.json/f1?session_id="+sid)
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-od-redact",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/api/v1",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		pingErr := p.Ping(ctx)
		if !errors.Is(pingErr, ErrForbidden) {
			t.Fatalf("Ping err = %v; want ErrForbidden", pingErr)
		}
		m.mu.Lock()
		sid := m.validSession
		m.mu.Unlock()
		if strings.Contains(pingErr.Error(), sid) || strings.Contains(pingErr.Error(), "session_id=") {
			t.Fatalf("mapOpenDriveError leaked active session ID %q: %v", sid, pingErr)
		}
	})

	t.Run("Open200OKSkipPrematureEOF", func(t *testing.T) {
		m := newMockOpenDriveServer(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/download/file.json/") {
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
			ID:   "ep-od-trunc",
			Kind: domain.ProviderOpenDrive,
			Config: map[string]string{
				"api_base_url": srv.URL + "/api/v1",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		payload := bytes.Repeat([]byte("Z"), 100)
		if _, err := p.Put(ctx, "trunc.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		_, _, openErr := p.Open(ctx, "trunc.bin", 50)
		if !errors.Is(openErr, io.ErrUnexpectedEOF) {
			t.Fatalf("Open 200-OK premature EOF err = %v; want io.ErrUnexpectedEOF", openErr)
		}
	})
}
