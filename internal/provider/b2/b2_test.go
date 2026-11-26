package b2_test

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
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/b2"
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

type mockB2File struct {
	fileID          string
	fileName        string
	contentType     string
	contentSHA1     string
	data            []byte
	uploadTimestamp int64
	fileInfo        map[string]string
}

type mockLargeUpload struct {
	fileID      string
	bucketID    string
	fileName    string
	contentType string
	fileInfo    map[string]string
	parts       map[int][]byte
	partSHA1s   map[int]string
}

type mockB2Server struct {
	mu                sync.Mutex
	srv               *httptest.Server
	accessKey         string
	secretKey         string
	accountID         string
	bucketName        string
	bucketID          string
	allowedBucketID   string
	allowedBucketName string
	requireBucketID   bool
	activeToken       string
	tokenSeq          int
	uploadSeq         int
	fileSeq           int
	uploadTokens      map[string]string        // token -> bucketID or fileID
	versions          map[string][]*mockB2File // fileName -> versions (newest first)
	largeUploads      map[string]*mockLargeUpload
	canceledIDs       []string

	authCalls      atomic.Int64
	listCalls      atomic.Int64
	listVerCalls   atomic.Int64
	copyCalls      atomic.Int64
	deleteCalls    atomic.Int64
	uploadPartHits atomic.Int64

	failNextAPI401         atomic.Bool
	failNextDownload401    atomic.Bool
	failNextUpload401      atomic.Bool
	failNextPart401        atomic.Bool
	failPartNumber         int
	ignoreRange            bool
	injectBadListName      string
	forceAPIStatus         int
	stallListNamesCursor   bool
	stallListVersionCursor bool
}

func newMockB2Server(t *testing.T, accessKey, secretKey, bucketName string) *mockB2Server {
	t.Helper()
	m := &mockB2Server{
		accessKey:    accessKey,
		secretKey:    secretKey,
		accountID:    "acct-001",
		bucketName:   bucketName,
		bucketID:     "bkt-001",
		uploadTokens: make(map[string]string),
		versions:     make(map[string][]*mockB2File),
		largeUploads: make(map[string]*mockLargeUpload),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockB2Server) addVersionLocked(f *mockB2File) {
	m.versions[f.fileName] = append([]*mockB2File{f}, m.versions[f.fileName]...)
}

func (m *mockB2Server) latestVersionLocked(name string) (*mockB2File, bool) {
	vers := m.versions[name]
	if len(vers) == 0 {
		return nil, false
	}
	return vers[0], true
}

func (m *mockB2Server) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockB2Server) newProvider(t *testing.T, extraCfg map[string]string) provider.StorageProvider {
	t.Helper()
	cfgMap := map[string]string{
		"api_url": m.srv.URL,
		"bucket":  m.bucketName,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := b2.New(
		provider.EndpointConfig{ID: "ep-b2", Name: "test-b2", Kind: domain.ProviderB2, Config: cfgMap},
		domain.EndpointCredentials{AccessKey: m.accessKey, SecretKey: m.secretKey},
		m.transport(),
	)
	if err != nil {
		t.Fatalf("b2.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func (m *mockB2Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/b2api/v2/b2_authorize_account" && r.Method == http.MethodGet:
		m.handleAuthorize(w, r)
	case strings.HasPrefix(p, "/b2api/v2/"):
		m.handleAPI(w, r, strings.TrimPrefix(p, "/b2api/v2/"))
	case strings.HasPrefix(p, "/upload/"):
		m.handleUploadFile(w, r)
	case strings.HasPrefix(p, "/upload_part/"):
		m.handleUploadPart(w, r)
	case strings.HasPrefix(p, "/file/"):
		m.handleDownload(w, r)
	default:
		writeB2Error(w, http.StatusNotFound, "not_found", "unknown endpoint "+p)
	}
}

func (m *mockB2Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	m.authCalls.Add(1)
	u, pw, ok := r.BasicAuth()
	if !ok || u != m.accessKey || pw != m.secretKey {
		writeB2Error(w, http.StatusUnauthorized, "unauthorized", "invalid credentials")
		return
	}
	m.mu.Lock()
	m.tokenSeq++
	m.activeToken = fmt.Sprintf("auth-tok-%d", m.tokenSeq)
	tok := m.activeToken
	allowedID := m.allowedBucketID
	allowedName := m.allowedBucketName
	m.mu.Unlock()

	respBody := map[string]any{
		"accountId":               m.accountID,
		"authorizationToken":      tok,
		"apiUrl":                  m.srv.URL,
		"downloadUrl":             m.srv.URL,
		"recommendedPartSize":     16 << 20,
		"absoluteMinimumPartSize": 5 << 20,
	}
	if allowedID != "" || allowedName != "" {
		respBody["allowed"] = map[string]string{
			"bucketId":   allowedID,
			"bucketName": allowedName,
		}
	}
	writeJSON(w, http.StatusOK, respBody)
}

func (m *mockB2Server) checkAuthToken(r *http.Request) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeToken != "" && r.Header.Get("Authorization") == m.activeToken
}

func (m *mockB2Server) handleAPI(w http.ResponseWriter, r *http.Request, endpoint string) {
	if m.failNextAPI401.Swap(false) {
		writeB2Error(w, http.StatusUnauthorized, "expired_auth_token", "token expired")
		return
	}
	if !m.checkAuthToken(r) {
		writeB2Error(w, http.StatusUnauthorized, "bad_auth_token", "invalid auth token")
		return
	}
	m.mu.Lock()
	forced := m.forceAPIStatus
	m.forceAPIStatus = 0
	m.mu.Unlock()
	if forced != 0 {
		writeB2Error(w, forced, "forced_error", "forced status")
		return
	}

	switch endpoint {
	case "b2_list_buckets":
		m.handleListBuckets(w, r)
	case "b2_list_file_names":
		m.handleListFileNames(w, r)
	case "b2_list_file_versions":
		m.handleListFileVersions(w, r)
	case "b2_get_upload_url":
		m.handleGetUploadURL(w, r)
	case "b2_start_large_file":
		m.handleStartLargeFile(w, r)
	case "b2_get_upload_part_url":
		m.handleGetUploadPartURL(w, r)
	case "b2_finish_large_file":
		m.handleFinishLargeFile(w, r)
	case "b2_cancel_large_file":
		m.handleCancelLargeFile(w, r)
	case "b2_delete_file_version":
		m.handleDeleteFileVersion(w, r)
	case "b2_copy_file":
		m.handleCopyFile(w, r)
	default:
		writeB2Error(w, http.StatusNotFound, "not_found", "unknown api "+endpoint)
	}
}

func (m *mockB2Server) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccountID  string `json:"accountId"`
		BucketName string `json:"bucketName"`
		BucketID   string `json:"bucketId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.AccountID != m.accountID {
		writeB2Error(w, http.StatusBadRequest, "bad_request", "wrong accountId")
		return
	}
	m.mu.Lock()
	requireID := m.requireBucketID
	m.mu.Unlock()
	if requireID && req.BucketID != m.bucketID {
		writeB2Error(w, http.StatusUnauthorized, "unauthorized", "single-bucket key requires bucketId")
		return
	}
	buckets := make([]map[string]string, 0, 1)
	if (req.BucketName == "" || req.BucketName == m.bucketName) && (req.BucketID == "" || req.BucketID == m.bucketID) {
		buckets = append(buckets, map[string]string{
			"accountId":  m.accountID,
			"bucketId":   m.bucketID,
			"bucketName": m.bucketName,
			"bucketType": "allPrivate",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets})
}

func (m *mockB2Server) handleListFileNames(w http.ResponseWriter, r *http.Request) {
	m.listCalls.Add(1)
	var req struct {
		BucketID      string `json:"bucketId"`
		StartFileName string `json:"startFileName"`
		MaxFileCount  int    `json:"maxFileCount"`
		Prefix        string `json:"prefix"`
		Delimiter     string `json:"delimiter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.BucketID != m.bucketID {
		writeB2Error(w, http.StatusBadRequest, "bad_bucket_id", "unknown bucket")
		return
	}
	if req.MaxFileCount <= 0 {
		req.MaxFileCount = 100
	}

	m.mu.Lock()
	if m.stallListNamesCursor {
		m.mu.Unlock()
		next := req.StartFileName
		if next == "" {
			next = "stalled-cursor.txt"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"files":        []any{},
			"nextFileName": next,
		})
		return
	}
	names := make([]string, 0, len(m.versions))
	for name, vers := range m.versions {
		if len(vers) == 0 {
			continue
		}
		if req.Prefix != "" && !strings.HasPrefix(name, req.Prefix) {
			continue
		}
		names = append(names, name)
	}
	badName := m.injectBadListName
	sort.Strings(names)

	type item struct {
		fileName string
		action   string
		file     *mockB2File
	}
	var allItems []item
	seenFolders := make(map[string]bool)

	for _, name := range names {
		f, ok := m.latestVersionLocked(name)
		if !ok {
			continue
		}
		if req.Delimiter != "" {
			rest := strings.TrimPrefix(name, req.Prefix)
			if idx := strings.Index(rest, req.Delimiter); idx >= 0 {
				folderName := req.Prefix + rest[:idx+len(req.Delimiter)]
				if !seenFolders[folderName] {
					seenFolders[folderName] = true
					allItems = append(allItems, item{fileName: folderName, action: "folder"})
				}
				continue
			}
		}
		allItems = append(allItems, item{fileName: name, action: "upload", file: f})
	}
	if badName != "" && (req.Prefix == "" || strings.HasPrefix(badName, req.Prefix)) {
		allItems = append(allItems, item{
			fileName: badName,
			action:   "upload",
			file: &mockB2File{
				fileID:          "bad-id",
				fileName:        badName,
				contentType:     "text/plain",
				contentSHA1:     emptySHA1Hex(),
				uploadTimestamp: time.Now().UTC().UnixMilli(),
			},
		})
	}
	sort.Slice(allItems, func(i, j int) bool { return allItems[i].fileName < allItems[j].fileName })

	filtered := make([]item, 0, len(allItems))
	for _, it := range allItems {
		if req.StartFileName != "" && it.fileName < req.StartFileName {
			continue
		}
		filtered = append(filtered, it)
	}

	nextFileName := ""
	if len(filtered) > req.MaxFileCount {
		nextFileName = filtered[req.MaxFileCount].fileName
		filtered = filtered[:req.MaxFileCount]
	}

	out := make([]map[string]any, 0, len(filtered))
	for _, it := range filtered {
		if it.action == "folder" {
			out = append(out, map[string]any{
				"fileName":      it.fileName,
				"action":        "folder",
				"contentLength": 0,
			})
		} else {
			out = append(out, map[string]any{
				"fileId":          it.file.fileID,
				"fileName":        it.file.fileName,
				"action":          "upload",
				"contentLength":   len(it.file.data),
				"contentType":     it.file.contentType,
				"contentSha1":     it.file.contentSHA1,
				"uploadTimestamp": it.file.uploadTimestamp,
				"fileInfo":        it.file.fileInfo,
			})
		}
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"files":        out,
		"nextFileName": nextFileName,
	})
}

func (m *mockB2Server) handleListFileVersions(w http.ResponseWriter, r *http.Request) {
	m.listVerCalls.Add(1)
	var req struct {
		BucketID      string `json:"bucketId"`
		StartFileName string `json:"startFileName"`
		StartFileID   string `json:"startFileId"`
		MaxFileCount  int    `json:"maxFileCount"`
		Prefix        string `json:"prefix"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.BucketID != m.bucketID {
		writeB2Error(w, http.StatusBadRequest, "bad_bucket_id", "unknown bucket")
		return
	}
	if req.MaxFileCount <= 0 {
		req.MaxFileCount = 100
	}

	m.mu.Lock()
	if m.stallListVersionCursor {
		m.mu.Unlock()
		nextName := req.StartFileName
		if nextName == "" {
			nextName = "stalled-ver.txt"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"files":        []any{},
			"nextFileName": nextName,
			"nextFileId":   req.StartFileID,
		})
		return
	}
	names := make([]string, 0, len(m.versions))
	for name := range m.versions {
		if req.Prefix != "" && !strings.HasPrefix(name, req.Prefix) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var all []*mockB2File
	for _, name := range names {
		all = append(all, m.versions[name]...)
	}

	startIdx := 0
	if req.StartFileName != "" {
		found := false
		for i, f := range all {
			if f.fileName < req.StartFileName {
				continue
			}
			if f.fileName == req.StartFileName && req.StartFileID != "" && f.fileID != req.StartFileID {
				continue
			}
			startIdx = i
			found = true
			break
		}
		if !found {
			startIdx = len(all)
		}
	}

	filtered := all[startIdx:]
	nextFileName := ""
	nextFileID := ""
	if len(filtered) > req.MaxFileCount {
		nextFileName = filtered[req.MaxFileCount].fileName
		nextFileID = filtered[req.MaxFileCount].fileID
		filtered = filtered[:req.MaxFileCount]
	}

	out := make([]map[string]any, 0, len(filtered))
	for _, f := range filtered {
		out = append(out, map[string]any{
			"fileId":          f.fileID,
			"fileName":        f.fileName,
			"action":          "upload",
			"contentLength":   len(f.data),
			"contentType":     f.contentType,
			"contentSha1":     f.contentSHA1,
			"uploadTimestamp": f.uploadTimestamp,
			"fileInfo":        f.fileInfo,
		})
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"files":        out,
		"nextFileName": nextFileName,
		"nextFileId":   nextFileID,
	})
}

func (m *mockB2Server) handleGetUploadURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BucketID string `json:"bucketId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.BucketID != m.bucketID {
		writeB2Error(w, http.StatusBadRequest, "bad_bucket_id", "invalid bucket")
		return
	}
	m.mu.Lock()
	m.uploadSeq++
	tok := fmt.Sprintf("up-tok-%d", m.uploadSeq)
	m.uploadTokens[tok] = req.BucketID
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"bucketId":           req.BucketID,
		"uploadUrl":          m.srv.URL + "/upload/" + tok,
		"authorizationToken": tok,
	})
}

func (m *mockB2Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	if m.failNextUpload401.Swap(false) {
		writeB2Error(w, http.StatusUnauthorized, "expired_auth_token", "upload token expired")
		return
	}
	tok := r.Header.Get("Authorization")
	m.mu.Lock()
	_, ok := m.uploadTokens[tok]
	m.mu.Unlock()
	if !ok {
		writeB2Error(w, http.StatusUnauthorized, "bad_auth_token", "invalid upload token")
		return
	}

	rawName := r.Header.Get("X-Bz-File-Name")
	fileName, err := url.PathUnescape(rawName)
	if err != nil || fileName == "" {
		writeB2Error(w, http.StatusBadRequest, "bad_request", "invalid X-Bz-File-Name")
		return
	}
	gotSHA1Hdr := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Bz-Content-Sha1")))
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeB2Error(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	sum1 := sha1.Sum(data)
	calcSHA1 := hex.EncodeToString(sum1[:])
	if gotSHA1Hdr != calcSHA1 {
		writeB2Error(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("sha1 mismatch: header=%s actual=%s", gotSHA1Hdr, calcSHA1))
		return
	}

	ct := r.Header.Get("Content-Type")
	if ct == "" || ct == "b2/x-auto" {
		ct = "application/octet-stream"
	}

	m.mu.Lock()
	m.fileSeq++
	fid := fmt.Sprintf("4_z%06d", m.fileSeq)
	nowMs := time.Now().UTC().UnixMilli()
	m.addVersionLocked(&mockB2File{
		fileID:          fid,
		fileName:        fileName,
		contentType:     ct,
		contentSHA1:     calcSHA1,
		data:            data,
		uploadTimestamp: nowMs,
	})
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":          fid,
		"fileName":        fileName,
		"action":          "upload",
		"contentLength":   len(data),
		"contentType":     ct,
		"contentSha1":     calcSHA1,
		"uploadTimestamp": nowMs,
	})
}

func (m *mockB2Server) handleStartLargeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BucketID    string            `json:"bucketId"`
		FileName    string            `json:"fileName"`
		ContentType string            `json:"contentType"`
		FileInfo    map[string]string `json:"fileInfo"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.BucketID != m.bucketID {
		writeB2Error(w, http.StatusBadRequest, "bad_request", "invalid start large file request")
		return
	}
	m.mu.Lock()
	m.fileSeq++
	fid := fmt.Sprintf("4_large_%06d", m.fileSeq)
	m.largeUploads[fid] = &mockLargeUpload{
		fileID:      fid,
		bucketID:    req.BucketID,
		fileName:    req.FileName,
		contentType: req.ContentType,
		fileInfo:    req.FileInfo,
		parts:       make(map[int][]byte),
		partSHA1s:   make(map[int]string),
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":      fid,
		"fileName":    req.FileName,
		"contentType": req.ContentType,
	})
}

func (m *mockB2Server) handleGetUploadPartURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FileID string `json:"fileId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	m.mu.Lock()
	_, ok := m.largeUploads[req.FileID]
	if !ok {
		m.mu.Unlock()
		writeB2Error(w, http.StatusNotFound, "no_such_file", "unknown large fileId")
		return
	}
	m.uploadSeq++
	tok := fmt.Sprintf("part-tok-%d", m.uploadSeq)
	m.uploadTokens[tok] = req.FileID
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"fileId":             req.FileID,
		"uploadUrl":          m.srv.URL + "/upload_part/" + tok,
		"authorizationToken": tok,
	})
}

func (m *mockB2Server) handleUploadPart(w http.ResponseWriter, r *http.Request) {
	if m.failNextPart401.Swap(false) {
		writeB2Error(w, http.StatusUnauthorized, "expired_auth_token", "part token expired")
		return
	}
	tok := r.Header.Get("Authorization")
	m.mu.Lock()
	fid, ok := m.uploadTokens[tok]
	lu := m.largeUploads[fid]
	failPart := m.failPartNumber
	m.mu.Unlock()
	if !ok || lu == nil {
		writeB2Error(w, http.StatusUnauthorized, "bad_auth_token", "invalid part upload token")
		return
	}

	partNum, err := strconv.Atoi(r.Header.Get("X-Bz-Part-Number"))
	if err != nil || partNum < 1 {
		writeB2Error(w, http.StatusBadRequest, "bad_request", "invalid X-Bz-Part-Number")
		return
	}
	if failPart > 0 && partNum == failPart {
		writeB2Error(w, http.StatusInternalServerError, "internal_error", "simulated part failure")
		return
	}

	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeB2Error(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	sum1 := sha1.Sum(data)
	calcSHA1 := hex.EncodeToString(sum1[:])
	if got := strings.ToLower(r.Header.Get("X-Bz-Content-Sha1")); got != calcSHA1 {
		writeB2Error(w, http.StatusBadRequest, "bad_request", "part sha1 mismatch")
		return
	}

	m.uploadPartHits.Add(1)
	m.mu.Lock()
	lu.parts[partNum] = data
	lu.partSHA1s[partNum] = calcSHA1
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":        fid,
		"partNumber":    partNum,
		"contentLength": len(data),
		"contentSha1":   calcSHA1,
	})
}

func (m *mockB2Server) handleFinishLargeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FileID        string   `json:"fileId"`
		PartSHA1Array []string `json:"partSha1Array"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	m.mu.Lock()
	lu, ok := m.largeUploads[req.FileID]
	if !ok {
		m.mu.Unlock()
		writeB2Error(w, http.StatusNotFound, "no_such_file", "unknown large file")
		return
	}
	if len(req.PartSHA1Array) != len(lu.parts) {
		m.mu.Unlock()
		writeB2Error(w, http.StatusBadRequest, "bad_request", "part count mismatch")
		return
	}
	var assembled bytes.Buffer
	for i, wantSHA := range req.PartSHA1Array {
		partNum := i + 1
		if lu.partSHA1s[partNum] != wantSHA {
			m.mu.Unlock()
			writeB2Error(w, http.StatusBadRequest, "bad_request", "part sha1 mismatch")
			return
		}
		assembled.Write(lu.parts[partNum])
	}
	nowMs := time.Now().UTC().UnixMilli()
	fullData := assembled.Bytes()
	fullSHA1 := sha1.Sum(fullData)
	info := map[string]string{
		"large_file_sha1": hex.EncodeToString(fullSHA1[:]),
	}
	m.addVersionLocked(&mockB2File{
		fileID:          lu.fileID,
		fileName:        lu.fileName,
		contentType:     lu.contentType,
		contentSHA1:     "none",
		data:            fullData,
		uploadTimestamp: nowMs,
		fileInfo:        info,
	})
	delete(m.largeUploads, req.FileID)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":          lu.fileID,
		"fileName":        lu.fileName,
		"action":          "upload",
		"contentLength":   len(fullData),
		"contentType":     lu.contentType,
		"contentSha1":     "none",
		"uploadTimestamp": nowMs,
		"fileInfo":        info,
	})
}

func (m *mockB2Server) handleCancelLargeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FileID string `json:"fileId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	m.mu.Lock()
	delete(m.largeUploads, req.FileID)
	m.canceledIDs = append(m.canceledIDs, req.FileID)
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"fileId": req.FileID,
	})
}

func (m *mockB2Server) handleDeleteFileVersion(w http.ResponseWriter, r *http.Request) {
	m.deleteCalls.Add(1)
	var req struct {
		FileName string `json:"fileName"`
		FileID   string `json:"fileId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	m.mu.Lock()
	vers := m.versions[req.FileName]
	foundIdx := -1
	for i, f := range vers {
		if f.fileID == req.FileID {
			foundIdx = i
			break
		}
	}
	if foundIdx < 0 {
		m.mu.Unlock()
		writeB2Error(w, http.StatusNotFound, "file_not_present", "file version not found")
		return
	}
	vers = append(vers[:foundIdx], vers[foundIdx+1:]...)
	if len(vers) == 0 {
		delete(m.versions, req.FileName)
	} else {
		m.versions[req.FileName] = vers
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"fileId":   req.FileID,
		"fileName": req.FileName,
	})
}

func (m *mockB2Server) handleCopyFile(w http.ResponseWriter, r *http.Request) {
	m.copyCalls.Add(1)
	var req struct {
		SourceFileID        string `json:"sourceFileId"`
		DestinationBucketID string `json:"destinationBucketId"`
		FileName            string `json:"fileName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeB2Error(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	m.mu.Lock()
	var src *mockB2File
	for _, vers := range m.versions {
		for _, f := range vers {
			if f.fileID == req.SourceFileID {
				src = f
				break
			}
		}
		if src != nil {
			break
		}
	}
	if src == nil {
		m.mu.Unlock()
		writeB2Error(w, http.StatusNotFound, "no_such_file", "source fileId not found")
		return
	}
	m.fileSeq++
	fid := fmt.Sprintf("4_z%06d", m.fileSeq)
	copied := make([]byte, len(src.data))
	copy(copied, src.data)
	nowMs := time.Now().UTC().UnixMilli()
	m.addVersionLocked(&mockB2File{
		fileID:          fid,
		fileName:        req.FileName,
		contentType:     src.contentType,
		contentSHA1:     src.contentSHA1,
		data:            copied,
		uploadTimestamp: nowMs,
	})
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"fileId":          fid,
		"fileName":        req.FileName,
		"action":          "upload",
		"contentLength":   len(copied),
		"contentType":     src.contentType,
		"contentSha1":     src.contentSHA1,
		"uploadTimestamp": nowMs,
	})
}

func (m *mockB2Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if m.failNextDownload401.Swap(false) {
		writeB2Error(w, http.StatusUnauthorized, "expired_auth_token", "download token expired")
		return
	}
	if !m.checkAuthToken(r) {
		writeB2Error(w, http.StatusUnauthorized, "bad_auth_token", "invalid auth token")
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/file/")
	bucket, fileName, ok := strings.Cut(trimmed, "/")
	if !ok || bucket != m.bucketName {
		writeB2Error(w, http.StatusNotFound, "not_found", "bucket or path not found")
		return
	}

	m.mu.Lock()
	f, exists := m.latestVersionLocked(fileName)
	ignoreRange := m.ignoreRange
	m.mu.Unlock()
	if !exists {
		writeB2Error(w, http.StatusNotFound, "not_found", "file not found")
		return
	}

	w.Header().Set("Content-Type", f.contentType)
	w.Header().Set("X-Bz-File-Id", f.fileID)
	w.Header().Set("X-Bz-Content-Sha1", f.contentSHA1)

	rangeHdr := r.Header.Get("Range")
	if rangeHdr != "" && !ignoreRange {
		startStr := strings.TrimPrefix(rangeHdr, "bytes=")
		startStr = strings.TrimSuffix(startStr, "-")
		offset, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || offset < 0 || offset >= int64(len(f.data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := f.data[offset:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(f.data)-1, len(f.data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(f.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f.data)
}

func emptySHA1Hex() string {
	s := sha1.Sum(nil)
	return hex.EncodeToString(s[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeB2Error(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"status":  status,
		"code":    code,
		"message": msg,
	})
}

func TestContractSuite(t *testing.T) {
	srv := newMockB2Server(t, "key-id-1", "app-secret-1", "my-backups")
	p := srv.newProvider(t, nil)
	providertest.RunContractSuite(t, p)
}

func TestNewValidationAndMetadata(t *testing.T) {
	srv := newMockB2Server(t, "k", "s", "bkt")
	validCreds := domain.EndpointCredentials{AccessKey: "k", SecretKey: "s"}

	cases := []struct {
		name      string
		cfg       provider.EndpointConfig
		creds     domain.EndpointCredentials
		transport provider.NetTransport
	}{
		{
			name:      "nil transport",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt"}},
			creds:     validCreds,
			transport: nil,
		},
		{
			name:      "nil http client from transport",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt"}},
			creds:     validCreds,
			transport: nilClientTransport{},
		},
		{
			name:      "missing creds",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt"}},
			creds:     domain.EndpointCredentials{AccessKey: "k"},
			transport: srv.transport(),
		},
		{
			name:      "invalid api_url",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt", "api_url": "ftp://bad"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "missing bucket",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid bucket name",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bad/bucket"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid root_prefix",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt", "root_prefix": "../bad"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid large_file_threshold",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt", "large_file_threshold": "-5"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid part_size",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt", "part_size": "abc"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
		{
			name:      "invalid max_file_count",
			cfg:       provider.EndpointConfig{ID: "1", Config: map[string]string{"bucket": "bkt", "max_file_count": "99999"}},
			creds:     validCreds,
			transport: srv.transport(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := b2.New(tc.cfg, tc.creds, tc.transport); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Default production AllowedHosts
	prod, err := b2.New(
		provider.EndpointConfig{ID: "prod-b2", Kind: domain.ProviderB2, Config: map[string]string{"bucket": "bkt"}},
		validCreds,
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("prod b2.New() error = %v", err)
	}
	defer prod.Close()
	if prod.ID() != "prod-b2" || prod.Kind() != domain.ProviderB2 {
		t.Fatalf("unexpected ID/Kind: %s / %s", prod.ID(), prod.Kind())
	}
	hosts := prod.AllowedHosts()
	if len(hosts) != 2 || hosts[0] != "api.backblazeb2.com:443" || hosts[1] != "*.backblazeb2.com:443" {
		t.Fatalf("unexpected default AllowedHosts: %v", hosts)
	}
	caps := prod.Capabilities()
	if caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead || len(caps.NativeHashes) != 1 || caps.NativeHashes[0] != domain.HashSHA1 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Custom test host AllowedHosts & preconfigured bucket_id
	custom := srv.newProvider(t, map[string]string{"bucket_id": srv.bucketID})
	customHosts := custom.AllowedHosts()
	if len(customHosts) != 1 || !strings.HasPrefix(customHosts[0], "127.0.0.1:") {
		t.Fatalf("unexpected custom AllowedHosts: %v", customHosts)
	}
	if err := custom.Ping(context.Background()); err != nil {
		t.Fatalf("Ping with bucket_id failed: %v", err)
	}
}

func TestReAuthOn401(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "key-reauth", "secret-reauth", "bucket-reauth")
	p := srv.newProvider(t, nil)

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("initial Ping error = %v", err)
	}
	if got := srv.authCalls.Load(); got != 1 {
		t.Fatalf("authCalls = %d; want 1", got)
	}

	// Upload a file while triggering 401 on upload URL once.
	srv.failNextUpload401.Store(true)
	payload := []byte("reauth payload content")
	if _, err := p.Put(ctx, "hello.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put with upload 401 retry error = %v", err)
	}

	// Trigger 401 on metadata API (Stat) -> must automatically reauthorize and succeed.
	srv.failNextAPI401.Store(true)
	st, err := p.Stat(ctx, "hello.txt")
	if err != nil {
		t.Fatalf("Stat after 401 error = %v", err)
	}
	if st.Size != int64(len(payload)) {
		t.Fatalf("Stat size = %d; want %d", st.Size, len(payload))
	}
	if got := srv.authCalls.Load(); got != 2 {
		t.Fatalf("authCalls after API 401 = %d; want 2", got)
	}

	// Trigger 401 on download endpoint (Open) -> must automatically reauthorize and succeed.
	srv.failNextDownload401.Store(true)
	rc, _, err := p.Open(ctx, "hello.txt", 0)
	if err != nil {
		t.Fatalf("Open after 401 error = %v", err)
	}
	gotData, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotData, payload) {
		t.Fatalf("Open data = %q; want %q", gotData, payload)
	}
	if got := srv.authCalls.Load(); got != 3 {
		t.Fatalf("authCalls after download 401 = %d; want 3", got)
	}
}

func TestNextFileNamePaginationAndInvalidPathSkipping(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "key-pg", "secret-pg", "bucket-pg")
	p := srv.newProvider(t, map[string]string{"max_file_count": "2"})

	files := []string{
		"a/1.txt",
		"a/2.txt",
		"a/sub/3.txt",
		"b/4.txt",
		"c.txt",
	}
	for _, f := range files {
		if _, err := p.Put(ctx, f, strings.NewReader("data-"+f), int64(len("data-"+f)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put %s error = %v", f, err)
		}
	}

	// Inject a dangerous remote key that must be skipped by ValidateRelPath.
	srv.mu.Lock()
	srv.injectBadListName = "a/../escape.txt"
	srv.mu.Unlock()

	srv.listCalls.Store(0)
	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	if srv.listCalls.Load() < 3 {
		t.Fatalf("expected >= 3 paginated b2_list_file_names calls, got %d", srv.listCalls.Load())
	}
	if len(all) != len(files) {
		t.Fatalf("got %d entries %+v; want %d (invalid entry must be skipped)", len(all), all, len(files))
	}

	// Verify MaxDepth = 2 skips "a/sub/3.txt" (depth 3).
	limited, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range limited {
		if e.Path == "a/sub/3.txt" {
			t.Fatalf("MaxDepth=2 unexpectedly returned %q", e.Path)
		}
	}

	// Non-recursive top-level listing returns dirs "a", "b" and file "c.txt".
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List non-recursive error = %v", err)
	}
	if len(top) != 3 {
		t.Fatalf("top-level count = %d (%+v); want 3", len(top), top)
	}
}

func TestLargeFileUploadAndCancel(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "key-lf", "secret-lf", "bucket-lf")
	p := srv.newProvider(t, map[string]string{
		"large_file_threshold": "64",
		"part_size":            "32",
	})

	// 1. Successful multi-part large file upload (100 bytes -> 4 parts: 32+32+32+4).
	largeData := bytes.Repeat([]byte("0123456789"), 10)
	sum256 := sha256.Sum256(largeData)
	want256 := hex.EncodeToString(sum256[:])
	sum1 := sha1.Sum(largeData)
	want1 := hex.EncodeToString(sum1[:])

	srv.failNextPart401.Store(true)
	entry, err := p.Put(ctx, "big/archive.bin", bytes.NewReader(largeData), int64(len(largeData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: want256,
		ContentType:    "application/octet-stream",
		ModTime:        time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Put large file error = %v", err)
	}
	if entry.Size != int64(len(largeData)) || entry.NativeID == "" {
		t.Fatalf("unexpected large file entry: %+v", entry)
	}
	if entry.Hashes.SHA256 != want256 || entry.Hashes.NativeAlgo != domain.HashSHA1 || entry.Hashes.NativeHash != want1 {
		t.Fatalf("unexpected large file hashes: %+v", entry.Hashes)
	}
	if srv.uploadPartHits.Load() != 4 {
		t.Fatalf("uploadPartHits = %d; want 4", srv.uploadPartHits.Load())
	}

	rc, _, err := p.Open(ctx, "big/archive.bin", 0)
	if err != nil {
		t.Fatalf("Open large file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, largeData) {
		t.Fatal("large file downloaded bytes mismatch")
	}

	// 2. Unknown size (size = -1) exceeding threshold promotes to large file.
	if _, err := p.Put(ctx, "big/stream.bin", bytes.NewReader(largeData), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put unknown-size large file error = %v", err)
	}

	// 3. Failure on part 2 MUST call b2_cancel_large_file.
	srv.mu.Lock()
	srv.failPartNumber = 2
	srv.canceledIDs = nil
	srv.mu.Unlock()

	if _, err := p.Put(ctx, "big/fail-part.bin", bytes.NewReader(largeData), int64(len(largeData)), provider.PutOptions{Overwrite: true}); err == nil {
		t.Fatal("expected error when part 2 fails")
	}
	srv.mu.Lock()
	canceledCount := len(srv.canceledIDs)
	srv.failPartNumber = 0
	srv.canceledIDs = nil
	srv.mu.Unlock()
	if canceledCount != 1 {
		t.Fatalf("b2_cancel_large_file calls = %d; want 1", canceledCount)
	}

	// 4. ExpectedSHA256 mismatch on large file MUST cancel large file and return ErrInvalidInput.
	_, err = p.Put(ctx, "big/bad-sha.bin", bytes.NewReader(largeData), int64(len(largeData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("large file bad SHA256 err = %v; want ErrInvalidInput", err)
	}
	srv.mu.Lock()
	canceledCount = len(srv.canceledIDs)
	srv.mu.Unlock()
	if canceledCount != 1 {
		t.Fatalf("b2_cancel_large_file calls after SHA mismatch = %d; want 1", canceledCount)
	}
}

func TestSmallFileSHA1AndOverwrite(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "k", "s", "bkt-sha")
	p := srv.newProvider(t, nil)

	payload := []byte("check sha1 and sha256")
	sum1 := sha1.Sum(payload)
	wantSHA1 := hex.EncodeToString(sum1[:])
	sum256 := sha256.Sum256(payload)
	wantSHA256 := hex.EncodeToString(sum256[:])

	entry, err := p.Put(ctx, "file.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      false,
		ExpectedSHA256: wantSHA256,
		ContentType:    "text/plain",
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.NativeAlgo != domain.HashSHA1 || entry.Hashes.NativeHash != wantSHA1 || entry.Hashes.SHA256 != wantSHA256 {
		t.Fatalf("unexpected hashes: %+v", entry.Hashes)
	}

	// Overwrite=false must fail with ErrAlreadyExists.
	_, err = p.Put(ctx, "file.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false})
	if !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put existing with Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// Mismatched ExpectedSHA256 fails with ErrInvalidInput.
	_, err = p.Put(ctx, "bad.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("a", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad ExpectedSHA256 err = %v; want ErrInvalidInput", err)
	}

	// Empty path and nil reader rejected.
	if _, err := p.Put(ctx, "", bytes.NewReader(payload), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}
}

func TestMoveFileAndDirectory(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "k", "s", "bkt-mv")
	p := srv.newProvider(t, nil)

	content := []byte("movable cyrillic payload")
	if _, err := p.Put(ctx, "src/файл.txt", bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Move file via b2_copy_file + b2_delete_file_version.
	if err := p.Move(ctx, "src/файл.txt", "dst/новый.txt"); err != nil {
		t.Fatalf("Move file error = %v", err)
	}
	if srv.copyCalls.Load() != 1 || srv.deleteCalls.Load() != 1 {
		t.Fatalf("copyCalls=%d deleteCalls=%d; want 1, 1", srv.copyCalls.Load(), srv.deleteCalls.Load())
	}
	if _, err := p.Stat(ctx, "src/файл.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("source still exists: %v", err)
	}
	rc, _, err := p.Open(ctx, "dst/новый.txt", 0)
	if err != nil {
		t.Fatalf("Open moved file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, content) {
		t.Fatalf("moved content = %q; want %q", got, content)
	}

	// Move directory.
	if err := p.Move(ctx, "dst", "archived"); err != nil {
		t.Fatalf("Move dir error = %v", err)
	}
	if _, err := p.Stat(ctx, "archived/новый.txt"); err != nil {
		t.Fatalf("Stat moved dir child error = %v", err)
	}

	// Same-path move succeeds if exists; missing returns ErrNotFound; empty returns ErrInvalidInput.
	if err := p.Move(ctx, "archived/новый.txt", "archived/новый.txt"); err != nil {
		t.Fatalf("same-path Move error = %v", err)
	}
	if err := p.Move(ctx, "missing.txt", "x.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "", "x.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
}

func TestDeleteSemanticsAndBzEmpty(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "k", "s", "bkt-del")
	p := srv.newProvider(t, nil)

	// Root deletion refused in both modes.
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root non-recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root recursive err = %v; want ErrInvalidInput", err)
	}

	// Empty directory created via MkdirAll (.bzEmpty marker).
	if err := p.MkdirAll(ctx, "empty/nested"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	st, err := p.Stat(ctx, "empty/nested")
	if err != nil || !st.IsDir {
		t.Fatalf("Stat empty dir = %+v, %v; want IsDir=true", st, err)
	}
	// Listing empty dir must NOT expose .bzEmpty marker.
	children, err := p.List(ctx, "empty/nested", provider.ListOptions{Recursive: false})
	if err != nil || len(children) != 0 {
		t.Fatalf("List empty/nested = %+v, %v; want empty", children, err)
	}
	// Listing root recursively shows empty/nested as IsDir=true, never .bzEmpty.
	allEmpty, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive empty error = %v", err)
	}
	if len(allEmpty) != 1 || allEmpty[0].Path != "empty/nested" || !allEmpty[0].IsDir {
		t.Fatalf("List recursive empty = %+v; want [empty/nested dir]", allEmpty)
	}

	// Non-recursive delete of empty dir succeeds and removes .bzEmpty.
	if err := p.Delete(ctx, "empty/nested", false); err != nil {
		t.Fatalf("Delete empty dir non-recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "empty/nested"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat deleted empty dir err = %v; want ErrNotFound", err)
	}

	// Non-empty directory MUST be refused with ErrInvalidInput when recursive=false.
	if err := p.MkdirAll(ctx, "dir"); err != nil {
		t.Fatalf("MkdirAll dir error = %v", err)
	}
	if _, err := p.Put(ctx, "dir/file.txt", strings.NewReader("hi"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put dir/file.txt error = %v", err)
	}
	if err := p.Delete(ctx, "dir", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty dir non-recursive err = %v; want ErrInvalidInput", err)
	}

	// Recursive delete removes all children and marker.
	if err := p.Delete(ctx, "dir", true); err != nil {
		t.Fatalf("Delete non-empty dir recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "dir/file.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}

	// Deleting nonexistent path returns ErrNotFound.
	if err := p.Delete(ctx, "does/not/exist", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete nonexistent err = %v; want ErrNotFound", err)
	}
}

func TestOpenRangeAndFallback(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "k", "s", "bkt-rng")
	p := srv.newProvider(t, nil)

	payload := []byte("0123456789ABCDEF")
	if _, err := p.Put(ctx, "range.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// 206 Partial Content
	rc, entry, err := p.Open(ctx, "range.bin", 6)
	if err != nil {
		t.Fatalf("Open(offset=6) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "6789ABCDEF" || entry.Size != int64(len(payload)) {
		t.Fatalf("206 got=%q size=%d", got, entry.Size)
	}

	// 200 OK skip fallback when server ignores Range
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc2, _, err := p.Open(ctx, "range.bin", 10)
	if err != nil {
		t.Fatalf("Open(200 fallback) error = %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "ABCDEF" {
		t.Fatalf("200 fallback got=%q; want ABCDEF", got2)
	}

	// 416 at EOF returns empty reader
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()
	rc3, _, err := p.Open(ctx, "range.bin", int64(len(payload)))
	if err != nil {
		t.Fatalf("Open(offset==size) error = %v", err)
	}
	got3, _ := io.ReadAll(rc3)
	_ = rc3.Close()
	if len(got3) != 0 {
		t.Fatalf("EOF read got=%q; want empty", got3)
	}

	// Open root and directory fail with ErrInvalidInput.
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if err := p.MkdirAll(ctx, "adir"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, _, err := p.Open(ctx, "adir", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
}

func TestRootPrefixAndErrorMappings(t *testing.T) {
	ctx := context.Background()
	srv := newMockB2Server(t, "k", "s", "bkt-rp")
	p := srv.newProvider(t, map[string]string{"root_prefix": "tenant/data"})

	if _, err := p.Put(ctx, "sub/a.txt", strings.NewReader("scoped"), 6, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put scoped error = %v", err)
	}
	st, err := p.Stat(ctx, "")
	if err != nil || !st.IsDir {
		t.Fatalf("Stat root = %+v, %v", st, err)
	}
	items, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil || len(items) != 1 || items[0].Path != "sub/a.txt" {
		t.Fatalf("List scoped = %+v, %v", items, err)
	}

	// Missing bucket in Ping returns ErrNotFound.
	badBucket, err := b2.New(
		provider.EndpointConfig{ID: "ep-bad", Config: map[string]string{"api_url": srv.srv.URL, "bucket": "nope"}},
		domain.EndpointCredentials{AccessKey: "k", SecretKey: "s"},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("b2.New() error = %v", err)
	}
	defer badBucket.Close()
	if err := badBucket.Ping(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Ping missing bucket err = %v; want ErrNotFound", err)
	}

	// Bad credentials fail auth.
	badCreds, _ := b2.New(
		provider.EndpointConfig{ID: "ep-bad2", Config: map[string]string{"api_url": srv.srv.URL, "bucket": "bkt-rp"}},
		domain.EndpointCredentials{AccessKey: "wrong", SecretKey: "creds"},
		srv.transport(),
	)
	defer badCreds.Close()
	if err := badCreds.Ping(ctx); err == nil {
		t.Fatal("expected auth error for bad creds")
	}

	// Forced 403 and 500 errors map cleanly.
	srv.mu.Lock()
	srv.forceAPIStatus = http.StatusForbidden
	srv.mu.Unlock()
	if _, err := p.Stat(ctx, "sub/a.txt"); err == nil {
		t.Fatal("expected error on forced 403")
	}

	srv.mu.Lock()
	srv.forceAPIStatus = http.StatusInternalServerError
	srv.mu.Unlock()
	if _, err := p.Stat(ctx, "sub/a.txt"); err == nil {
		t.Fatal("expected error on forced 500")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestB2AuditRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("overwrite_then_delete_and_move_never_resurrect_old_versions", func(t *testing.T) {
		srv := newMockB2Server(t, "k", "s", "bkt-ver")
		p := srv.newProvider(t, map[string]string{"max_file_count": "1"})

		// Upload 3 versions of the same file.
		for _, body := range []string{"version-1", "version-2", "version-3"} {
			if _, err := p.Put(ctx, "doc.txt", strings.NewReader(body), int64(len(body)), provider.PutOptions{Overwrite: true}); err != nil {
				t.Fatalf("Put(%s) error = %v", body, err)
			}
		}
		if err := p.Delete(ctx, "doc.txt", false); err != nil {
			t.Fatalf("Delete error = %v", err)
		}
		if _, err := p.Stat(ctx, "doc.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("old version resurrected after Delete! Stat err = %v", err)
		}
		if srv.listVerCalls.Load() < 3 {
			t.Fatalf("expected paginated b2_list_file_versions calls (>=3), got %d", srv.listVerCalls.Load())
		}

		// Overwrite + Move must also purge all old versions at the source path.
		if _, err := p.Put(ctx, "mv.txt", strings.NewReader("old-content"), 11, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put v1 error = %v", err)
		}
		if _, err := p.Put(ctx, "mv.txt", strings.NewReader("new-content"), 11, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put v2 error = %v", err)
		}
		if err := p.Move(ctx, "mv.txt", "moved.txt"); err != nil {
			t.Fatalf("Move error = %v", err)
		}
		if _, err := p.Stat(ctx, "mv.txt"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("old version resurrected at source after Move! Stat err = %v", err)
		}
		rc, _, err := p.Open(ctx, "moved.txt", 0)
		if err != nil {
			t.Fatalf("Open moved.txt error = %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "new-content" {
			t.Fatalf("moved content = %q; want new-content", got)
		}
	})

	t.Run("single_bucket_key_uses_allowed_bucketId", func(t *testing.T) {
		srv := newMockB2Server(t, "k-single", "s-single", "scoped-bucket")
		srv.allowedBucketID = srv.bucketID
		srv.allowedBucketName = srv.bucketName
		srv.requireBucketID = true

		// Do NOT pass bucket_id in config; provider must pick up allowed.bucketId from authorize response.
		p := srv.newProvider(t, nil)
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping with single-bucket key error = %v", err)
		}
		// Fresh provider without calling Ping first must also resolve via allowed.bucketId.
		p2 := srv.newProvider(t, nil)
		if _, err := p2.Put(ctx, "ok.txt", strings.NewReader("hi"), 2, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put with single-bucket key error = %v", err)
		}
	})

	t.Run("reject_http_downgrade_on_apiUrl_and_uploadUrl", func(t *testing.T) {
		// 1. apiUrl http:// downgrade when authAPIURL is https://.
		rtAuthDowngrade := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body := `{"accountId":"a1","authorizationToken":"t1","apiUrl":"http://api001.backblazeb2.com","downloadUrl":"https://f001.backblazeb2.com"}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})
		p1, err := b2.New(
			provider.EndpointConfig{ID: "b2-d1", Kind: domain.ProviderB2, Config: map[string]string{"bucket": "bkt"}},
			domain.EndpointCredentials{AccessKey: "k", SecretKey: "s"},
			&testTransport{rt: rtAuthDowngrade},
		)
		if err != nil {
			t.Fatalf("b2.New error = %v", err)
		}
		defer p1.Close()
		if err := p1.Ping(ctx); err == nil {
			t.Fatal("expected error rejecting http:// downgrade on apiUrl, got nil")
		}

		// 2. uploadUrl http:// downgrade on b2_get_upload_url.
		rtUploadDowngrade := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(req.URL.Path, "b2_authorize_account"):
				body := `{"accountId":"a1","authorizationToken":"t1","apiUrl":"https://api001.backblazeb2.com","downloadUrl":"https://f001.backblazeb2.com","allowed":{"bucketId":"b1","bucketName":"bkt"}}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case strings.HasSuffix(req.URL.Path, "b2_list_buckets"):
				body := `{"buckets":[{"bucketId":"b1","bucketName":"bkt"}]}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			case strings.HasSuffix(req.URL.Path, "b2_get_upload_url"):
				body := `{"bucketId":"b1","uploadUrl":"http://pod-001.backblazeb2.com/b2api/v2/b2_upload_file/1","authorizationToken":"up1"}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			default:
				return nil, errors.New("unexpected call to " + req.URL.String())
			}
		})
		p2, err := b2.New(
			provider.EndpointConfig{ID: "b2-d2", Kind: domain.ProviderB2, Config: map[string]string{"bucket": "bkt"}},
			domain.EndpointCredentials{AccessKey: "k", SecretKey: "s"},
			&testTransport{rt: rtUploadDowngrade},
		)
		if err != nil {
			t.Fatalf("b2.New error = %v", err)
		}
		defer p2.Close()
		if _, err := p2.Put(ctx, "f.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true}); err == nil {
			t.Fatal("expected error rejecting http:// downgrade on uploadUrl, got nil")
		}
		if err := p2.MkdirAll(ctx, "dir"); err == nil {
			t.Fatal("expected error rejecting http:// downgrade on MkdirAll uploadUrl, got nil")
		}
	})

	t.Run("stalled_cursor_errors_and_negative_offset", func(t *testing.T) {
		srv := newMockB2Server(t, "k", "s", "bkt-stall")
		p := srv.newProvider(t, nil)

		if _, err := p.Put(ctx, "f.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if _, _, err := p.Open(ctx, "f.txt", -5); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
		}

		srv.mu.Lock()
		srv.stallListNamesCursor = true
		srv.mu.Unlock()
		if _, err := p.List(ctx, "", provider.ListOptions{}); err == nil || !strings.Contains(err.Error(), "stalled") {
			t.Fatalf("List stalled cursor err = %v; want stalled error", err)
		}
		srv.mu.Lock()
		srv.stallListNamesCursor = false
		srv.stallListVersionCursor = true
		srv.mu.Unlock()
		if err := p.Delete(ctx, "f.txt", false); err == nil || !strings.Contains(err.Error(), "stalled") {
			t.Fatalf("Delete stalled version cursor err = %v; want stalled error", err)
		}
	})
}
