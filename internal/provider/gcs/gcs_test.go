package gcs_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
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
	"github.com/PXSYS13/clouddock/internal/provider/gcs"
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

type mockGCSObject struct {
	id          string
	name        string
	data        []byte
	contentType string
	md5B64      string
	etag        string
	updated     time.Time
	metadata    map[string]string
}

type mockGCSServer struct {
	mu     sync.Mutex
	srv    *httptest.Server
	bucket string

	// Auth config
	saPubKey      *rsa.PublicKey
	saEmail       string
	saKeyID       string
	validTokens   map[string]bool
	refreshSecret string
	tokenSeq      int

	objects     map[string]*mockGCSObject
	rewriteRuns map[string]int

	jwtVerified              atomic.Int64
	refreshCalls             atomic.Int64
	listCalls                atomic.Int64
	rewriteCalls             atomic.Int64
	patchCalls               atomic.Int64
	forceNext401             bool
	ignoreRange              bool
	rewriteSteps             int
	injectBadKeys            []string
	failNextStatus           int
	failNextReason           string
	corruptUploadMD5Once     atomic.Bool
	failNextPatch            atomic.Bool
	failNextTokenRefresh     atomic.Bool
	lastMultipartMediaHeader http.Header
}

func newMockGCSServer(t *testing.T, bucket string) *mockGCSServer {
	t.Helper()
	m := &mockGCSServer{
		bucket:      bucket,
		validTokens: make(map[string]bool),
		objects:     make(map[string]*mockGCSObject),
		rewriteRuns: make(map[string]int),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockGCSServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockGCSServer) apiBaseURL() string    { return m.srv.URL + "/storage/v1" }
func (m *mockGCSServer) uploadBaseURL() string { return m.srv.URL + "/upload/storage/v1" }
func (m *mockGCSServer) tokenURL() string      { return m.srv.URL + "/token" }

func (m *mockGCSServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" && r.Method == http.MethodPost {
		m.handleToken(w, r)
		return
	}

	if err := m.verifyBearer(r); err != nil {
		writeGCSJSONError(w, http.StatusUnauthorized, "authError", err.Error())
		return
	}

	m.mu.Lock()
	if m.failNextStatus != 0 {
		status := m.failNextStatus
		reason := m.failNextReason
		m.failNextStatus = 0
		m.failNextReason = ""
		m.mu.Unlock()
		writeGCSJSONError(w, status, reason, "injected error")
		return
	}
	m.mu.Unlock()

	escPath := r.URL.EscapedPath()

	// Upload endpoint: /upload/storage/v1/b/{bucket}/o
	uploadPrefix := "/upload/storage/v1/b/" + url.PathEscape(m.bucket) + "/o"
	if escPath == uploadPrefix && r.Method == http.MethodPost {
		m.handleUpload(w, r)
		return
	}

	// Bucket ping: /storage/v1/b/{bucket}
	bucketPath := "/storage/v1/b/" + url.PathEscape(m.bucket)
	if escPath == bucketPath && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"kind": "storage#bucket", "name": m.bucket})
		return
	}

	// Object list: /storage/v1/b/{bucket}/o
	objectsBase := bucketPath + "/o"
	if escPath == objectsBase && r.Method == http.MethodGet {
		m.handleList(w, r.URL.Query())
		return
	}

	// Object operations: /storage/v1/b/{bucket}/o/{escapedObj}...
	if strings.HasPrefix(escPath, objectsBase+"/") {
		rest := strings.TrimPrefix(escPath, objectsBase+"/")

		// Rewrite: {src}/rewriteTo/b/{bucket}/o/{dst}
		rewriteSep := "/rewriteTo/b/" + url.PathEscape(m.bucket) + "/o/"
		if srcEsc, dstEsc, ok := strings.Cut(rest, rewriteSep); ok && r.Method == http.MethodPost {
			srcObj, err1 := url.PathUnescape(srcEsc)
			dstObj, err2 := url.PathUnescape(dstEsc)
			if err1 != nil || err2 != nil {
				writeGCSJSONError(w, http.StatusBadRequest, "invalid", "bad object escaping")
				return
			}
			m.handleRewrite(w, r, srcObj, dstObj)
			return
		}

		objName, err := url.PathUnescape(rest)
		if err != nil {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "bad object path")
			return
		}
		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("alt") == "media" {
				m.handleDownload(w, r, objName)
			} else {
				m.handleStat(w, objName)
			}
			return
		case http.MethodPatch:
			m.handlePatch(w, r, objName)
			return
		case http.MethodDelete:
			m.handleDelete(w, objName)
			return
		}
	}

	writeGCSJSONError(w, http.StatusNotFound, "notFound", "route not found: "+escPath)
}

func (m *mockGCSServer) verifyBearer(r *http.Request) error {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return errors.New("missing Bearer token")
	}
	tok := strings.TrimPrefix(auth, "Bearer ")

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceNext401 {
		m.forceNext401 = false
		return errors.New("simulated token expiry")
	}
	if !m.validTokens[tok] {
		return fmt.Errorf("invalid bearer token %q", tok)
	}
	return nil
}

func (m *mockGCSServer) handleToken(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	vals, err := url.ParseQuery(string(raw))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	switch vals.Get("grant_type") {
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		assertion := vals.Get("assertion")
		if err := m.verifyRS256JWT(assertion); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_grant",
				"error_description": err.Error(),
			})
			return
		}
		m.jwtVerified.Add(1)
		m.mu.Lock()
		m.tokenSeq++
		tok := fmt.Sprintf("sa-access-token-%d", m.tokenSeq)
		m.validTokens[tok] = true
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": tok,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})

	case "refresh_token":
		if m.failNextTokenRefresh.Swap(false) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_grant",
				"error_description": "refresh token revoked",
			})
			return
		}
		if vals.Get("refresh_token") == "" || (m.refreshSecret != "" && vals.Get("client_secret") != m.refreshSecret) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":             "invalid_grant",
				"error_description": "invalid refresh token or secret",
			})
			return
		}
		m.refreshCalls.Add(1)
		m.mu.Lock()
		m.tokenSeq++
		tok := fmt.Sprintf("oauth-refreshed-token-%d", m.tokenSeq)
		m.validTokens[tok] = true
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": tok,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})

	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (m *mockGCSServer) verifyRS256JWT(jwtStr string) error {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return errors.New("JWT must have 3 segments")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode header: %w", err)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode claims: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode sig: %w", err)
	}

	var hdr map[string]string
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return fmt.Errorf("unmarshal header: %w", err)
	}
	if hdr["alg"] != "RS256" || hdr["typ"] != "JWT" {
		return fmt.Errorf("unexpected header: %+v", hdr)
	}
	if m.saKeyID != "" && hdr["kid"] != m.saKeyID {
		return fmt.Errorf("kid mismatch: got %q want %q", hdr["kid"], m.saKeyID)
	}

	var claims struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return fmt.Errorf("unmarshal claims: %w", err)
	}
	if claims.Iss != m.saEmail {
		return fmt.Errorf("iss mismatch: got %q want %q", claims.Iss, m.saEmail)
	}
	if claims.Aud != m.tokenURL() {
		return fmt.Errorf("aud mismatch: got %q want %q", claims.Aud, m.tokenURL())
	}
	if !strings.Contains(claims.Scope, "devstorage") {
		return fmt.Errorf("unexpected scope: %q", claims.Scope)
	}
	if claims.Exp <= claims.Iat {
		return errors.New("exp must be greater than iat")
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if m.saPubKey == nil {
		return errors.New("mock server has no public key configured")
	}
	if err := rsa.VerifyPKCS1v15(m.saPubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return fmt.Errorf("RS256 signature verification failed: %w", err)
	}
	return nil
}

func (m *mockGCSServer) handleStat(w http.ResponseWriter, objName string) {
	m.mu.Lock()
	obj, ok := m.objects[objName]
	m.mu.Unlock()
	if !ok {
		writeGCSJSONError(w, http.StatusNotFound, "notFound", "object not found")
		return
	}
	writeJSON(w, http.StatusOK, m.toJSONObject(obj))
}

func (m *mockGCSServer) handleList(w http.ResponseWriter, q url.Values) {
	m.listCalls.Add(1)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	pageToken := q.Get("pageToken")
	maxResults := 1000
	if raw := q.Get("maxResults"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			maxResults = v
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	names := make([]string, 0, len(m.objects)+len(m.injectBadKeys))
	for name := range m.objects {
		names = append(names, name)
	}
	names = append(names, m.injectBadKeys...)
	sort.Strings(names)

	type listRec struct {
		name     string
		isPrefix bool
		obj      *mockGCSObject
	}
	seenPrefixes := make(map[string]struct{})
	recs := make([]listRec, 0, len(names))
	for _, name := range names {
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(name, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				pref := prefix + rest[:idx+len(delimiter)]
				if _, exists := seenPrefixes[pref]; !exists {
					seenPrefixes[pref] = struct{}{}
					recs = append(recs, listRec{name: pref, isPrefix: true})
				}
				continue
			}
		}
		obj := m.objects[name]
		if obj == nil {
			obj = &mockGCSObject{name: name, updated: time.Now().UTC()}
		}
		recs = append(recs, listRec{name: name, obj: obj})
	}

	start := 0
	if pageToken != "" {
		if idx, err := strconv.Atoi(pageToken); err == nil && idx >= 0 {
			start = idx
		}
	}
	if start > len(recs) {
		start = len(recs)
	}
	end := start + maxResults
	nextToken := ""
	if end < len(recs) {
		nextToken = strconv.Itoa(end)
	} else {
		end = len(recs)
	}

	var items []map[string]any
	var prefixes []string
	for _, rec := range recs[start:end] {
		if rec.isPrefix {
			prefixes = append(prefixes, rec.name)
		} else {
			items = append(items, m.toJSONObject(rec.obj))
		}
	}

	resp := map[string]any{
		"kind":     "storage#objects",
		"items":    items,
		"prefixes": prefixes,
	}
	if nextToken != "" {
		resp["nextPageToken"] = nextToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mockGCSServer) handleDownload(w http.ResponseWriter, r *http.Request, objName string) {
	m.mu.Lock()
	obj, ok := m.objects[objName]
	ignoreRange := m.ignoreRange
	m.mu.Unlock()
	if !ok {
		writeGCSJSONError(w, http.StatusNotFound, "notFound", "object not found")
		return
	}

	w.Header().Set("Content-Type", obj.contentType)
	w.Header().Set("ETag", `"`+obj.etag+`"`)
	w.Header().Set("Last-Modified", obj.updated.UTC().Format(http.TimeFormat))
	if obj.md5B64 != "" {
		w.Header().Set("X-Goog-Hash", "crc32c=AAAAAA==, md5="+obj.md5B64)
	}
	if sha := obj.metadata["sha256"]; sha != "" {
		w.Header().Set("X-Goog-Meta-Sha256", sha)
	}

	rangeHdr := r.Header.Get("Range")
	if !ignoreRange && strings.HasPrefix(rangeHdr, "bytes=") {
		spec := strings.TrimPrefix(rangeHdr, "bytes=")
		startStr, _, _ := strings.Cut(spec, "-")
		start, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || start < 0 || start >= int64(len(obj.data)) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(obj.data)))
			writeGCSJSONError(w, http.StatusRequestedRangeNotSatisfiable, "invalid", "range out of bounds")
			return
		}
		slice := obj.data[start:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(obj.data)-1, len(obj.data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(obj.data)
}

func (m *mockGCSServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	uploadType := r.URL.Query().Get("uploadType")
	switch uploadType {
	case "media":
		name := r.URL.Query().Get("name")
		if name == "" {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "missing name")
			return
		}
		data, _ := io.ReadAll(r.Body)
		obj := m.storeObject(name, r.Header.Get("Content-Type"), data, nil)
		writeJSON(w, http.StatusOK, m.toJSONObject(obj))

	case "multipart":
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "invalid multipart Content-Type")
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])

		metaPart, err := mr.NextPart()
		if err != nil {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "missing metadata part")
			return
		}
		var meta struct {
			Name        string            `json:"name"`
			ContentType string            `json:"contentType"`
			Metadata    map[string]string `json:"metadata"`
		}
		if err := json.NewDecoder(metaPart).Decode(&meta); err != nil {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "bad metadata JSON: "+err.Error())
			return
		}
		_ = metaPart.Close()

		dataPart, err := mr.NextPart()
		if err != nil {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "missing media part")
			return
		}
		mediaHdr := make(http.Header)
		for k, v := range dataPart.Header {
			mediaHdr[k] = append([]string(nil), v...)
		}
		data, err := io.ReadAll(dataPart)
		_ = dataPart.Close()
		if err != nil {
			writeGCSJSONError(w, http.StatusInternalServerError, "backendError", err.Error())
			return
		}
		// Require closing multipart boundary before committing/overwriting object.
		if _, eofErr := mr.NextPart(); !errors.Is(eofErr, io.EOF) {
			writeGCSJSONError(w, http.StatusBadRequest, "invalid", "truncated multipart upload")
			return
		}
		ct := meta.ContentType
		if ct == "" {
			ct = mediaHdr.Get("Content-Type")
		}
		m.mu.Lock()
		m.lastMultipartMediaHeader = mediaHdr
		m.mu.Unlock()

		obj := m.storeObject(meta.Name, ct, data, meta.Metadata)
		respObj := m.toJSONObject(obj)
		if m.corruptUploadMD5Once.Swap(false) {
			wrong := md5.Sum([]byte("corrupted-by-proxy"))
			respObj["md5Hash"] = base64.StdEncoding.EncodeToString(wrong[:])
		}
		writeJSON(w, http.StatusOK, respObj)

	default:
		writeGCSJSONError(w, http.StatusBadRequest, "invalid", "unsupported uploadType: "+uploadType)
	}
}

func (m *mockGCSServer) handlePatch(w http.ResponseWriter, r *http.Request, objName string) {
	m.patchCalls.Add(1)
	if m.failNextPatch.Swap(false) {
		writeGCSJSONError(w, http.StatusInternalServerError, "backendError", "patch failed")
		return
	}
	var patch struct {
		Metadata map[string]string `json:"metadata"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeGCSJSONError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	m.mu.Lock()
	obj, ok := m.objects[objName]
	if ok {
		if obj.metadata == nil {
			obj.metadata = make(map[string]string)
		}
		for k, v := range patch.Metadata {
			obj.metadata[k] = v
		}
	}
	m.mu.Unlock()
	if !ok {
		writeGCSJSONError(w, http.StatusNotFound, "notFound", "object not found")
		return
	}
	writeJSON(w, http.StatusOK, m.toJSONObject(obj))
}

func (m *mockGCSServer) handleDelete(w http.ResponseWriter, objName string) {
	m.mu.Lock()
	_, ok := m.objects[objName]
	if ok {
		delete(m.objects, objName)
	}
	m.mu.Unlock()
	if !ok {
		writeGCSJSONError(w, http.StatusNotFound, "notFound", "object not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockGCSServer) handleRewrite(w http.ResponseWriter, r *http.Request, srcObj, dstObj string) {
	m.rewriteCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()

	src, ok := m.objects[srcObj]
	if !ok {
		writeGCSJSONError(w, http.StatusNotFound, "notFound", "source object not found")
		return
	}

	if m.rewriteSteps > 1 {
		tok := r.URL.Query().Get("rewriteToken")
		if tok == "" {
			tok = "rw-token-1"
			m.rewriteRuns[tok] = 1
			writeJSON(w, http.StatusOK, map[string]any{
				"done":         false,
				"rewriteToken": tok,
			})
			return
		}
		step := m.rewriteRuns[tok] + 1
		m.rewriteRuns[tok] = step
		if step < m.rewriteSteps {
			writeJSON(w, http.StatusOK, map[string]any{
				"done":         false,
				"rewriteToken": tok,
			})
			return
		}
		delete(m.rewriteRuns, tok)
	}

	cpMeta := make(map[string]string, len(src.metadata))
	for k, v := range src.metadata {
		cpMeta[k] = v
	}
	dst := &mockGCSObject{
		id:          m.bucket + "/" + dstObj + "/1",
		name:        dstObj,
		data:        bytes.Clone(src.data),
		contentType: src.contentType,
		md5B64:      src.md5B64,
		etag:        src.etag,
		updated:     time.Now().UTC(),
		metadata:    cpMeta,
	}
	m.objects[dstObj] = dst

	writeJSON(w, http.StatusOK, map[string]any{
		"done":     true,
		"resource": m.toJSONObject(dst),
	})
}

func (m *mockGCSServer) storeObject(name, contentType string, data []byte, metadata map[string]string) *mockGCSObject {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	sum := md5.Sum(data)
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])
	metaCopy := make(map[string]string, len(metadata))
	for k, v := range metadata {
		metaCopy[k] = v
	}
	obj := &mockGCSObject{
		id:          m.bucket + "/" + name + "/1",
		name:        name,
		data:        bytes.Clone(data),
		contentType: contentType,
		md5B64:      md5B64,
		etag:        hex.EncodeToString(sum[:]),
		updated:     time.Now().UTC(),
		metadata:    metaCopy,
	}
	m.mu.Lock()
	m.objects[name] = obj
	m.mu.Unlock()
	return obj
}

func (m *mockGCSServer) toJSONObject(obj *mockGCSObject) map[string]any {
	return map[string]any{
		"id":          obj.id,
		"name":        obj.name,
		"bucket":      m.bucket,
		"contentType": obj.contentType,
		"size":        strconv.Itoa(len(obj.data)), // GCS returns size as JSON string
		"updated":     obj.updated.UTC().Format(time.RFC3339Nano),
		"timeCreated": obj.updated.UTC().Format(time.RFC3339Nano),
		"etag":        obj.etag,
		"md5Hash":     obj.md5B64,
		"metadata":    obj.metadata,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeGCSJSONError(w http.ResponseWriter, status int, reason, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    status,
			"message": message,
			"errors": []map[string]string{
				{"reason": reason, "message": message},
			},
		},
	})
}

func generateTestServiceAccount(t *testing.T, tokenURI string, usePKCS1 bool) (string, *rsa.PublicKey, string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	var pemBlock *pem.Block
	if usePKCS1 {
		pemBlock = &pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}
	} else {
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}
		pemBlock = &pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: pkcs8,
		}
	}

	email := "clouddock-sa@test-project.iam.gserviceaccount.com"
	kid := "key-id-2026"
	saDoc := map[string]string{
		"type":           "service_account",
		"client_email":   email,
		"private_key":    string(pem.EncodeToMemory(pemBlock)),
		"private_key_id": kid,
		"token_uri":      tokenURI,
	}
	raw, err := json.Marshal(saDoc)
	if err != nil {
		t.Fatalf("marshal SA JSON: %v", err)
	}
	return string(raw), &key.PublicKey, email, kid
}

func newTestGCSProvider(t *testing.T, srv *mockGCSServer, extraCfg map[string]string, creds domain.EndpointCredentials) provider.StorageProvider {
	t.Helper()
	cfgMap := map[string]string{
		"bucket":          srv.bucket,
		"api_base_url":    srv.apiBaseURL(),
		"upload_base_url": srv.uploadBaseURL(),
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := gcs.New(provider.EndpointConfig{
		ID:     "ep-gcs-1",
		Name:   "GCS Test",
		Kind:   domain.ProviderGCS,
		Config: cfgMap,
	}, creds, srv.transport())
	if err != nil {
		t.Fatalf("gcs.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestContractSuiteServiceAccountJWT(t *testing.T) {
	t.Parallel()

	srv := newMockGCSServer(t, "clouddock-bucket")
	saJSON, pub, email, kid := generateTestServiceAccount(t, srv.tokenURL(), false)
	srv.saPubKey = pub
	srv.saEmail = email
	srv.saKeyID = kid

	// Omit token_url from config so it is picked up from service account JSON token_uri!
	p := newTestGCSProvider(t, srv, nil, domain.EndpointCredentials{PrivateKey: saJSON})

	if p.ID() != "ep-gcs-1" {
		t.Fatalf("ID() = %q; want ep-gcs-1", p.ID())
	}
	if p.Kind() != domain.ProviderGCS {
		t.Fatalf("Kind() = %q; want %q", p.Kind(), domain.ProviderGCS)
	}
	caps := p.Capabilities()
	if caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	u, _ := url.Parse(srv.srv.URL)
	wantHost := net.JoinHostPort(u.Hostname(), u.Port())
	if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != wantHost {
		t.Fatalf("AllowedHosts() = %v; want [%s]", hosts, wantHost)
	}

	providertest.RunContractSuite(t, p)

	if srv.jwtVerified.Load() != 1 {
		t.Fatalf("expected 1 RS256 JWT token exchange (cached afterwards), got %d", srv.jwtVerified.Load())
	}
}

func TestServiceAccountPKCS1AndForceRefreshOn401(t *testing.T) {
	t.Parallel()

	t.Run("ServiceAccount_PKCS1_ReMintOn401", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "sa-pkcs1-bucket")
		saJSON, pub, email, kid := generateTestServiceAccount(t, srv.tokenURL(), true)
		srv.saPubKey = pub
		srv.saEmail = email
		srv.saKeyID = kid

		p := newTestGCSProvider(t, srv, map[string]string{"token_url": srv.tokenURL()}, domain.EndpointCredentials{PrivateKey: saJSON})
		ctx := context.Background()

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("initial Ping error = %v", err)
		}
		if srv.jwtVerified.Load() != 1 {
			t.Fatalf("jwtVerified = %d; want 1", srv.jwtVerified.Load())
		}

		srv.mu.Lock()
		srv.forceNext401 = true
		srv.mu.Unlock()

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping after 401 refresh error = %v", err)
		}
		if srv.jwtVerified.Load() != 2 {
			t.Fatalf("expected JWT re-exchange on 401, got %d", srv.jwtVerified.Load())
		}
	})

	t.Run("OAuth2_RefreshToken_OnExpiryAnd401", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "oauth-bucket")
		srv.refreshSecret = "super-secret"

		p := newTestGCSProvider(t, srv, map[string]string{
			"token_url": srv.tokenURL(),
			"client_id": "client-123",
		}, domain.EndpointCredentials{
			AccessToken:  "expired-token",
			RefreshToken: "refresh-abc",
			ClientSecret: "super-secret",
			TokenExpiry:  time.Now().Add(-time.Minute).Unix(),
		})

		ctx := context.Background()
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping with expired OAuth token error = %v", err)
		}
		if srv.refreshCalls.Load() != 1 {
			t.Fatalf("refreshCalls = %d; want 1", srv.refreshCalls.Load())
		}

		srv.mu.Lock()
		srv.forceNext401 = true
		srv.mu.Unlock()
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping after 401 error = %v", err)
		}
		if srv.refreshCalls.Load() != 2 {
			t.Fatalf("refreshCalls after 401 = %d; want 2", srv.refreshCalls.Load())
		}
	})
}

func TestPageTokenPaginationAndInvalidKeys(t *testing.T) {
	t.Parallel()

	srv := newMockGCSServer(t, "page-bucket")
	srv.validTokens["tok-page"] = true
	srv.injectBadKeys = []string{"../evil.txt", "alpha/AUX.txt", "AUX.txt", "bad\\key.txt"}

	p := newTestGCSProvider(t, srv, map[string]string{"max_results": "2"}, domain.EndpointCredentials{AccessToken: "tok-page"})
	ctx := context.Background()

	want := []string{
		"alpha/1.txt",
		"alpha/2.txt",
		"alpha/deep/3.txt",
		"beta/4.txt",
		"top1.txt",
		"top2.txt",
		"top3.txt",
	}
	for _, k := range want {
		if _, err := p.Put(ctx, k, strings.NewReader("data-"+k), int64(len("data-"+k)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", k, err)
		}
	}

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List(recursive) error = %v", err)
	}
	if len(all) != len(want) {
		t.Fatalf("List(recursive) len = %d (%+v); want %d", len(all), all, len(want))
	}
	if srv.listCalls.Load() < 4 {
		t.Fatalf("expected >= 4 paginated list calls, got %d", srv.listCalls.Load())
	}

	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List(non-recursive) error = %v", err)
	}
	if len(top) != 5 {
		t.Fatalf("List(non-recursive) len = %d (%+v); want 5", len(top), top)
	}

	depth1, err := p.List(ctx, "alpha", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(alpha, MaxDepth=1) error = %v", err)
	}
	if len(depth1) != 2 {
		t.Fatalf("List(alpha, MaxDepth=1) len = %d (%+v); want 2", len(depth1), depth1)
	}
}

func TestMD5Base64DecodingAndStreamingPut(t *testing.T) {
	t.Parallel()

	srv := newMockGCSServer(t, "hash-bucket")
	srv.validTokens["tok-hash"] = true
	p := newTestGCSProvider(t, srv, map[string]string{
		"upload_buffer_limit": "256",
	}, domain.EndpointCredentials{AccessToken: "tok-hash"})

	ctx := context.Background()

	// 1. Buffered Put + MD5 base64->hex verification.
	small := []byte("small gcs payload with md5 check")
	smallMD5 := md5.Sum(small)
	wantSmallMD5 := hex.EncodeToString(smallMD5[:])
	smallSHA := sha256.Sum256(small)
	wantSmallSHA := hex.EncodeToString(smallSHA[:])

	e1, err := p.Put(ctx, "hashes/small.txt", bytes.NewReader(small), int64(len(small)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantSmallSHA,
	})
	if err != nil {
		t.Fatalf("Put(small) error = %v", err)
	}
	if e1.Hashes.MD5 != wantSmallMD5 || e1.Hashes.NativeAlgo != domain.HashMD5 || e1.Hashes.NativeHash != wantSmallMD5 || e1.Hashes.SHA256 != wantSmallSHA {
		t.Fatalf("unexpected small entry hashes: %+v", e1.Hashes)
	}

	st1, err := p.Stat(ctx, "hashes/small.txt")
	if err != nil {
		t.Fatalf("Stat(small) error = %v", err)
	}
	if st1.Hashes.MD5 != wantSmallMD5 || st1.Hashes.NativeAlgo != domain.HashMD5 || st1.Hashes.SHA256 != wantSmallSHA {
		t.Fatalf("unexpected Stat hashes: %+v", st1.Hashes)
	}

	// 2. Streaming Put (> upload_buffer_limit) computes SHA-256 & MD5 and patches metadata.sha256.
	large := bytes.Repeat([]byte("GCSStreamingPayload-"), 40) // 800 bytes > 256 limit
	largeMD5 := md5.Sum(large)
	wantLargeMD5 := hex.EncodeToString(largeMD5[:])
	largeSHA := sha256.Sum256(large)
	wantLargeSHA := hex.EncodeToString(largeSHA[:])

	e2, err := p.Put(ctx, "hashes/large.bin", bytes.NewReader(large), -1, provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put(streaming) error = %v", err)
	}
	if e2.Size != int64(len(large)) || e2.Hashes.SHA256 != wantLargeSHA || e2.Hashes.MD5 != wantLargeMD5 {
		t.Fatalf("unexpected streaming entry: %+v", e2)
	}
	if srv.patchCalls.Load() != 1 {
		t.Fatalf("expected 1 metadata PATCH after streaming upload, got %d", srv.patchCalls.Load())
	}

	st2, err := p.Stat(ctx, "hashes/large.bin")
	if err != nil {
		t.Fatalf("Stat(large) error = %v", err)
	}
	if st2.Hashes.SHA256 != wantLargeSHA || st2.Hashes.MD5 != wantLargeMD5 {
		t.Fatalf("Stat(large) hashes = %+v", st2.Hashes)
	}

	// 3. ExpectedSHA256 mismatch rejected on buffered and streaming puts.
	if _, err := p.Put(ctx, "hashes/bad1.txt", bytes.NewReader(small), int64(len(small)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("buffered sha mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "hashes/bad2.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("streaming sha mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "hashes/bad2.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("mismatched streaming upload should be cleaned up; Stat err = %v", err)
	}
}

func TestMoveRangeAndDeleteInvariants(t *testing.T) {
	t.Parallel()

	srv := newMockGCSServer(t, "ops-bucket")
	srv.validTokens["tok-ops"] = true
	srv.rewriteSteps = 3 // exercise multi-step rewriteToken loop
	p := newTestGCSProvider(t, srv, map[string]string{"root_prefix": "workspace"}, domain.EndpointCredentials{AccessToken: "tok-ops"})

	ctx := context.Background()
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	md5Sum := md5.Sum(payload)
	wantMD5 := hex.EncodeToString(md5Sum[:])

	if err := p.MkdirAll(ctx, "каталог/вложенный"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if dirSt, err := p.Stat(ctx, "каталог/вложенный"); err != nil || !dirSt.IsDir {
		t.Fatalf("Stat dir = (%+v, %v); want IsDir=true", dirSt, err)
	}
	if rootSt, err := p.Stat(ctx, ""); err != nil || !rootSt.IsDir {
		t.Fatalf("Stat root = (%+v, %v); want IsDir=true", rootSt, err)
	}

	if _, err := p.Put(ctx, "каталог/вложенный/документ.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if _, err := p.Put(ctx, "каталог/вложенный/документ.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put(Overwrite=false) err = %v; want ErrAlreadyExists", err)
	}

	// Range read (206 Partial Content + X-Goog-Hash MD5).
	rc, entry, err := p.Open(ctx, "каталог/вложенный/документ.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	gotPart, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotPart) != "abcdefghijklmnopqrstuvwxyz" || entry.Size != int64(len(payload)) || entry.Hashes.MD5 != wantMD5 {
		t.Fatalf("Range read = (%q, %+v); want abc... size=%d md5=%s", gotPart, entry, len(payload), wantMD5)
	}

	// 200 OK skip fallback.
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc2, _, err := p.Open(ctx, "каталог/вложенный/документ.txt", 10)
	if err != nil {
		t.Fatalf("Open(200 fallback) error = %v", err)
	}
	gotPart2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(gotPart2) != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("200 fallback got %q; want abc...", gotPart2)
	}
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()

	// 416 EOF read.
	rcEOF, _, err := p.Open(ctx, "каталог/вложенный/документ.txt", int64(len(payload)))
	if err != nil {
		t.Fatalf("Open(EOF) error = %v", err)
	}
	eofBytes, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofBytes) != 0 {
		t.Fatalf("expected 0 bytes at EOF, got %d", len(eofBytes))
	}

	// Multi-step Move rewrite + Cyrillic path.
	if err := p.Move(ctx, "каталог/вложенный/документ.txt", "каталог/вложенный/новый.txt"); err != nil {
		t.Fatalf("Move() error = %v", err)
	}
	if srv.rewriteCalls.Load() != 3 {
		t.Fatalf("expected 3 rewriteToken steps, got %d", srv.rewriteCalls.Load())
	}
	if _, err := p.Stat(ctx, "каталог/вложенный/документ.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("source should be removed after Move; Stat err = %v", err)
	}
	if err := p.Move(ctx, "каталог/вложенный/новый.txt", "каталог/вложенный/новый.txt"); err != nil {
		t.Fatalf("Move(same path) error = %v", err)
	}
	if err := p.Move(ctx, "", "dst.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty) err = %v; want ErrInvalidInput", err)
	}

	// CRITICAL SECURITY INVARIANTS for Delete:
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root, recursive=true) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "/", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(/, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "каталог/вложенный", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, !recursive) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v; want ErrNotFound", err)
	}

	// Delete empty directory marker with !recursive succeeds.
	if err := p.MkdirAll(ctx, "empty_dir"); err != nil {
		t.Fatalf("MkdirAll(empty_dir) error = %v", err)
	}
	if err := p.Delete(ctx, "empty_dir", false); err != nil {
		t.Fatalf("Delete(empty_dir, !recursive) error = %v", err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll(root) error = %v", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(root) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(root) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "x.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}

	// Recursive delete removes full subtree.
	if err := p.Delete(ctx, "каталог", true); err != nil {
		t.Fatalf("Delete(recursive=true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "каталог/вложенный/новый.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected file removed after recursive delete; Stat err = %v", err)
	}
}

func TestNewValidationAllowedHostsAndErrors(t *testing.T) {
	t.Parallel()

	srv := newMockGCSServer(t, "cfg-bucket")
	srv.validTokens["tok-cfg"] = true
	tr := srv.transport()

	// Default URLs must produce exact Google Cloud Storage & OAuth2 AllowedHosts.
	pDef, err := gcs.New(provider.EndpointConfig{
		ID:     "ep-def",
		Kind:   domain.ProviderGCS,
		Config: map[string]string{"bucket": "cfg-bucket"},
	}, domain.EndpointCredentials{AccessToken: "tok-cfg"}, tr)
	if err != nil {
		t.Fatalf("New(defaults) error = %v", err)
	}
	hosts := pDef.AllowedHosts()
	wantHosts := []string{"storage.googleapis.com:443", "oauth2.googleapis.com:443"}
	if len(hosts) != len(wantHosts) || hosts[0] != wantHosts[0] || hosts[1] != wantHosts[1] {
		t.Fatalf("default AllowedHosts = %v; want %v", hosts, wantHosts)
	}

	// Validation failure cases.
	badCases := []struct {
		name  string
		cfg   map[string]string
		creds domain.EndpointCredentials
		tr    provider.NetTransport
	}{
		{"nil transport", map[string]string{"bucket": "b"}, domain.EndpointCredentials{AccessToken: "t"}, nil},
		{"missing bucket", map[string]string{}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"bad bucket", map[string]string{"bucket": "../evil"}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"bad api_base_url", map[string]string{"bucket": "b", "api_base_url": "ftp://bad"}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"bad root_prefix", map[string]string{"bucket": "b", "root_prefix": "../x"}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"bad max_results", map[string]string{"bucket": "b", "max_results": "5000"}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"bad upload_buffer_limit", map[string]string{"bucket": "b", "upload_buffer_limit": "0"}, domain.EndpointCredentials{AccessToken: "t"}, tr},
		{"missing creds", map[string]string{"bucket": "b"}, domain.EndpointCredentials{}, tr},
		{"invalid SA JSON", map[string]string{"bucket": "b"}, domain.EndpointCredentials{PrivateKey: "{bad"}, tr},
		{"SA missing email", map[string]string{"bucket": "b"}, domain.EndpointCredentials{PrivateKey: `{"private_key":"x"}`}, tr},
		{"SA bad PEM", map[string]string{"bucket": "b"}, domain.EndpointCredentials{PrivateKey: `{"client_email":"a@b","private_key":"not-pem"}`}, tr},
	}
	for _, tc := range badCases {
		if _, err := gcs.New(provider.EndpointConfig{ID: "ep", Kind: domain.ProviderGCS, Config: tc.cfg}, tc.creds, tc.tr); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}

	// SignServiceAccountJWT input validation.
	if _, err := gcs.SignServiceAccountJWT("", "", nil, "", "", time.Now()); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SignServiceAccountJWT(empty) err = %v; want ErrInvalidInput", err)
	}

	// Error mapping checks.
	p := newTestGCSProvider(t, srv, nil, domain.EndpointCredentials{AccessToken: "tok-cfg"})
	ctx := context.Background()
	for _, ec := range []struct {
		status int
		reason string
		target error
	}{
		{http.StatusNotFound, "notFound", domain.ErrNotFound},
		{http.StatusConflict, "conflict", domain.ErrAlreadyExists},
		{http.StatusBadRequest, "invalid", domain.ErrInvalidInput},
		{http.StatusForbidden, "forbidden", nil},
		{http.StatusInternalServerError, "backendError", nil},
	} {
		srv.mu.Lock()
		srv.failNextStatus = ec.status
		srv.failNextReason = ec.reason
		srv.mu.Unlock()
		err := p.Ping(ctx)
		if err == nil {
			t.Fatalf("status %d: expected error", ec.status)
		}
		if ec.target != nil && !errors.Is(err, ec.target) {
			t.Fatalf("status %d (%s): err = %v; want %v", ec.status, ec.reason, err, ec.target)
		}
	}
}

func TestGCSAuditRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("streaming_expected_sha256_aborts_before_commit_without_overwriting", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "stream-abort-bucket")
		srv.validTokens["tok"] = true
		p := newTestGCSProvider(t, srv, map[string]string{
			"upload_buffer_limit": "64",
		}, domain.EndpointCredentials{AccessToken: "tok"})

		orig := []byte("original-intact-version")
		if _, err := p.Put(ctx, "safe.bin", bytes.NewReader(orig), int64(len(orig)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("initial Put error = %v", err)
		}

		// Streaming overwrite with mismatched ExpectedSHA256 MUST abort before boundary and keep orig intact!
		largeBad := bytes.Repeat([]byte("corrupt-stream-"), 32)
		if _, err := p.Put(ctx, "safe.bin", bytes.NewReader(largeBad), int64(len(largeBad)), provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: strings.Repeat("0", 64),
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("streaming bad sha256 err = %v; want ErrInvalidInput", err)
		}
		rc, _, err := p.Open(ctx, "safe.bin", 0)
		if err != nil {
			t.Fatalf("Open safe.bin error = %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(got, orig) {
			t.Fatalf("existing object was overwritten despite pre-commit abort: got %q want %q", got, orig)
		}

		// Streaming new file with mismatched ExpectedSHA256 must never exist on server.
		if _, err := p.Put(ctx, "never-created.bin", bytes.NewReader(largeBad), -1, provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: strings.Repeat("f", 64),
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("streaming new bad sha256 err = %v; want ErrInvalidInput", err)
		}
		if _, err := p.Stat(ctx, "never-created.bin"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("aborted object should not exist; Stat err = %v", err)
		}
	})

	t.Run("doWithAuth_propagates_401_refresh_error", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "refresh-err-bucket")
		srv.validTokens["tok-live"] = true
		srv.forceNext401 = true
		srv.failNextTokenRefresh.Store(true)

		p := newTestGCSProvider(t, srv, map[string]string{
			"token_url": srv.tokenURL(),
		}, domain.EndpointCredentials{
			AccessToken:  "tok-live",
			RefreshToken: "revoked-refresh",
			TokenExpiry:  time.Now().Add(time.Hour).Unix(),
		})

		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "refresh token revoked") {
			t.Fatalf("expected propagated refresh error containing 'refresh token revoked', got %v", err)
		}
	})

	t.Run("md5_mismatch_and_patch_error_propagated", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "md5-bucket")
		srv.validTokens["tok"] = true
		p := newTestGCSProvider(t, srv, map[string]string{
			"upload_buffer_limit": "64",
		}, domain.EndpointCredentials{AccessToken: "tok"})

		// Buffered Put server MD5 mismatch.
		srv.corruptUploadMD5Once.Store(true)
		if _, err := p.Put(ctx, "small-md5.txt", strings.NewReader("small"), 5, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("buffered MD5 mismatch err = %v; want ErrInvalidInput", err)
		}

		// Streaming Put server MD5 mismatch.
		large := bytes.Repeat([]byte("chunk-data-"), 20)
		srv.corruptUploadMD5Once.Store(true)
		if _, err := p.Put(ctx, "large-md5.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("streaming MD5 mismatch err = %v; want ErrInvalidInput", err)
		}

		// Streaming Put PATCH sha256 failure must be propagated.
		srv.failNextPatch.Store(true)
		if _, err := p.Put(ctx, "patch-fail.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{Overwrite: true}); err == nil || !strings.Contains(err.Error(), "patch sha256") {
			t.Fatalf("expected propagated patch sha256 error, got %v", err)
		}
	})

	t.Run("recursive_delete_missing_crlf_content_type_and_negative_offset", func(t *testing.T) {
		t.Parallel()
		srv := newMockGCSServer(t, "misc-bucket")
		srv.validTokens["tok"] = true
		p := newTestGCSProvider(t, srv, map[string]string{
			"upload_buffer_limit": "64",
		}, domain.EndpointCredentials{AccessToken: "tok"})

		if err := p.Delete(ctx, "no/such/path", true); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Delete(missing, recursive=true) err = %v; want ErrNotFound", err)
		}

		// Buffered CRLF ContentType sanitized.
		if _, err := p.Put(ctx, "crlf-buf.txt", strings.NewReader("hi"), 2, provider.PutOptions{
			Overwrite:   true,
			ContentType: "text/plain\r\nX-Injected: evil",
		}); err != nil {
			t.Fatalf("Put buffered CRLF error = %v", err)
		}
		srv.mu.Lock()
		hdr := srv.lastMultipartMediaHeader
		srv.mu.Unlock()
		if got := hdr.Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("buffered sanitized Content-Type = %q; want application/octet-stream", got)
		}
		if hdr.Get("X-Injected") != "" {
			t.Fatalf("buffered CRLF injection leaked X-Injected=%q", hdr.Get("X-Injected"))
		}

		// Streaming CRLF ContentType sanitized.
		large := bytes.Repeat([]byte("abcd"), 32)
		if _, err := p.Put(ctx, "crlf-stream.bin", bytes.NewReader(large), int64(len(large)), provider.PutOptions{
			Overwrite:   true,
			ContentType: "application/json\r\nX-Injected: evil2",
		}); err != nil {
			t.Fatalf("Put streaming CRLF error = %v", err)
		}
		srv.mu.Lock()
		hdr = srv.lastMultipartMediaHeader
		srv.mu.Unlock()
		if got := hdr.Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("streaming sanitized Content-Type = %q; want application/octet-stream", got)
		}
		if hdr.Get("X-Injected") != "" {
			t.Fatalf("streaming CRLF injection leaked X-Injected=%q", hdr.Get("X-Injected"))
		}

		// Negative offset rejected.
		if _, _, err := p.Open(ctx, "crlf-buf.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Open(offset=-1) err = %v; want ErrInvalidInput", err)
		}
	})
}
