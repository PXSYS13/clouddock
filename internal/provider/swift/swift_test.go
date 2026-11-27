package swift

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

type mockSwiftObject struct {
	data        []byte
	contentType string
	modTime     time.Time
	etag        string
	sha256Meta  string
	isSLO       bool
	sloManifest []sloManifestEntry
}

type mockSwiftServer struct {
	t   *testing.T
	srv *httptest.Server

	mu                    sync.Mutex
	containers            map[string]map[string]*mockSwiftObject
	quotaBytes            int64 // -1 means no quota header
	validToken            string
	tokenSeq              int
	username              string
	password              string
	domain                string
	project               string
	maxPageSize           int
	stalledCursor         bool
	ignoreRange           bool
	forbidSegmentCreation bool
	corruptPutETagOnce    atomic.Bool
	overrideStorageURL    string
	customCatalog         []keystoneCatalogSvc

	tempAuthCalls   atomic.Int64
	keystoneCalls   atomic.Int64
	copyCalls       atomic.Int64
	sloCommitCalls  atomic.Int64
	sloDeleteCalls  atomic.Int64
	listCalls       atomic.Int64
	lastCopyFromRaw string
}

type keystoneCatalogSvc struct {
	Type      string
	Name      string
	Endpoints []keystoneCatalogEP
}

type keystoneCatalogEP struct {
	Interface string
	Region    string
	URL       string
}

func newMockSwiftServer(t *testing.T, useTLS bool) *mockSwiftServer {
	t.Helper()
	m := &mockSwiftServer{
		t:           t,
		containers:  map[string]map[string]*mockSwiftObject{"photos": {}},
		quotaBytes:  10 << 20,
		validToken:  "swift-tok-1",
		tokenSeq:    1,
		username:    "tester",
		password:    "secret-pass",
		domain:      "Default",
		project:     "cloud-proj",
		maxPageSize: 1000,
	}
	if useTLS {
		m.srv = httptest.NewTLSServer(http.HandlerFunc(m.handle))
	} else {
		m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	}
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockSwiftServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockSwiftServer) storageURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.overrideStorageURL != "" {
		return m.overrideStorageURL
	}
	return m.srv.URL + "/v1/AUTH_test"
}

func (m *mockSwiftServer) rotateToken() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokenSeq++
	m.validToken = fmt.Sprintf("swift-tok-%d", m.tokenSeq)
}

func (m *mockSwiftServer) newProvider(t *testing.T, extraCfg map[string]string, creds *domain.EndpointCredentials) *Provider {
	t.Helper()
	cfgMap := map[string]string{
		"auth_url":     m.srv.URL + "/auth/v1.0",
		"auth_version": "1",
		"container":    "photos",
		"username":     m.username,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	c := domain.EndpointCredentials{
		Password: m.password,
	}
	if creds != nil {
		c = *creds
	}
	p, err := New(provider.EndpointConfig{
		ID:     "ep-swift-test",
		Name:   "Swift Test",
		Kind:   domain.ProviderSwift,
		Config: cfgMap,
	}, c, m.transport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.(*Provider)
}

func (m *mockSwiftServer) handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/auth/v1.0":
		m.handleTempAuth(w, r)
		return
	case r.URL.Path == "/v3/auth/tokens":
		m.handleKeystoneV3(w, r)
		return
	case strings.HasPrefix(r.URL.Path, "/v1/AUTH_test/"):
		m.handleStorage(w, r, strings.TrimPrefix(r.URL.Path, "/v1/AUTH_test/"))
		return
	default:
		http.Error(w, "unknown route "+r.URL.Path, http.StatusNotFound)
	}
}

func (m *mockSwiftServer) handleTempAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m.tempAuthCalls.Add(1)
	m.mu.Lock()
	user := m.username
	pass := m.password
	tok := m.validToken
	m.mu.Unlock()

	if r.Header.Get("X-Auth-User") != user || r.Header.Get("X-Auth-Key") != pass {
		http.Error(w, "invalid tempauth credentials", http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Auth-Token", tok)
	w.Header().Set("X-Storage-Url", m.storageURL())
	w.WriteHeader(http.StatusOK)
}

func (m *mockSwiftServer) handleKeystoneV3(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m.keystoneCalls.Add(1)

	var req keystoneAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	m.mu.Lock()
	user := m.username
	pass := m.password
	dom := m.domain
	proj := m.project
	tok := m.validToken
	customCat := m.customCatalog
	m.mu.Unlock()

	u := req.Auth.Identity.Password.User
	if len(req.Auth.Identity.Methods) != 1 || req.Auth.Identity.Methods[0] != "password" ||
		u.Name != user || u.Password != pass || u.Domain.Name != dom {
		http.Error(w, "invalid keystone credentials", http.StatusUnauthorized)
		return
	}
	if req.Auth.Scope != nil && proj != "" && req.Auth.Scope.Project.Name != proj {
		http.Error(w, "unknown project", http.StatusUnauthorized)
		return
	}

	catalog := customCat
	if len(catalog) == 0 {
		catalog = []keystoneCatalogSvc{
			{
				Type: "compute",
				Name: "nova",
				Endpoints: []keystoneCatalogEP{
					{Interface: "public", Region: "RegionOne", URL: m.srv.URL + "/nova"},
				},
			},
			{
				Type: "object-store",
				Name: "swift",
				Endpoints: []keystoneCatalogEP{
					{Interface: "internal", Region: "RegionOne", URL: m.srv.URL + "/internal"},
					{Interface: "public", Region: "RegionTwo", URL: m.srv.URL + "/wrong-region"},
					{Interface: "public", Region: "RegionOne", URL: m.storageURL()},
				},
			},
		}
	}

	type epJSON struct {
		Interface string `json:"interface"`
		Region    string `json:"region"`
		URL       string `json:"url"`
	}
	type svcJSON struct {
		Type      string   `json:"type"`
		Name      string   `json:"name"`
		Endpoints []epJSON `json:"endpoints"`
	}
	outCat := make([]svcJSON, 0, len(catalog))
	for _, svc := range catalog {
		eps := make([]epJSON, 0, len(svc.Endpoints))
		for _, ep := range svc.Endpoints {
			eps = append(eps, epJSON(ep))
		}
		outCat = append(outCat, svcJSON{Type: svc.Type, Name: svc.Name, Endpoints: eps})
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Subject-Token", tok)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"token": map[string]any{
			"catalog": outCat,
		},
	})
}

func (m *mockSwiftServer) checkToken(r *http.Request) bool {
	m.mu.Lock()
	want := m.validToken
	m.mu.Unlock()
	return r.Header.Get("X-Auth-Token") == want
}

func (m *mockSwiftServer) handleStorage(w http.ResponseWriter, r *http.Request, tail string) {
	if !m.checkToken(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Preserve raw percent-encoded path segments using EscapedPath where available.
	rawPath := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/AUTH_test/")
	containerEnc, objEnc, hasObj := strings.Cut(rawPath, "/")
	container, err := url.PathUnescape(containerEnc)
	if err != nil || container == "" {
		http.Error(w, "invalid container", http.StatusBadRequest)
		return
	}

	if !hasObj || objEnc == "" {
		m.handleContainer(w, r, container)
		return
	}

	objKey, err := decodePathSegments(objEnc)
	if err != nil {
		http.Error(w, "invalid object path", http.StatusBadRequest)
		return
	}
	m.handleObject(w, r, container, objKey)
}

func decodePathSegments(raw string) (string, error) {
	parts := strings.Split(raw, "/")
	for i, seg := range parts {
		u, err := url.PathUnescape(seg)
		if err != nil {
			return "", err
		}
		parts[i] = u
	}
	return strings.Join(parts, "/"), nil
}

func (m *mockSwiftServer) handleContainer(w http.ResponseWriter, r *http.Request, container string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch r.Method {
	case http.MethodPut:
		if m.forbidSegmentCreation && strings.HasSuffix(container, "_segments") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if _, ok := m.containers[container]; !ok {
			m.containers[container] = make(map[string]*mockSwiftObject)
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusAccepted)

	case http.MethodHead:
		objs, ok := m.containers[container]
		if !ok {
			http.Error(w, "container not found", http.StatusNotFound)
			return
		}
		var used int64
		for _, o := range objs {
			used += int64(len(o.data))
		}
		w.Header().Set("X-Container-Object-Count", strconv.Itoa(len(objs)))
		w.Header().Set("X-Container-Bytes-Used", strconv.FormatInt(used, 10))
		if m.quotaBytes >= 0 {
			w.Header().Set("X-Container-Meta-Quota-Bytes", strconv.FormatInt(m.quotaBytes, 10))
		}
		w.WriteHeader(http.StatusNoContent)

	case http.MethodGet:
		m.listCalls.Add(1)
		objs, ok := m.containers[container]
		if !ok {
			http.Error(w, "container not found", http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		prefix := q.Get("prefix")
		delim := q.Get("delimiter")
		marker := q.Get("marker")
		limit := m.maxPageSize
		if rawLim := q.Get("limit"); rawLim != "" {
			if v, err := strconv.Atoi(rawLim); err == nil && v > 0 && v < limit {
				limit = v
			}
		}

		names := make([]string, 0, len(objs))
		for k := range objs {
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			names = append(names, k)
		}
		sort.Strings(names)

		items := make([]swiftListItem, 0)
		seenSubdirs := make(map[string]struct{})
		for _, name := range names {
			obj := objs[name]
			if delim != "" {
				rest := strings.TrimPrefix(name, prefix)
				if idx := strings.Index(rest, delim); idx >= 0 {
					sub := prefix + rest[:idx+len(delim)]
					if _, dup := seenSubdirs[sub]; !dup {
						seenSubdirs[sub] = struct{}{}
						items = append(items, swiftListItem{Subdir: sub})
					}
					continue
				}
			}
			items = append(items, swiftListItem{
				Name:         name,
				Bytes:        int64(len(obj.data)),
				Hash:         obj.etag,
				ContentType:  obj.contentType,
				LastModified: obj.modTime.UTC().Format("2006-01-02T15:04:05.000000"),
			})
		}

		sort.Slice(items, func(i, j int) bool {
			ki := items[i].Name
			if ki == "" {
				ki = items[i].Subdir
			}
			kj := items[j].Name
			if kj == "" {
				kj = items[j].Subdir
			}
			return ki < kj
		})

		filtered := make([]swiftListItem, 0, len(items))
		for _, it := range items {
			k := it.Name
			if k == "" {
				k = it.Subdir
			}
			if marker != "" {
				if m.stalledCursor {
					if k < marker {
						continue
					}
				} else if k <= marker {
					continue
				}
			}
			filtered = append(filtered, it)
			if len(filtered) >= limit {
				break
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(filtered)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *mockSwiftServer) handleObject(w http.ResponseWriter, r *http.Request, container, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	objs, ok := m.containers[container]
	if !ok {
		http.Error(w, "container not found", http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodPut:
		if copyFrom := r.Header.Get("X-Copy-From"); copyFrom != "" {
			m.copyCalls.Add(1)
			m.lastCopyFromRaw = copyFrom
			trimmed := strings.TrimPrefix(copyFrom, "/")
			srcContEnc, srcKeyEnc, splitOK := strings.Cut(trimmed, "/")
			if !splitOK {
				http.Error(w, "invalid X-Copy-From", http.StatusBadRequest)
				return
			}
			srcCont, err1 := url.PathUnescape(srcContEnc)
			srcKey, err2 := decodePathSegments(srcKeyEnc)
			if err1 != nil || err2 != nil {
				http.Error(w, "invalid X-Copy-From encoding", http.StatusBadRequest)
				return
			}
			srcMap, srcContOK := m.containers[srcCont]
			if !srcContOK {
				http.Error(w, "source container not found", http.StatusNotFound)
				return
			}
			srcObj, srcObjOK := srcMap[srcKey]
			if !srcObjOK {
				http.Error(w, "source object not found", http.StatusNotFound)
				return
			}
			cp := *srcObj
			cp.data = append([]byte(nil), srcObj.data...)
			cp.modTime = time.Now().UTC()
			objs[key] = &cp
			w.Header().Set("ETag", cp.etag)
			w.Header().Set("Last-Modified", cp.modTime.Format(http.TimeFormat))
			w.WriteHeader(http.StatusCreated)
			return
		}

		if r.URL.Query().Get("multipart-manifest") == "put" {
			m.sloCommitCalls.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body failed", http.StatusBadRequest)
				return
			}
			var manifest []sloManifestEntry
			if err := json.Unmarshal(body, &manifest); err != nil || len(manifest) == 0 {
				http.Error(w, "invalid slo manifest", http.StatusBadRequest)
				return
			}
			var assembled bytes.Buffer
			etagConcat := md5.New()
			for _, seg := range manifest {
				trimmed := strings.TrimPrefix(seg.Path, "/")
				sc, sk, okSplit := strings.Cut(trimmed, "/")
				if !okSplit {
					http.Error(w, "invalid segment path", http.StatusBadRequest)
					return
				}
				segMap := m.containers[sc]
				segObj := segMap[sk]
				if segObj == nil {
					http.Error(w, "missing segment "+seg.Path, http.StatusBadRequest)
					return
				}
				if seg.SizeBytes != int64(len(segObj.data)) || !strings.EqualFold(seg.ETag, segObj.etag) {
					http.Error(w, "segment mismatch", http.StatusBadRequest)
					return
				}
				assembled.Write(segObj.data)
				_, _ = io.WriteString(etagConcat, segObj.etag)
			}
			sloETag := hex.EncodeToString(etagConcat.Sum(nil))
			now := time.Now().UTC()
			objs[key] = &mockSwiftObject{
				data:        assembled.Bytes(),
				contentType: r.Header.Get("Content-Type"),
				modTime:     now,
				etag:        sloETag,
				sha256Meta:  r.Header.Get("X-Object-Meta-Sha256"),
				isSLO:       true,
				sloManifest: manifest,
			}
			w.Header().Set("ETag", `"`+sloETag+`"`)
			w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
			w.Header().Set("X-Static-Large-Object", "True")
			w.WriteHeader(http.StatusCreated)
			return
		}

		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		sum := md5.Sum(data)
		etag := hex.EncodeToString(sum[:])
		if wantETag := strings.TrimSpace(r.Header.Get("ETag")); wantETag != "" && !strings.EqualFold(wantETag, etag) {
			http.Error(w, "etag mismatch", http.StatusUnprocessableEntity)
			return
		}
		now := time.Now().UTC()
		objs[key] = &mockSwiftObject{
			data:        data,
			contentType: r.Header.Get("Content-Type"),
			modTime:     now,
			etag:        etag,
			sha256Meta:  r.Header.Get("X-Object-Meta-Sha256"),
		}
		respETag := etag
		if m.corruptPutETagOnce.Swap(false) {
			respETag = strings.Repeat("f", 32)
		}
		w.Header().Set("ETag", respETag)
		w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
		w.WriteHeader(http.StatusCreated)

	case http.MethodHead:
		obj, exists := objs[key]
		if !exists {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		m.writeObjectHeaders(w, obj, int64(len(obj.data)))
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		obj, exists := objs[key]
		if !exists {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		rangeHdr := r.Header.Get("Range")
		if rangeHdr != "" && !m.ignoreRange {
			var start int64
			if _, err := fmt.Sscanf(rangeHdr, "bytes=%d-", &start); err != nil || start < 0 {
				http.Error(w, "invalid range", http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if start >= int64(len(obj.data)) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(obj.data)))
				http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
				return
			}
			slice := obj.data[start:]
			m.writeObjectHeaders(w, obj, int64(len(slice)))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(obj.data)-1, len(obj.data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
			return
		}

		m.writeObjectHeaders(w, obj, int64(len(obj.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.data)

	case http.MethodDelete:
		obj, exists := objs[key]
		if !exists {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("multipart-manifest") == "delete" && obj.isSLO {
			m.sloDeleteCalls.Add(1)
			for _, seg := range obj.sloManifest {
				trimmed := strings.TrimPrefix(seg.Path, "/")
				if sc, sk, okSplit := strings.Cut(trimmed, "/"); okSplit {
					if segMap, okMap := m.containers[sc]; okMap {
						delete(segMap, sk)
					}
				}
			}
			delete(objs, key)
			w.WriteHeader(http.StatusOK)
			return
		}
		delete(objs, key)
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *mockSwiftServer) writeObjectHeaders(w http.ResponseWriter, obj *mockSwiftObject, contentLength int64) {
	w.Header().Set("Content-Type", obj.contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
	w.Header().Set("ETag", obj.etag)
	w.Header().Set("Last-Modified", obj.modTime.UTC().Format(http.TimeFormat))
	if obj.sha256Meta != "" {
		w.Header().Set("X-Object-Meta-Sha256", obj.sha256Meta)
	}
	if obj.isSLO {
		w.Header().Set("X-Static-Large-Object", "True")
	}
}

func TestSwiftContractSuite_TempAuth(t *testing.T) {
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, nil, nil)
	providertest.RunContractSuite(t, p)

	if m.tempAuthCalls.Load() == 0 {
		t.Fatal("expected at least 1 TempAuth v1 call")
	}
}

func TestSwiftContractSuite_TempAuthWithRootPrefix(t *testing.T) {
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, map[string]string{
		"root_prefix": "tenant/backups",
	}, &domain.EndpointCredentials{SecretKey: m.password})
	providertest.RunContractSuite(t, p)
}

func TestSwiftContractSuite_KeystoneV3(t *testing.T) {
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, map[string]string{
		"auth_url":     m.srv.URL + "/v3",
		"auth_version": "3",
		"domain":       "Default",
		"project":      "cloud-proj",
		"region":       "RegionOne",
	}, nil)
	providertest.RunContractSuite(t, p)

	if m.keystoneCalls.Load() == 0 {
		t.Fatal("expected at least 1 Keystone v3 call")
	}
}

func TestSwiftStaticTokenAnd401Failure(t *testing.T) {
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, map[string]string{
		"auth_url":     "",
		"auth_version": "token",
		"storage_url":  m.storageURL(),
		"username":     "",
	}, &domain.EndpointCredentials{AccessToken: m.validToken})

	ctx := context.Background()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping with static token error = %v", err)
	}

	m.rotateToken()
	if err := p.Ping(ctx); err == nil {
		t.Fatal("expected error after static token invalidated")
	}
}

func TestSwiftAuth401SingleReauth(t *testing.T) {
	ctx := context.Background()

	t.Run("TempAuthV1", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		p := m.newProvider(t, nil, nil)

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("initial Ping error = %v", err)
		}
		if got := m.tempAuthCalls.Load(); got != 1 {
			t.Fatalf("tempAuthCalls = %d; want 1", got)
		}

		// Expire token server-side; next request should hit 401, re-auth once, and succeed.
		m.rotateToken()
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Ping after 401 reauth error = %v", err)
		}
		if got := m.tempAuthCalls.Load(); got != 2 {
			t.Fatalf("tempAuthCalls after reauth = %d; want 2", got)
		}
	})

	t.Run("KeystoneV3", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		p := m.newProvider(t, map[string]string{
			"auth_url":     m.srv.URL + "/v3",
			"auth_version": "3",
			"tenant":       "cloud-proj",
			"region":       "RegionOne",
		}, nil)

		if err := p.Ping(ctx); err != nil {
			t.Fatalf("initial Keystone Ping error = %v", err)
		}
		m.rotateToken()
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("Keystone Ping after 401 reauth error = %v", err)
		}
		if got := m.keystoneCalls.Load(); got != 2 {
			t.Fatalf("keystoneCalls = %d; want 2", got)
		}
	})
}

func TestSwiftStorageURLSecurityValidation(t *testing.T) {
	ctx := context.Background()

	t.Run("TempAuth_HTTPS_to_HTTP_DowngradeRejected", func(t *testing.T) {
		m := newMockSwiftServer(t, true)
		m.mu.Lock()
		m.overrideStorageURL = "http://127.0.0.1:8080/v1/AUTH_test"
		m.mu.Unlock()

		p := m.newProvider(t, nil, nil)
		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected https->http downgrade error, got %v", err)
		}
	})

	t.Run("KeystoneV3_HTTPS_to_HTTP_DowngradeRejected", func(t *testing.T) {
		m := newMockSwiftServer(t, true)
		m.mu.Lock()
		m.overrideStorageURL = "http://127.0.0.1:8080/v1/AUTH_test"
		m.mu.Unlock()

		p := m.newProvider(t, map[string]string{
			"auth_url":     m.srv.URL + "/v3",
			"auth_version": "3",
			"region":       "RegionOne",
		}, nil)
		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected https->http downgrade error in Keystone v3, got %v", err)
		}
	})

	t.Run("TempAuth_UserinfoInStorageURLRejected", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		m.mu.Lock()
		m.overrideStorageURL = "http://user:pass@127.0.0.1:8080/v1/AUTH_test"
		m.mu.Unlock()

		p := m.newProvider(t, nil, nil)
		err := p.Ping(ctx)
		if err == nil || !strings.Contains(err.Error(), "userinfo") {
			t.Fatalf("expected userinfo rejection error, got %v", err)
		}
	})

	t.Run("Config_HTTPS_Auth_HTTP_StorageOverrideRejected", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		_, err := New(provider.EndpointConfig{
			ID:   "ep-1",
			Kind: domain.ProviderSwift,
			Config: map[string]string{
				"auth_url":     "https://auth.example.com/v1.0",
				"auth_version": "1",
				"storage_url":  "http://storage.example.com/v1/AUTH_test",
				"container":    "photos",
				"username":     "user",
			},
		}, domain.EndpointCredentials{Password: "pass"}, m.transport())
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for http storage_url downgrade, got %v", err)
		}
	})

	t.Run("KeystoneV3_MissingRegionEndpoint", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		p := m.newProvider(t, map[string]string{
			"auth_url":     m.srv.URL + "/v3",
			"auth_version": "3",
			"region":       "NoSuchRegion",
		}, nil)
		if err := p.Ping(ctx); err == nil {
			t.Fatal("expected error for unknown region in catalog")
		}
	})
}

func TestSwiftQuota(t *testing.T) {
	ctx := context.Background()
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, nil, nil)

	payload := bytes.Repeat([]byte("A"), 2048)
	if _, err := p.Put(ctx, "data.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != 10<<20 || q.UsedBytes != 2048 || q.FreeBytes != (10<<20)-2048 {
		t.Fatalf("Quota() = %+v; unexpected values", q)
	}

	// Absent X-Container-Meta-Quota-Bytes -> TotalBytes: -1, FreeBytes: -1
	m.mu.Lock()
	m.quotaBytes = -1
	m.mu.Unlock()

	q2, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() without meta quota error = %v", err)
	}
	if q2.TotalBytes != -1 || q2.FreeBytes != -1 || q2.UsedBytes != 2048 {
		t.Fatalf("Quota() without limit = %+v; want Total=-1 Free=-1 Used=2048", q2)
	}
}

func TestSwiftPaginationStalledCursorAndHostileNames(t *testing.T) {
	ctx := context.Background()
	m := newMockSwiftServer(t, false)
	m.maxPageSize = 2
	p := m.newProvider(t, nil, nil)

	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("dir/файл-%02d.txt", i)
		if _, err := p.Put(ctx, name, strings.NewReader("payload"), 7, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put %s error = %v", name, err)
		}
	}

	// Inject hostile object keys directly into mock container to verify ValidateRelPath skips them.
	m.mu.Lock()
	m.containers["photos"]["../escape.txt"] = &mockSwiftObject{data: []byte("bad"), contentType: "text/plain", modTime: time.Now().UTC()}
	m.containers["photos"]["dir/CON.txt"] = &mockSwiftObject{data: []byte("bad"), contentType: "text/plain", modTime: time.Now().UTC()}
	m.containers["photos"]["dir/a\\b.txt"] = &mockSwiftObject{data: []byte("bad"), contentType: "text/plain", modTime: time.Now().UTC()}
	m.mu.Unlock()

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("got %d entries (%+v); want 5 valid files", len(all), all)
	}
	if m.listCalls.Load() < 3 {
		t.Fatalf("expected multi-page listing calls >= 3, got %d", m.listCalls.Load())
	}

	// Test MaxDepth filtering and MaxDepth <= 0 unlimited.
	if err := p.MkdirAll(ctx, "a/b/c"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, err := p.Put(ctx, "a/b/c/deep.txt", strings.NewReader("d"), 1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put deep error = %v", err)
	}
	depth1, err := p.List(ctx, "a", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List MaxDepth=1 error = %v", err)
	}
	if len(depth1) != 1 || depth1[0].Path != "a/b" || !depth1[0].IsDir {
		t.Fatalf("List MaxDepth=1 = %+v; want [a/b]", depth1)
	}
	unlimited, err := p.List(ctx, "a", provider.ListOptions{Recursive: true, MaxDepth: -1})
	if err != nil {
		t.Fatalf("List MaxDepth=-1 error = %v", err)
	}
	if len(unlimited) != 3 {
		t.Fatalf("List MaxDepth=-1 = %+v; want 3 entries", unlimited)
	}

	// Enable stalled cursor and verify List returns an error instead of looping forever.
	m.mu.Lock()
	m.stalledCursor = true
	m.mu.Unlock()

	_, err = p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err == nil || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("expected stalled pagination cursor error, got %v", err)
	}
}

func TestSwiftOpenRange200And416(t *testing.T) {
	ctx := context.Background()
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, nil, nil)

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if _, err := p.Put(ctx, "range/тест.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Negative offset rejected
	if _, _, err := p.Open(ctx, "range/тест.bin", -5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	// Root open rejected
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}

	// 206 Partial Content
	rc, entry, err := p.Open(ctx, "range/тест.bin", 10)
	if err != nil {
		t.Fatalf("Open(10) 206 error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("Open(10) got %q; want %q", got, "abcdefghijklmnopqrstuvwxyz")
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("Open(10) entry.Size = %d; want %d", entry.Size, len(payload))
	}

	// 416 Past-EOF returns empty reader
	rcEOF, entryEOF, err := p.Open(ctx, "range/тест.bin", int64(len(payload))+50)
	if err != nil {
		t.Fatalf("Open past EOF error = %v", err)
	}
	gotEOF, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(gotEOF) != 0 || entryEOF.Size != int64(len(payload)) {
		t.Fatalf("Open past EOF got %d bytes, size=%d", len(gotEOF), entryEOF.Size)
	}

	// 200 OK fallback skip when server ignores Range header
	m.mu.Lock()
	m.ignoreRange = true
	m.mu.Unlock()
	rc200, _, err := p.Open(ctx, "range/тест.bin", 15)
	if err != nil {
		t.Fatalf("Open(15) 200 fallback error = %v", err)
	}
	got200, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(got200) != string(payload[15:]) {
		t.Fatalf("Open(15) 200 fallback got %q; want %q", got200, payload[15:])
	}

	// Opening directory marker rejected
	if err := p.MkdirAll(ctx, "emptydir"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, _, err := p.Open(ctx, "emptydir", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
}

func TestSwiftPutIntegrityAndSLO(t *testing.T) {
	ctx := context.Background()
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, map[string]string{
		"chunk_threshold": "1024",
		"chunk_size":      "400",
	}, nil)

	// Single Put: ExpectedSHA256 mismatch aborts before uploading
	_, err := p.Put(ctx, "bad.txt", strings.NewReader("hello"), 5, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, stErr := p.Stat(ctx, "bad.txt"); !errors.Is(stErr, domain.ErrNotFound) {
		t.Fatalf("expected bad.txt not uploaded, stat err = %v", stErr)
	}

	// Single Put: server ETag mismatch detected
	m.corruptPutETagOnce.Store(true)
	_, err = p.Put(ctx, "corrupt-etag.txt", strings.NewReader("hello"), 5, provider.PutOptions{Overwrite: true})
	if !errors.Is(err, domain.ErrInvalidInput) || !strings.Contains(err.Error(), "ETag") {
		t.Fatalf("expected ETag mismatch error, got %v", err)
	}

	// Single Put: verify ETag/MD5 + SHA256 headers and !Overwrite refusal
	goodData := []byte("verified swift content")
	goodSHA := sha256.Sum256(goodData)
	goodMD5 := md5.Sum(goodData)
	ent, err := p.Put(ctx, "good.txt", bytes.NewReader(goodData), int64(len(goodData)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(goodSHA[:]),
	})
	if err != nil {
		t.Fatalf("Put good.txt error = %v", err)
	}
	if ent.Hashes.MD5 != hex.EncodeToString(goodMD5[:]) || ent.Hashes.NativeAlgo != domain.HashMD5 {
		t.Fatalf("unexpected Put hashes: %+v", ent.Hashes)
	}
	st, err := p.Stat(ctx, "good.txt")
	if err != nil {
		t.Fatalf("Stat good.txt error = %v", err)
	}
	if st.Hashes.MD5 != hex.EncodeToString(goodMD5[:]) || st.Hashes.SHA256 != hex.EncodeToString(goodSHA[:]) {
		t.Fatalf("Stat hashes mismatch: %+v", st.Hashes)
	}
	if _, err := p.Put(ctx, "good.txt", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// SLO Put: ExpectedSHA256 mismatch aborts BEFORE committing manifest and cleans up segments
	largePayload := bytes.Repeat([]byte("SWIFT-SLO-DATA-"), 120) // 1800 bytes > 1024 threshold
	_, err = p.Put(ctx, "big-bad.bin", bytes.NewReader(largePayload), int64(len(largePayload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("a", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("SLO Put mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, stErr := p.Stat(ctx, "big-bad.bin"); !errors.Is(stErr, domain.ErrNotFound) {
		t.Fatalf("SLO bad manifest should not exist, stat err = %v", stErr)
	}
	m.mu.Lock()
	leftoverSegs := len(m.containers["photos_segments"])
	m.mu.Unlock()
	if leftoverSegs != 0 {
		t.Fatalf("expected 0 leftover segments after aborted SLO, got %d", leftoverSegs)
	}

	// SLO Put: valid large upload + download + delete (multipart-manifest=delete)
	largeSHA := sha256.Sum256(largePayload)
	sloEnt, err := p.Put(ctx, "large/архив.bin", bytes.NewReader(largePayload), -1, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: hex.EncodeToString(largeSHA[:]),
	})
	if err != nil {
		t.Fatalf("SLO Put error = %v", err)
	}
	if sloEnt.Size != int64(len(largePayload)) || m.sloCommitCalls.Load() != 1 {
		t.Fatalf("SLO Put size=%d commits=%d", sloEnt.Size, m.sloCommitCalls.Load())
	}
	rc, _, err := p.Open(ctx, "large/архив.bin", 0)
	if err != nil {
		t.Fatalf("Open SLO error = %v", err)
	}
	gotLarge, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotLarge, largePayload) {
		t.Fatalf("SLO downloaded bytes mismatch: got %d want %d", len(gotLarge), len(largePayload))
	}
	if err := p.Delete(ctx, "large/архив.bin", false); err != nil {
		t.Fatalf("Delete SLO error = %v", err)
	}
	if m.sloDeleteCalls.Load() != 1 {
		t.Fatalf("expected multipart-manifest=delete call, got %d", m.sloDeleteCalls.Load())
	}

	// SLO Put fallback when segment container creation returns 403 Forbidden
	m.mu.Lock()
	m.forbidSegmentCreation = true
	m.mu.Unlock()
	if _, err := p.Put(ctx, "large/fallback.bin", bytes.NewReader(largePayload), int64(len(largePayload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("SLO Put 403 fallback error = %v", err)
	}
	listed, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List after SLO fallback error = %v", err)
	}
	for _, it := range listed {
		if strings.Contains(it.Path, hiddenSegmentPrefix) {
			t.Fatalf("internal segment path leaked into List: %s", it.Path)
		}
	}
}

func TestSwiftDeleteAndMove(t *testing.T) {
	ctx := context.Background()
	m := newMockSwiftServer(t, false)
	p := m.newProvider(t, nil, nil)

	// Refuse empty/root delete
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing err = %v; want ErrNotFound", err)
	}
	if err := p.Delete(ctx, "missing-dir", true); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing recursive err = %v; want ErrNotFound", err)
	}

	// Populate directory tree with Cyrillic names
	if err := p.MkdirAll(ctx, "папка/подпапка"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if _, err := p.Put(ctx, "папка/подпапка/файл.txt", strings.NewReader("содержимое"), 20, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	// Sibling prefix must NOT be touched by recursive delete/move of "папка"
	if _, err := p.Put(ctx, "папка2/keep.txt", strings.NewReader("keep"), 4, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put sibling error = %v", err)
	}

	// Non-recursive delete on non-empty dir must fail with ErrInvalidInput
	if err := p.Delete(ctx, "папка", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete non-empty dir err = %v; want ErrInvalidInput", err)
	}

	// Move single file
	if err := p.Move(ctx, "папка/подпапка/файл.txt", "папка/подпапка/переименован.txt"); err != nil {
		t.Fatalf("Move file error = %v", err)
	}
	if m.copyCalls.Load() == 0 {
		t.Fatal("expected X-Copy-From call")
	}
	if _, err := p.Stat(ctx, "папка/подпапка/файл.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old file should be gone, stat err = %v", err)
	}
	if _, err := p.Stat(ctx, "папка/подпапка/переименован.txt"); err != nil {
		t.Fatalf("moved file stat error = %v", err)
	}

	// Move directory into itself rejected
	if err := p.Move(ctx, "папка", "папка/внутрь"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move dir into itself err = %v; want ErrInvalidInput", err)
	}

	// Move entire directory prefix
	if err := p.Move(ctx, "папка", "архив"); err != nil {
		t.Fatalf("Move dir error = %v", err)
	}
	if _, err := p.Stat(ctx, "архив/подпапка/переименован.txt"); err != nil {
		t.Fatalf("moved dir child stat error = %v", err)
	}
	if _, err := p.Stat(ctx, "папка"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old dir should be gone, stat err = %v", err)
	}

	// Recursive delete removes "архив" while leaving "папка2/keep.txt" intact
	if err := p.Delete(ctx, "архив", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "архив/подпапка/переименован.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted tree child still exists: %v", err)
	}
	if _, err := p.Stat(ctx, "папка2/keep.txt"); err != nil {
		t.Fatalf("sibling prefix was unexpectedly affected: %v", err)
	}

	// Empty directory marker delete succeeds with recursive=false
	if err := p.MkdirAll(ctx, "empty-dir"); err != nil {
		t.Fatalf("MkdirAll empty-dir error = %v", err)
	}
	if err := p.Delete(ctx, "empty-dir", false); err != nil {
		t.Fatalf("Delete empty-dir error = %v", err)
	}
}

func TestSwiftConstructorValidationAndMetadata(t *testing.T) {
	m := newMockSwiftServer(t, false)
	tr := m.transport()

	validCfg := provider.EndpointConfig{
		ID:   "ep-swift",
		Kind: domain.ProviderSwift,
		Config: map[string]string{
			"auth_url":     "https://auth.selcdn.ru/v1.0",
			"storage_url":  "https://storage.selcdn.ru/v1/SEL_1",
			"auth_version": "1",
			"container":    "backups",
			"username":     "user",
		},
	}
	validCreds := domain.EndpointCredentials{Password: "pass"}

	p, err := New(validCfg, validCreds, tr)
	if err != nil {
		t.Fatalf("New valid error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ID() != "ep-swift" || p.Kind() != domain.ProviderSwift {
		t.Fatalf("ID/Kind mismatch: %q %q", p.ID(), p.Kind())
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	wantHosts := []string{"auth.selcdn.ru:443", "storage.selcdn.ru:443"}
	if !reflect.DeepEqual(p.AllowedHosts(), wantHosts) {
		t.Fatalf("AllowedHosts() = %v; want %v", p.AllowedHosts(), wantHosts)
	}

	invalidCases := []struct {
		name  string
		cfg   map[string]string
		creds domain.EndpointCredentials
		tr    provider.NetTransport
	}{
		{"nil transport", validCfg.Config, validCreds, nil},
		{"missing container", map[string]string{"auth_url": "https://a.example/v1", "username": "u"}, validCreds, tr},
		{"invalid container slash", map[string]string{"auth_url": "https://a.example/v1", "container": "a/b", "username": "u"}, validCreds, tr},
		{"invalid auth_version", map[string]string{"auth_url": "https://a.example/v1", "auth_version": "2", "container": "c", "username": "u"}, validCreds, tr},
		{"missing auth_url v1", map[string]string{"auth_version": "1", "container": "c", "username": "u"}, validCreds, tr},
		{"missing creds v1", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u"}, domain.EndpointCredentials{}, tr},
		{"static token missing storage_url", map[string]string{"auth_version": "token", "container": "c"}, domain.EndpointCredentials{AccessToken: "tok"}, tr},
		{"static token missing token", map[string]string{"auth_version": "token", "storage_url": "https://s.example/v1", "container": "c"}, domain.EndpointCredentials{}, tr},
		{"bad chunk_threshold", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u", "chunk_threshold": "0"}, validCreds, tr},
		{"chunk_threshold exceeds cap", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u", "chunk_threshold": strconv.FormatInt((256<<20)+1, 10)}, validCreds, tr},
		{"bad chunk_size", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u", "chunk_size": "-1"}, validCreds, tr},
		{"chunk_size exceeds cap", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u", "chunk_size": strconv.FormatInt((128<<20)+1, 10)}, validCreds, tr},
		{"bad root_prefix", map[string]string{"auth_url": "https://a.example/v1", "container": "c", "username": "u", "root_prefix": "../bad"}, validCreds, tr},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(provider.EndpointConfig{ID: "ep", Kind: domain.ProviderSwift, Config: tc.cfg}, tc.creds, tc.tr)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Verify exact upper caps are accepted.
	pCap, err := New(provider.EndpointConfig{
		ID:   "ep-cap",
		Kind: domain.ProviderSwift,
		Config: map[string]string{
			"auth_url":        "https://a.example/v1",
			"container":       "c",
			"username":        "u",
			"chunk_threshold": strconv.FormatInt(256<<20, 10),
			"chunk_size":      strconv.FormatInt(128<<20, 10),
		},
	}, validCreds, tr)
	if err != nil {
		t.Fatalf("New at exact cap error = %v", err)
	}
	_ = pCap.Close()
}

func TestSwiftRemediationRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("HeadObjectExistsErrorPropagatedInDeleteAndMove", func(t *testing.T) {
		var failHeadKey atomic.Value
		failHeadKey.Store("")
		var failAfterCount atomic.Int64
		var headSeen atomic.Int64
		var deletedFailedKey atomic.Bool

		m := newMockSwiftServer(t, false)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target := failHeadKey.Load().(string)
			if target != "" && strings.HasSuffix(r.URL.Path, "/"+target) {
				if r.Method == http.MethodHead {
					if headSeen.Add(1) >= failAfterCount.Load() {
						http.Error(w, "transient head error", http.StatusInternalServerError)
						return
					}
				}
				if r.Method == http.MethodDelete {
					deletedFailedKey.Store(true)
				}
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-swift-headerr",
			Kind: domain.ProviderSwift,
			Config: map[string]string{
				"auth_url":     srv.URL + "/auth/v1.0",
				"storage_url":  srv.URL + "/v1/AUTH_test",
				"auth_version": "1",
				"container":    "photos",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		if _, err := p.Put(ctx, "tree/a.bin", strings.NewReader("alpha"), 5, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put tree/a.bin: %v", err)
		}
		if _, err := p.Put(ctx, "single.bin", strings.NewReader("solo"), 4, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put single.bin: %v", err)
		}
		if _, err := p.Put(ctx, "mvdir/child.bin", strings.NewReader("child"), 5, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put mvdir/child.bin: %v", err)
		}

		// 1. Delete recursive must fail on child HEAD error and NOT delete child.
		failHeadKey.Store("tree/a.bin")
		failAfterCount.Store(1)
		headSeen.Store(0)
		deletedFailedKey.Store(false)
		if err := p.Delete(ctx, "tree", true); err == nil {
			t.Fatal("Delete recursive expected HEAD error, got nil")
		}
		if deletedFailedKey.Load() {
			t.Fatal("Delete recursive deleted child despite HEAD failure")
		}

		// 2. Move file: Stat calls HEAD #1, headObjectExists calls HEAD #2 -> fail #2.
		failHeadKey.Store("single.bin")
		failAfterCount.Store(2)
		headSeen.Store(0)
		deletedFailedKey.Store(false)
		if err := p.Move(ctx, "single.bin", "single-dst.bin"); err == nil {
			t.Fatal("Move file expected HEAD error, got nil")
		}
		if deletedFailedKey.Load() {
			t.Fatal("Move file deleted source despite HEAD failure")
		}

		// 3. Move directory: fail HEAD on child before deleting source child.
		failHeadKey.Store("mvdir/child.bin")
		failAfterCount.Store(1)
		headSeen.Store(0)
		deletedFailedKey.Store(false)
		if err := p.Move(ctx, "mvdir", "mvdir-dst"); err == nil {
			t.Fatal("Move dir expected child HEAD error, got nil")
		}
		if deletedFailedKey.Load() {
			t.Fatal("Move dir deleted source child despite HEAD failure")
		}
	})

	t.Run("SLOCleanupErrorsJoined", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/photos_segments/") {
				http.Error(w, "segment delete backend down", http.StatusInternalServerError)
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-swift-sloclean",
			Kind: domain.ProviderSwift,
			Config: map[string]string{
				"auth_url":        srv.URL + "/auth/v1.0",
				"storage_url":     srv.URL + "/v1/AUTH_test",
				"auth_version":    "1",
				"container":       "photos",
				"username":        m.username,
				"chunk_threshold": "100",
				"chunk_size":      "60",
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		payload := bytes.Repeat([]byte("S"), 180)
		_, putErr := p.Put(ctx, "big.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
			Overwrite:      true,
			ExpectedSHA256: strings.Repeat("0", 64),
		})
		if !errors.Is(putErr, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput, got %v", putErr)
		}
		if !strings.Contains(putErr.Error(), "cleanup segment") || !strings.Contains(putErr.Error(), "segment delete backend down") {
			t.Fatalf("expected joined cleanup error, got %v", putErr)
		}
	})

	t.Run("SLOBulkDeleteResponseVerification", func(t *testing.T) {
		cases := []struct {
			name    string
			body    string
			wantErr bool
		}{
			{"empty body ok", "", false},
			{"text 200 empty errors", "Number Deleted: 2\nNumber Not Found: 0\nResponse Body:\nResponse Status: 200 OK\nErrors:\n", false},
			{"text non-2xx status", "Number Deleted: 0\nResponse Status: 400 Bad Request\nErrors:\n", true},
			{"text 200 with errors", "Number Deleted: 1\nResponse Status: 200 OK\nErrors:\n/photos_segments/a, 403 Forbidden\n", true},
			{"json 200 empty errors", `{"Number Deleted":2,"Response Status":"200 OK","Errors":[]}`, false},
			{"json non-2xx status", `{"Number Deleted":0,"Response Status":"502 Bad Gateway","Response Body":"upstream","Errors":[]}`, true},
			{"json 200 with errors", `{"Number Deleted":1,"Response Status":"200 OK","Errors":[["/photos_segments/a","403 Forbidden"]]}`, true},
			{"json malformed", `{not-json`, true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := newMockSwiftServer(t, false)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodDelete && r.URL.Query().Get("multipart-manifest") == "delete" {
						w.WriteHeader(http.StatusOK)
						_, _ = io.WriteString(w, tc.body)
						return
					}
					m.handle(w, r)
				}))
				t.Cleanup(srv.Close)

				p, err := New(provider.EndpointConfig{
					ID:   "ep-swift-bulk",
					Kind: domain.ProviderSwift,
					Config: map[string]string{
						"auth_url":        srv.URL + "/auth/v1.0",
						"storage_url":     srv.URL + "/v1/AUTH_test",
						"auth_version":    "1",
						"container":       "photos",
						"username":        m.username,
						"chunk_threshold": "100",
						"chunk_size":      "60",
					},
				}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
				if err != nil {
					t.Fatalf("New error = %v", err)
				}
				defer func() { _ = p.Close() }()

				payload := bytes.Repeat([]byte("B"), 150)
				if _, err := p.Put(ctx, "slo.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
					t.Fatalf("Put SLO error = %v", err)
				}
				delErr := p.Delete(ctx, "slo.bin", false)
				if tc.wantErr && delErr == nil {
					t.Fatalf("expected bulk-delete error for %s, got nil", tc.name)
				}
				if !tc.wantErr && delErr != nil {
					t.Fatalf("unexpected bulk-delete error for %s: %v", tc.name, delErr)
				}
			})
		}
	})

	t.Run("DeleteNonRecursiveTrailingSlashDirMarker", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		p := m.newProvider(t, nil, nil)

		// Empty trailing-slash directory marker "empty_slash/" must be deletable non-recursively.
		m.mu.Lock()
		m.containers["photos"]["empty_slash/"] = &mockSwiftObject{
			contentType: dirMarkerContentType,
			modTime:     time.Now().UTC(),
		}
		m.containers["photos"]["nonempty_slash/"] = &mockSwiftObject{
			contentType: dirMarkerContentType,
			modTime:     time.Now().UTC(),
		}
		m.containers["photos"]["nonempty_slash/file.txt"] = &mockSwiftObject{
			data:        []byte("data"),
			contentType: "text/plain",
			modTime:     time.Now().UTC(),
		}
		m.mu.Unlock()

		if err := p.Delete(ctx, "empty_slash", false); err != nil {
			t.Fatalf("Delete empty trailing-slash dir marker error = %v", err)
		}
		if _, err := p.Stat(ctx, "empty_slash"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected empty_slash deleted, Stat err = %v", err)
		}

		if err := p.Delete(ctx, "nonempty_slash", false); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Delete non-empty trailing-slash dir err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("ListSLOHashDoesNotSetMD5", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		p := m.newProvider(t, nil, nil)

		normalMD5 := strings.Repeat("a", 32)
		sloQuoted := `"` + strings.Repeat("b", 32) + `"`
		sloSuffix := strings.Repeat("c", 32) + "-slo"

		m.mu.Lock()
		m.containers["photos"]["normal.bin"] = &mockSwiftObject{
			data: []byte("abc"), contentType: "application/octet-stream", etag: normalMD5, modTime: time.Now().UTC(),
		}
		m.containers["photos"]["slo-quoted.bin"] = &mockSwiftObject{
			data: []byte("abc"), contentType: "application/octet-stream", etag: sloQuoted, modTime: time.Now().UTC(),
		}
		m.containers["photos"]["slo-suffix.bin"] = &mockSwiftObject{
			data: []byte("abc"), contentType: "application/octet-stream", etag: sloSuffix, modTime: time.Now().UTC(),
		}
		m.mu.Unlock()

		entries, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
		if err != nil {
			t.Fatalf("List error = %v", err)
		}
		byPath := make(map[string]domain.Entry, len(entries))
		for _, e := range entries {
			byPath[e.Path] = e
		}
		if byPath["normal.bin"].Hashes.MD5 != normalMD5 || byPath["normal.bin"].Hashes.NativeHash != normalMD5 {
			t.Fatalf("normal.bin expected MD5 %s, got %+v", normalMD5, byPath["normal.bin"].Hashes)
		}
		if byPath["slo-quoted.bin"].Hashes.MD5 != "" || byPath["slo-quoted.bin"].Hashes.NativeHash != "" {
			t.Fatalf("slo-quoted.bin must not populate MD5/NativeHash, got %+v", byPath["slo-quoted.bin"].Hashes)
		}
		if byPath["slo-suffix.bin"].Hashes.MD5 != "" || byPath["slo-suffix.bin"].Hashes.NativeHash != "" {
			t.Fatalf("slo-suffix.bin must not populate MD5/NativeHash, got %+v", byPath["slo-suffix.bin"].Hashes)
		}
	})

	t.Run("MapSwiftErrorScrubsQuerySecrets", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Status:     "403 Forbidden",
			Body:       io.NopCloser(strings.NewReader("denied for https://swift.example/v1/acc/c/obj?temp_url_sig=SUPERSECRET&temp_url_expires=999")),
		}
		err := mapSwiftError("open", resp)
		if strings.Contains(err.Error(), "SUPERSECRET") || strings.Contains(err.Error(), "temp_url_sig") {
			t.Fatalf("mapSwiftError leaked URL query secret: %v", err)
		}
	})

	t.Run("Open200OKSkipPrematureEOF", func(t *testing.T) {
		m := newMockSwiftServer(t, false)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/truncated.bin") {
				// Advertise 100 bytes in Content-Length (via chunked/short body hijack) or write fewer bytes than offset.
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", http.StatusInternalServerError)
					return
				}
				conn, buf, err := hj.Hijack()
				if err != nil {
					return
				}
				_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\n\r\nshort")
				_ = buf.Flush()
				_ = conn.Close()
				return
			}
			m.handle(w, r)
		}))
		t.Cleanup(srv.Close)

		p, err := New(provider.EndpointConfig{
			ID:   "ep-swift-trunc",
			Kind: domain.ProviderSwift,
			Config: map[string]string{
				"auth_url":     srv.URL + "/auth/v1.0",
				"storage_url":  srv.URL + "/v1/AUTH_test",
				"auth_version": "1",
				"container":    "photos",
				"username":     m.username,
			},
		}, domain.EndpointCredentials{Password: m.password}, &testTransport{rt: srv.Client().Transport})
		if err != nil {
			t.Fatalf("New error = %v", err)
		}
		defer func() { _ = p.Close() }()

		_, _, openErr := p.Open(ctx, "truncated.bin", 50)
		if !errors.Is(openErr, io.ErrUnexpectedEOF) {
			t.Fatalf("Open 200-OK premature EOF err = %v; want io.ErrUnexpectedEOF", openErr)
		}
	})
}
