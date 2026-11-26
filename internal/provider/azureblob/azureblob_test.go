package azureblob_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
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
	"github.com/PXSYS13/clouddock/internal/provider/azureblob"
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

type mockBlob struct {
	data        []byte
	etag        string
	modTime     time.Time
	contentType string
	contentMD5  string
	metaSHA256  string
	copyPending int
}

type mockAzureServer struct {
	mu          sync.Mutex
	srv         *httptest.Server
	accountName string
	container   string
	decodedKey  []byte
	expectedSAS string

	blobs  map[string]*mockBlob
	staged map[string]map[string][]byte

	sharedKeyVerified atomic.Int64
	sasVerified       atomic.Int64
	putBlockCalls     atomic.Int64
	putBlockListCalls atomic.Int64
	listCalls         atomic.Int64

	ignoreRange          bool
	asyncCopyPolls       int
	omitCopyStatusOnHead bool
	omitCopyStatusOnPut  bool
	injectInvalidKeys    []string
	failNextStatus       int
	failNextCode         string
}

func newMockAzureServer(t *testing.T, accountName, container string, decodedKey []byte, expectedSAS string) *mockAzureServer {
	t.Helper()
	m := &mockAzureServer{
		accountName: accountName,
		container:   container,
		decodedKey:  decodedKey,
		expectedSAS: expectedSAS,
		blobs:       make(map[string]*mockBlob),
		staged:      make(map[string]map[string][]byte),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockAzureServer) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockAzureServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeAzureXMLError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	if err := m.verifyAuth(r, body); err != nil {
		writeAzureXMLError(w, http.StatusForbidden, "AuthenticationFailed", err.Error())
		return
	}

	m.mu.Lock()
	if m.failNextStatus != 0 {
		code := m.failNextStatus
		errCode := m.failNextCode
		m.failNextStatus = 0
		m.failNextCode = ""
		m.mu.Unlock()
		writeAzureXMLError(w, code, errCode, "injected failure")
		return
	}
	m.mu.Unlock()

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	container, blobName, _ := strings.Cut(trimmed, "/")
	if container != m.container {
		writeAzureXMLError(w, http.StatusNotFound, "ContainerNotFound", "container does not exist")
		return
	}

	q := r.URL.Query()
	switch {
	case blobName == "" && r.Method == http.MethodGet && q.Get("restype") == "container" && q.Get("comp") == "list":
		m.handleList(w, q)
	case blobName == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && q.Get("restype") == "container":
		w.WriteHeader(http.StatusOK)
	case blobName != "" && r.Method == http.MethodHead:
		m.handleHead(w, blobName)
	case blobName != "" && r.Method == http.MethodGet:
		m.handleGet(w, r, blobName)
	case blobName != "" && r.Method == http.MethodPut && q.Get("comp") == "block":
		m.handlePutBlock(w, r, blobName, q.Get("blockid"), body)
	case blobName != "" && r.Method == http.MethodPut && q.Get("comp") == "blocklist":
		m.handlePutBlockList(w, r, blobName, body)
	case blobName != "" && r.Method == http.MethodPut && r.Header.Get("x-ms-copy-source") != "":
		m.handleCopy(w, r, blobName)
	case blobName != "" && r.Method == http.MethodPut:
		m.handlePutBlob(w, r, blobName, body)
	case blobName != "" && r.Method == http.MethodDelete:
		m.handleDelete(w, blobName)
	default:
		writeAzureXMLError(w, http.StatusMethodNotAllowed, "UnsupportedHttpVerb", "unsupported operation")
	}
}

func (m *mockAzureServer) verifyAuth(r *http.Request, body []byte) error {
	if len(m.decodedKey) > 0 {
		if err := m.verifySharedKey(r, body); err != nil {
			return err
		}
		m.sharedKeyVerified.Add(1)
		return nil
	}
	if m.expectedSAS != "" {
		wantParams, _ := url.ParseQuery(m.expectedSAS)
		gotParams := r.URL.Query()
		for k, vals := range wantParams {
			if gotParams.Get(k) != vals[0] {
				return fmt.Errorf("missing or mismatched SAS parameter %q: got %q want %q", k, gotParams.Get(k), vals[0])
			}
		}
		m.sasVerified.Add(1)
		return nil
	}
	return errors.New("no auth configured on mock server")
}

func (m *mockAzureServer) verifySharedKey(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	const prefix = "SharedKey "
	if !strings.HasPrefix(auth, prefix) {
		return fmt.Errorf("missing SharedKey Authorization header: %q", auth)
	}
	acct, gotSig, ok := strings.Cut(strings.TrimPrefix(auth, prefix), ":")
	if !ok || acct != m.accountName || gotSig == "" {
		return fmt.Errorf("invalid SharedKey header %q", auth)
	}
	if r.Header.Get("x-ms-date") == "" || r.Header.Get("x-ms-version") == "" {
		return errors.New("missing x-ms-date or x-ms-version")
	}

	cl := ""
	if len(body) > 0 {
		cl = strconv.Itoa(len(body))
	} else if r.ContentLength > 0 {
		cl = strconv.FormatInt(r.ContentLength, 10)
	}

	msHeaders := make(map[string][]string)
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if !strings.HasPrefix(lk, "x-ms-") {
			continue
		}
		for _, v := range vals {
			msHeaders[lk] = append(msHeaders[lk], strings.Join(strings.Fields(v), " "))
		}
	}
	msKeys := make([]string, 0, len(msHeaders))
	for k := range msHeaders {
		msKeys = append(msKeys, k)
	}
	sort.Strings(msKeys)

	var canonHdrs strings.Builder
	for _, k := range msKeys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(strings.Join(msHeaders[k], ","))
		canonHdrs.WriteByte('\n')
	}

	var canonRes strings.Builder
	canonRes.WriteByte('/')
	canonRes.WriteString(m.accountName)
	canonRes.WriteString(r.URL.EscapedPath())

	if r.URL.RawQuery != "" {
		parsedQ, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return fmt.Errorf("parse query: %w", err)
		}
		lowerQ := make(map[string][]string, len(parsedQ))
		for k, vals := range parsedQ {
			lk := strings.ToLower(k)
			lowerQ[lk] = append(lowerQ[lk], vals...)
		}
		qKeys := make([]string, 0, len(lowerQ))
		for k := range lowerQ {
			qKeys = append(qKeys, k)
		}
		sort.Strings(qKeys)
		for _, k := range qKeys {
			vals := lowerQ[k]
			sort.Strings(vals)
			canonRes.WriteByte('\n')
			canonRes.WriteString(k)
			canonRes.WriteByte(':')
			canonRes.WriteString(strings.Join(vals, ","))
		}
	}

	stringToSign := strings.Join([]string{
		strings.ToUpper(r.Method),
		r.Header.Get("Content-Encoding"),
		r.Header.Get("Content-Language"),
		cl,
		r.Header.Get("Content-MD5"),
		r.Header.Get("Content-Type"),
		r.Header.Get("Date"),
		r.Header.Get("If-Modified-Since"),
		r.Header.Get("If-Match"),
		r.Header.Get("If-None-Match"),
		r.Header.Get("If-Unmodified-Since"),
		r.Header.Get("Range"),
		canonHdrs.String() + canonRes.String(),
	}, "\n")

	mac := hmac.New(sha256.New, m.decodedKey)
	_, _ = mac.Write([]byte(stringToSign))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
		return fmt.Errorf("SharedKey signature mismatch: got %q want %q\nStringToSign:\n%s", gotSig, wantSig, stringToSign)
	}
	return nil
}

func (m *mockAzureServer) handleList(w http.ResponseWriter, q url.Values) {
	m.listCalls.Add(1)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	marker := q.Get("marker")
	maxResults := 5000
	if raw := q.Get("maxresults"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			maxResults = v
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	type listItem struct {
		key      string
		isPrefix bool
		blob     *mockBlob
	}

	keys := make([]string, 0, len(m.blobs)+len(m.injectInvalidKeys))
	for k := range m.blobs {
		keys = append(keys, k)
	}
	keys = append(keys, m.injectInvalidKeys...)
	sort.Strings(keys)

	seenPrefixes := make(map[string]struct{})
	items := make([]listItem, 0, len(keys))
	for _, k := range keys {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(k, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				dirPrefix := prefix + rest[:idx+len(delimiter)]
				if _, exists := seenPrefixes[dirPrefix]; !exists {
					seenPrefixes[dirPrefix] = struct{}{}
					items = append(items, listItem{key: dirPrefix, isPrefix: true})
				}
				continue
			}
		}
		items = append(items, listItem{key: k, blob: m.blobs[k]})
	}

	start := 0
	if marker != "" {
		if idx, err := strconv.Atoi(marker); err == nil && idx >= 0 {
			start = idx
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := start + maxResults
	nextMarker := ""
	if end < len(items) {
		nextMarker = strconv.Itoa(end)
	} else {
		end = len(items)
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString(`<EnumerationResults><Blobs>`)
	for _, it := range items[start:end] {
		if it.isPrefix {
			buf.WriteString(`<BlobPrefix><Name>`)
			_ = xml.EscapeText(&buf, []byte(it.key))
			buf.WriteString(`</Name></BlobPrefix>`)
			continue
		}
		b := it.blob
		if b == nil {
			b = &mockBlob{modTime: time.Now().UTC(), etag: "bad", contentType: "application/octet-stream"}
		}
		buf.WriteString(`<Blob><Name>`)
		_ = xml.EscapeText(&buf, []byte(it.key))
		buf.WriteString(`</Name><Properties>`)
		fmt.Fprintf(&buf, `<Last-Modified>%s</Last-Modified>`, b.modTime.UTC().Format(http.TimeFormat))
		fmt.Fprintf(&buf, `<Etag>"%s"</Etag>`, b.etag)
		fmt.Fprintf(&buf, `<Content-Length>%d</Content-Length>`, len(b.data))
		fmt.Fprintf(&buf, `<Content-Type>%s</Content-Type>`, b.contentType)
		if b.contentMD5 != "" {
			fmt.Fprintf(&buf, `<Content-MD5>%s</Content-MD5>`, b.contentMD5)
		}
		buf.WriteString(`</Properties>`)
		if b.metaSHA256 != "" {
			fmt.Fprintf(&buf, `<Metadata><sha256>%s</sha256></Metadata>`, b.metaSHA256)
		}
		buf.WriteString(`</Blob>`)
	}
	buf.WriteString(`</Blobs>`)
	if nextMarker != "" {
		fmt.Fprintf(&buf, `<NextMarker>%s</NextMarker>`, nextMarker)
	} else {
		buf.WriteString(`<NextMarker />`)
	}
	buf.WriteString(`</EnumerationResults>`)

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (m *mockAzureServer) handleHead(w http.ResponseWriter, blobName string) {
	m.mu.Lock()
	b, ok := m.blobs[blobName]
	omitStatus := m.omitCopyStatusOnHead
	if ok && b.copyPending > 0 {
		b.copyPending--
		if !omitStatus {
			if b.copyPending > 0 {
				w.Header().Set("x-ms-copy-status", "pending")
			} else {
				w.Header().Set("x-ms-copy-status", "success")
			}
		}
	}
	m.mu.Unlock()

	if !ok {
		writeAzureXMLError(w, http.StatusNotFound, "BlobNotFound", "blob not found")
		return
	}
	setBlobHeaders(w, b)
	w.Header().Set("Content-Length", strconv.Itoa(len(b.data)))
	w.WriteHeader(http.StatusOK)
}

func (m *mockAzureServer) handleGet(w http.ResponseWriter, r *http.Request, blobName string) {
	m.mu.Lock()
	b, ok := m.blobs[blobName]
	ignoreRange := m.ignoreRange
	m.mu.Unlock()

	if !ok {
		writeAzureXMLError(w, http.StatusNotFound, "BlobNotFound", "blob not found")
		return
	}

	setBlobHeaders(w, b)
	rangeHdr := r.Header.Get("x-ms-range")
	if rangeHdr == "" {
		rangeHdr = r.Header.Get("Range")
	}
	if !ignoreRange && strings.HasPrefix(rangeHdr, "bytes=") {
		spec := strings.TrimPrefix(rangeHdr, "bytes=")
		startStr, _, _ := strings.Cut(spec, "-")
		start, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || start < 0 || start >= int64(len(b.data)) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(b.data)))
			writeAzureXMLError(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "range not satisfiable")
			return
		}
		slice := b.data[start:]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(b.data)-1, len(b.data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(b.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.data)
}

func (m *mockAzureServer) handlePutBlob(w http.ResponseWriter, r *http.Request, blobName string, body []byte) {
	if r.Header.Get("x-ms-blob-type") != "BlockBlob" {
		writeAzureXMLError(w, http.StatusBadRequest, "InvalidHeaderValue", "missing BlockBlob type")
		return
	}
	sum := md5.Sum(body)
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])
	if wantMD5 := r.Header.Get("Content-MD5"); wantMD5 != "" && wantMD5 != md5B64 {
		writeAzureXMLError(w, http.StatusBadRequest, "Md5Mismatch", "MD5 mismatch")
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	etag := hex.EncodeToString(sum[:])
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	m.mu.Lock()
	m.blobs[blobName] = &mockBlob{
		data:        bytes.Clone(body),
		etag:        etag,
		modTime:     now,
		contentType: ct,
		contentMD5:  md5B64,
		metaSHA256:  r.Header.Get("x-ms-meta-sha256"),
	}
	m.mu.Unlock()

	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
	w.Header().Set("Content-MD5", md5B64)
	w.WriteHeader(http.StatusCreated)
}

func (m *mockAzureServer) handlePutBlock(w http.ResponseWriter, r *http.Request, blobName, blockID string, body []byte) {
	m.putBlockCalls.Add(1)
	if blockID == "" {
		writeAzureXMLError(w, http.StatusBadRequest, "InvalidBlockId", "empty blockid")
		return
	}
	if wantMD5 := r.Header.Get("Content-MD5"); wantMD5 != "" {
		sum := md5.Sum(body)
		if base64.StdEncoding.EncodeToString(sum[:]) != wantMD5 {
			writeAzureXMLError(w, http.StatusBadRequest, "Md5Mismatch", "block MD5 mismatch")
			return
		}
	}

	m.mu.Lock()
	if m.staged[blobName] == nil {
		m.staged[blobName] = make(map[string][]byte)
	}
	m.staged[blobName][blockID] = bytes.Clone(body)
	m.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

func (m *mockAzureServer) handlePutBlockList(w http.ResponseWriter, r *http.Request, blobName string, body []byte) {
	m.putBlockListCalls.Add(1)
	var bl struct {
		XMLName xml.Name `xml:"BlockList"`
		Latest  []string `xml:"Latest"`
	}
	if err := xml.Unmarshal(body, &bl); err != nil {
		writeAzureXMLError(w, http.StatusBadRequest, "InvalidBlockList", err.Error())
		return
	}

	m.mu.Lock()
	blocks := m.staged[blobName]
	var combined bytes.Buffer
	for _, id := range bl.Latest {
		chunk, ok := blocks[id]
		if !ok {
			m.mu.Unlock()
			writeAzureXMLError(w, http.StatusBadRequest, "InvalidBlockList", "unknown blockid "+id)
			return
		}
		combined.Write(chunk)
	}
	delete(m.staged, blobName)

	data := combined.Bytes()
	sum := md5.Sum(data)
	md5B64 := base64.StdEncoding.EncodeToString(sum[:])
	if hdrMD5 := r.Header.Get("x-ms-blob-content-md5"); hdrMD5 != "" {
		md5B64 = hdrMD5
	}
	now := time.Now().UTC().Truncate(time.Second)
	etag := hex.EncodeToString(sum[:])
	ct := r.Header.Get("x-ms-blob-content-type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	m.blobs[blobName] = &mockBlob{
		data:        data,
		etag:        etag,
		modTime:     now,
		contentType: ct,
		contentMD5:  md5B64,
		metaSHA256:  r.Header.Get("x-ms-meta-sha256"),
	}
	m.mu.Unlock()

	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
	w.WriteHeader(http.StatusCreated)
}

func (m *mockAzureServer) handleCopy(w http.ResponseWriter, r *http.Request, dstBlob string) {
	srcRaw := r.Header.Get("x-ms-copy-source")
	u, err := url.Parse(srcRaw)
	if err != nil {
		writeAzureXMLError(w, http.StatusBadRequest, "InvalidHeaderValue", "invalid copy source")
		return
	}
	trimmed := strings.TrimPrefix(u.Path, "/")
	srcContainer, srcBlob, _ := strings.Cut(trimmed, "/")
	if srcContainer != m.container {
		writeAzureXMLError(w, http.StatusNotFound, "ContainerNotFound", "source container not found")
		return
	}

	m.mu.Lock()
	src, ok := m.blobs[srcBlob]
	if !ok {
		m.mu.Unlock()
		writeAzureXMLError(w, http.StatusNotFound, "BlobNotFound", "source blob not found")
		return
	}
	cp := *src
	cp.data = bytes.Clone(src.data)
	cp.modTime = time.Now().UTC().Truncate(time.Second)
	cp.copyPending = m.asyncCopyPolls
	m.blobs[dstBlob] = &cp
	status := "success"
	if m.asyncCopyPolls > 0 {
		status = "pending"
	}
	omitPutStatus := m.omitCopyStatusOnPut
	m.mu.Unlock()

	if !omitPutStatus {
		w.Header().Set("x-ms-copy-status", status)
	}
	w.Header().Set("ETag", `"`+cp.etag+`"`)
	w.WriteHeader(http.StatusAccepted)
}

func (m *mockAzureServer) handleDelete(w http.ResponseWriter, blobName string) {
	m.mu.Lock()
	_, ok := m.blobs[blobName]
	if ok {
		delete(m.blobs, blobName)
	}
	m.mu.Unlock()

	if !ok {
		writeAzureXMLError(w, http.StatusNotFound, "BlobNotFound", "blob not found")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func setBlobHeaders(w http.ResponseWriter, b *mockBlob) {
	w.Header().Set("ETag", `"`+b.etag+`"`)
	w.Header().Set("Last-Modified", b.modTime.UTC().Format(http.TimeFormat))
	w.Header().Set("Content-Type", b.contentType)
	if b.contentMD5 != "" {
		w.Header().Set("Content-MD5", b.contentMD5)
	}
	if b.metaSHA256 != "" {
		w.Header().Set("x-ms-meta-sha256", b.metaSHA256)
	}
}

func writeAzureXMLError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("x-ms-error-code", code)
	w.WriteHeader(status)
	fmt.Fprintf(w, "%s<Error><Code>%s</Code><Message>%s</Message></Error>", xml.Header, code, msg)
}

func testSharedKeyBytes() ([]byte, string) {
	raw := []byte("0123456789abcdef0123456789abcdef")
	return raw, base64.StdEncoding.EncodeToString(raw)
}

func newTestProvider(t *testing.T, srv *mockAzureServer, extraCfg map[string]string, creds domain.EndpointCredentials) provider.StorageProvider {
	t.Helper()
	cfgMap := map[string]string{
		"account_name": srv.accountName,
		"container":    srv.container,
		"endpoint_url": srv.srv.URL,
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := azureblob.New(provider.EndpointConfig{
		ID:     "ep-azure-1",
		Name:   "Azure Test",
		Kind:   domain.ProviderAzureBlob,
		Config: cfgMap,
	}, creds, srv.transport())
	if err != nil {
		t.Fatalf("azureblob.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestContractSuiteSharedKey(t *testing.T) {
	t.Parallel()

	keyBytes, keyB64 := testSharedKeyBytes()
	srv := newMockAzureServer(t, "clouddockacct", "backups", keyBytes, "")
	p := newTestProvider(t, srv, nil, domain.EndpointCredentials{SecretKey: keyB64})

	if p.ID() != "ep-azure-1" {
		t.Fatalf("ID() = %q; want ep-azure-1", p.ID())
	}
	if p.Kind() != domain.ProviderAzureBlob {
		t.Fatalf("Kind() = %q; want %q", p.Kind(), domain.ProviderAzureBlob)
	}
	caps := p.Capabilities()
	if caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	u, _ := url.Parse(srv.srv.URL)
	wantHost := net.JoinHostPort(u.Hostname(), u.Port())
	hosts := p.AllowedHosts()
	if len(hosts) != 1 || hosts[0] != wantHost {
		t.Fatalf("AllowedHosts() = %v; want [%s]", hosts, wantHost)
	}

	providertest.RunContractSuite(t, p)

	if srv.sharedKeyVerified.Load() == 0 {
		t.Fatal("expected SharedKey signatures to be verified")
	}
}

func TestSASTokenAuth(t *testing.T) {
	t.Parallel()

	sas := "sv=2023-11-03&ss=b&srt=sco&sp=rwdlac&sig=dGVzdHNpZw%3D%3D"
	srv := newMockAzureServer(t, "clouddocksas", "archive", nil, sas)
	// Pass with leading '?' to verify normalization.
	p := newTestProvider(t, srv, nil, domain.EndpointCredentials{AccessToken: "?" + sas})

	ctx := context.Background()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping() with SAS error = %v", err)
	}

	data := []byte("sas authenticated payload")
	entry, err := p.Put(ctx, "sas/file.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("Put() with SAS error = %v", err)
	}
	if entry.Size != int64(len(data)) {
		t.Fatalf("entry.Size = %d; want %d", entry.Size, len(data))
	}

	if err := p.Move(ctx, "sas/file.txt", "sas/moved.txt"); err != nil {
		t.Fatalf("Move() with SAS error = %v", err)
	}

	rc, _, err := p.Open(ctx, "sas/moved.txt", 0)
	if err != nil {
		t.Fatalf("Open() with SAS error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("got %q; want %q", got, data)
	}

	if err := p.Delete(ctx, "sas/moved.txt", false); err != nil {
		t.Fatalf("Delete() with SAS error = %v", err)
	}
	if srv.sasVerified.Load() < 5 {
		t.Fatalf("expected >= 5 SAS-verified requests, got %d", srv.sasVerified.Load())
	}
}

func TestSignSharedKeyEdgeCases(t *testing.T) {
	t.Parallel()

	keyBytes, _ := testSharedKeyBytes()
	req, err := http.NewRequest(http.MethodPut, "https://acct.blob.core.windows.net/cont/dir/%D0%BE%D1%82%D1%87%D1%91%D1%82.txt?comp=block&blockid=YmxvY2stMA%3D%3D", bytes.NewReader([]byte("abc")))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = 3
	req.Header.Add("x-ms-meta-z", "  hello   world  ")
	req.Header.Add("x-ms-meta-a", "v1")
	req.Header.Add("x-ms-meta-a", "v2")
	req.Header.Set("Range", "bytes=0-2")

	if err := azureblob.SignSharedKey(req, "acct", keyBytes); err != nil {
		t.Fatalf("SignSharedKey() error = %v", err)
	}
	if !strings.HasPrefix(req.Header.Get("Authorization"), "SharedKey acct:") {
		t.Fatalf("unexpected Authorization header: %q", req.Header.Get("Authorization"))
	}
	if req.Header.Get("x-ms-date") == "" || req.Header.Get("x-ms-version") == "" {
		t.Fatal("expected SignSharedKey to populate x-ms-date and x-ms-version")
	}

	if err := azureblob.SignSharedKey(nil, "acct", keyBytes); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil req err = %v; want ErrInvalidInput", err)
	}
	if err := azureblob.SignSharedKey(req, "", keyBytes); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty account err = %v; want ErrInvalidInput", err)
	}
	if err := azureblob.SignSharedKey(req, "acct", nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty key err = %v; want ErrInvalidInput", err)
	}
}

func TestNextMarkerPaginationAndInvalidKeys(t *testing.T) {
	t.Parallel()

	keyBytes, keyB64 := testSharedKeyBytes()
	srv := newMockAzureServer(t, "pageacct", "data", keyBytes, "")
	srv.injectInvalidKeys = []string{"../escape.txt", "a/CON.txt", "CON.txt", "bad\\slash.txt"}

	p := newTestProvider(t, srv, map[string]string{"max_results": "2"}, domain.EndpointCredentials{SecretKey: keyB64})
	ctx := context.Background()

	wantPaths := []string{
		"a/file1.txt",
		"a/file2.txt",
		"a/sub/file3.txt",
		"b/file4.txt",
		"root1.txt",
		"root2.txt",
		"root3.txt",
	}
	for _, wp := range wantPaths {
		if _, err := p.Put(ctx, wp, strings.NewReader("payload-"+wp), int64(len("payload-"+wp)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%s) error = %v", wp, err)
		}
	}

	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List(recursive) error = %v", err)
	}
	if len(all) != len(wantPaths) {
		t.Fatalf("List(recursive) len = %d (%+v); want %d", len(all), all, len(wantPaths))
	}
	if srv.listCalls.Load() < 4 {
		t.Fatalf("expected >= 4 paginated list calls, got %d", srv.listCalls.Load())
	}

	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List(non-recursive) error = %v", err)
	}
	// Expect dirs "a", "b" and files "root1.txt", "root2.txt", "root3.txt".
	if len(top) != 5 {
		t.Fatalf("List(non-recursive) len = %d (%+v); want 5", len(top), top)
	}

	depth1, err := p.List(ctx, "a", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List(MaxDepth=1) error = %v", err)
	}
	if len(depth1) != 2 {
		t.Fatalf("List(a, MaxDepth=1) len = %d (%+v); want 2", len(depth1), depth1)
	}
}

func TestBlockListChunkedUploadAndHashes(t *testing.T) {
	t.Parallel()

	keyBytes, keyB64 := testSharedKeyBytes()
	srv := newMockAzureServer(t, "chunkacct", "blobs", keyBytes, "")
	p := newTestProvider(t, srv, map[string]string{
		"block_threshold": "512",
		"block_size":      "200",
	}, domain.EndpointCredentials{SecretKey: keyB64})

	ctx := context.Background()
	payload := bytes.Repeat([]byte("AzureBlockListChunkedData-"), 50) // 1300 bytes -> 7 blocks
	shaSum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(shaSum[:])
	md5Sum := md5.Sum(payload)
	wantMD5 := hex.EncodeToString(md5Sum[:])

	// Test unknown-size stream (-1) auto-promotes to Block List.
	entry, err := p.Put(ctx, "large/отчёт.bin", bytes.NewReader(payload), -1, provider.PutOptions{
		ContentType:    "application/octet-stream",
		ExpectedSHA256: wantSHA,
		Overwrite:      true,
	})
	if err != nil {
		t.Fatalf("Put(blocklist) error = %v", err)
	}
	if entry.Size != int64(len(payload)) {
		t.Fatalf("entry.Size = %d; want %d", entry.Size, len(payload))
	}
	if entry.Hashes.SHA256 != wantSHA || entry.Hashes.MD5 != wantMD5 || entry.Hashes.NativeAlgo != domain.HashMD5 {
		t.Fatalf("unexpected hashes: %+v", entry.Hashes)
	}
	if srv.putBlockCalls.Load() != 7 || srv.putBlockListCalls.Load() != 1 {
		t.Fatalf("putBlockCalls=%d putBlockListCalls=%d; want 7 and 1", srv.putBlockCalls.Load(), srv.putBlockListCalls.Load())
	}

	st, err := p.Stat(ctx, "large/отчёт.bin")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if st.Hashes.SHA256 != wantSHA || st.Hashes.MD5 != wantMD5 || st.Hashes.NativeAlgo != domain.HashMD5 {
		t.Fatalf("Stat hashes = %+v; want sha=%s md5=%s", st.Hashes, wantSHA, wantMD5)
	}

	rc, _, err := p.Open(ctx, "large/отчёт.bin", 0)
	if err != nil {
		t.Fatalf("Open error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("downloaded blocklist payload mismatch")
	}

	// ExpectedSHA256 mismatch rejected on both single and blocklist uploads.
	if _, err := p.Put(ctx, "bad/single.bin", bytes.NewReader([]byte("hi")), 2, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("single Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "bad/chunked.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("blocklist Put sha256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "bad/chunked.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("uncommitted bad blocklist blob should not exist; Stat err = %v", err)
	}
}

func TestMoveRangeAndDeleteInvariants(t *testing.T) {
	t.Parallel()

	keyBytes, keyB64 := testSharedKeyBytes()
	srv := newMockAzureServer(t, "opsacct", "vault", keyBytes, "")
	srv.asyncCopyPolls = 2
	p := newTestProvider(t, srv, map[string]string{"root_prefix": "tenant1"}, domain.EndpointCredentials{SecretKey: keyB64})

	ctx := context.Background()
	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	if err := p.MkdirAll(ctx, "папка/подпапка"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	dirSt, err := p.Stat(ctx, "папка/подпапка")
	if err != nil || !dirSt.IsDir {
		t.Fatalf("Stat dir = (%+v, %v); want IsDir=true", dirSt, err)
	}
	if rootSt, err := p.Stat(ctx, ""); err != nil || !rootSt.IsDir {
		t.Fatalf("Stat root = (%+v, %v); want IsDir=true", rootSt, err)
	}

	if _, err := p.Put(ctx, "папка/подпапка/исходник.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	// Overwrite=false should return ErrAlreadyExists.
	if _, err := p.Put(ctx, "папка/подпапка/исходник.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put duplicate err = %v; want ErrAlreadyExists", err)
	}

	// Range read (206 Partial Content).
	rc, entry, err := p.Open(ctx, "папка/подпапка/исходник.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	part, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(part) != "ABCDEFGHIJKLMNOPQRSTUVWXYZ" || entry.Size != int64(len(payload)) {
		t.Fatalf("Range read got %q (size=%d); want ABC... (size=%d)", part, entry.Size, len(payload))
	}

	// Range read 200 OK skip fallback.
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc2, _, err := p.Open(ctx, "папка/подпапка/исходник.txt", 10)
	if err != nil {
		t.Fatalf("Open(200 fallback) error = %v", err)
	}
	part2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(part2) != "ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
		t.Fatalf("200 fallback got %q; want ABC...", part2)
	}
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()

	// Range at EOF (416 -> empty reader).
	rcEOF, _, err := p.Open(ctx, "папка/подпапка/исходник.txt", int64(len(payload)))
	if err != nil {
		t.Fatalf("Open(EOF) error = %v", err)
	}
	eofBytes, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofBytes) != 0 {
		t.Fatalf("expected empty EOF read, got %d bytes", len(eofBytes))
	}

	// Move with async copy polling + Cyrillic names.
	if err := p.Move(ctx, "папка/подпапка/исходник.txt", "папка/подпапка/перемещённый.txt"); err != nil {
		t.Fatalf("Move() error = %v", err)
	}
	if _, err := p.Stat(ctx, "папка/подпапка/исходник.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path should be gone; Stat err = %v", err)
	}
	if err := p.Move(ctx, "папка/подпапка/перемещённый.txt", "папка/подпапка/перемещённый.txt"); err != nil {
		t.Fatalf("Move(same path) error = %v", err)
	}
	if err := p.Move(ctx, "", "a.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty) err = %v; want ErrInvalidInput", err)
	}

	// CRITICAL SECURITY INVARIANTS for Delete:
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(root, recursive=true) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "/", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(/, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "папка/подпапка", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty dir, recursive=false) err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "nonexistent.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v; want ErrNotFound", err)
	}

	// Delete empty virtual directory marker with !recursive succeeds.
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

	// Recursive delete wipes subtree safely.
	if err := p.Delete(ctx, "папка", true); err != nil {
		t.Fatalf("Delete(recursive=true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "папка/подпапка/перемещённый.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected file removed after recursive delete; Stat err = %v", err)
	}
}

func TestNewConfigValidationAndErrorMapping(t *testing.T) {
	t.Parallel()

	keyBytes, keyB64 := testSharedKeyBytes()
	srv := newMockAzureServer(t, "valacct", "c1", keyBytes, "")
	tr := srv.transport()

	validCfg := func(overrides map[string]string) provider.EndpointConfig {
		m := map[string]string{
			"account_name": "valacct",
			"container":    "c1",
		}
		for k, v := range overrides {
			m[k] = v
		}
		return provider.EndpointConfig{ID: "ep1", Kind: domain.ProviderAzureBlob, Config: m}
	}
	validCreds := domain.EndpointCredentials{SecretKey: keyB64}

	// Default endpoint_url generates exact https://<account>.blob.core.windows.net:443 AllowedHosts.
	pDef, err := azureblob.New(validCfg(nil), validCreds, tr)
	if err != nil {
		t.Fatalf("New(default endpoint) error = %v", err)
	}
	if got := pDef.AllowedHosts(); len(got) != 1 || got[0] != "valacct.blob.core.windows.net:443" {
		t.Fatalf("default AllowedHosts = %v", got)
	}

	cases := []struct {
		name  string
		cfg   provider.EndpointConfig
		creds domain.EndpointCredentials
		tr    provider.NetTransport
	}{
		{"nil transport", validCfg(nil), validCreds, nil},
		{"missing account", validCfg(map[string]string{"account_name": ""}), validCreds, tr},
		{"bad container", validCfg(map[string]string{"container": "../bad"}), validCreds, tr},
		{"bad endpoint", validCfg(map[string]string{"endpoint_url": "ftp://bad"}), validCreds, tr},
		{"bad root_prefix", validCfg(map[string]string{"root_prefix": "../escape"}), validCreds, tr},
		{"bad block_threshold", validCfg(map[string]string{"block_threshold": "-5"}), validCreds, tr},
		{"bad block_size", validCfg(map[string]string{"block_size": "abc"}), validCreds, tr},
		{"bad max_results", validCfg(map[string]string{"max_results": "99999"}), validCreds, tr},
		{"bad base64 key", validCfg(nil), domain.EndpointCredentials{SecretKey: "%%%not-base64%%%"}, tr},
		{"missing creds", validCfg(nil), domain.EndpointCredentials{}, tr},
	}
	for _, tc := range cases {
		if _, err := azureblob.New(tc.cfg, tc.creds, tc.tr); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}

	// Error mapping checks.
	p := newTestProvider(t, srv, nil, validCreds)
	ctx := context.Background()
	for _, ec := range []struct {
		status int
		code   string
		target error
	}{
		{http.StatusNotFound, "ContainerNotFound", domain.ErrNotFound},
		{http.StatusConflict, "BlobAlreadyExists", domain.ErrAlreadyExists},
		{http.StatusBadRequest, "InvalidHeaderValue", domain.ErrInvalidInput},
		{http.StatusForbidden, "AuthorizationFailure", nil},
		{http.StatusInternalServerError, "InternalError", nil},
	} {
		srv.mu.Lock()
		srv.failNextStatus = ec.status
		srv.failNextCode = ec.code
		srv.mu.Unlock()
		err := p.Ping(ctx)
		if err == nil {
			t.Fatalf("status %d: expected error", ec.status)
		}
		if ec.target != nil && !errors.Is(err, ec.target) {
			t.Fatalf("status %d (%s): err = %v; want %v", ec.status, ec.code, err, ec.target)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAzureBlobAuditRegressions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("sas_sig_scrubbed_from_network_errors", func(t *testing.T) {
		t.Parallel()
		const secretSig = "SUPERSECRETSIGNATURE12345"
		sas := "sv=2023-11-03&ss=b&srt=sco&sp=rwdlac&sig=" + secretSig
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: connection refused")
		})
		p, err := azureblob.New(provider.EndpointConfig{
			ID:   "ep-sas-leak",
			Kind: domain.ProviderAzureBlob,
			Config: map[string]string{
				"account_name": "acct",
				"container":    "cont",
				"endpoint_url": "https://acct.blob.core.windows.net",
			},
		}, domain.EndpointCredentials{AccessToken: sas}, &testTransport{rt: rt})
		if err != nil {
			t.Fatalf("azureblob.New error = %v", err)
		}
		defer p.Close()

		calls := []error{
			p.Ping(ctx),
			func() error { _, err := p.Stat(ctx, "a.txt"); return err }(),
			func() error { _, err := p.List(ctx, "", provider.ListOptions{}); return err }(),
			func() error { _, _, err := p.Open(ctx, "a.txt", 0); return err }(),
			func() error {
				_, err := p.Put(ctx, "a.txt", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true})
				return err
			}(),
			p.MkdirAll(ctx, "dir"),
			p.Delete(ctx, "a.txt", false),
			p.Move(ctx, "a.txt", "b.txt"),
		}
		for i, callErr := range calls {
			if callErr == nil {
				t.Fatalf("call %d: expected network error, got nil", i)
			}
			if strings.Contains(callErr.Error(), secretSig) || strings.Contains(callErr.Error(), "sig=") {
				t.Fatalf("call %d leaked SAS signature in error: %v", i, callErr)
			}
		}
	})

	t.Run("empty_copy_status_fails_and_never_deletes_source", func(t *testing.T) {
		t.Parallel()
		keyBytes, keyB64 := testSharedKeyBytes()
		srv := newMockAzureServer(t, "copyacct", "vault", keyBytes, "")
		p := newTestProvider(t, srv, nil, domain.EndpointCredentials{SecretKey: keyB64})

		if _, err := p.Put(ctx, "src.txt", strings.NewReader("precious"), 8, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}

		// Case 1: HEAD poll during async copy returns empty x-ms-copy-status -> MUST fail and keep src.txt!
		srv.mu.Lock()
		srv.asyncCopyPolls = 1
		srv.omitCopyStatusOnHead = true
		srv.mu.Unlock()

		if err := p.Move(ctx, "src.txt", "dst1.txt"); err == nil {
			t.Fatal("expected error when poll HEAD omits x-ms-copy-status, got nil")
		}
		if _, err := p.Stat(ctx, "src.txt"); err != nil {
			t.Fatalf("source blob was deleted despite missing copy status! Stat err = %v", err)
		}

		// Case 2: Initial PUT copy returns empty x-ms-copy-status -> MUST fail and keep src.txt!
		srv.mu.Lock()
		srv.asyncCopyPolls = 0
		srv.omitCopyStatusOnHead = false
		srv.omitCopyStatusOnPut = true
		srv.mu.Unlock()

		if err := p.Move(ctx, "src.txt", "dst2.txt"); err == nil {
			t.Fatal("expected error when initial PUT copy omits x-ms-copy-status, got nil")
		}
		if _, err := p.Stat(ctx, "src.txt"); err != nil {
			t.Fatalf("source blob was deleted despite missing initial copy status! Stat err = %v", err)
		}
	})

	t.Run("recursive_delete_missing_returns_ErrNotFound_and_negative_offset_rejected", func(t *testing.T) {
		t.Parallel()
		keyBytes, keyB64 := testSharedKeyBytes()
		srv := newMockAzureServer(t, "delacct", "vault", keyBytes, "")
		p := newTestProvider(t, srv, nil, domain.EndpointCredentials{SecretKey: keyB64})

		if err := p.Delete(ctx, "does/not/exist", true); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Delete(missing, recursive=true) err = %v; want ErrNotFound", err)
		}
		if _, err := p.Put(ctx, "f.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put error = %v", err)
		}
		if _, _, err := p.Open(ctx, "f.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Open(offset=-1) err = %v; want ErrInvalidInput", err)
		}

		// Opening a virtual directory with offset > 0 must return ErrInvalidInput (not empty stream).
		if err := p.MkdirAll(ctx, "vdir"); err != nil {
			t.Fatalf("MkdirAll error = %v", err)
		}
		if _, _, err := p.Open(ctx, "vdir", 10); !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("Open(vdir, 10) err = %v; want ErrNotFound or ErrInvalidInput", err)
		}

		// validateIdentifier rejects :, @, *
		for _, bad := range []string{"bad:name", "bad@name", "bad*name"} {
			if _, err := azureblob.New(provider.EndpointConfig{
				ID:     "ep-bad-id",
				Kind:   domain.ProviderAzureBlob,
				Config: map[string]string{"account_name": bad, "container": "ok"},
			}, domain.EndpointCredentials{SecretKey: keyB64}, srv.transport()); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("account_name %q err = %v; want ErrInvalidInput", bad, err)
			}
			if _, err := azureblob.New(provider.EndpointConfig{
				ID:     "ep-bad-c",
				Kind:   domain.ProviderAzureBlob,
				Config: map[string]string{"account_name": "ok", "container": bad},
			}, domain.EndpointCredentials{SecretKey: keyB64}, srv.transport()); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("container %q err = %v; want ErrInvalidInput", bad, err)
			}
		}
	})
}
