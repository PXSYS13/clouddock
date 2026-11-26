package s3_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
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
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/provider/s3"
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

type mockObject struct {
	data        []byte
	etag        string
	modTime     time.Time
	contentType string
	metaSHA256  string
}

type mockUpload struct {
	key         string
	contentType string
	metaSHA256  string
	parts       map[int][]byte
}

type mockS3Server struct {
	mu           sync.Mutex
	srv          *httptest.Server
	bucket       string
	region       string
	accessKey    string
	secretKey    string
	objects      map[string]*mockObject
	uploads      map[string]*mockUpload
	abortedIDs   []string
	nextUploadID int

	sigVerified atomic.Int64
	listCalls   atomic.Int64
	partCalls   atomic.Int64

	injectBadListKey string
	failUploadPart   int
	ignoreRange      bool
}

func newMockS3Server(t *testing.T, bucket, region, accessKey, secretKey string) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		bucket:    bucket,
		region:    region,
		accessKey: accessKey,
		secretKey: secretKey,
		objects:   make(map[string]*mockObject),
		uploads:   make(map[string]*mockUpload),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockS3Server) transport() provider.NetTransport {
	return &testTransport{rt: m.srv.Client().Transport}
}

func (m *mockS3Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeS3XMLError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	if err := m.verifySigV4(r, body); err != nil {
		writeS3XMLError(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
		return
	}
	m.sigVerified.Add(1)

	// Path-style routing: /<bucket> or /<bucket>/<key>
	// Virtual-hosted routing: Host starts with <bucket>.
	var bucket, key string
	if strings.HasPrefix(r.Host, m.bucket+".") {
		bucket = m.bucket
		key = strings.TrimPrefix(r.URL.Path, "/")
	} else {
		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		bucket, key, _ = strings.Cut(trimmed, "/")
	}
	if bucket != m.bucket {
		writeS3XMLError(w, http.StatusNotFound, "NoSuchBucket", "bucket not found")
		return
	}

	q := r.URL.Query()
	switch {
	case key == "" && r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
	case key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2":
		m.handleListV2(w, q)
	case key != "" && r.Method == http.MethodPost && q.Has("uploads"):
		m.handleInitiateMultipart(w, r, key)
	case key != "" && r.Method == http.MethodPut && q.Get("uploadId") != "":
		m.handleUploadPart(w, key, q, body)
	case key != "" && r.Method == http.MethodPost && q.Get("uploadId") != "":
		m.handleCompleteMultipart(w, key, q.Get("uploadId"), body)
	case key != "" && r.Method == http.MethodDelete && q.Get("uploadId") != "":
		m.handleAbortMultipart(w, q.Get("uploadId"))
	case key != "" && r.Method == http.MethodHead:
		m.handleHeadObject(w, key)
	case key != "" && r.Method == http.MethodGet:
		m.handleGetObject(w, r, key)
	case key != "" && r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
		m.handleCopyObject(w, r, key)
	case key != "" && r.Method == http.MethodPut:
		m.handlePutObject(w, r, key, body)
	case key != "" && r.Method == http.MethodDelete:
		m.handleDeleteObject(w, key)
	default:
		writeS3XMLError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported operation")
	}
}

func (m *mockS3Server) verifySigV4(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, prefix) {
		return fmt.Errorf("missing AWS4-HMAC-SHA256 prefix: %q", auth)
	}
	parts := strings.Split(strings.TrimPrefix(auth, prefix), ",")
	fields := make(map[string]string, 3)
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok {
			fields[k] = v
		}
	}
	cred := fields["Credential"]
	signedHeaders := fields["SignedHeaders"]
	gotSig := fields["Signature"]
	if cred == "" || signedHeaders == "" || gotSig == "" {
		return errors.New("incomplete Authorization header")
	}

	credParts := strings.Split(cred, "/")
	if len(credParts) != 5 {
		return fmt.Errorf("invalid Credential scope %q", cred)
	}
	ak, dateStamp, region, service, reqType := credParts[0], credParts[1], credParts[2], credParts[3], credParts[4]
	if ak != m.accessKey || region != m.region || service != "s3" || reqType != "aws4_request" {
		return fmt.Errorf("credential mismatch: %q", cred)
	}

	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" || !strings.HasPrefix(amzDate, dateStamp+"T") {
		return fmt.Errorf("invalid X-Amz-Date %q", amzDate)
	}

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	bodySum := sha256.Sum256(body)
	wantPayloadHash := hex.EncodeToString(bodySum[:])
	if payloadHash != wantPayloadHash {
		return fmt.Errorf("payload hash mismatch: header=%s actual=%s", payloadHash, wantPayloadHash)
	}

	// Recompute Canonical URI using RFC 3986 encoding of decoded request path.
	canonicalURI := testEncodeS3Path(r.URL.Path)
	canonicalQuery := testCanonicalQuery(r.URL.RawQuery)

	hdrNames := strings.Split(signedHeaders, ";")
	var canonHeaders strings.Builder
	for _, name := range hdrNames {
		if name == "host" {
			canonHeaders.WriteString("host:")
			canonHeaders.WriteString(strings.ToLower(strings.TrimSpace(r.Host)))
			canonHeaders.WriteByte('\n')
			continue
		}
		vals := r.Header.Values(name)
		if len(vals) == 0 {
			return fmt.Errorf("signed header %q missing from request", name)
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = strings.Join(strings.Fields(v), " ")
		}
		canonHeaders.WriteString(name)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.Join(cleaned, ","))
		canonHeaders.WriteByte('\n')
	}

	canonicalRequest := strings.Join([]string{
		r.Method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := testHMAC([]byte("AWS4"+m.secretKey), dateStamp)
	kRegion := testHMAC(kDate, region)
	kService := testHMAC(kRegion, "s3")
	kSigning := testHMAC(kService, "aws4_request")
	wantSig := hex.EncodeToString(testHMAC(kSigning, stringToSign))

	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
		return fmt.Errorf("signature mismatch\ngot:  %s\nwant: %s\ncanonicalRequest:\n%s", gotSig, wantSig, canonicalRequest)
	}
	return nil
}

func (m *mockS3Server) handleListV2(w http.ResponseWriter, q url.Values) {
	m.listCalls.Add(1)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	token := q.Get("continuation-token")
	maxKeys := 1000
	if mk := q.Get("max-keys"); mk != "" {
		if v, err := strconv.Atoi(mk); err == nil && v > 0 {
			maxKeys = v
		}
	}

	m.mu.Lock()
	keys := make([]string, 0, len(m.objects))
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	if m.injectBadListKey != "" {
		keys = append(keys, m.injectBadListKey)
	}
	sort.Strings(keys)

	type item struct {
		isPrefix bool
		key      string
		obj      *mockObject
	}
	var all []item
	seenPrefixes := make(map[string]struct{})
	for _, k := range keys {
		if delimiter != "" {
			rest := strings.TrimPrefix(k, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := prefix + rest[:idx+len(delimiter)]
				if _, ok := seenPrefixes[cp]; !ok {
					seenPrefixes[cp] = struct{}{}
					all = append(all, item{isPrefix: true, key: cp})
				}
				continue
			}
		}
		obj := m.objects[k]
		if obj == nil {
			obj = &mockObject{modTime: time.Now().UTC()}
		}
		all = append(all, item{key: k, obj: obj})
	}
	m.mu.Unlock()

	start := 0
	if token != "" {
		if idx, err := strconv.Atoi(token); err == nil && idx >= 0 && idx <= len(all) {
			start = idx
		}
	}
	end := start + maxKeys
	isTruncated := false
	nextToken := ""
	if end < len(all) {
		isTruncated = true
		nextToken = strconv.Itoa(end)
	} else {
		end = len(all)
	}

	var xmlBuf strings.Builder
	xmlBuf.WriteString(xml.Header)
	xmlBuf.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	fmt.Fprintf(&xmlBuf, "<Name>%s</Name><Prefix>%s</Prefix><KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys><IsTruncated>%t</IsTruncated>",
		escapeXML(m.bucket), escapeXML(prefix), end-start, maxKeys, isTruncated)
	if nextToken != "" {
		fmt.Fprintf(&xmlBuf, "<NextContinuationToken>%s</NextContinuationToken>", escapeXML(nextToken))
	}
	for _, it := range all[start:end] {
		if it.isPrefix {
			fmt.Fprintf(&xmlBuf, "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", escapeXML(it.key))
		} else {
			fmt.Fprintf(&xmlBuf, "<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>&quot;%s&quot;</ETag><Size>%d</Size></Contents>",
				escapeXML(it.key), it.obj.modTime.UTC().Format(time.RFC3339), escapeXML(it.obj.etag), len(it.obj.data))
		}
	}
	xmlBuf.WriteString(`</ListBucketResult>`)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, xmlBuf.String())
}

func (m *mockS3Server) handleHeadObject(w http.ResponseWriter, key string) {
	m.mu.Lock()
	obj, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	setObjectHeaders(w, obj)
	w.WriteHeader(http.StatusOK)
}

func (m *mockS3Server) handleGetObject(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	obj, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		writeS3XMLError(w, http.StatusNotFound, "NoSuchKey", "key not found")
		return
	}
	setObjectHeaders(w, obj)
	m.mu.Lock()
	ignoreRng := m.ignoreRange
	m.mu.Unlock()
	if rng := r.Header.Get("Range"); !ignoreRng && strings.HasPrefix(rng, "bytes=") {
		spec := strings.TrimPrefix(rng, "bytes=")
		startStr, _, _ := strings.Cut(spec, "-")
		offset, err := strconv.ParseInt(startStr, 10, 64)
		if err != nil || offset < 0 || offset >= int64(len(obj.data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := obj.data[offset:]
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(obj.data)-1, len(obj.data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(obj.data)
}

func (m *mockS3Server) handlePutObject(w http.ResponseWriter, r *http.Request, key string, body []byte) {
	sum := md5.Sum(body)
	etag := hex.EncodeToString(sum[:])
	obj := &mockObject{
		data:        bytes.Clone(body),
		etag:        etag,
		modTime:     time.Now().UTC().Truncate(time.Second),
		contentType: r.Header.Get("Content-Type"),
		metaSHA256:  r.Header.Get("X-Amz-Meta-Sha256"),
	}
	m.mu.Lock()
	m.objects[key] = obj
	m.mu.Unlock()
	w.Header().Set("ETag", `"`+etag+`"`)
	w.WriteHeader(http.StatusOK)
}

func (m *mockS3Server) handleCopyObject(w http.ResponseWriter, r *http.Request, dstKey string) {
	rawSrc := r.Header.Get("X-Amz-Copy-Source")
	unescaped, err := url.PathUnescape(rawSrc)
	if err != nil {
		writeS3XMLError(w, http.StatusBadRequest, "InvalidArgument", "bad copy source")
		return
	}
	trimmed := strings.TrimPrefix(unescaped, "/")
	srcBucket, srcKey, _ := strings.Cut(trimmed, "/")
	if srcBucket != m.bucket {
		writeS3XMLError(w, http.StatusNotFound, "NoSuchBucket", "source bucket not found")
		return
	}

	m.mu.Lock()
	src, ok := m.objects[srcKey]
	if !ok {
		m.mu.Unlock()
		writeS3XMLError(w, http.StatusNotFound, "NoSuchKey", "source key not found")
		return
	}
	cp := *src
	cp.data = bytes.Clone(src.data)
	cp.modTime = time.Now().UTC().Truncate(time.Second)
	m.objects[dstKey] = &cp
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `%s<CopyObjectResult><ETag>&quot;%s&quot;</ETag><LastModified>%s</LastModified></CopyObjectResult>`,
		xml.Header, escapeXML(cp.etag), cp.modTime.Format(time.RFC3339))
}

func (m *mockS3Server) handleDeleteObject(w http.ResponseWriter, key string) {
	m.mu.Lock()
	delete(m.objects, key)
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockS3Server) handleInitiateMultipart(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	m.nextUploadID++
	id := fmt.Sprintf("upload-%d", m.nextUploadID)
	m.uploads[id] = &mockUpload{
		key:         key,
		contentType: r.Header.Get("Content-Type"),
		metaSHA256:  r.Header.Get("X-Amz-Meta-Sha256"),
		parts:       make(map[int][]byte),
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `%s<InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`,
		xml.Header, escapeXML(m.bucket), escapeXML(key), escapeXML(id))
}

func (m *mockS3Server) handleUploadPart(w http.ResponseWriter, key string, q url.Values, body []byte) {
	m.partCalls.Add(1)
	uploadID := q.Get("uploadId")
	partNum, err := strconv.Atoi(q.Get("partNumber"))
	if err != nil || partNum < 1 {
		writeS3XMLError(w, http.StatusBadRequest, "InvalidArgument", "bad partNumber")
		return
	}

	m.mu.Lock()
	if m.failUploadPart == partNum {
		m.mu.Unlock()
		writeS3XMLError(w, http.StatusInternalServerError, "InternalError", "injected part failure")
		return
	}
	up, ok := m.uploads[uploadID]
	if !ok || up.key != key {
		m.mu.Unlock()
		writeS3XMLError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	up.parts[partNum] = bytes.Clone(body)
	m.mu.Unlock()

	sum := md5.Sum(body)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	w.WriteHeader(http.StatusOK)
}

func (m *mockS3Server) handleCompleteMultipart(w http.ResponseWriter, key, uploadID string, body []byte) {
	var req struct {
		Parts []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.Unmarshal(body, &req); err != nil {
		writeS3XMLError(w, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}

	m.mu.Lock()
	up, ok := m.uploads[uploadID]
	if !ok || up.key != key {
		m.mu.Unlock()
		writeS3XMLError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	var assembled bytes.Buffer
	for _, p := range req.Parts {
		chunk, exists := up.parts[p.PartNumber]
		if !exists {
			m.mu.Unlock()
			writeS3XMLError(w, http.StatusBadRequest, "InvalidPart", "missing part")
			return
		}
		assembled.Write(chunk)
	}
	data := assembled.Bytes()
	sum := md5.Sum(data)
	etag := fmt.Sprintf("%s-%d", hex.EncodeToString(sum[:]), len(req.Parts))
	m.objects[key] = &mockObject{
		data:        data,
		etag:        etag,
		modTime:     time.Now().UTC().Truncate(time.Second),
		contentType: up.contentType,
		metaSHA256:  up.metaSHA256,
	}
	delete(m.uploads, uploadID)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `%s<CompleteMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><ETag>&quot;%s&quot;</ETag></CompleteMultipartUploadResult>`,
		xml.Header, escapeXML(m.bucket), escapeXML(key), escapeXML(etag))
}

func (m *mockS3Server) handleAbortMultipart(w http.ResponseWriter, uploadID string) {
	m.mu.Lock()
	delete(m.uploads, uploadID)
	m.abortedIDs = append(m.abortedIDs, uploadID)
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func setObjectHeaders(w http.ResponseWriter, obj *mockObject) {
	w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
	w.Header().Set("Last-Modified", obj.modTime.UTC().Format(http.TimeFormat))
	w.Header().Set("ETag", `"`+obj.etag+`"`)
	if obj.contentType != "" {
		w.Header().Set("Content-Type", obj.contentType)
	}
	if obj.metaSHA256 != "" {
		w.Header().Set("X-Amz-Meta-Sha256", obj.metaSHA256)
	}
}

func writeS3XMLError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `%s<Error><Code>%s</Code><Message>%s</Message></Error>`, xml.Header, escapeXML(code), escapeXML(msg))
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func testEncodeS3Path(p string) string {
	if p == "" {
		return "/"
	}
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == '/' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		}
	}
	return b.String()
}

func testEncodeQueryComp(s string) string {
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		}
	}
	return b.String()
}

func testCanonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	vals, _ := url.ParseQuery(raw)
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range vals {
		ek := testEncodeQueryComp(k)
		for _, v := range vs {
			pairs = append(pairs, kv{ek, testEncodeQueryComp(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func testHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func newTestProvider(t *testing.T, srv *mockS3Server, extraCfg map[string]string) provider.StorageProvider {
	t.Helper()
	cfgMap := map[string]string{
		"endpoint_url": srv.srv.URL,
		"region":       srv.region,
		"bucket":       srv.bucket,
		"path_style":   "true",
	}
	for k, v := range extraCfg {
		cfgMap[k] = v
	}
	p, err := s3.New(
		provider.EndpointConfig{
			ID:     "ep-s3-1",
			Name:   "Test S3",
			Kind:   domain.ProviderS3,
			Config: cfgMap,
		},
		domain.EndpointCredentials{
			AccessKey: srv.accessKey,
			SecretKey: srv.secretKey,
		},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("s3.New() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestContractSuite(t *testing.T) {
	t.Parallel()
	srv := newMockS3Server(t, "clouddock-test", "ru-central1", "AKIA_TEST_KEY", "SECRET_TEST_KEY_12345")
	p := newTestProvider(t, srv, nil)

	if p.ID() != "ep-s3-1" || p.Kind() != domain.ProviderS3 {
		t.Fatalf("unexpected identity: %s %s", p.ID(), p.Kind())
	}
	caps := p.Capabilities()
	if caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	providertest.RunContractSuite(t, p)

	if srv.sigVerified.Load() == 0 {
		t.Fatal("expected cryptographic SigV4 verification on requests")
	}

	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 {
		t.Fatalf("Quota = %+v; want TotalBytes=-1 FreeBytes=-1", q)
	}
}

func TestSignRequestDirect(t *testing.T) {
	t.Parallel()

	// Official AWS S3 SigV4 GET Object test vector (AWS documentation example).
	// Key: AKIAIOSFODNN7EXAMPLE / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
	// Region: us-east-1, Host: examplebucket.s3.amazonaws.com, Date: 20130524T000000Z
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest error = %v", err)
	}
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	s3.SignRequest(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", s3.EmptyPayloadHash, now)

	// Independently verify canonical request and expected AWS4-HMAC-SHA256 signature.
	wantAuthPrefix := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
	gotAuth := req.Header.Get("Authorization")
	if !strings.HasPrefix(gotAuth, wantAuthPrefix) {
		t.Fatalf("Authorization = %q; want prefix %q", gotAuth, wantAuthPrefix)
	}
	if req.Header.Get("X-Amz-Date") != "20130524T000000Z" {
		t.Fatalf("X-Amz-Date = %q", req.Header.Get("X-Amz-Date"))
	}
	if req.Header.Get("X-Amz-Content-Sha256") != s3.EmptyPayloadHash {
		t.Fatalf("X-Amz-Content-Sha256 = %q", req.Header.Get("X-Amz-Content-Sha256"))
	}

	// Verify Cyrillic path + valueless query parameter (?uploads) + x-amz-meta header.
	req2, err := http.NewRequest(http.MethodPost, "https://storage.yandexcloud.net/my-bucket/папка/отчёт+2026~1.txt?uploads&z=1&a=hello%20world", nil)
	if err != nil {
		t.Fatalf("NewRequest error = %v", err)
	}
	req2.Header.Set("X-Amz-Meta-Sha256", "  abc123  ")
	s3.SignRequest(req2, "AK_RU", "SK_RU", "ru-central1", "", now)

	auth2 := req2.Header.Get("Authorization")
	if !strings.Contains(auth2, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-sha256") {
		t.Fatalf("expected x-amz-meta-sha256 in SignedHeaders, got %q", auth2)
	}

	// Verify via mock server verifier directly.
	verifier := &mockS3Server{accessKey: "AK_RU", secretKey: "SK_RU", region: "ru-central1"}
	if err := verifier.verifySigV4(req2, nil); err != nil {
		t.Fatalf("verifySigV4 failed on Cyrillic + ?uploads request: %v", err)
	}
}

func TestListObjectsV2Pagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockS3Server(t, "paged-bucket", "us-east-1", "AK1", "SK1")
	p := newTestProvider(t, srv, map[string]string{"max_keys": "2"})

	files := []string{
		"a.txt",
		"b.txt",
		"dir1/c.txt",
		"dir1/sub/d.txt",
		"dir2/e.txt",
	}
	for _, f := range files {
		if _, err := p.Put(ctx, f, strings.NewReader("payload-"+f), int64(len("payload-"+f)), provider.PutOptions{Overwrite: true}); err != nil {
			t.Fatalf("Put(%q) error = %v", f, err)
		}
	}

	// Recursive listing with max_keys=2 must span >= 3 pages and return all 5 files.
	srv.listCalls.Store(0)
	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("List recursive len = %d; want 5; got %+v", len(all), all)
	}
	if srv.listCalls.Load() < 3 {
		t.Fatalf("expected >= 3 paginated ListObjectsV2 requests, got %d", srv.listCalls.Load())
	}

	// Non-recursive listing returns a.txt, b.txt, dir1 (dir), dir2 (dir) via delimiter=/.
	srv.listCalls.Store(0)
	top, err := p.List(ctx, "", provider.ListOptions{Recursive: false})
	if err != nil {
		t.Fatalf("List non-recursive error = %v", err)
	}
	if len(top) != 4 {
		t.Fatalf("List non-recursive len = %d; want 4; got %+v", len(top), top)
	}
	if srv.listCalls.Load() < 2 {
		t.Fatalf("expected >= 2 paginated non-recursive requests, got %d", srv.listCalls.Load())
	}
	dirCount := 0
	for _, e := range top {
		if e.IsDir {
			dirCount++
		}
	}
	if dirCount != 2 {
		t.Fatalf("expected 2 CommonPrefixes dirs, got %d (%+v)", dirCount, top)
	}

	// Recursive with MaxDepth=2 excludes dir1/sub/d.txt (depth 3).
	depth2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range depth2 {
		if e.Path == "dir1/sub/d.txt" {
			t.Fatalf("MaxDepth=2 should not include %q", e.Path)
		}
	}
}

type failAfterReader struct {
	data      []byte
	offset    int
	failAfter int
	err       error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.offset >= f.failAfter {
		return 0, f.err
	}
	rem := f.failAfter - f.offset
	if len(p) > rem {
		p = p[:rem]
	}
	if f.offset+len(p) > len(f.data) {
		p = p[:len(f.data)-f.offset]
	}
	n := copy(p, f.data[f.offset:])
	f.offset += n
	return n, nil
}

func TestMultipartUploadAndAbort(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockS3Server(t, "mp-bucket", "eu-west-1", "AK_MP", "SK_MP")
	p := newTestProvider(t, srv, map[string]string{
		"multipart_threshold": "16384", // 16 KiB
	})

	// 1. Successful 40 KiB multipart upload (known size) -> 3 parts (16 KiB + 16 KiB + 8 KiB).
	payload := make([]byte, 40*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	entry, err := p.Put(ctx, "archives/большой.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantHex,
		ContentType:    "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("Put multipart error = %v", err)
	}
	if entry.Size != int64(len(payload)) || entry.Hashes.SHA256 != wantHex {
		t.Fatalf("unexpected multipart entry: %+v", entry)
	}
	if srv.partCalls.Load() != 3 {
		t.Fatalf("expected 3 multipart upload parts, got %d", srv.partCalls.Load())
	}

	// Verify content round-trip and Range read.
	rc, st, err := p.Open(ctx, "archives/большой.bin", 1024)
	if err != nil {
		t.Fatalf("Open range error = %v", err)
	}
	gotSlice, _ := io.ReadAll(rc)
	_ = rc.Close()
	if st.Size != int64(len(payload)) {
		t.Fatalf("Open range entry.Size = %d; want %d", st.Size, len(payload))
	}
	if !bytes.Equal(gotSlice, payload[1024:]) {
		t.Fatal("range download mismatch")
	}

	// Verify Stat returns X-Amz-Meta-Sha256.
	statEntry, err := p.Stat(ctx, "archives/большой.bin")
	if err != nil {
		t.Fatalf("Stat error = %v", err)
	}
	if statEntry.Hashes.SHA256 != wantHex {
		t.Fatalf("Stat SHA256 = %q; want %q", statEntry.Hashes.SHA256, wantHex)
	}

	// 2. Unknown size (-1) stream larger than threshold automatically promotes to multipart.
	srv.partCalls.Store(0)
	if _, err := p.Put(ctx, "archives/unknown-size.bin", bytes.NewReader(payload), -1, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put unknown-size multipart error = %v", err)
	}
	if srv.partCalls.Load() != 3 {
		t.Fatalf("expected 3 parts for unknown-size stream, got %d", srv.partCalls.Load())
	}

	// 3. Mid-stream read error after 20 KiB must abort multipart upload via DELETE ?uploadId=...
	injectedErr := errors.New("disk read I/O failure")
	badReader := &failAfterReader{data: payload, failAfter: 20 * 1024, err: injectedErr}
	_, err = p.Put(ctx, "archives/broken.bin", badReader, int64(len(payload)), provider.PutOptions{Overwrite: true})
	if !errors.Is(err, injectedErr) {
		t.Fatalf("Put mid-stream error = %v; want %v", err, injectedErr)
	}
	srv.mu.Lock()
	abortedCount := len(srv.abortedIDs)
	remainingUploads := len(srv.uploads)
	srv.mu.Unlock()
	if abortedCount != 1 || remainingUploads != 0 {
		t.Fatalf("expected 1 aborted upload and 0 lingering uploads; got aborted=%d remaining=%d", abortedCount, remainingUploads)
	}

	// 4. SHA-256 mismatch on multipart upload also aborts.
	_, err = p.Put(ctx, "archives/badhash.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad ExpectedSHA256 err = %v; want ErrInvalidInput", err)
	}
	srv.mu.Lock()
	abortedCount = len(srv.abortedIDs)
	remainingUploads = len(srv.uploads)
	srv.mu.Unlock()
	if abortedCount != 2 || remainingUploads != 0 {
		t.Fatalf("expected 2 aborted uploads and 0 lingering; got aborted=%d remaining=%d", abortedCount, remainingUploads)
	}

	// 5. Part upload server error also triggers abort.
	srv.mu.Lock()
	srv.failUploadPart = 2
	srv.mu.Unlock()
	_, err = p.Put(ctx, "archives/partfail.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true})
	if err == nil {
		t.Fatal("expected part upload failure error")
	}
	srv.mu.Lock()
	srv.failUploadPart = 0
	abortedCount = len(srv.abortedIDs)
	remainingUploads = len(srv.uploads)
	srv.mu.Unlock()
	if abortedCount != 3 || remainingUploads != 0 {
		t.Fatalf("expected 3 aborted uploads and 0 lingering; got aborted=%d remaining=%d", abortedCount, remainingUploads)
	}
}

func TestCyrillicMoveRootPrefixAndRecursiveDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockS3Server(t, "cyrillic-bucket", "ru-central1", "AK_CYR", "SK_CYR")
	p := newTestProvider(t, srv, map[string]string{"root_prefix": "клиент/бэкап"})

	if err := p.MkdirAll(ctx, "документы/2026"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	stDir, err := p.Stat(ctx, "документы/2026")
	if err != nil || !stDir.IsDir {
		t.Fatalf("Stat dir = %+v, err = %v; want IsDir=true", stDir, err)
	}

	content := []byte("содержимое файла с кириллицей")
	if _, err := p.Put(ctx, "документы/2026/отчёт финал.txt", bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Move Cyrillic object.
	if err := p.Move(ctx, "документы/2026/отчёт финал.txt", "архив/переименованный файл.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "документы/2026/отчёт финал.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat old path after Move err = %v; want ErrNotFound", err)
	}
	rc, _, err := p.Open(ctx, "архив/переименованный файл.txt", 0)
	if err != nil {
		t.Fatalf("Open moved file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, content) {
		t.Fatalf("moved content mismatch: got %q want %q", got, content)
	}

	// Offset >= size returns empty reader without error.
	rcEOF, _, err := p.Open(ctx, "архив/переименованный файл.txt", int64(len(content)+10))
	if err != nil {
		t.Fatalf("Open past EOF error = %v", err)
	}
	empty, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(empty) != 0 {
		t.Fatalf("expected 0 bytes past EOF, got %d", len(empty))
	}

	// Recursive delete removes nested tree.
	if err := p.Delete(ctx, "архив", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "архив/переименованный файл.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}
}

func TestErrorMappingAllowedHostsAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := newMockS3Server(t, "err-bucket", "us-east-1", "AK_OK", "SK_OK")

	// 1. Wrong SecretKey -> HTTP 403 SignatureDoesNotMatch.
	badCredsProvider, err := s3.New(
		provider.EndpointConfig{
			ID:   "ep-bad",
			Kind: domain.ProviderS3,
			Config: map[string]string{
				"endpoint_url": srv.srv.URL,
				"region":       "us-east-1",
				"bucket":       "err-bucket",
			},
		},
		domain.EndpointCredentials{AccessKey: "AK_OK", SecretKey: "WRONG_SECRET"},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("s3.New badCreds error = %v", err)
	}
	defer badCredsProvider.Close()

	if err := badCredsProvider.Ping(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("Ping with wrong secret = %v; want HTTP 403 error", err)
	}
	if _, err := badCredsProvider.List(ctx, "", provider.ListOptions{}); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("List with wrong secret = %v; want SignatureDoesNotMatch", err)
	}

	// 2. 404 Not Found, Overwrite=false -> ErrAlreadyExists, empty file, bad inputs.
	p := newTestProvider(t, srv, nil)
	if stRoot, err := p.Stat(ctx, ""); err != nil || !stRoot.IsDir || stRoot.Path != "" {
		t.Fatalf("Stat root = %+v, err = %v; want root dir", stRoot, err)
	}
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll root error = %v", err)
	}
	if _, err := p.Put(ctx, "zero.bin", bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put empty file error = %v", err)
	}
	if _, err := p.Put(ctx, "badsha.txt", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true, ExpectedSHA256: strings.Repeat("f", 64)}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put bad ExpectedSHA256 err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root non-recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root recursive err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "", "a.txt"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "does/not/exist.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat missing err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "does/not/exist.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open missing err = %v; want ErrNotFound", err)
	}
	if _, err := p.Put(ctx, "dup.txt", strings.NewReader("v1"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put v1 error = %v", err)
	}
	if err := p.Move(ctx, "dup.txt", "dup.txt"); err != nil {
		t.Fatalf("Move self error = %v", err)
	}
	if _, err := p.Put(ctx, "dup.txt", strings.NewReader("v2"), 2, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// 3. Hostile remote key in ListObjectsV2 must be skipped safely without aborting the listing.
	srv.mu.Lock()
	srv.injectBadListKey = "docs/../../escape.txt"
	srv.mu.Unlock()
	listed, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List with hostile key should skip invalid key, got err = %v", err)
	}
	var sawDup bool
	for _, e := range listed {
		if strings.Contains(e.Path, "..") || strings.Contains(e.Path, "escape") {
			t.Fatalf("hostile key leaked into List output: %+v", e)
		}
		if e.Path == "dup.txt" {
			sawDup = true
		}
	}
	if !sawDup {
		t.Fatalf("expected valid key dup.txt in List output, got %+v", listed)
	}
	srv.mu.Lock()
	srv.injectBadListKey = ""
	srv.mu.Unlock()

	// 3b. Open(offset > 0) when server ignores Range and responds 200 OK must discard offset bytes.
	rangePayload := []byte("0123456789ABCDEF")
	if _, err := p.Put(ctx, "range200.txt", bytes.NewReader(rangePayload), int64(len(rangePayload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put range200.txt error = %v", err)
	}
	srv.mu.Lock()
	srv.ignoreRange = true
	srv.mu.Unlock()
	rc200, _, err := p.Open(ctx, "range200.txt", 10)
	srv.mu.Lock()
	srv.ignoreRange = false
	srv.mu.Unlock()
	if err != nil {
		t.Fatalf("Open 200 fallback error = %v", err)
	}
	gotTail, _ := io.ReadAll(rc200)
	_ = rc200.Close()
	if string(gotTail) != "ABCDEF" {
		t.Fatalf("Open 200 fallback tail = %q; want ABCDEF", gotTail)
	}

	// 4. Virtual-hosted mode end-to-end (AllowedHosts + Ping + Put + Stat + Open with SigV4).
	vhTransport := &testTransport{
		rt: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, srv.srv.Listener.Addr().String())
			},
		},
	}
	vh, err := s3.New(
		provider.EndpointConfig{
			ID:   "ep-vh",
			Kind: domain.ProviderS3,
			Config: map[string]string{
				"endpoint_url": "http://storage.yandexcloud.net",
				"region":       "us-east-1",
				"bucket":       "err-bucket",
				"path_style":   "false",
			},
		},
		domain.EndpointCredentials{AccessKey: "AK_OK", SecretKey: "SK_OK"},
		vhTransport,
	)
	if err != nil {
		t.Fatalf("s3.New virtual-hosted error = %v", err)
	}
	defer vh.Close()
	hosts := vh.AllowedHosts()
	if len(hosts) != 2 || hosts[0] != "storage.yandexcloud.net:80" || hosts[1] != "err-bucket.storage.yandexcloud.net:80" {
		t.Fatalf("virtual-hosted AllowedHosts = %v", hosts)
	}
	if err := vh.Ping(ctx); err != nil {
		t.Fatalf("virtual-hosted Ping error = %v", err)
	}
	if _, err := vh.Put(ctx, "vh/test.txt", strings.NewReader("vh-ok"), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("virtual-hosted Put error = %v", err)
	}
	if st, err := vh.Stat(ctx, "vh/test.txt"); err != nil || st.Size != 5 {
		t.Fatalf("virtual-hosted Stat = %+v, err = %v", st, err)
	}

	// HTTPS default port 443 in AllowedHosts.
	vhHTTPS, err := s3.New(
		provider.EndpointConfig{
			ID:   "ep-vh-https",
			Kind: domain.ProviderS3,
			Config: map[string]string{
				"endpoint_url": "https://storage.yandexcloud.net",
				"bucket":       "my-backups",
				"path_style":   "false",
			},
		},
		domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"},
		srv.transport(),
	)
	if err != nil {
		t.Fatalf("s3.New https virtual-hosted error = %v", err)
	}
	defer vhHTTPS.Close()
	httpsHosts := vhHTTPS.AllowedHosts()
	if len(httpsHosts) != 2 || httpsHosts[0] != "storage.yandexcloud.net:443" || httpsHosts[1] != "my-backups.storage.yandexcloud.net:443" {
		t.Fatalf("https virtual-hosted AllowedHosts = %v", httpsHosts)
	}

	// 5. Constructor validation errors.
	badCases := []struct {
		name      string
		cfg       map[string]string
		creds     domain.EndpointCredentials
		transport provider.NetTransport
	}{
		{"nil transport", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, nil},
		{"missing endpoint", map[string]string{"bucket": "b"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"bad endpoint scheme", map[string]string{"endpoint_url": "ftp://s3.example.com", "bucket": "b"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"missing bucket", map[string]string{"endpoint_url": "https://s3.example.com"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"bad bucket slash", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "a/b"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"missing creds", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b"}, domain.EndpointCredentials{}, srv.transport()},
		{"bad root_prefix", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b", "root_prefix": "../bad"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"bad path_style", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b", "path_style": "maybe"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"bad multipart_threshold", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b", "multipart_threshold": "0"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
		{"bad max_keys", map[string]string{"endpoint_url": "https://s3.example.com", "bucket": "b", "max_keys": "5000"}, domain.EndpointCredentials{AccessKey: "a", SecretKey: "b"}, srv.transport()},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s3.New(provider.EndpointConfig{ID: "x", Kind: domain.ProviderS3, Config: tc.cfg}, tc.creds, tc.transport); err == nil {
				t.Fatalf("expected error for case %q", tc.name)
			}
		})
	}
}
