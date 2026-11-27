package gcs

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- GCS Content-MD5 protocol header alongside SHA-256 integrity verification
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIBaseURL     = "https://storage.googleapis.com/storage/v1"
	defaultUploadBaseURL  = "https://storage.googleapis.com/upload/storage/v1"
	defaultTokenURL       = "https://oauth2.googleapis.com/token"
	defaultMetaTimeout    = 60 * time.Second
	defaultMaxResults     = 1000
	defaultBufferPutLimit = 16 << 20 // 16 MiB before streaming fallback
	maxErrorBodyBytes     = 64 << 10
	maxMetaResponseBytes  = 4 << 20
	maxListResponseBytes  = 32 << 20
	maxRewriteSteps       = 1000
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by the Google Cloud Storage JSON API v1.
type Provider struct {
	id             string
	bucket         string
	apiBaseURL     string
	uploadBaseURL  string
	tokenURL       string
	rootPrefix     string
	maxResults     int
	bufferPutLimit int64
	allowedHosts   []string

	metaClient *http.Client
	ioClient   *http.Client
	auth       *tokenManager
	nowFunc    func() time.Time
}

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

type gcsObject struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Bucket      string            `json:"bucket"`
	ContentType string            `json:"contentType"`
	Size        flexInt64         `json:"size"`
	Updated     string            `json:"updated"`
	TimeCreated string            `json:"timeCreated"`
	Etag        string            `json:"etag"`
	MD5Hash     string            `json:"md5Hash"`
	Metadata    map[string]string `json:"metadata"`
}

type gcsObjectList struct {
	Kind          string      `json:"kind"`
	NextPageToken string      `json:"nextPageToken"`
	Prefixes      []string    `json:"prefixes"`
	Items         []gcsObject `json:"items"`
}

type gcsRewriteResponse struct {
	Done         bool       `json:"done"`
	RewriteToken string     `json:"rewriteToken"`
	Resource     *gcsObject `json:"resource"`
}

type gcsErrorResponse struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Errors  []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"errors"`
	} `json:"error"`
}

// New constructs a Google Cloud Storage JSON API v1 provider routed strictly through NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	bucket := strings.TrimSpace(cfg.Config["bucket"])
	if err := validateBucketName(bucket); err != nil {
		return nil, err
	}

	apiBase := strings.TrimRight(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL), "/")
	uploadBase := strings.TrimRight(cfgValue(cfg.Config, "upload_base_url", defaultUploadBaseURL), "/")

	var sa *serviceAccountConfig
	if rawSA := strings.TrimSpace(creds.PrivateKey); rawSA != "" {
		parsedSA, err := parseServiceAccount(rawSA)
		if err != nil {
			return nil, err
		}
		sa = parsedSA
	} else if strings.TrimSpace(creds.AccessToken) == "" && strings.TrimSpace(creds.RefreshToken) == "" {
		return nil, fmt.Errorf("%w: access_token, refresh_token, or service account private_key is required", domain.ErrInvalidInput)
	}

	tokenURL := strings.TrimRight(strings.TrimSpace(cfg.Config["token_url"]), "/")
	if tokenURL == "" {
		if sa != nil && sa.tokenURI != "" {
			tokenURL = strings.TrimRight(sa.tokenURI, "/")
		} else {
			tokenURL = defaultTokenURL
		}
	}

	for _, rawURL := range []string{apiBase, uploadBase, tokenURL} {
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, err
		}
	}

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("gcs: invalid root_prefix: %w", err)
	}

	maxResults := defaultMaxResults
	if raw := strings.TrimSpace(cfg.Config["max_results"]); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 1000 {
			return nil, fmt.Errorf("%w: invalid max_results %q", domain.ErrInvalidInput, raw)
		}
		maxResults = v
	}

	bufferPutLimit := int64(defaultBufferPutLimit)
	if raw := strings.TrimSpace(cfg.Config["upload_buffer_limit"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid upload_buffer_limit %q", domain.ErrInvalidInput, raw)
		}
		bufferPutLimit = v
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	hosts := computeAllowedHosts(apiBase, uploadBase, tokenURL)

	return &Provider{
		id:             cfg.ID,
		bucket:         bucket,
		apiBaseURL:     apiBase,
		uploadBaseURL:  uploadBase,
		tokenURL:       tokenURL,
		rootPrefix:     rootPrefix,
		maxResults:     maxResults,
		bufferPutLimit: bufferPutLimit,
		allowedHosts:   hosts,
		metaClient:     metaClient,
		ioClient:       ioClient,
		auth:           newTokenManager(metaClient, tokenURL, strings.TrimSpace(cfg.Config["client_id"]), creds, sa),
		nowFunc:        time.Now,
	}, nil
}

func validateBucketName(bucket string) error {
	if bucket == "" {
		return fmt.Errorf("%w: bucket is required", domain.ErrInvalidInput)
	}
	if strings.ContainsAny(bucket, "/\\ \t\r\n?#") || strings.Contains(bucket, "..") {
		return fmt.Errorf("%w: invalid bucket name %q", domain.ErrInvalidInput, bucket)
	}
	return nil
}

func cfgValue(m map[string]string, key, fallback string) string {
	if m == nil {
		return fallback
	}
	if v := strings.TrimSpace(m[key]); v != "" {
		return v
	}
	return fallback
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid URL %q", domain.ErrInvalidInput, raw)
	}
	return nil
}

func computeAllowedHosts(rawURLs ...string) []string {
	seen := make(map[string]struct{}, len(rawURLs))
	out := make([]string, 0, len(rawURLs))
	for _, raw := range rawURLs {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		hp := net.JoinHostPort(u.Hostname(), port)
		if _, exists := seen[hp]; !exists {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	return out
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderGCS }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
		ChunkSize:          8 << 20,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	p.metaClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	endpoint := fmt.Sprintf("%s/b/%s", p.apiBaseURL, url.PathEscape(p.bucket))
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	})
	if err != nil {
		return fmt.Errorf("gcs ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil
	}
	return mapGCSError("ping", resp)
}

func (p *Provider) Quota(_ context.Context) (domain.Quota, error) {
	return domain.Quota{
		TotalBytes: -1,
		UsedBytes:  0,
		FreeBytes:  -1,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: p.nowFunc().UTC(),
		}, nil
	}

	endpoint := p.objectMetaURL(key)
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs stat %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var obj gcsObject
		if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxMetaResponseBytes)).Decode(&obj); decErr != nil {
			return domain.Entry{}, fmt.Errorf("gcs stat %q decode: %w", rel, decErr)
		}
		return gcsObjectToEntry(rel, obj), nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return domain.Entry{}, mapGCSError("stat", resp)
	}

	dirEntry, found, checkErr := p.statDirPrefix(ctx, rel, key)
	if checkErr != nil {
		return domain.Entry{}, checkErr
	}
	if found {
		return dirEntry, nil
	}
	return domain.Entry{}, fmt.Errorf("gcs stat %q: %w", rel, domain.ErrNotFound)
}

func (p *Provider) statDirPrefix(ctx context.Context, rel, key string) (domain.Entry, bool, error) {
	res, err := p.listObjectsPage(ctx, key+"/", "", 1, "")
	if err != nil {
		return domain.Entry{}, false, err
	}
	if len(res.Items) == 0 && len(res.Prefixes) == 0 {
		return domain.Entry{}, false, nil
	}
	modTime := p.nowFunc().UTC()
	if len(res.Items) > 0 {
		if t, ok := parseGCSTime(res.Items[0].Updated, res.Items[0].TimeCreated); ok {
			modTime = t
		}
	}
	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   true,
		ModTime: modTime,
	}, true, nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	relDir, keyPrefix, err := p.fullKey(dirPath)
	if err != nil {
		return nil, err
	}
	listPrefix := ""
	if keyPrefix != "" {
		listPrefix = keyPrefix + "/"
	}

	delimiter := ""
	if !opts.Recursive {
		delimiter = "/"
	}

	entries := make([]domain.Entry, 0)
	seenDirs := make(map[string]struct{})
	seenFiles := make(map[string]struct{})
	pageToken := ""

	for {
		res, listErr := p.listObjectsPage(ctx, listPrefix, delimiter, p.maxResults, pageToken)
		if listErr != nil {
			return nil, listErr
		}

		for _, pref := range res.Prefixes {
			relRaw, ok := p.stripRootPrefix(pref)
			if !ok {
				continue
			}
			relRaw = strings.TrimSuffix(relRaw, "/")
			if relRaw == "" || relRaw == relDir {
				continue
			}
			rel, valErr := provider.ValidateRelPath(relRaw)
			if valErr != nil {
				continue
			}
			if _, exists := seenDirs[rel]; exists {
				continue
			}
			seenDirs[rel] = struct{}{}
			entries = append(entries, domain.Entry{
				Path:  rel,
				Name:  path.Base(rel),
				IsDir: true,
			})
		}

		for _, item := range res.Items {
			isDirMarker := strings.HasSuffix(item.Name, "/")
			relRaw, ok := p.stripRootPrefix(item.Name)
			if !ok {
				continue
			}
			if isDirMarker {
				relRaw = strings.TrimSuffix(relRaw, "/")
				if relRaw == "" || relRaw == relDir {
					continue
				}
			}
			rel, valErr := provider.ValidateRelPath(relRaw)
			if valErr != nil {
				continue
			}
			if rel == "" || rel == relDir {
				continue
			}

			depth := relativeDepth(relDir, rel)
			if !opts.Recursive && depth > 1 {
				continue
			}
			if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
				continue
			}

			if isDirMarker {
				if _, exists := seenDirs[rel]; exists {
					continue
				}
				seenDirs[rel] = struct{}{}
				modTime, _ := parseGCSTime(item.Updated, item.TimeCreated)
				entries = append(entries, domain.Entry{
					Path:    rel,
					Name:    path.Base(rel),
					IsDir:   true,
					ModTime: modTime,
				})
				continue
			}

			if _, exists := seenFiles[rel]; exists {
				continue
			}
			seenFiles[rel] = struct{}{}
			entries = append(entries, gcsObjectToEntry(rel, item))
		}

		next := strings.TrimSpace(res.NextPageToken)
		if next == "" {
			break
		}
		if next == pageToken {
			return nil, errors.New("gcs list: server returned duplicate nextPageToken")
		}
		pageToken = next
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open bucket root", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	endpoint := p.objectMetaURL(key) + "?alt=media"
	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("gcs open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		entry := entryFromDownloadHeaders(rel, resp.Header)
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			if _, skipErr := io.CopyN(io.Discard, resp.Body, offset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				_ = resp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("gcs open %q skip offset %d: %w", rel, offset, skipErr)
			}
		}
		return resp.Body, entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0 {
		st, statErr := p.Stat(ctx, rel)
		if statErr != nil {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, statErr
		}
		if st.IsDir {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("gcs open %q: %w: is a directory", rel, domain.ErrInvalidInput)
		}
		if offset >= st.Size {
			_ = resp.Body.Close()
			return io.NopCloser(bytes.NewReader(nil)), st, nil
		}
	}

	defer resp.Body.Close()
	return nil, domain.Entry{}, mapGCSError("open", resp)
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	if !opts.Overwrite {
		_, statErr := p.Stat(ctx, rel)
		if statErr == nil {
			return domain.Entry{}, fmt.Errorf("gcs put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if size > p.bufferPutLimit {
		return p.putMultipartStreaming(ctx, rel, key, r, size, opts)
	}

	probeBuf, reachedEOF, err := readUpTo(r, p.bufferPutLimit+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.bufferPutLimit {
		return p.putMultipartStreaming(ctx, rel, key, io.MultiReader(bytes.NewReader(probeBuf), r), -1, opts)
	}
	return p.putMultipartBuffered(ctx, rel, key, probeBuf, opts)
}

func (p *Provider) putMultipartBuffered(ctx context.Context, rel, key string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	shaSum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(shaSum[:])
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, shaHex, opts.ExpectedSHA256)
	}

	md5Sum := md5.Sum(data) // #nosec G401 -- GCS protocol Content-MD5 header alongside SHA-256
	md5Hex := hex.EncodeToString(md5Sum[:])

	contentType := sanitizeContentType(opts.ContentType)

	meta := map[string]any{
		"name":        key,
		"contentType": contentType,
		"metadata": map[string]string{
			"sha256": shaHex,
		},
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put marshal metadata: %w", err)
	}

	boundary, err := randomBoundary()
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put boundary: %w", err)
	}

	prefix := fmt.Sprintf("--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n%s\r\n--%s\r\nContent-Type: %s\r\n\r\n",
		boundary, metaJSON, boundary, contentType)
	suffix := fmt.Sprintf("\r\n--%s--\r\n", boundary)
	totalLen := int64(len(prefix)) + int64(len(data)) + int64(len(suffix))

	endpoint := fmt.Sprintf("%s/b/%s/o?uploadType=multipart", p.uploadBaseURL, url.PathEscape(p.bucket))
	resp, err := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		body := io.MultiReader(strings.NewReader(prefix), bytes.NewReader(data), strings.NewReader(suffix))
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "multipart/related; boundary="+boundary)
		req.ContentLength = totalLen
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapGCSError("put", resp)
	}

	var uploaded gcsObject
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxMetaResponseBytes)).Decode(&uploaded); decErr != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q decode response: %w", rel, decErr)
	}
	if err := verifyServerMD5(rel, uploaded.MD5Hash, md5Hex); err != nil {
		return domain.Entry{}, err
	}

	entry := gcsObjectToEntry(rel, uploaded)
	if entry.Size == 0 && len(data) > 0 {
		entry.Size = int64(len(data))
	}
	if entry.Hashes.SHA256 == "" {
		entry.Hashes.SHA256 = shaHex
	}
	if entry.Hashes.MD5 == "" {
		entry.Hashes.MD5 = md5Hex
		entry.Hashes.NativeAlgo = domain.HashMD5
		entry.Hashes.NativeHash = md5Hex
	}
	if entry.ModTime.IsZero() {
		entry.ModTime = p.nowFunc().UTC()
	}
	return entry, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (p *Provider) putMultipartStreaming(ctx context.Context, rel, key string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	contentType := sanitizeContentType(opts.ContentType)

	// Never embed unverified ExpectedSHA256 in pre-upload metadata; SHA-256 is verified
	// before closing the multipart boundary and patched onto object metadata after commit.
	meta := map[string]any{
		"name":        key,
		"contentType": contentType,
	}

	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put marshal metadata: %w", err)
	}
	boundary, err := randomBoundary()
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put boundary: %w", err)
	}

	prefix := fmt.Sprintf("--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n%s\r\n--%s\r\nContent-Type: %s\r\n\r\n",
		boundary, metaJSON, boundary, contentType)
	suffix := fmt.Sprintf("\r\n--%s--\r\n", boundary)

	shaHasher := sha256.New()
	md5Hasher := md5.New() // #nosec G401 -- GCS protocol Content-MD5 header alongside SHA-256
	counter := &countingReader{r: io.TeeReader(r, io.MultiWriter(shaHasher, md5Hasher))}

	pr, pw := io.Pipe()
	writeErrCh := make(chan error, 1)
	go func() {
		var writeErr error
		defer func() {
			if writeErr != nil {
				_ = pw.CloseWithError(writeErr)
			} else {
				_ = pw.Close()
			}
			writeErrCh <- writeErr
		}()

		if _, err := io.WriteString(pw, prefix); err != nil {
			writeErr = err
			return
		}
		if _, err := io.Copy(pw, counter); err != nil {
			writeErr = err
			return
		}
		gotSHA := hex.EncodeToString(shaHasher.Sum(nil))
		if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, gotSHA) {
			writeErr = fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA, opts.ExpectedSHA256)
			return
		}
		if _, err := io.WriteString(pw, suffix); err != nil {
			writeErr = err
			return
		}
	}()

	endpoint := fmt.Sprintf("%s/b/%s/o?uploadType=multipart", p.uploadBaseURL, url.PathEscape(p.bucket))
	attempt := 0
	resp, doErr := p.doWithAuth(ctx, p.ioClient, func() (*http.Request, error) {
		if attempt > 0 {
			return nil, errors.New("gcs put: cannot replay non-buffered stream after 401")
		}
		attempt++
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, pr)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "multipart/related; boundary="+boundary)
		if size >= 0 {
			req.ContentLength = int64(len(prefix)) + size + int64(len(suffix))
		}
		return req, nil
	})
	_ = pr.Close()
	writeErr := <-writeErrCh

	if writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return domain.Entry{}, fmt.Errorf("gcs put %q: %w", rel, writeErr)
	}
	if doErr != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q: %w", rel, doErr)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapGCSError("put", resp)
	}
	if writeErr != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q: %w", rel, writeErr)
	}

	var uploaded gcsObject
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, maxMetaResponseBytes)).Decode(&uploaded); decErr != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q decode response: %w", rel, decErr)
	}

	shaHex := hex.EncodeToString(shaHasher.Sum(nil))
	md5Hex := hex.EncodeToString(md5Hasher.Sum(nil))

	if err := verifyServerMD5(rel, uploaded.MD5Hash, md5Hex); err != nil {
		return domain.Entry{}, err
	}

	if err := p.patchObjectSHA256(ctx, key, shaHex); err != nil {
		return domain.Entry{}, fmt.Errorf("gcs put %q patch sha256: %w", rel, err)
	}

	entry := gcsObjectToEntry(rel, uploaded)
	if entry.Size == 0 && counter.n > 0 {
		entry.Size = counter.n
	}
	entry.Hashes.SHA256 = shaHex
	if entry.Hashes.MD5 == "" {
		entry.Hashes.MD5 = md5Hex
		entry.Hashes.NativeAlgo = domain.HashMD5
		entry.Hashes.NativeHash = md5Hex
	}
	if entry.ModTime.IsZero() {
		entry.ModTime = p.nowFunc().UTC()
	}
	return entry, nil
}

func (p *Provider) patchObjectSHA256(ctx context.Context, key, shaHex string) error {
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]string{
			"sha256": shaHex,
		},
	})
	if err != nil {
		return err
	}
	endpoint := p.objectMetaURL(key)
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(payload))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = int64(len(payload))
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapGCSError("patch metadata", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	return nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, key, err := p.fullKey(dirPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return nil
	}

	markerKey := key + "/"
	endpoint := fmt.Sprintf("%s/b/%s/o?uploadType=media&name=%s",
		p.uploadBaseURL, url.PathEscape(p.bucket), url.QueryEscape(markerKey))
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(nil))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/x-directory")
		req.ContentLength = 0
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("gcs mkdir %q: %w", rel, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil
	}
	return mapGCSError("mkdir", resp)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete bucket root", domain.ErrInvalidInput)
	}

	markerKey := key + "/"

	if !recursive {
		res, listErr := p.listObjectsPage(ctx, markerKey, "", 2, "")
		if listErr != nil {
			return listErr
		}
		hasMarker := false
		for _, item := range res.Items {
			if item.Name == markerKey {
				hasMarker = true
				continue
			}
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
		if len(res.Prefixes) > 0 {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}

		deletedDirect, delErr := p.deleteObject(ctx, key)
		if delErr != nil {
			return delErr
		}
		if hasMarker {
			if _, markerErr := p.deleteObject(ctx, markerKey); markerErr != nil {
				return markerErr
			}
			return nil
		}
		if !deletedDirect {
			return fmt.Errorf("gcs delete %q: %w", rel, domain.ErrNotFound)
		}
		return nil
	}

	keysToDelete := []string{key}
	pageToken := ""
	for {
		res, listErr := p.listObjectsPage(ctx, markerKey, "", p.maxResults, pageToken)
		if listErr != nil {
			return listErr
		}
		for _, item := range res.Items {
			if !strings.HasPrefix(item.Name, markerKey) {
				return fmt.Errorf("gcs delete %q: unexpected object %q outside prefix %q", rel, item.Name, markerKey)
			}
			keysToDelete = append(keysToDelete, item.Name)
		}
		next := strings.TrimSpace(res.NextPageToken)
		if next == "" {
			break
		}
		if next == pageToken {
			return errors.New("gcs delete: server returned duplicate nextPageToken")
		}
		pageToken = next
	}

	deletedAny := false
	for _, k := range keysToDelete {
		deleted, delErr := p.deleteObject(ctx, k)
		if delErr != nil {
			return delErr
		}
		if deleted {
			deletedAny = true
		}
	}
	if !deletedAny {
		return fmt.Errorf("gcs delete %q: %w", rel, domain.ErrNotFound)
	}
	return nil
}

func (p *Provider) deleteObject(ctx context.Context, key string) (bool, error) {
	endpoint := p.objectMetaURL(key)
	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return false, fmt.Errorf("gcs delete %q: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return true, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return false, nil
	}
	return false, mapGCSError("delete", resp)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcKey, err := p.fullKey(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstKey, err := p.fullKey(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}
	if srcKey == dstKey {
		_, statErr := p.Stat(ctx, srcRel)
		return statErr
	}

	bucketEsc := url.PathEscape(p.bucket)
	baseRewriteURL := fmt.Sprintf("%s/b/%s/o/%s/rewriteTo/b/%s/o/%s",
		p.apiBaseURL, bucketEsc, url.PathEscape(srcKey), bucketEsc, url.PathEscape(dstKey))

	rewriteToken := ""
	for step := 0; step < maxRewriteSteps; step++ {
		endpoint := baseRewriteURL
		if rewriteToken != "" {
			endpoint += "?rewriteToken=" + url.QueryEscape(rewriteToken)
		}
		resp, reqErr := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
		})
		if reqErr != nil {
			return fmt.Errorf("gcs rewrite %q -> %q: %w", srcRel, dstRel, reqErr)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			mapped := mapGCSError("rewrite", resp)
			_ = resp.Body.Close()
			return mapped
		}

		var rw gcsRewriteResponse
		decErr := json.NewDecoder(io.LimitReader(resp.Body, maxMetaResponseBytes)).Decode(&rw)
		_ = resp.Body.Close()
		if decErr != nil {
			return fmt.Errorf("gcs rewrite decode response: %w", decErr)
		}
		if rw.Done {
			if _, delErr := p.deleteObject(ctx, srcKey); delErr != nil {
				return fmt.Errorf("gcs move delete source %q: %w", srcRel, delErr)
			}
			return nil
		}
		if rw.RewriteToken == "" {
			return errors.New("gcs rewrite: response not done and missing rewriteToken")
		}
		rewriteToken = rw.RewriteToken
	}

	return errors.New("gcs rewrite: exceeded maximum rewrite iterations")
}

func (p *Provider) listObjectsPage(ctx context.Context, prefix, delimiter string, maxResults int, pageToken string) (gcsObjectList, error) {
	q := url.Values{}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if delimiter != "" {
		q.Set("delimiter", delimiter)
	}
	if maxResults > 0 {
		q.Set("maxResults", strconv.Itoa(maxResults))
	}
	if pageToken != "" {
		q.Set("pageToken", pageToken)
	}

	endpoint := fmt.Sprintf("%s/b/%s/o", p.apiBaseURL, url.PathEscape(p.bucket))
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}

	resp, err := p.doWithAuth(ctx, p.metaClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	})
	if err != nil {
		return gcsObjectList{}, fmt.Errorf("gcs list: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return gcsObjectList{}, mapGCSError("list", resp)
	}

	var list gcsObjectList
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxListResponseBytes)).Decode(&list); err != nil {
		return gcsObjectList{}, fmt.Errorf("gcs decode list response: %w", err)
	}
	return list, nil
}

func (p *Provider) doWithAuth(ctx context.Context, client *http.Client, makeReq func() (*http.Request, error)) (*http.Response, error) {
	token, err := p.auth.Token(ctx)
	if err != nil {
		return nil, err
	}

	req, err := makeReq()
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()

	newToken, refreshErr := p.auth.ForceRefresh(ctx, token)
	if refreshErr != nil {
		return nil, refreshErr
	}

	retryReq, err := makeReq()
	if err != nil {
		return nil, err
	}
	retryReq.Header.Set("Authorization", "Bearer "+newToken)
	return client.Do(retryReq)
}

func (p *Provider) objectMetaURL(key string) string {
	return fmt.Sprintf("%s/b/%s/o/%s", p.apiBaseURL, url.PathEscape(p.bucket), url.PathEscape(key))
}

func (p *Provider) fullKey(relPath string) (string, string, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	if p.rootPrefix == "" {
		return rel, rel, nil
	}
	if rel == "" {
		return "", p.rootPrefix, nil
	}
	return rel, p.rootPrefix + "/" + rel, nil
}

func (p *Provider) stripRootPrefix(key string) (string, bool) {
	if p.rootPrefix == "" {
		return key, true
	}
	if key == p.rootPrefix || key == p.rootPrefix+"/" {
		return "", true
	}
	prefix := p.rootPrefix + "/"
	if !strings.HasPrefix(key, prefix) {
		return "", false
	}
	return strings.TrimPrefix(key, prefix), true
}

func gcsObjectToEntry(rel string, obj gcsObject) domain.Entry {
	modTime, _ := parseGCSTime(obj.Updated, obj.TimeCreated)
	var hashes domain.FileHashes
	if md5Hex, ok := decodeMD5Base64(obj.MD5Hash); ok {
		hashes.MD5 = md5Hex
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = md5Hex
	}
	if obj.Metadata != nil {
		if sha := strings.ToLower(strings.TrimSpace(obj.Metadata["sha256"])); isSHA256Hex(sha) {
			hashes.SHA256 = sha
		}
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     int64(obj.Size),
		ModTime:  modTime,
		NativeID: obj.ID,
		ETag:     cleanETag(obj.Etag),
		Hashes:   hashes,
		MimeType: obj.ContentType,
	}
}

func entryFromDownloadHeaders(rel string, hdr http.Header) domain.Entry {
	var size int64
	if cl := strings.TrimSpace(hdr.Get("Content-Length")); cl != "" {
		if v, err := strconv.ParseInt(cl, 10, 64); err == nil && v >= 0 {
			size = v
		}
	}
	var modTime time.Time
	if lm := strings.TrimSpace(hdr.Get("Last-Modified")); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			modTime = t.UTC()
		}
	}
	var hashes domain.FileHashes
	if md5Hex, ok := parseGoogHashMD5(hdr.Values("X-Goog-Hash")); ok {
		hashes.MD5 = md5Hex
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = md5Hex
	}
	if sha := strings.ToLower(strings.TrimSpace(hdr.Get("X-Goog-Meta-Sha256"))); isSHA256Hex(sha) {
		hashes.SHA256 = sha
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     size,
		ModTime:  modTime,
		ETag:     cleanETag(hdr.Get("ETag")),
		Hashes:   hashes,
		MimeType: hdr.Get("Content-Type"),
	}
}

func parseGoogHashMD5(values []string) (string, bool) {
	for _, headerVal := range values {
		for part := range strings.SplitSeq(headerVal, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "md5=") {
				if hexVal, ok := decodeMD5Base64(strings.TrimPrefix(part, "md5=")); ok {
					return hexVal, true
				}
			}
		}
	}
	return "", false
}

func decodeMD5Base64(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != md5.Size {
		return "", false
	}
	return hex.EncodeToString(decoded), true
}

func parseGCSTime(updated, created string) (time.Time, bool) {
	for _, raw := range []string{updated, created} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t.UTC(), true
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseContentRangeTotal(hdr string) (int64, bool) {
	slash := strings.LastIndexByte(hdr, '/')
	if slash < 0 || slash+1 >= len(hdr) {
		return 0, false
	}
	totalStr := strings.TrimSpace(hdr[slash+1:])
	if totalStr == "*" {
		return 0, false
	}
	v, err := strconv.ParseInt(totalStr, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func cleanETag(raw string) string {
	return strings.Trim(strings.TrimSpace(raw), `"`)
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func relativeDepth(dir, item string) int {
	rest := item
	if dir != "" {
		rest = strings.TrimPrefix(item, dir+"/")
	}
	return strings.Count(rest, "/") + 1
}

func readUpTo(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, r, limit)
	if errors.Is(err, io.EOF) {
		return buf.Bytes(), true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return buf.Bytes(), n < limit, nil
}

func randomBoundary() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "clouddock-gcs-" + hex.EncodeToString(b[:]), nil
}

func sanitizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return "application/octet-stream"
	}
	mediaType, params, err := mime.ParseMediaType(s)
	if err != nil || mediaType == "" {
		return "application/octet-stream"
	}
	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" || strings.ContainsAny(formatted, "\r\n") {
		return "application/octet-stream"
	}
	return formatted
}

func verifyServerMD5(rel, serverMD5B64, wantMD5Hex string) error {
	if strings.TrimSpace(serverMD5B64) == "" {
		return nil
	}
	srvMD5, ok := decodeMD5Base64(serverMD5B64)
	if !ok || !strings.EqualFold(srvMD5, wantMD5Hex) {
		return fmt.Errorf("%w: gcs put %q server md5 mismatch: server=%q client=%s",
			domain.ErrInvalidInput, rel, serverMD5B64, wantMD5Hex)
	}
	return nil
}

func mapGCSError(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var apiErr gcsErrorResponse
	reason := ""
	msg := ""
	if len(raw) > 0 && json.Unmarshal(raw, &apiErr) == nil {
		msg = strings.TrimSpace(apiErr.Error.Message)
		if len(apiErr.Error.Errors) > 0 {
			reason = strings.TrimSpace(apiErr.Error.Errors[0].Reason)
		}
	}

	switch reason {
	case "notFound":
		return fmt.Errorf("gcs %s (%s: %s): %w", op, reason, msg, domain.ErrNotFound)
	case "conflict", "alreadyExists":
		return fmt.Errorf("gcs %s (%s: %s): %w", op, reason, msg, domain.ErrAlreadyExists)
	case "invalid", "badRequest":
		return fmt.Errorf("gcs %s (%s: %s): %w", op, reason, msg, domain.ErrInvalidInput)
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("gcs %s (HTTP 404 %s): %w", op, msg, domain.ErrNotFound)
	case http.StatusConflict:
		return fmt.Errorf("gcs %s (HTTP 409 %s): %w", op, msg, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("gcs %s (HTTP 400 %s): %w", op, msg, domain.ErrInvalidInput)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("gcs %s: access denied (HTTP %d %s)", op, resp.StatusCode, msg)
	default:
		return fmt.Errorf("gcs %s: unexpected HTTP status %d (%s)", op, resp.StatusCode, msg)
	}
}
