package b2

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- Backblaze B2 API requires X-Bz-Content-Sha1 header; SHA-256 enforces CloudDock integrity
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIURL             = "https://api.backblazeb2.com"
	defaultAPIHost            = "api.backblazeb2.com"
	defaultLargeFileThreshold = 64 << 20 // 64 MiB
	defaultPartSize           = 16 << 20 // 16 MiB
	defaultMaxFileCount       = 1000
	defaultMetaTimeout        = 60 * time.Second
	maxErrorBodyBytes         = 64 << 10
	dirMarkerName             = ".bzEmpty"
	emptySHA1                 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider for Backblaze B2 Native API v2.
type Provider struct {
	id                 string
	authAPIURL         string
	bucket             string
	rootPrefix         string
	largeFileThreshold int64
	partSize           int64
	maxFileCount       int
	accessKey          string
	secretKey          string
	allowedHosts       []string

	metaClient *http.Client
	ioClient   *http.Client
	nowFunc    func() time.Time

	authMu   sync.Mutex
	session  b2Session
	hasAuth  bool
	bucketMu sync.Mutex
	bucketID string
}

type b2Session struct {
	accountID         string
	authToken         string
	apiURL            string
	downloadURL       string
	allowedBucketID   string
	allowedBucketName string
}

type authorizeAccountResponse struct {
	AccountID               string `json:"accountId"`
	AuthorizationToken      string `json:"authorizationToken"`
	APIURL                  string `json:"apiUrl"`
	DownloadURL             string `json:"downloadUrl"`
	RecommendedPartSize     int64  `json:"recommendedPartSize"`
	AbsoluteMinimumPartSize int64  `json:"absoluteMinimumPartSize"`
	Allowed                 struct {
		BucketID   string `json:"bucketId"`
		BucketName string `json:"bucketName"`
	} `json:"allowed"`
}

type listBucketsRequest struct {
	AccountID  string `json:"accountId"`
	BucketName string `json:"bucketName,omitempty"`
	BucketID   string `json:"bucketId,omitempty"`
}

type listBucketsResponse struct {
	Buckets []b2Bucket `json:"buckets"`
}

type b2Bucket struct {
	AccountID  string `json:"accountId"`
	BucketID   string `json:"bucketId"`
	BucketName string `json:"bucketName"`
	BucketType string `json:"bucketType"`
}

type listFileNamesRequest struct {
	BucketID      string `json:"bucketId"`
	StartFileName string `json:"startFileName,omitempty"`
	MaxFileCount  int    `json:"maxFileCount,omitempty"`
	Prefix        string `json:"prefix,omitempty"`
	Delimiter     string `json:"delimiter,omitempty"`
}

type listFileNamesResponse struct {
	Files        []b2FileInfo `json:"files"`
	NextFileName string       `json:"nextFileName"`
}

type listFileVersionsRequest struct {
	BucketID      string `json:"bucketId"`
	StartFileName string `json:"startFileName,omitempty"`
	StartFileID   string `json:"startFileId,omitempty"`
	MaxFileCount  int    `json:"maxFileCount,omitempty"`
	Prefix        string `json:"prefix,omitempty"`
	Delimiter     string `json:"delimiter,omitempty"`
}

type listFileVersionsResponse struct {
	Files        []b2FileInfo `json:"files"`
	NextFileName string       `json:"nextFileName"`
	NextFileID   string       `json:"nextFileId"`
}

type b2FileInfo struct {
	FileID          string            `json:"fileId"`
	FileName        string            `json:"fileName"`
	Action          string            `json:"action"`
	ContentLength   int64             `json:"contentLength"`
	ContentType     string            `json:"contentType"`
	ContentSHA1     string            `json:"contentSha1"`
	UploadTimestamp int64             `json:"uploadTimestamp"`
	FileInfo        map[string]string `json:"fileInfo,omitempty"`
}

type getUploadURLRequest struct {
	BucketID string `json:"bucketId"`
}

type getUploadURLResponse struct {
	BucketID           string `json:"bucketId"`
	UploadURL          string `json:"uploadUrl"`
	AuthorizationToken string `json:"authorizationToken"`
}

type startLargeFileRequest struct {
	BucketID    string            `json:"bucketId"`
	FileName    string            `json:"fileName"`
	ContentType string            `json:"contentType"`
	FileInfo    map[string]string `json:"fileInfo,omitempty"`
}

type getUploadPartURLRequest struct {
	FileID string `json:"fileId"`
}

type getUploadPartURLResponse struct {
	FileID             string `json:"fileId"`
	UploadURL          string `json:"uploadUrl"`
	AuthorizationToken string `json:"authorizationToken"`
}

type finishLargeFileRequest struct {
	FileID        string   `json:"fileId"`
	PartSHA1Array []string `json:"partSha1Array"`
}

type cancelLargeFileRequest struct {
	FileID string `json:"fileId"`
}

type deleteFileVersionRequest struct {
	FileName string `json:"fileName"`
	FileID   string `json:"fileId"`
}

type copyFileRequest struct {
	SourceFileID        string `json:"sourceFileId"`
	DestinationBucketID string `json:"destinationBucketId,omitempty"`
	FileName            string `json:"fileName"`
}

type b2APIError struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// New constructs a Backblaze B2 Native API v2 StorageProvider using the provided NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}
	if creds.AccessKey == "" || creds.SecretKey == "" {
		return nil, fmt.Errorf("%w: access_key and secret_key are required", domain.ErrInvalidInput)
	}

	rawAPIURL := strings.TrimSpace(cfg.Config["api_url"])
	if rawAPIURL == "" {
		rawAPIURL = defaultAPIURL
	}
	parsedAPI, err := url.Parse(rawAPIURL)
	if err != nil || (parsedAPI.Scheme != "http" && parsedAPI.Scheme != "https") || parsedAPI.Hostname() == "" || parsedAPI.User != nil {
		return nil, fmt.Errorf("%w: invalid api_url %q", domain.ErrInvalidInput, provider.ScrubURLString(rawAPIURL))
	}
	parsedAPI.Path = strings.TrimRight(parsedAPI.Path, "/")
	parsedAPI.RawQuery = ""
	parsedAPI.Fragment = ""

	bucket := strings.TrimSpace(cfg.Config["bucket"])
	if err := validateBucketName(bucket); err != nil {
		return nil, err
	}
	bucketID := strings.TrimSpace(cfg.Config["bucket_id"])

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("invalid root_prefix: %w", err)
	}

	threshold := int64(defaultLargeFileThreshold)
	if raw := strings.TrimSpace(cfg.Config["large_file_threshold"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid large_file_threshold %q", domain.ErrInvalidInput, raw)
		}
		threshold = v
	}

	partSize := int64(defaultPartSize)
	if raw := strings.TrimSpace(cfg.Config["part_size"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid part_size %q", domain.ErrInvalidInput, raw)
		}
		partSize = v
	} else if threshold < partSize {
		partSize = threshold
	}

	maxFileCount := defaultMaxFileCount
	if raw := strings.TrimSpace(cfg.Config["max_file_count"]); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 10000 {
			return nil, fmt.Errorf("%w: invalid max_file_count %q", domain.ErrInvalidInput, raw)
		}
		maxFileCount = v
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:                 cfg.ID,
		authAPIURL:         parsedAPI.String(),
		bucket:             bucket,
		bucketID:           bucketID,
		rootPrefix:         rootPrefix,
		largeFileThreshold: threshold,
		partSize:           partSize,
		maxFileCount:       maxFileCount,
		accessKey:          creds.AccessKey,
		secretKey:          creds.SecretKey,
		allowedHosts:       computeAllowedHosts(parsedAPI),
		metaClient:         metaClient,
		ioClient:           ioClient,
		nowFunc:            time.Now,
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

func computeAllowedHosts(u *url.URL) []string {
	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	lower := strings.ToLower(hostname)
	if lower == defaultAPIHost || strings.HasSuffix(lower, ".backblazeb2.com") {
		return []string{
			"api.backblazeb2.com:443",
			"*.backblazeb2.com:443",
		}
	}
	return []string{net.JoinHostPort(hostname, port)}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderB2 }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA1},
		ChunkSize:          p.partSize,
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

// Ping authorizes the account and resolves the target bucket via b2_list_buckets.
func (p *Provider) Ping(ctx context.Context) error {
	sess, err := p.getAuth(ctx)
	if err != nil {
		return err
	}
	p.bucketMu.Lock()
	configuredID := p.bucketID
	p.bucketMu.Unlock()
	if configuredID == "" && sess.allowedBucketID != "" &&
		(sess.allowedBucketName == "" || sess.allowedBucketName == p.bucket) {
		configuredID = sess.allowedBucketID
	}

	reqBody := listBucketsRequest{
		AccountID:  sess.accountID,
		BucketName: p.bucket,
	}
	if configuredID != "" {
		reqBody.BucketID = configuredID
		reqBody.BucketName = ""
	}
	var resp listBucketsResponse
	if err := p.doAPIJSON(ctx, "b2_list_buckets", reqBody, &resp); err != nil {
		return fmt.Errorf("b2 ping: %w", err)
	}
	for _, b := range resp.Buckets {
		if (configuredID != "" && b.BucketID == configuredID) || b.BucketName == p.bucket {
			if b.BucketID != "" {
				p.bucketMu.Lock()
				p.bucketID = b.BucketID
				p.bucketMu.Unlock()
			}
			return nil
		}
	}
	return fmt.Errorf("b2 ping bucket %q: %w", p.bucket, domain.ErrNotFound)
}

// Quota returns unknown/unlimited quota because Backblaze B2 has no fixed capacity cap.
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

	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	// Exact file lookup via b2_list_file_names with startFileName and prefix.
	var exact listFileNamesResponse
	if err := p.doAPIJSON(ctx, "b2_list_file_names", listFileNamesRequest{
		BucketID:      bucketID,
		StartFileName: key,
		Prefix:        key,
		MaxFileCount:  1,
	}, &exact); err != nil {
		return domain.Entry{}, fmt.Errorf("b2 stat %q: %w", rel, err)
	}
	if len(exact.Files) > 0 {
		f := exact.Files[0]
		if f.FileName == key && f.Action == "upload" && !isDirMarker(f.FileName) {
			return fileInfoToEntry(rel, f), nil
		}
	}

	// Check virtual directory or .bzEmpty marker under key+"/".
	var dirProbe listFileNamesResponse
	if err := p.doAPIJSON(ctx, "b2_list_file_names", listFileNamesRequest{
		BucketID:     bucketID,
		Prefix:       key + "/",
		MaxFileCount: 1,
	}, &dirProbe); err != nil {
		return domain.Entry{}, fmt.Errorf("b2 stat dir %q: %w", rel, err)
	}
	if len(dirProbe.Files) > 0 {
		modTime := p.nowFunc().UTC()
		if dirProbe.Files[0].UploadTimestamp > 0 {
			modTime = msToTime(dirProbe.Files[0].UploadTimestamp)
		}
		return domain.Entry{
			Path:    rel,
			Name:    path.Base(rel),
			IsDir:   true,
			ModTime: modTime,
		}, nil
	}

	return domain.Entry{}, fmt.Errorf("b2 stat %q: %w", rel, domain.ErrNotFound)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	relDir, keyPrefix, err := p.fullKey(dirPath)
	if err != nil {
		return nil, err
	}
	bucketID, err := p.resolveBucketID(ctx)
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
	startFileName := ""

	for {
		var page listFileNamesResponse
		if err := p.doAPIJSON(ctx, "b2_list_file_names", listFileNamesRequest{
			BucketID:      bucketID,
			StartFileName: startFileName,
			MaxFileCount:  p.maxFileCount,
			Prefix:        listPrefix,
			Delimiter:     delimiter,
		}, &page); err != nil {
			return nil, fmt.Errorf("b2 list %q: %w", relDir, err)
		}

		for _, f := range page.Files {
			switch f.Action {
			case "folder":
				rawRel, ok := p.stripRootPrefix(strings.TrimSuffix(f.FileName, "/"))
				if !ok || rawRel == "" || rawRel == relDir {
					continue
				}
				rel, valErr := provider.ValidateRelPath(rawRel)
				if valErr != nil || rel == "" || rel == relDir {
					continue
				}
				depth := relativeDepth(relDir, rel)
				if !opts.Recursive && depth > 1 {
					continue
				}
				if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
					continue
				}
				if _, dup := seenDirs[rel]; dup {
					continue
				}
				seenDirs[rel] = struct{}{}
				entries = append(entries, domain.Entry{
					Path:  rel,
					Name:  path.Base(rel),
					IsDir: true,
				})

			case "upload":
				if isDirMarker(f.FileName) {
					dirKey := stripDirMarker(f.FileName)
					rawRel, ok := p.stripRootPrefix(dirKey)
					if !ok || rawRel == "" || rawRel == relDir {
						continue
					}
					rel, valErr := provider.ValidateRelPath(rawRel)
					if valErr != nil || rel == "" || rel == relDir {
						continue
					}
					depth := relativeDepth(relDir, rel)
					if !opts.Recursive && depth > 1 {
						continue
					}
					if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
						continue
					}
					if _, dup := seenDirs[rel]; dup {
						continue
					}
					seenDirs[rel] = struct{}{}
					entries = append(entries, domain.Entry{
						Path:    rel,
						Name:    path.Base(rel),
						IsDir:   true,
						ModTime: msToTime(f.UploadTimestamp),
					})
					continue
				}

				rawRel, ok := p.stripRootPrefix(f.FileName)
				if !ok || rawRel == "" || rawRel == relDir {
					continue
				}
				rel, valErr := provider.ValidateRelPath(rawRel)
				if valErr != nil || rel == "" || rel == relDir {
					continue
				}
				depth := relativeDepth(relDir, rel)
				if !opts.Recursive && depth > 1 {
					continue
				}
				if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
					continue
				}
				if _, dup := seenFiles[rel]; dup {
					continue
				}
				seenFiles[rel] = struct{}{}
				entries = append(entries, fileInfoToEntry(rel, f))
			}
		}

		if page.NextFileName == "" {
			break
		}
		if page.NextFileName == startFileName {
			return nil, errors.New("b2 list: server returned stalled pagination cursor")
		}
		startFileName = page.NextFileName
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
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	entry, err := p.Stat(ctx, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("b2 open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	sess, err := p.getAuth(ctx)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	var resp *http.Response
	for attempt := 0; attempt < 2; attempt++ {
		dlURL := sess.downloadURL + "/file/" + encodeB2Segment(p.bucket) + "/" + encodeB2Path(key)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
		if reqErr != nil {
			return nil, domain.Entry{}, fmt.Errorf("b2 open create request: %w", reqErr)
		}
		req.Header.Set("Authorization", sess.authToken)
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}

		resp, err = p.ioClient.Do(req)
		if err != nil {
			return nil, domain.Entry{}, fmt.Errorf("b2 open %q: %w", rel, err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			sess, err = p.reauthorize(ctx, sess.authToken)
			if err != nil {
				return nil, domain.Entry{}, err
			}
			continue
		}
		break
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			if _, skipErr := io.CopyN(io.Discard, resp.Body, offset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				_ = resp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("b2 open %q skip offset %d: %w", rel, offset, skipErr)
			}
		}
		return resp.Body, entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	defer resp.Body.Close()
	return nil, domain.Entry{}, mapB2Error("open", resp)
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
			return domain.Entry{}, fmt.Errorf("b2 put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if size > p.largeFileThreshold {
		return p.putLargeFile(ctx, rel, key, r, opts)
	}

	// Probe up to largeFileThreshold+1 bytes so unknown-size streams (size < 0)
	// automatically promote to B2 Large File upload without exhausting memory.
	probeBuf, reachedEOF, err := readUpTo(r, p.largeFileThreshold+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("b2 put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.largeFileThreshold {
		return p.putLargeFile(ctx, rel, key, io.MultiReader(bytes.NewReader(probeBuf), r), opts)
	}
	return p.putSmallFile(ctx, rel, key, probeBuf, opts)
}

func (p *Provider) putSmallFile(ctx context.Context, rel, key string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	h1 := sha1.New() // #nosec G401 -- Backblaze B2 protocol requires SHA-1 header alongside SHA-256
	h256 := sha256.New()
	mw := io.MultiWriter(h1, h256)
	_, _ = mw.Write(data)
	sha1Hex := hex.EncodeToString(h1.Sum(nil))
	sha256Hex := hex.EncodeToString(h256.Sum(nil))

	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, sha256Hex) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, sha256Hex, opts.ExpectedSHA256)
	}

	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "b2/x-auto"
	}

	var uploaded b2FileInfo
	for attempt := 0; attempt < 2; attempt++ {
		var upURL getUploadURLResponse
		if err := p.doAPIJSON(ctx, "b2_get_upload_url", getUploadURLRequest{BucketID: bucketID}, &upURL); err != nil {
			return domain.Entry{}, fmt.Errorf("b2 get upload url %q: %w", rel, err)
		}
		if upURL.UploadURL == "" || upURL.AuthorizationToken == "" {
			return domain.Entry{}, errors.New("b2 get upload url: missing uploadUrl or authorizationToken")
		}
		if err := validateB2ServiceURL(upURL.UploadURL, p.authAPIURL); err != nil {
			return domain.Entry{}, fmt.Errorf("b2 get upload url %q: %w", rel, err)
		}

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, upURL.UploadURL, bytes.NewReader(data))
		if reqErr != nil {
			return domain.Entry{}, fmt.Errorf("b2 upload create request: %w", reqErr)
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("Authorization", upURL.AuthorizationToken)
		req.Header.Set("X-Bz-File-Name", encodeB2Path(key))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Bz-Content-Sha1", sha1Hex)
		if !opts.ModTime.IsZero() {
			req.Header.Set("X-Bz-Info-src_last_modified_millis", strconv.FormatInt(opts.ModTime.UTC().UnixMilli(), 10))
		}

		resp, doErr := p.ioClient.Do(req)
		if doErr != nil {
			return domain.Entry{}, fmt.Errorf("b2 upload %q: %w", rel, doErr)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := mapB2Error("upload", resp)
			_ = resp.Body.Close()
			return domain.Entry{}, apiErr
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&uploaded)
		_ = resp.Body.Close()
		if decErr != nil {
			return domain.Entry{}, fmt.Errorf("b2 decode upload response: %w", decErr)
		}
		break
	}

	modTime := p.nowFunc().UTC()
	if uploaded.UploadTimestamp > 0 {
		modTime = msToTime(uploaded.UploadTimestamp)
	}
	respSHA1 := normalizeSHA1(uploaded.ContentSHA1)
	if respSHA1 == "" {
		respSHA1 = sha1Hex
	}
	outSize := uploaded.ContentLength
	if outSize == 0 && len(data) > 0 {
		outSize = int64(len(data))
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     outSize,
		ModTime:  modTime,
		NativeID: uploaded.FileID,
		ETag:     respSHA1,
		Hashes: domain.FileHashes{
			SHA256:     sha256Hex,
			NativeAlgo: domain.HashSHA1,
			NativeHash: respSHA1,
		},
		MimeType: uploaded.ContentType,
	}, nil
}

func (p *Provider) putLargeFile(ctx context.Context, rel, key string, r io.Reader, opts provider.PutOptions) (domain.Entry, error) {
	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "b2/x-auto"
	}
	startReq := startLargeFileRequest{
		BucketID:    bucketID,
		FileName:    key,
		ContentType: contentType,
	}
	if !opts.ModTime.IsZero() {
		startReq.FileInfo = map[string]string{
			"src_last_modified_millis": strconv.FormatInt(opts.ModTime.UTC().UnixMilli(), 10),
		}
	}

	var started b2FileInfo
	if err := p.doAPIJSON(ctx, "b2_start_large_file", startReq, &started); err != nil {
		return domain.Entry{}, fmt.Errorf("b2 start large file %q: %w", rel, err)
	}
	if started.FileID == "" {
		return domain.Entry{}, errors.New("b2 start large file: empty fileId")
	}

	cancelLarge := func() {
		cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = p.doAPIJSON(cancelCtx, "b2_cancel_large_file", cancelLargeFileRequest{FileID: started.FileID}, nil)
	}

	buf := make([]byte, p.partSize)
	totalSHA256 := sha256.New()
	var totalBytes int64
	partSHA1s := make([]string, 0, 4)

	for partNum := 1; ; partNum++ {
		n, readErr := readFullChunk(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			cancelLarge()
			return domain.Entry{}, fmt.Errorf("b2 large file read part %d of %q: %w", partNum, rel, readErr)
		}
		if n == 0 {
			break
		}

		chunk := buf[:n]
		_, _ = totalSHA256.Write(chunk)
		totalBytes += int64(n)
		sum1 := sha1.Sum(chunk) // #nosec G401 -- Backblaze B2 protocol requires per-part SHA-1 header
		partSHA1 := hex.EncodeToString(sum1[:])

		if upErr := p.uploadLargePart(ctx, started.FileID, partNum, chunk, partSHA1); upErr != nil {
			cancelLarge()
			return domain.Entry{}, fmt.Errorf("b2 large file upload part %d of %q: %w", partNum, rel, upErr)
		}
		partSHA1s = append(partSHA1s, partSHA1)

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	sha256Hex := hex.EncodeToString(totalSHA256.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, sha256Hex) {
		cancelLarge()
		return domain.Entry{}, fmt.Errorf("%w: large file sha256 mismatch: got %s want %s", domain.ErrInvalidInput, sha256Hex, opts.ExpectedSHA256)
	}

	var finished b2FileInfo
	if err := p.doAPIJSON(ctx, "b2_finish_large_file", finishLargeFileRequest{
		FileID:        started.FileID,
		PartSHA1Array: partSHA1s,
	}, &finished); err != nil {
		cancelLarge()
		return domain.Entry{}, fmt.Errorf("b2 finish large file %q: %w", rel, err)
	}

	modTime := p.nowFunc().UTC()
	if finished.UploadTimestamp > 0 {
		modTime = msToTime(finished.UploadTimestamp)
	}
	hashes := domain.FileHashes{SHA256: sha256Hex}
	if s1 := extractFileSHA1(finished); s1 != "" {
		hashes.NativeAlgo = domain.HashSHA1
		hashes.NativeHash = s1
	}
	fileID := finished.FileID
	if fileID == "" {
		fileID = started.FileID
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     totalBytes,
		ModTime:  modTime,
		NativeID: fileID,
		ETag:     fileID,
		Hashes:   hashes,
		MimeType: finished.ContentType,
	}, nil
}

func (p *Provider) uploadLargePart(ctx context.Context, fileID string, partNumber int, chunk []byte, partSHA1 string) error {
	for attempt := 0; attempt < 2; attempt++ {
		var partURL getUploadPartURLResponse
		if err := p.doAPIJSON(ctx, "b2_get_upload_part_url", getUploadPartURLRequest{FileID: fileID}, &partURL); err != nil {
			return fmt.Errorf("get upload part url: %w", err)
		}
		if partURL.UploadURL == "" || partURL.AuthorizationToken == "" {
			return errors.New("get upload part url: missing uploadUrl or authorizationToken")
		}
		if err := validateB2ServiceURL(partURL.UploadURL, p.authAPIURL); err != nil {
			return fmt.Errorf("get upload part url: %w", err)
		}

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, partURL.UploadURL, bytes.NewReader(chunk))
		if reqErr != nil {
			return fmt.Errorf("create upload part request: %w", reqErr)
		}
		req.ContentLength = int64(len(chunk))
		req.Header.Set("Authorization", partURL.AuthorizationToken)
		req.Header.Set("X-Bz-Part-Number", strconv.Itoa(partNumber))
		req.Header.Set("X-Bz-Content-Sha1", partSHA1)

		resp, doErr := p.ioClient.Do(req)
		if doErr != nil {
			return doErr
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := mapB2Error("upload part", resp)
			_ = resp.Body.Close()
			return apiErr
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
		return nil
	}
	return errors.New("upload part failed after retry")
}

// MkdirAll creates a zero-byte .bzEmpty marker object for the directory (rclone convention).
func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, key, err := p.fullKey(dirPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return nil
	}

	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return err
	}

	markerKey := key + "/" + dirMarkerName
	for attempt := 0; attempt < 2; attempt++ {
		var upURL getUploadURLResponse
		if err := p.doAPIJSON(ctx, "b2_get_upload_url", getUploadURLRequest{BucketID: bucketID}, &upURL); err != nil {
			return fmt.Errorf("b2 mkdir %q get upload url: %w", rel, err)
		}
		if upURL.UploadURL == "" || upURL.AuthorizationToken == "" {
			return fmt.Errorf("b2 mkdir %q: missing uploadUrl or authorizationToken", rel)
		}
		if err := validateB2ServiceURL(upURL.UploadURL, p.authAPIURL); err != nil {
			return fmt.Errorf("b2 mkdir %q: %w", rel, err)
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, upURL.UploadURL, bytes.NewReader(nil))
		if reqErr != nil {
			return fmt.Errorf("b2 mkdir create request: %w", reqErr)
		}
		req.ContentLength = 0
		req.Header.Set("Authorization", upURL.AuthorizationToken)
		req.Header.Set("X-Bz-File-Name", encodeB2Path(markerKey))
		req.Header.Set("Content-Type", "application/x-directory")
		req.Header.Set("X-Bz-Content-Sha1", emptySHA1)

		resp, doErr := p.ioClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("b2 mkdir %q: %w", rel, doErr)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := mapB2Error("mkdir", resp)
			_ = resp.Body.Close()
			return apiErr
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
		return nil
	}
	return fmt.Errorf("b2 mkdir %q: failed after retry", rel)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return err
	}

	// List all versions (upload + hide) of the exact key so older overwritten versions are never resurrected.
	exactVersions, err := p.listExactFileVersions(ctx, bucketID, key)
	if err != nil {
		return fmt.Errorf("b2 delete lookup %q: %w", rel, err)
	}

	if len(exactVersions) > 0 && !recursive {
		for _, v := range exactVersions {
			if err := p.deleteFileVersion(ctx, v.FileName, v.FileID); err != nil {
				return err
			}
		}
		return nil
	}

	// List all file versions under directory prefix key+"/".
	dirPrefix := key + "/"
	childVersions, err := p.listAllFileVersionsWithPrefix(ctx, bucketID, dirPrefix)
	if err != nil {
		return fmt.Errorf("b2 delete list %q: %w", rel, err)
	}
	for _, child := range childVersions {
		if !strings.HasPrefix(child.FileName, dirPrefix) {
			return fmt.Errorf("b2 delete %q: unexpected file %q outside prefix %q", rel, child.FileName, dirPrefix)
		}
	}

	if len(exactVersions) == 0 && len(childVersions) == 0 {
		return fmt.Errorf("b2 delete %q: %w", rel, domain.ErrNotFound)
	}

	if !recursive {
		markerKey := dirPrefix + dirMarkerName
		for _, child := range childVersions {
			if child.FileName != markerKey {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
		for _, child := range childVersions {
			if err := p.deleteFileVersion(ctx, child.FileName, child.FileID); err != nil {
				return err
			}
		}
		return nil
	}

	for _, v := range exactVersions {
		if err := p.deleteFileVersion(ctx, v.FileName, v.FileID); err != nil {
			return err
		}
	}
	for _, child := range childVersions {
		if err := p.deleteFileVersion(ctx, child.FileName, child.FileID); err != nil {
			return err
		}
	}
	return nil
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

	bucketID, err := p.resolveBucketID(ctx)
	if err != nil {
		return err
	}

	// Check exact file match.
	var exact listFileNamesResponse
	if err := p.doAPIJSON(ctx, "b2_list_file_names", listFileNamesRequest{
		BucketID:      bucketID,
		StartFileName: srcKey,
		Prefix:        srcKey,
		MaxFileCount:  1,
	}, &exact); err != nil {
		return fmt.Errorf("b2 move lookup %q: %w", srcRel, err)
	}
	if len(exact.Files) > 0 && exact.Files[0].FileName == srcKey && exact.Files[0].Action == "upload" {
		srcFile := exact.Files[0]
		if err := p.copyAndDelete(ctx, bucketID, srcFile, dstKey); err != nil {
			return fmt.Errorf("b2 move %q -> %q: %w", srcRel, dstRel, err)
		}
		return nil
	}

	// Check directory move (copy + delete all versions under srcKey+"/").
	srcPrefix := srcKey + "/"
	children, err := p.listAllFilesWithPrefix(ctx, bucketID, srcPrefix)
	if err != nil {
		return fmt.Errorf("b2 move list %q: %w", srcRel, err)
	}
	if len(children) == 0 {
		return fmt.Errorf("b2 move %q: %w", srcRel, domain.ErrNotFound)
	}
	for _, child := range children {
		if !strings.HasPrefix(child.FileName, srcPrefix) {
			return fmt.Errorf("b2 move %q: unexpected file %q outside prefix %q", srcRel, child.FileName, srcPrefix)
		}
		suffix := strings.TrimPrefix(child.FileName, srcPrefix)
		targetKey := dstKey + "/" + suffix
		if err := p.copyAndDelete(ctx, bucketID, child, targetKey); err != nil {
			return fmt.Errorf("b2 move %q -> %q: %w", srcRel, dstRel, err)
		}
	}
	return nil
}

func (p *Provider) copyAndDelete(ctx context.Context, bucketID string, src b2FileInfo, dstKey string) error {
	if err := p.doAPIJSON(ctx, "b2_copy_file", copyFileRequest{
		SourceFileID:        src.FileID,
		DestinationBucketID: bucketID,
		FileName:            dstKey,
	}, nil); err != nil {
		return fmt.Errorf("copy file: %w", err)
	}
	versions, err := p.listExactFileVersions(ctx, bucketID, src.FileName)
	if err != nil {
		return fmt.Errorf("list source versions: %w", err)
	}
	deletedSrc := false
	for _, v := range versions {
		if err := p.deleteFileVersion(ctx, v.FileName, v.FileID); err != nil {
			return fmt.Errorf("delete source version: %w", err)
		}
		if v.FileID == src.FileID {
			deletedSrc = true
		}
	}
	if !deletedSrc && src.FileID != "" {
		if err := p.deleteFileVersion(ctx, src.FileName, src.FileID); err != nil {
			return fmt.Errorf("delete source version: %w", err)
		}
	}
	return nil
}

func (p *Provider) deleteFileVersion(ctx context.Context, fileName, fileID string) error {
	return p.doAPIJSON(ctx, "b2_delete_file_version", deleteFileVersionRequest{
		FileName: fileName,
		FileID:   fileID,
	}, nil)
}

func (p *Provider) listAllFilesWithPrefix(ctx context.Context, bucketID, prefix string) ([]b2FileInfo, error) {
	out := make([]b2FileInfo, 0)
	startFileName := ""
	for {
		var page listFileNamesResponse
		if err := p.doAPIJSON(ctx, "b2_list_file_names", listFileNamesRequest{
			BucketID:      bucketID,
			StartFileName: startFileName,
			MaxFileCount:  p.maxFileCount,
			Prefix:        prefix,
		}, &page); err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			if f.Action == "upload" {
				out = append(out, f)
			}
		}
		if page.NextFileName == "" {
			break
		}
		if page.NextFileName == startFileName {
			return nil, errors.New("b2 list file names: server returned stalled pagination cursor")
		}
		startFileName = page.NextFileName
	}
	return out, nil
}

func (p *Provider) listExactFileVersions(ctx context.Context, bucketID, fileName string) ([]b2FileInfo, error) {
	out := make([]b2FileInfo, 0)
	startFileName := fileName
	startFileID := ""
	for {
		var page listFileVersionsResponse
		if err := p.doAPIJSON(ctx, "b2_list_file_versions", listFileVersionsRequest{
			BucketID:      bucketID,
			StartFileName: startFileName,
			StartFileID:   startFileID,
			MaxFileCount:  p.maxFileCount,
			Prefix:        fileName,
		}, &page); err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			if f.FileName == fileName && (f.Action == "upload" || f.Action == "hide") && f.FileID != "" {
				out = append(out, f)
			}
		}
		if page.NextFileName == "" || page.NextFileName != fileName {
			break
		}
		if page.NextFileName == startFileName && page.NextFileID == startFileID {
			return nil, errors.New("b2 list file versions: server returned stalled pagination cursor")
		}
		startFileName = page.NextFileName
		startFileID = page.NextFileID
	}
	return out, nil
}

func (p *Provider) listAllFileVersionsWithPrefix(ctx context.Context, bucketID, prefix string) ([]b2FileInfo, error) {
	out := make([]b2FileInfo, 0)
	startFileName := ""
	startFileID := ""
	for {
		var page listFileVersionsResponse
		if err := p.doAPIJSON(ctx, "b2_list_file_versions", listFileVersionsRequest{
			BucketID:      bucketID,
			StartFileName: startFileName,
			StartFileID:   startFileID,
			MaxFileCount:  p.maxFileCount,
			Prefix:        prefix,
		}, &page); err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			if (f.Action == "upload" || f.Action == "hide") && f.FileID != "" {
				out = append(out, f)
			}
		}
		if page.NextFileName == "" {
			break
		}
		if page.NextFileName == startFileName && page.NextFileID == startFileID {
			return nil, errors.New("b2 list file versions: server returned stalled pagination cursor")
		}
		startFileName = page.NextFileName
		startFileID = page.NextFileID
	}
	return out, nil
}

func (p *Provider) getAuth(ctx context.Context) (b2Session, error) {
	p.authMu.Lock()
	defer p.authMu.Unlock()
	if p.hasAuth && p.session.authToken != "" {
		return p.session, nil
	}
	return p.authorizeLocked(ctx)
}

func (p *Provider) reauthorize(ctx context.Context, failedToken string) (b2Session, error) {
	p.authMu.Lock()
	defer p.authMu.Unlock()
	// Reuse refreshed session if another goroutine already reauthorized.
	if p.hasAuth && p.session.authToken != "" && p.session.authToken != failedToken {
		return p.session, nil
	}
	return p.authorizeLocked(ctx)
}

func (p *Provider) authorizeLocked(ctx context.Context) (b2Session, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.authAPIURL+"/b2api/v2/b2_authorize_account", nil)
	if err != nil {
		return b2Session{}, fmt.Errorf("b2 authorize create request: %w", err)
	}
	req.SetBasicAuth(p.accessKey, p.secretKey)

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return b2Session{}, fmt.Errorf("b2 authorize: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return b2Session{}, mapB2Error("authorize", resp)
	}
	var ar authorizeAccountResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&ar); err != nil {
		return b2Session{}, fmt.Errorf("b2 decode authorize response: %w", err)
	}
	if ar.AccountID == "" || ar.AuthorizationToken == "" || ar.APIURL == "" || ar.DownloadURL == "" {
		return b2Session{}, errors.New("b2 authorize response missing required fields")
	}
	if err := validateB2ServiceURL(ar.APIURL, p.authAPIURL); err != nil {
		return b2Session{}, fmt.Errorf("b2 authorize apiUrl: %w", err)
	}
	if err := validateB2ServiceURL(ar.DownloadURL, p.authAPIURL); err != nil {
		return b2Session{}, fmt.Errorf("b2 authorize downloadUrl: %w", err)
	}

	sess := b2Session{
		accountID:         ar.AccountID,
		authToken:         ar.AuthorizationToken,
		apiURL:            strings.TrimRight(ar.APIURL, "/"),
		downloadURL:       strings.TrimRight(ar.DownloadURL, "/"),
		allowedBucketID:   ar.Allowed.BucketID,
		allowedBucketName: ar.Allowed.BucketName,
	}
	p.session = sess
	p.hasAuth = true
	return sess, nil
}

func (p *Provider) resolveBucketID(ctx context.Context) (string, error) {
	p.bucketMu.Lock()
	if p.bucketID != "" {
		id := p.bucketID
		p.bucketMu.Unlock()
		return id, nil
	}
	p.bucketMu.Unlock()

	sess, err := p.getAuth(ctx)
	if err != nil {
		return "", err
	}

	var allowedID string
	if sess.allowedBucketID != "" && (sess.allowedBucketName == "" || sess.allowedBucketName == p.bucket) {
		allowedID = sess.allowedBucketID
	}

	reqBody := listBucketsRequest{
		AccountID:  sess.accountID,
		BucketName: p.bucket,
	}
	if allowedID != "" {
		reqBody.BucketID = allowedID
		reqBody.BucketName = ""
	}

	var resp listBucketsResponse
	if err := p.doAPIJSON(ctx, "b2_list_buckets", reqBody, &resp); err != nil {
		return "", fmt.Errorf("b2 resolve bucket %q: %w", p.bucket, err)
	}

	for _, b := range resp.Buckets {
		if ((allowedID != "" && b.BucketID == allowedID) || b.BucketName == p.bucket) && b.BucketID != "" {
			p.bucketMu.Lock()
			p.bucketID = b.BucketID
			p.bucketMu.Unlock()
			return b.BucketID, nil
		}
	}
	return "", fmt.Errorf("b2 bucket %q: %w", p.bucket, domain.ErrNotFound)
}

func (p *Provider) doAPIJSON(ctx context.Context, endpoint string, reqBody any, respDst any) error {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("b2 marshal %s: %w", endpoint, err)
	}

	sess, err := p.getAuth(ctx)
	if err != nil {
		return err
	}

	for attempt := 0; attempt < 2; attempt++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, sess.apiURL+"/b2api/v2/"+endpoint, bytes.NewReader(payload))
		if reqErr != nil {
			return fmt.Errorf("b2 create %s request: %w", endpoint, reqErr)
		}
		req.Header.Set("Authorization", sess.authToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, doErr := p.metaClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("b2 %s: %w", endpoint, doErr)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = resp.Body.Close()
			sess, err = p.reauthorize(ctx, sess.authToken)
			if err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := mapB2Error(endpoint, resp)
			_ = resp.Body.Close()
			return apiErr
		}
		if respDst != nil {
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(respDst)
			_ = resp.Body.Close()
			if decErr != nil {
				return fmt.Errorf("b2 decode %s: %w", endpoint, decErr)
			}
			return nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
		return nil
	}
	return fmt.Errorf("b2 %s: failed after re-authentication", endpoint)
}

func validateB2ServiceURL(rawURL, authAPIURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid b2 service URL %q", domain.ErrInvalidInput, provider.ScrubURLString(rawURL))
	}
	if u.User != nil {
		return fmt.Errorf("%w: b2 service URL must not contain userinfo", domain.ErrInvalidInput)
	}
	authU, err := url.Parse(strings.TrimSpace(authAPIURL))
	if err != nil || authU.Hostname() == "" {
		return fmt.Errorf("%w: invalid auth api_url", domain.ErrInvalidInput)
	}
	if strings.EqualFold(authU.Scheme, "https") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: insecure http downgrade in b2 service URL %q", domain.ErrInvalidInput, provider.ScrubURLString(rawURL))
	}
	uHost := strings.ToLower(u.Hostname())
	authHost := strings.ToLower(authU.Hostname())
	if authHost == defaultAPIHost || strings.HasSuffix(authHost, ".backblazeb2.com") {
		if uHost != "backblazeb2.com" && !strings.HasSuffix(uHost, ".backblazeb2.com") {
			return fmt.Errorf("%w: untrusted b2 service host %q", domain.ErrInvalidInput, uHost)
		}
		return nil
	}
	if uHost == authHost {
		return nil
	}
	if net.ParseIP(authHost) == nil && net.ParseIP(uHost) == nil {
		if strings.Contains(authHost, ".") && strings.HasSuffix(uHost, "."+authHost) {
			return nil
		}
		if _, parent, ok := strings.Cut(authHost, "."); ok && strings.Contains(parent, ".") {
			if uHost == parent || strings.HasSuffix(uHost, "."+parent) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: b2 service host %q does not match auth host %q", domain.ErrInvalidInput, uHost, authHost)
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

func fileInfoToEntry(rel string, f b2FileInfo) domain.Entry {
	sha1Hex := extractFileSHA1(f)
	var hashes domain.FileHashes
	if sha1Hex != "" {
		hashes.NativeAlgo = domain.HashSHA1
		hashes.NativeHash = sha1Hex
	}
	etag := sha1Hex
	if etag == "" {
		etag = f.FileID
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     f.ContentLength,
		ModTime:  msToTime(f.UploadTimestamp),
		NativeID: f.FileID,
		ETag:     etag,
		Hashes:   hashes,
		MimeType: f.ContentType,
	}
}

func extractFileSHA1(f b2FileInfo) string {
	if s := normalizeSHA1(f.ContentSHA1); s != "" {
		return s
	}
	if f.FileInfo != nil {
		if s := normalizeSHA1(f.FileInfo["large_file_sha1"]); s != "" {
			return s
		}
	}
	return ""
}

func normalizeSHA1(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "none" || len(s) != 40 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return s
}

func isDirMarker(fileName string) bool {
	return fileName == dirMarkerName || strings.HasSuffix(fileName, "/"+dirMarkerName)
}

func stripDirMarker(fileName string) string {
	if fileName == dirMarkerName {
		return ""
	}
	return strings.TrimSuffix(fileName, "/"+dirMarkerName)
}

func msToTime(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func encodeB2Path(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		if isUnreserved(c) || c == '/' {
			b.WriteByte(c)
		} else {
			writeHexEscape(&b, c)
		}
	}
	return b.String()
}

func encodeB2Segment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			writeHexEscape(&b, c)
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func writeHexEscape(b *strings.Builder, c byte) {
	const hexChars = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hexChars[c>>4])
	b.WriteByte(hexChars[c&0x0f])
}

func relativeDepth(dir, item string) int {
	rest := item
	if dir != "" {
		rest = strings.TrimPrefix(item, dir+"/")
	}
	return strings.Count(rest, "/") + 1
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

func readFullChunk(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, io.EOF
			}
			return total, err
		}
	}
	return total, nil
}

func mapB2Error(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var apiErr b2APIError
	hasJSON := len(raw) > 0 && json.Unmarshal(raw, &apiErr) == nil && apiErr.Code != ""

	code := apiErr.Code
	msg := apiErr.Message
	if !hasJSON {
		msg = strings.TrimSpace(string(raw))
	}

	switch code {
	case "not_found", "no_such_file", "file_not_present", "bad_bucket_id":
		return fmt.Errorf("b2 %s (%s: %s): %w", op, code, msg, domain.ErrNotFound)
	case "duplicate_bucket_name":
		return fmt.Errorf("b2 %s (%s: %s): %w", op, code, msg, domain.ErrAlreadyExists)
	case "bad_request", "bad_value", "invalid_bucket_name":
		return fmt.Errorf("b2 %s (%s: %s): %w", op, code, msg, domain.ErrInvalidInput)
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("b2 %s (HTTP 404 %s): %w", op, msg, domain.ErrNotFound)
	case http.StatusConflict:
		return fmt.Errorf("b2 %s (HTTP 409 %s): %w", op, msg, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("b2 %s (HTTP 400 %s): %w", op, msg, domain.ErrInvalidInput)
	case http.StatusUnauthorized:
		return fmt.Errorf("b2 %s: unauthorized (%s: %s)", op, code, msg)
	case http.StatusForbidden:
		return fmt.Errorf("b2 %s: forbidden (%s: %s)", op, code, msg)
	default:
		if hasJSON {
			return fmt.Errorf("b2 %s: HTTP %d %s: %s", op, resp.StatusCode, code, msg)
		}
		return fmt.Errorf("b2 %s: unexpected HTTP status %d: %s", op, resp.StatusCode, msg)
	}
}
