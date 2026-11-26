package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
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
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultRegion             = "us-east-1"
	defaultMultipartThreshold = 16 << 20 // 16 MiB
	defaultPartSize           = 8 << 20  // 8 MiB
	defaultMaxKeys            = 1000
	defaultMetaTimeout        = 30 * time.Second
	maxErrorBodyBytes         = 64 << 10
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider for S3-compatible object storage
// (AWS S3, Yandex Object Storage, Selectel, VK Cloud, MinIO, Backblaze B2, Cloudflare R2).
type Provider struct {
	id                 string
	endpoint           *url.URL
	region             string
	bucket             string
	rootPrefix         string
	pathStyle          bool
	multipartThreshold int64
	partSize           int64
	maxKeys            int
	accessKey          string
	secretKey          string
	allowedHosts       []string
	metaClient         *http.Client
	ioClient           *http.Client
	nowFunc            func() time.Time
}

// New constructs an S3-compatible StorageProvider using the provided NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}
	rawEndpoint := strings.TrimSpace(cfg.Config["endpoint_url"])
	if rawEndpoint == "" {
		rawEndpoint = strings.TrimSpace(cfg.Config["endpoint"])
	}
	if rawEndpoint == "" {
		return nil, fmt.Errorf("%w: endpoint_url is required", domain.ErrInvalidInput)
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid endpoint_url %q", domain.ErrInvalidInput, rawEndpoint)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""

	bucket := strings.TrimSpace(cfg.Config["bucket"])
	if err := validateBucketName(bucket); err != nil {
		return nil, err
	}

	if creds.AccessKey == "" || creds.SecretKey == "" {
		return nil, fmt.Errorf("%w: access_key and secret_key are required", domain.ErrInvalidInput)
	}

	region := strings.TrimSpace(cfg.Config["region"])
	if region == "" {
		region = defaultRegion
	}

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("invalid root_prefix: %w", err)
	}

	pathStyle := true
	if ps := strings.TrimSpace(cfg.Config["path_style"]); ps != "" {
		b, parseErr := strconv.ParseBool(ps)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: invalid path_style %q", domain.ErrInvalidInput, ps)
		}
		pathStyle = b
	}

	threshold := int64(defaultMultipartThreshold)
	if raw := strings.TrimSpace(cfg.Config["multipart_threshold"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid multipart_threshold %q", domain.ErrInvalidInput, raw)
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

	maxKeys := defaultMaxKeys
	if raw := strings.TrimSpace(cfg.Config["max_keys"]); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 1000 {
			return nil, fmt.Errorf("%w: invalid max_keys %q", domain.ErrInvalidInput, raw)
		}
		maxKeys = v
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	allowed := computeAllowedHosts(parsed, bucket, pathStyle)

	return &Provider{
		id:                 cfg.ID,
		endpoint:           parsed,
		region:             region,
		bucket:             bucket,
		rootPrefix:         rootPrefix,
		pathStyle:          pathStyle,
		multipartThreshold: threshold,
		partSize:           partSize,
		maxKeys:            maxKeys,
		accessKey:          creds.AccessKey,
		secretKey:          creds.SecretKey,
		allowedHosts:       allowed,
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

func computeAllowedHosts(u *url.URL, bucket string, pathStyle bool) []string {
	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	baseHost := net.JoinHostPort(hostname, port)
	if pathStyle {
		return []string{baseHost}
	}
	return []string{baseHost, net.JoinHostPort(bucket+"."+hostname, port)}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderS3 }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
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

func (p *Provider) Ping(ctx context.Context) error {
	req, err := p.newRequest(ctx, http.MethodHead, "", nil, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return mapS3Error("ping", resp)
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

	req, err := p.newRequest(ctx, http.MethodHead, key, nil, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return domain.Entry{}, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("s3 stat %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return entryFromHeaders(rel, resp.Header), nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return domain.Entry{}, mapS3Error("stat", resp)
	}

	// Check whether key represents a directory marker or virtual prefix.
	dirEntry, found, checkErr := p.statDirPrefix(ctx, rel, key)
	if checkErr != nil {
		return domain.Entry{}, checkErr
	}
	if found {
		return dirEntry, nil
	}
	return domain.Entry{}, fmt.Errorf("s3 stat %q: %w", rel, domain.ErrNotFound)
}

func (p *Provider) statDirPrefix(ctx context.Context, rel, key string) (domain.Entry, bool, error) {
	q := []queryPair{
		{key: "list-type", val: "2"},
		{key: "prefix", val: key + "/"},
		{key: "max-keys", val: "1"},
	}
	res, err := p.listObjectsPage(ctx, q)
	if err != nil {
		return domain.Entry{}, false, err
	}
	if len(res.Contents) == 0 && len(res.CommonPrefixes) == 0 {
		return domain.Entry{}, false, nil
	}
	modTime := p.nowFunc().UTC()
	if len(res.Contents) > 0 {
		if parsed, ok := parseS3Time(res.Contents[0].LastModified); ok {
			modTime = parsed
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

	entries := make([]domain.Entry, 0)
	seenDirs := make(map[string]struct{})
	seenFiles := make(map[string]struct{})
	continuationToken := ""

	for {
		q := make([]queryPair, 0, 5)
		q = append(q, queryPair{key: "list-type", val: "2"})
		if listPrefix != "" {
			q = append(q, queryPair{key: "prefix", val: listPrefix})
		}
		if !opts.Recursive {
			q = append(q, queryPair{key: "delimiter", val: "/"})
		}
		if p.maxKeys > 0 {
			q = append(q, queryPair{key: "max-keys", val: strconv.Itoa(p.maxKeys)})
		}
		if continuationToken != "" {
			q = append(q, queryPair{key: "continuation-token", val: continuationToken})
		}

		res, listErr := p.listObjectsPage(ctx, q)
		if listErr != nil {
			return nil, listErr
		}

		for _, cp := range res.CommonPrefixes {
			relRaw, ok := p.stripRootPrefix(cp.Prefix)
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

		for _, obj := range res.Contents {
			isDirMarker := strings.HasSuffix(obj.Key, "/")
			relRaw, ok := p.stripRootPrefix(obj.Key)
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

			modTime, _ := parseS3Time(obj.LastModified)
			if isDirMarker {
				if _, exists := seenDirs[rel]; exists {
					continue
				}
				seenDirs[rel] = struct{}{}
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
			etag := cleanETag(obj.ETag)
			var hashes domain.FileHashes
			if isMD5Hex(etag) {
				hashes.MD5 = strings.ToLower(etag)
			}
			entries = append(entries, domain.Entry{
				Path:    rel,
				Name:    path.Base(rel),
				IsDir:   false,
				Size:    obj.Size,
				ModTime: modTime,
				ETag:    etag,
				Hashes:  hashes,
			})
		}

		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		continuationToken = res.NextContinuationToken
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
		offset = 0
	}

	var extra map[string]string
	if offset > 0 {
		extra = map[string]string{
			"Range": fmt.Sprintf("bytes=%d-", offset),
		}
	}

	req, err := p.newRequest(ctx, http.MethodGet, key, nil, nil, 0, EmptyPayloadHash, extra)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	resp, err := p.ioClient.Do(req)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("s3 open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		entry := entryFromHeaders(rel, resp.Header)
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
				_ = resp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("s3 open %q skip offset %d: %w", rel, offset, err)
			}
		}
		return resp.Body, entry, nil
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0 {
		_ = resp.Body.Close()
		st, statErr := p.Stat(ctx, rel)
		if statErr == nil && !st.IsDir && offset >= st.Size {
			return io.NopCloser(bytes.NewReader(nil)), st, nil
		}
		if statErr != nil {
			return nil, domain.Entry{}, statErr
		}
	}

	defer resp.Body.Close()
	return nil, domain.Entry{}, mapS3Error("open", resp)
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
			return domain.Entry{}, fmt.Errorf("s3 put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if size > p.multipartThreshold {
		return p.putMultipart(ctx, rel, key, r, opts)
	}

	// Read up to threshold+1 bytes so unknown-size streams (size < 0) or under-reported
	// streams automatically promote to multipart upload without blowing RAM.
	probeBuf, reachedEOF, err := readUpTo(r, p.multipartThreshold+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("s3 put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.multipartThreshold {
		return p.putMultipart(ctx, rel, key, io.MultiReader(bytes.NewReader(probeBuf), r), opts)
	}
	return p.putSingle(ctx, rel, key, probeBuf, opts)
}

func (p *Provider) putSingle(ctx context.Context, rel, key string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	shaHex := sha256Hex(data)
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, shaHex, opts.ExpectedSHA256)
	}

	headers := map[string]string{
		"X-Amz-Meta-Sha256": shaHex,
	}
	if opts.ContentType != "" {
		headers["Content-Type"] = opts.ContentType
	}

	req, err := p.newRequest(ctx, http.MethodPut, key, nil, bytes.NewReader(data), int64(len(data)), shaHex, headers)
	if err != nil {
		return domain.Entry{}, err
	}
	resp, err := p.ioClient.Do(req)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("s3 put %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapS3Error("put", resp)
	}

	etag := cleanETag(resp.Header.Get("ETag"))
	hashes := domain.FileHashes{SHA256: shaHex}
	if isMD5Hex(etag) {
		hashes.MD5 = strings.ToLower(etag)
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     int64(len(data)),
		ModTime:  p.nowFunc().UTC(),
		ETag:     etag,
		Hashes:   hashes,
		MimeType: opts.ContentType,
	}, nil
}

func (p *Provider) putMultipart(ctx context.Context, rel, key string, r io.Reader, opts provider.PutOptions) (domain.Entry, error) {
	uploadID, err := p.initiateMultipart(ctx, key, opts)
	if err != nil {
		return domain.Entry{}, err
	}

	abort := func() {
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = p.abortMultipart(abortCtx, key, uploadID)
	}

	buf := make([]byte, p.partSize)
	totalHasher := sha256.New()
	var totalBytes int64
	parts := make([]completedPart, 0, 4)

	for partNum := 1; ; partNum++ {
		n, readErr := readFullChunk(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			abort()
			return domain.Entry{}, fmt.Errorf("s3 multipart read part %d of %q: %w", partNum, rel, readErr)
		}
		if n == 0 {
			if len(parts) == 0 {
				// Upload one empty part if stream was unexpectedly empty.
				etag, upErr := p.uploadPart(ctx, key, uploadID, partNum, nil)
				if upErr != nil {
					abort()
					return domain.Entry{}, upErr
				}
				parts = append(parts, completedPart{PartNumber: partNum, ETag: etag})
			}
			break
		}

		chunk := buf[:n]
		_, _ = totalHasher.Write(chunk)
		totalBytes += int64(n)

		etag, upErr := p.uploadPart(ctx, key, uploadID, partNum, chunk)
		if upErr != nil {
			abort()
			return domain.Entry{}, upErr
		}
		parts = append(parts, completedPart{PartNumber: partNum, ETag: etag})

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	shaHex := hex.EncodeToString(totalHasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, shaHex) {
		abort()
		return domain.Entry{}, fmt.Errorf("%w: multipart sha256 mismatch: got %s want %s", domain.ErrInvalidInput, shaHex, opts.ExpectedSHA256)
	}

	finalETag, err := p.completeMultipart(ctx, key, uploadID, parts)
	if err != nil {
		abort()
		return domain.Entry{}, err
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     totalBytes,
		ModTime:  p.nowFunc().UTC(),
		ETag:     cleanETag(finalETag),
		Hashes:   domain.FileHashes{SHA256: shaHex},
		MimeType: opts.ContentType,
	}, nil
}

func (p *Provider) initiateMultipart(ctx context.Context, key string, opts provider.PutOptions) (string, error) {
	headers := make(map[string]string)
	if opts.ContentType != "" {
		headers["Content-Type"] = opts.ContentType
	}
	if opts.ExpectedSHA256 != "" {
		headers["X-Amz-Meta-Sha256"] = strings.ToLower(opts.ExpectedSHA256)
	}

	q := []queryPair{{key: "uploads", val: ""}}
	req, err := p.newRequest(ctx, http.MethodPost, key, q, nil, 0, EmptyPayloadHash, headers)
	if err != nil {
		return "", err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3 initiate multipart: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapS3Error("initiate multipart", resp)
	}
	var res initiateMultipartUploadResult
	if err := xml.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", fmt.Errorf("s3 decode initiate multipart: %w", err)
	}
	if res.UploadID == "" {
		return "", errors.New("s3 initiate multipart: empty UploadId")
	}
	return res.UploadID, nil
}

func (p *Provider) uploadPart(ctx context.Context, key, uploadID string, partNumber int, data []byte) (string, error) {
	partHash := sha256Hex(data)
	q := []queryPair{
		{key: "partNumber", val: strconv.Itoa(partNumber)},
		{key: "uploadId", val: uploadID},
	}
	req, err := p.newRequest(ctx, http.MethodPut, key, q, bytes.NewReader(data), int64(len(data)), partHash, nil)
	if err != nil {
		return "", err
	}
	resp, err := p.ioClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3 upload part %d: %w", partNumber, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapS3Error("upload part", resp)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		return "", fmt.Errorf("s3 upload part %d: missing ETag", partNumber)
	}
	return etag, nil
}

func (p *Provider) completeMultipart(ctx context.Context, key, uploadID string, parts []completedPart) (string, error) {
	payload, err := xml.Marshal(completeMultipartUpload{
		XMLNS: s3XMLNS,
		Parts: parts,
	})
	if err != nil {
		return "", fmt.Errorf("s3 marshal complete multipart: %w", err)
	}
	body := append([]byte(xml.Header), payload...)
	payloadHash := sha256Hex(body)
	q := []queryPair{{key: "uploadId", val: uploadID}}
	headers := map[string]string{"Content-Type": "application/xml"}

	req, err := p.newRequest(ctx, http.MethodPost, key, q, bytes.NewReader(body), int64(len(body)), payloadHash, headers)
	if err != nil {
		return "", err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3 complete multipart: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", mapS3Error("complete multipart", resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	if err != nil {
		return "", fmt.Errorf("s3 read complete multipart: %w", err)
	}
	if apiErr := parseS3ErrorBody(raw); apiErr != nil {
		return "", formatS3APIError("complete multipart", resp.StatusCode, apiErr)
	}
	var res completeMultipartUploadResult
	if len(raw) > 0 {
		if err := xml.Unmarshal(raw, &res); err != nil {
			return "", fmt.Errorf("s3 decode complete multipart: %w", err)
		}
	}
	return res.ETag, nil
}

func (p *Provider) abortMultipart(ctx context.Context, key, uploadID string) error {
	q := []queryPair{{key: "uploadId", val: uploadID}}
	req, err := p.newRequest(ctx, http.MethodDelete, key, q, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 abort multipart: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return mapS3Error("abort multipart", resp)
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
	req, err := p.newRequest(ctx, http.MethodPut, markerKey, nil, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 mkdir %q: %w", rel, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return mapS3Error("mkdir", resp)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	if !recursive {
		return p.deleteKey(ctx, key)
	}

	keysToDelete := make([]string, 0)
	if key != "" {
		keysToDelete = append(keysToDelete, key)
	}
	prefix := ""
	if key != "" {
		prefix = key + "/"
	}

	continuationToken := ""
	for {
		q := make([]queryPair, 0, 4)
		q = append(q, queryPair{key: "list-type", val: "2"})
		if prefix != "" {
			q = append(q, queryPair{key: "prefix", val: prefix})
		}
		if p.maxKeys > 0 {
			q = append(q, queryPair{key: "max-keys", val: strconv.Itoa(p.maxKeys)})
		}
		if continuationToken != "" {
			q = append(q, queryPair{key: "continuation-token", val: continuationToken})
		}
		res, listErr := p.listObjectsPage(ctx, q)
		if listErr != nil {
			return listErr
		}
		for _, obj := range res.Contents {
			keysToDelete = append(keysToDelete, obj.Key)
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		continuationToken = res.NextContinuationToken
	}

	for _, k := range keysToDelete {
		if delErr := p.deleteKey(ctx, k); delErr != nil {
			return delErr
		}
	}
	return nil
}

func (p *Provider) deleteKey(ctx context.Context, key string) error {
	req, err := p.newRequest(ctx, http.MethodDelete, key, nil, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete %q: %w", key, err)
	}
	defer resp.Body.Close()
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return mapS3Error("delete", resp)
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

	copySource := encodeS3Path("/" + p.bucket + "/" + srcKey)
	headers := map[string]string{
		"X-Amz-Copy-Source": copySource,
	}
	req, err := p.newRequest(ctx, http.MethodPut, dstKey, nil, nil, 0, EmptyPayloadHash, headers)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 copy %q -> %q: %w", srcRel, dstRel, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("s3 copy read response: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapS3ErrorBytes("copy", resp.StatusCode, raw)
	}
	if apiErr := parseS3ErrorBody(raw); apiErr != nil {
		return formatS3APIError("copy", resp.StatusCode, apiErr)
	}

	if err := p.deleteKey(ctx, srcKey); err != nil {
		return fmt.Errorf("s3 move delete source %q: %w", srcRel, err)
	}
	return nil
}

func (p *Provider) listObjectsPage(ctx context.Context, query []queryPair) (listBucketResult, error) {
	req, err := p.newRequest(ctx, http.MethodGet, "", query, nil, 0, EmptyPayloadHash, nil)
	if err != nil {
		return listBucketResult{}, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return listBucketResult{}, fmt.Errorf("s3 list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return listBucketResult{}, mapS3Error("list", resp)
	}
	var res listBucketResult
	if err := xml.NewDecoder(resp.Body).Decode(&res); err != nil {
		return listBucketResult{}, fmt.Errorf("s3 decode list response: %w", err)
	}
	return res, nil
}

func (p *Provider) newRequest(
	ctx context.Context,
	method string,
	key string,
	query []queryPair,
	body io.Reader,
	contentLength int64,
	payloadHash string,
	headers map[string]string,
) (*http.Request, error) {
	host := p.endpoint.Host
	rawPath := p.endpoint.Path

	if p.pathStyle {
		rawPath += "/" + p.bucket
		if key != "" {
			rawPath += "/" + key
		}
	} else {
		host = p.bucket + "." + p.endpoint.Host
		if key == "" {
			rawPath = "/"
		} else {
			rawPath = "/" + key
		}
	}

	encodedPath := encodeS3Path(rawPath)
	rawQuery := encodeQueryPairs(query)

	u := &url.URL{
		Scheme:   p.endpoint.Scheme,
		Host:     host,
		Path:     rawPath,
		RawPath:  encodedPath,
		RawQuery: rawQuery,
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("s3 create request: %w", err)
	}
	// Preserve exact Path/RawPath and Host so wire URI matches canonical URI.
	req.URL.Path = rawPath
	req.URL.RawPath = encodedPath
	req.URL.RawQuery = rawQuery
	req.Host = host
	if body != nil && contentLength >= 0 {
		req.ContentLength = contentLength
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	SignRequest(req, p.accessKey, p.secretKey, p.region, payloadHash, p.nowFunc())
	return req, nil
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

func encodeQueryPairs(pairs []queryPair) string {
	if len(pairs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, qp := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(encodeQueryComponent(qp.key))
		if qp.val != "" {
			b.WriteByte('=')
			b.WriteString(encodeQueryComponent(qp.val))
		}
	}
	return b.String()
}

func entryFromHeaders(rel string, hdr http.Header) domain.Entry {
	var size int64
	if cl := hdr.Get("Content-Length"); cl != "" {
		if v, err := strconv.ParseInt(cl, 10, 64); err == nil && v >= 0 {
			size = v
		}
	}
	var modTime time.Time
	if lm := hdr.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			modTime = t.UTC()
		}
	}
	etag := cleanETag(hdr.Get("ETag"))
	var hashes domain.FileHashes
	if sha := strings.ToLower(strings.TrimSpace(hdr.Get("X-Amz-Meta-Sha256"))); isSHA256Hex(sha) {
		hashes.SHA256 = sha
	}
	if isMD5Hex(etag) {
		hashes.MD5 = strings.ToLower(etag)
	}
	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     size,
		ModTime:  modTime,
		ETag:     etag,
		Hashes:   hashes,
		MimeType: hdr.Get("Content-Type"),
	}
}

func parseS3Time(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), true
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

func parseContentRangeTotal(hdr string) (int64, bool) {
	// Format: "bytes 10-99/100"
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

func isMD5Hex(s string) bool {
	return len(s) == 32 && isHex(s)
}

func isSHA256Hex(s string) bool {
	return len(s) == 64 && isHex(s)
}

func isHex(s string) bool {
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

func mapS3Error(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	return mapS3ErrorBytes(op, resp.StatusCode, raw)
}

func mapS3ErrorBytes(op string, statusCode int, raw []byte) error {
	if apiErr := parseS3ErrorBody(raw); apiErr != nil {
		return formatS3APIError(op, statusCode, apiErr)
	}
	switch statusCode {
	case http.StatusNotFound:
		return fmt.Errorf("s3 %s (HTTP 404): %w", op, domain.ErrNotFound)
	case http.StatusForbidden:
		return fmt.Errorf("s3 %s: access denied (HTTP 403)", op)
	case http.StatusConflict:
		return fmt.Errorf("s3 %s (HTTP 409): %w", op, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("s3 %s (HTTP 400): %w", op, domain.ErrInvalidInput)
	default:
		return fmt.Errorf("s3 %s: unexpected HTTP status %d", op, statusCode)
	}
}

func parseS3ErrorBody(raw []byte) *s3Error {
	if len(raw) == 0 {
		return nil
	}
	var e s3Error
	if err := xml.Unmarshal(raw, &e); err != nil || e.Code == "" {
		return nil
	}
	return &e
}

func formatS3APIError(op string, statusCode int, e *s3Error) error {
	switch e.Code {
	case "NoSuchKey", "NoSuchBucket", "NotFound", "NoSuchUpload":
		return fmt.Errorf("s3 %s (%s: %s): %w", op, e.Code, e.Message, domain.ErrNotFound)
	case "BucketAlreadyExists", "BucketAlreadyOwnedByYou":
		return fmt.Errorf("s3 %s (%s: %s): %w", op, e.Code, e.Message, domain.ErrAlreadyExists)
	case "InvalidArgument", "InvalidKey", "InvalidBucketName":
		return fmt.Errorf("s3 %s (%s: %s): %w", op, e.Code, e.Message, domain.ErrInvalidInput)
	}
	if statusCode == http.StatusNotFound {
		return fmt.Errorf("s3 %s (%s: %s): %w", op, e.Code, e.Message, domain.ErrNotFound)
	}
	return fmt.Errorf("s3 %s: HTTP %d %s: %s", op, statusCode, e.Code, e.Message)
}
