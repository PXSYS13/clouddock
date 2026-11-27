package azureblob

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- Azure Blob REST API uses Content-MD5 header; SHA-256 enforces CloudDock integrity
	"crypto/sha256"
	"encoding/base64"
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
	defaultBlockThreshold  = 16 << 20 // 16 MiB
	defaultBlockSize       = 4 << 20  // 4 MiB
	defaultMaxResults      = 5000
	defaultMetaTimeout     = 60 * time.Second
	maxErrorBodyBytes      = 64 << 10
	maxListResponseBytes   = 32 << 20
	maxCopyPollAttempts    = 60
	initialCopyPollBackoff = 50 * time.Millisecond
	maxCopyPollBackoff     = 5 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by the Azure Blob Storage REST API.
type Provider struct {
	id             string
	accountName    string
	container      string
	endpoint       *url.URL
	rootPrefix     string
	blockThreshold int64
	blockSize      int64
	maxResults     int

	decodedKey []byte
	sasToken   string

	allowedHosts []string
	metaClient   *http.Client
	ioClient     *http.Client
	nowFunc      func() time.Time
}

type queryParam struct {
	key string
	val string
}

type enumerationResults struct {
	XMLName    xml.Name  `xml:"EnumerationResults"`
	Prefix     string    `xml:"Prefix"`
	Marker     string    `xml:"Marker"`
	MaxResults int       `xml:"MaxResults"`
	Delimiter  string    `xml:"Delimiter"`
	Blobs      blobItems `xml:"Blobs"`
	NextMarker string    `xml:"NextMarker"`
}

type blobItems struct {
	Blobs        []blobItem   `xml:"Blob"`
	BlobPrefixes []blobPrefix `xml:"BlobPrefix"`
}

type blobPrefix struct {
	Name string `xml:"Name"`
}

type blobItem struct {
	Name       string         `xml:"Name"`
	Properties blobProperties `xml:"Properties"`
	Metadata   blobMetadata   `xml:"Metadata"`
}

type blobProperties struct {
	LastModified  string `xml:"Last-Modified"`
	ETag          string `xml:"Etag"`
	ContentLength int64  `xml:"Content-Length"`
	ContentType   string `xml:"Content-Type"`
	ContentMD5    string `xml:"Content-MD5"`
}

type blobMetadata struct {
	Entries []metadataEntry `xml:",any"`
}

type metadataEntry struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

func (m blobMetadata) get(name string) string {
	for _, e := range m.Entries {
		if strings.EqualFold(e.XMLName.Local, name) {
			return strings.TrimSpace(e.Value)
		}
	}
	return ""
}

type blockListXML struct {
	XMLName xml.Name `xml:"BlockList"`
	Latest  []string `xml:"Latest"`
}

type azureErrorBody struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

// New constructs an Azure Blob Storage provider routed strictly through NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	accountName := strings.TrimSpace(cfg.Config["account_name"])
	if err := validateIdentifier("account_name", accountName); err != nil {
		return nil, err
	}

	container := strings.TrimSpace(cfg.Config["container"])
	if err := validateIdentifier("container", container); err != nil {
		return nil, err
	}

	rawEndpoint := strings.TrimSpace(cfg.Config["endpoint_url"])
	if rawEndpoint == "" {
		rawEndpoint = fmt.Sprintf("https://%s.blob.core.windows.net", accountName)
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid endpoint_url %q", domain.ErrInvalidInput, rawEndpoint)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("azureblob: invalid root_prefix: %w", err)
	}

	blockThreshold := int64(defaultBlockThreshold)
	if raw := strings.TrimSpace(cfg.Config["block_threshold"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid block_threshold %q", domain.ErrInvalidInput, raw)
		}
		blockThreshold = v
	}

	blockSize := int64(defaultBlockSize)
	if raw := strings.TrimSpace(cfg.Config["block_size"]); raw != "" {
		v, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || v <= 0 {
			return nil, fmt.Errorf("%w: invalid block_size %q", domain.ErrInvalidInput, raw)
		}
		blockSize = v
	} else if blockThreshold < blockSize {
		blockSize = blockThreshold
	}

	maxResults := defaultMaxResults
	if raw := strings.TrimSpace(cfg.Config["max_results"]); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 5000 {
			return nil, fmt.Errorf("%w: invalid max_results %q", domain.ErrInvalidInput, raw)
		}
		maxResults = v
	}

	var decodedKey []byte
	var sasToken string
	if rawKey := strings.TrimSpace(creds.SecretKey); rawKey != "" {
		keyBytes, decErr := base64.StdEncoding.DecodeString(rawKey)
		if decErr != nil || len(keyBytes) == 0 {
			return nil, fmt.Errorf("%w: invalid base64 secret_key", domain.ErrInvalidInput)
		}
		decodedKey = keyBytes
	} else if rawSAS := strings.TrimPrefix(strings.TrimSpace(creds.AccessToken), "?"); rawSAS != "" {
		if _, parseErr := url.ParseQuery(rawSAS); parseErr != nil {
			return nil, fmt.Errorf("%w: invalid SAS token", domain.ErrInvalidInput)
		}
		sasToken = rawSAS
	} else {
		return nil, fmt.Errorf("%w: secret_key or SAS access_token is required", domain.ErrInvalidInput)
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:             cfg.ID,
		accountName:    accountName,
		container:      container,
		endpoint:       parsed,
		rootPrefix:     rootPrefix,
		blockThreshold: blockThreshold,
		blockSize:      blockSize,
		maxResults:     maxResults,
		decodedKey:     decodedKey,
		sasToken:       sasToken,
		allowedHosts:   []string{hostPort(parsed)},
		metaClient:     metaClient,
		ioClient:       ioClient,
		nowFunc:        time.Now,
	}, nil
}

func validateIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("%w: %s is required", domain.ErrInvalidInput, field)
	}
	if strings.ContainsAny(value, "/\\ \t\r\n?#:@*") || strings.Contains(value, "..") {
		return fmt.Errorf("%w: invalid %s %q", domain.ErrInvalidInput, field, value)
	}
	return nil
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderAzureBlob }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
		ChunkSize:          p.blockSize,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	clear(p.decodedKey)
	p.metaClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) doHTTP(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, provider.SanitizeURLError(err)
	}
	return resp, nil
}

func (p *Provider) Ping(ctx context.Context) error {
	q := []queryParam{{key: "restype", val: "container"}}
	req, err := p.newRequest(ctx, http.MethodGet, "", q, nil, 0, nil)
	if err != nil {
		return err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return fmt.Errorf("azureblob ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil
	}
	return mapAzureError("ping", resp)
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

	req, err := p.newRequest(ctx, http.MethodHead, key, nil, nil, 0, nil)
	if err != nil {
		return domain.Entry{}, err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("azureblob stat %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return entryFromHeaders(rel, resp.Header), nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return domain.Entry{}, mapAzureError("stat", resp)
	}

	dirEntry, found, checkErr := p.statDirPrefix(ctx, rel, key)
	if checkErr != nil {
		return domain.Entry{}, checkErr
	}
	if found {
		return dirEntry, nil
	}
	return domain.Entry{}, fmt.Errorf("azureblob stat %q: %w", rel, domain.ErrNotFound)
}

func (p *Provider) statDirPrefix(ctx context.Context, rel, key string) (domain.Entry, bool, error) {
	q := []queryParam{
		{key: "restype", val: "container"},
		{key: "comp", val: "list"},
		{key: "prefix", val: key + "/"},
		{key: "maxresults", val: "1"},
	}
	res, err := p.listBlobsPage(ctx, q)
	if err != nil {
		return domain.Entry{}, false, err
	}
	if len(res.Blobs.Blobs) == 0 && len(res.Blobs.BlobPrefixes) == 0 {
		return domain.Entry{}, false, nil
	}
	modTime := p.nowFunc().UTC()
	if len(res.Blobs.Blobs) > 0 {
		if parsed, ok := parseAzureTime(res.Blobs.Blobs[0].Properties.LastModified); ok {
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
	marker := ""

	for {
		q := make([]queryParam, 0, 7)
		q = append(q,
			queryParam{key: "restype", val: "container"},
			queryParam{key: "comp", val: "list"},
			queryParam{key: "include", val: "metadata"},
		)
		if listPrefix != "" {
			q = append(q, queryParam{key: "prefix", val: listPrefix})
		}
		if !opts.Recursive {
			q = append(q, queryParam{key: "delimiter", val: "/"})
		}
		if p.maxResults > 0 {
			q = append(q, queryParam{key: "maxresults", val: strconv.Itoa(p.maxResults)})
		}
		if marker != "" {
			q = append(q, queryParam{key: "marker", val: marker})
		}

		res, listErr := p.listBlobsPage(ctx, q)
		if listErr != nil {
			return nil, listErr
		}

		for _, bp := range res.Blobs.BlobPrefixes {
			relRaw, ok := p.stripRootPrefix(bp.Name)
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

		for _, item := range res.Blobs.Blobs {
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

			modTime, _ := parseAzureTime(item.Properties.LastModified)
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

			hashes := parseAzureHashes(item.Properties.ContentMD5, item.Metadata.get("sha256"))
			entries = append(entries, domain.Entry{
				Path:     rel,
				Name:     path.Base(rel),
				IsDir:    false,
				Size:     item.Properties.ContentLength,
				ModTime:  modTime,
				ETag:     cleanETag(item.Properties.ETag),
				Hashes:   hashes,
				MimeType: item.Properties.ContentType,
			})
		}

		next := strings.TrimSpace(res.NextMarker)
		if next == "" {
			break
		}
		if next == marker {
			return nil, errors.New("azureblob list: server returned duplicate NextMarker")
		}
		marker = next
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
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open container root", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	var headers map[string]string
	if offset > 0 {
		headers = map[string]string{
			"Range": fmt.Sprintf("bytes=%d-", offset),
		}
	}

	req, err := p.newRequest(ctx, http.MethodGet, key, nil, nil, 0, headers)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	resp, err := p.doHTTP(p.ioClient, req)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("azureblob open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
		entry := entryFromHeaders(rel, resp.Header)
		if total, ok := parseContentRangeTotal(resp.Header.Get("Content-Range")); ok {
			entry.Size = total
		}
		if resp.StatusCode == http.StatusOK && offset > 0 {
			if _, skipErr := io.CopyN(io.Discard, resp.Body, offset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				_ = resp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("azureblob open %q skip offset %d: %w", rel, offset, skipErr)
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
			return nil, domain.Entry{}, fmt.Errorf("azureblob open %q: %w: is a directory", rel, domain.ErrInvalidInput)
		}
		if offset >= st.Size {
			_ = resp.Body.Close()
			return io.NopCloser(bytes.NewReader(nil)), st, nil
		}
	}

	defer resp.Body.Close()
	return nil, domain.Entry{}, mapAzureError("open", resp)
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
			return domain.Entry{}, fmt.Errorf("azureblob put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	if size > p.blockThreshold {
		return p.putBlockList(ctx, rel, key, r, opts)
	}

	probeBuf, reachedEOF, err := readUpTo(r, p.blockThreshold+1)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("azureblob put read %q: %w", rel, err)
	}
	if !reachedEOF || int64(len(probeBuf)) > p.blockThreshold {
		return p.putBlockList(ctx, rel, key, io.MultiReader(bytes.NewReader(probeBuf), r), opts)
	}
	return p.putSingle(ctx, rel, key, probeBuf, opts)
}

func (p *Provider) putSingle(ctx context.Context, rel, key string, data []byte, opts provider.PutOptions) (domain.Entry, error) {
	shaSum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(shaSum[:])
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, shaHex, opts.ExpectedSHA256)
	}

	md5Sum := md5.Sum(data) // #nosec G401 -- Azure Blob Content-MD5 protocol header alongside SHA-256
	md5Hex := hex.EncodeToString(md5Sum[:])
	md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	headers := map[string]string{
		"x-ms-blob-type":   "BlockBlob",
		"x-ms-meta-sha256": shaHex,
		"Content-MD5":      md5B64,
		"Content-Type":     contentType,
	}

	req, err := p.newRequest(ctx, http.MethodPut, key, nil, bytes.NewReader(data), int64(len(data)), headers)
	if err != nil {
		return domain.Entry{}, err
	}
	resp, err := p.doHTTP(p.ioClient, req)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("azureblob put %q: %w", rel, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapAzureError("put", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))

	modTime := p.nowFunc().UTC()
	if lm, ok := parseAzureTime(resp.Header.Get("Last-Modified")); ok {
		modTime = lm
	}

	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   false,
		Size:    int64(len(data)),
		ModTime: modTime,
		ETag:    cleanETag(resp.Header.Get("ETag")),
		Hashes: domain.FileHashes{
			SHA256:     shaHex,
			MD5:        md5Hex,
			NativeAlgo: domain.HashMD5,
			NativeHash: md5Hex,
		},
		MimeType: contentType,
	}, nil
}

func (p *Provider) putBlockList(ctx context.Context, rel, key string, r io.Reader, opts provider.PutOptions) (domain.Entry, error) {
	buf := make([]byte, p.blockSize)
	shaHasher := sha256.New()
	md5Hasher := md5.New() // #nosec G401 -- Azure Blob Content-MD5 protocol header alongside SHA-256
	var totalBytes int64
	blockIDs := make([]string, 0, 8)

	for blockIdx := 0; ; blockIdx++ {
		n, readErr := readFullChunk(r, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return domain.Entry{}, fmt.Errorf("azureblob read block %d of %q: %w", blockIdx, rel, readErr)
		}
		if n == 0 {
			if len(blockIDs) == 0 {
				blockID := formatBlockID(blockIdx)
				if err := p.putBlock(ctx, key, blockID, nil); err != nil {
					return domain.Entry{}, err
				}
				blockIDs = append(blockIDs, blockID)
			}
			break
		}

		chunk := buf[:n]
		_, _ = shaHasher.Write(chunk)
		_, _ = md5Hasher.Write(chunk)
		totalBytes += int64(n)

		blockID := formatBlockID(blockIdx)
		if err := p.putBlock(ctx, key, blockID, chunk); err != nil {
			return domain.Entry{}, err
		}
		blockIDs = append(blockIDs, blockID)

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	shaHex := hex.EncodeToString(shaHasher.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, shaHex) {
		return domain.Entry{}, fmt.Errorf("%w: blocklist sha256 mismatch: got %s want %s", domain.ErrInvalidInput, shaHex, opts.ExpectedSHA256)
	}

	md5Raw := md5Hasher.Sum(nil)
	md5Hex := hex.EncodeToString(md5Raw)
	md5B64 := base64.StdEncoding.EncodeToString(md5Raw)

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	etag, modTime, err := p.commitBlockList(ctx, key, blockIDs, shaHex, md5B64, contentType)
	if err != nil {
		return domain.Entry{}, err
	}

	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   false,
		Size:    totalBytes,
		ModTime: modTime,
		ETag:    etag,
		Hashes: domain.FileHashes{
			SHA256:     shaHex,
			MD5:        md5Hex,
			NativeAlgo: domain.HashMD5,
			NativeHash: md5Hex,
		},
		MimeType: contentType,
	}, nil
}

func formatBlockID(index int) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("block-%08d", index)))
}

func (p *Provider) putBlock(ctx context.Context, key, blockID string, data []byte) error {
	q := []queryParam{
		{key: "comp", val: "block"},
		{key: "blockid", val: blockID},
	}
	var headers map[string]string
	if len(data) > 0 {
		sum := md5.Sum(data) // #nosec G401 -- Azure Blob block Content-MD5 header
		headers = map[string]string{
			"Content-MD5": base64.StdEncoding.EncodeToString(sum[:]),
		}
	}

	req, err := p.newRequest(ctx, http.MethodPut, key, q, bytes.NewReader(data), int64(len(data)), headers)
	if err != nil {
		return err
	}
	resp, err := p.doHTTP(p.ioClient, req)
	if err != nil {
		return fmt.Errorf("azureblob put block %s: %w", blockID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapAzureError("put block", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	return nil
}

func (p *Provider) commitBlockList(ctx context.Context, key string, blockIDs []string, shaHex, md5B64, contentType string) (string, time.Time, error) {
	payload, err := xml.Marshal(blockListXML{Latest: blockIDs})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("azureblob marshal blocklist: %w", err)
	}
	body := append([]byte(xml.Header), payload...)

	q := []queryParam{{key: "comp", val: "blocklist"}}
	headers := map[string]string{
		"Content-Type":           "application/xml",
		"x-ms-meta-sha256":       shaHex,
		"x-ms-blob-content-md5":  md5B64,
		"x-ms-blob-content-type": contentType,
	}

	req, err := p.newRequest(ctx, http.MethodPut, key, q, bytes.NewReader(body), int64(len(body)), headers)
	if err != nil {
		return "", time.Time{}, err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("azureblob commit blocklist: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", time.Time{}, mapAzureError("commit blocklist", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))

	modTime := p.nowFunc().UTC()
	if lm, ok := parseAzureTime(resp.Header.Get("Last-Modified")); ok {
		modTime = lm
	}
	return cleanETag(resp.Header.Get("ETag")), modTime, nil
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
	headers := map[string]string{
		"x-ms-blob-type": "BlockBlob",
		"Content-Type":   "application/x-directory",
	}
	req, err := p.newRequest(ctx, http.MethodPut, markerKey, nil, nil, 0, headers)
	if err != nil {
		return err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return fmt.Errorf("azureblob mkdir %q: %w", rel, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil
	}
	return mapAzureError("mkdir", resp)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, key, err := p.fullKey(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete container root", domain.ErrInvalidInput)
	}

	markerKey := key + "/"

	if !recursive {
		q := []queryParam{
			{key: "restype", val: "container"},
			{key: "comp", val: "list"},
			{key: "prefix", val: markerKey},
			{key: "maxresults", val: "2"},
		}
		res, listErr := p.listBlobsPage(ctx, q)
		if listErr != nil {
			return listErr
		}
		hasMarker := false
		for _, item := range res.Blobs.Blobs {
			if item.Name == markerKey {
				hasMarker = true
				continue
			}
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
		if len(res.Blobs.BlobPrefixes) > 0 {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}

		deletedDirect, delErr := p.deleteBlob(ctx, key)
		if delErr != nil {
			return delErr
		}
		if hasMarker {
			if _, markerErr := p.deleteBlob(ctx, markerKey); markerErr != nil {
				return markerErr
			}
			return nil
		}
		if !deletedDirect {
			return fmt.Errorf("azureblob delete %q: %w", rel, domain.ErrNotFound)
		}
		return nil
	}

	keysToDelete := []string{key}
	marker := ""
	for {
		q := []queryParam{
			{key: "restype", val: "container"},
			{key: "comp", val: "list"},
			{key: "prefix", val: markerKey},
		}
		if p.maxResults > 0 {
			q = append(q, queryParam{key: "maxresults", val: strconv.Itoa(p.maxResults)})
		}
		if marker != "" {
			q = append(q, queryParam{key: "marker", val: marker})
		}

		res, listErr := p.listBlobsPage(ctx, q)
		if listErr != nil {
			return listErr
		}
		for _, item := range res.Blobs.Blobs {
			if !strings.HasPrefix(item.Name, markerKey) {
				return fmt.Errorf("azureblob delete %q: unexpected blob %q outside prefix %q", rel, item.Name, markerKey)
			}
			keysToDelete = append(keysToDelete, item.Name)
		}
		next := strings.TrimSpace(res.NextMarker)
		if next == "" {
			break
		}
		if next == marker {
			return errors.New("azureblob delete: server returned duplicate NextMarker")
		}
		marker = next
	}

	deletedAny := false
	for _, k := range keysToDelete {
		deleted, delErr := p.deleteBlob(ctx, k)
		if delErr != nil {
			return delErr
		}
		if deleted {
			deletedAny = true
		}
	}
	if !deletedAny {
		return fmt.Errorf("azureblob delete %q: %w", rel, domain.ErrNotFound)
	}
	return nil
}

func (p *Provider) deleteBlob(ctx context.Context, key string) (bool, error) {
	req, err := p.newRequest(ctx, http.MethodDelete, key, nil, nil, 0, nil)
	if err != nil {
		return false, err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return false, fmt.Errorf("azureblob delete %q: %w", key, err)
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
	return false, mapAzureError("delete", resp)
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

	copySource := p.blobURLString(srcKey, true)
	headers := map[string]string{
		"x-ms-copy-source": copySource,
	}

	req, err := p.newRequest(ctx, http.MethodPut, dstKey, nil, nil, 0, headers)
	if err != nil {
		return err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return fmt.Errorf("azureblob copy %q -> %q: %w", srcRel, dstRel, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		mapped := mapAzureError("copy", resp)
		_ = resp.Body.Close()
		return mapped
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()

	copyStatus := strings.ToLower(strings.TrimSpace(resp.Header.Get("x-ms-copy-status")))
	switch copyStatus {
	case "success":
		// Server-side copy completed synchronously.
	case "pending":
		if err := p.waitForCopyCompletion(ctx, dstKey); err != nil {
			return fmt.Errorf("azureblob copy %q -> %q: %w", srcRel, dstRel, err)
		}
	case "":
		return fmt.Errorf("azureblob copy %q -> %q: missing x-ms-copy-status header", srcRel, dstRel)
	default:
		return fmt.Errorf("azureblob copy %q -> %q failed with status %q", srcRel, dstRel, copyStatus)
	}

	if _, err := p.deleteBlob(ctx, srcKey); err != nil {
		return fmt.Errorf("azureblob move delete source %q: %w", srcRel, err)
	}
	return nil
}

func (p *Provider) waitForCopyCompletion(ctx context.Context, dstKey string) error {
	backoff := initialCopyPollBackoff
	for i := 0; i < maxCopyPollAttempts; i++ {
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		req, err := p.newRequest(ctx, http.MethodHead, dstKey, nil, nil, 0, nil)
		if err != nil {
			return err
		}
		resp, err := p.doHTTP(p.metaClient, req)
		if err != nil {
			return err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			mapped := mapAzureError("poll copy", resp)
			_ = resp.Body.Close()
			return mapped
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()

		status := strings.ToLower(strings.TrimSpace(resp.Header.Get("x-ms-copy-status")))
		switch status {
		case "success":
			return nil
		case "pending":
			backoff = min(backoff*2, maxCopyPollBackoff)
			continue
		case "":
			return errors.New("poll copy response missing x-ms-copy-status header")
		default:
			return fmt.Errorf("copy ended with status %q", status)
		}
	}
	return errors.New("timed out waiting for server-side blob copy")
}

func (p *Provider) listBlobsPage(ctx context.Context, query []queryParam) (enumerationResults, error) {
	req, err := p.newRequest(ctx, http.MethodGet, "", query, nil, 0, nil)
	if err != nil {
		return enumerationResults{}, err
	}
	resp, err := p.doHTTP(p.metaClient, req)
	if err != nil {
		return enumerationResults{}, fmt.Errorf("azureblob list: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return enumerationResults{}, mapAzureError("list", resp)
	}

	dec := xml.NewDecoder(io.LimitReader(resp.Body, maxListResponseBytes))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var res enumerationResults
	if err := dec.Decode(&res); err != nil {
		return enumerationResults{}, fmt.Errorf("azureblob decode list xml: %w", err)
	}
	return res, nil
}

func (p *Provider) blobURLString(key string, includeSAS bool) string {
	rawPath := p.endpoint.Path + "/" + p.container
	if key != "" {
		rawPath += "/" + key
	}
	encodedPath := encodeBlobPath(rawPath)
	u := &url.URL{
		Scheme:  p.endpoint.Scheme,
		Host:    p.endpoint.Host,
		Path:    rawPath,
		RawPath: encodedPath,
	}
	if includeSAS && len(p.decodedKey) == 0 && p.sasToken != "" {
		u.RawQuery = p.sasToken
	}
	return u.String()
}

func (p *Provider) newRequest(
	ctx context.Context,
	method string,
	key string,
	query []queryParam,
	body io.Reader,
	contentLength int64,
	headers map[string]string,
) (*http.Request, error) {
	rawPath := p.endpoint.Path + "/" + p.container
	if key != "" {
		rawPath += "/" + key
	}
	encodedPath := encodeBlobPath(rawPath)

	rawQuery := encodeQueryParams(query)
	if len(p.decodedKey) == 0 && p.sasToken != "" {
		if rawQuery == "" {
			rawQuery = p.sasToken
		} else {
			rawQuery += "&" + p.sasToken
		}
	}

	u := &url.URL{
		Scheme:   p.endpoint.Scheme,
		Host:     p.endpoint.Host,
		Path:     rawPath,
		RawPath:  encodedPath,
		RawQuery: rawQuery,
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("azureblob create request: %w", provider.SanitizeURLError(err))
	}
	req.URL.Path = rawPath
	req.URL.RawPath = encodedPath
	req.URL.RawQuery = rawQuery
	req.Host = p.endpoint.Host
	if body != nil && contentLength >= 0 {
		req.ContentLength = contentLength
	}
	req.Header.Set("x-ms-date", p.nowFunc().UTC().Format(http.TimeFormat))
	req.Header.Set("x-ms-version", azureAPIVersion)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	if len(p.decodedKey) > 0 {
		if err := SignSharedKey(req, p.accountName, p.decodedKey); err != nil {
			return nil, err
		}
	}
	return req, nil
}

func encodeBlobPath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	encoded := strings.Join(parts, "/")
	if !strings.HasPrefix(encoded, "/") {
		encoded = "/" + encoded
	}
	return encoded
}

func encodeQueryParams(params []queryParam) string {
	if len(params) == 0 {
		return ""
	}
	var b strings.Builder
	for i, qp := range params {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(qp.key))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(qp.val))
	}
	return b.String()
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

func entryFromHeaders(rel string, hdr http.Header) domain.Entry {
	var size int64
	if cl := strings.TrimSpace(hdr.Get("Content-Length")); cl != "" {
		if v, err := strconv.ParseInt(cl, 10, 64); err == nil && v >= 0 {
			size = v
		}
	}
	modTime, _ := parseAzureTime(hdr.Get("Last-Modified"))
	hashes := parseAzureHashes(hdr.Get("Content-MD5"), hdr.Get("x-ms-meta-sha256"))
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

func parseAzureHashes(contentMD5B64, metaSHA256 string) domain.FileHashes {
	var hashes domain.FileHashes
	if sha := strings.ToLower(strings.TrimSpace(metaSHA256)); isSHA256Hex(sha) {
		hashes.SHA256 = sha
	}
	if md5Hex, ok := decodeMD5Base64(contentMD5B64); ok {
		hashes.MD5 = md5Hex
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = md5Hex
	}
	return hashes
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

func parseAzureTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), true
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

func mapAzureError(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	errCode := strings.TrimSpace(resp.Header.Get("x-ms-error-code"))
	errMsg := ""
	if len(raw) > 0 {
		var body azureErrorBody
		dec := xml.NewDecoder(bytes.NewReader(raw))
		dec.Strict = true
		dec.Entity = map[string]string{}
		if dec.Decode(&body) == nil {
			if body.Code != "" {
				errCode = strings.TrimSpace(body.Code)
			}
			errMsg = strings.TrimSpace(body.Message)
		}
	}

	switch errCode {
	case "BlobNotFound", "ContainerNotFound", "ResourceNotFound":
		return fmt.Errorf("azureblob %s (%s): %w", op, errCode, domain.ErrNotFound)
	case "BlobAlreadyExists", "ContainerAlreadyExists":
		return fmt.Errorf("azureblob %s (%s): %w", op, errCode, domain.ErrAlreadyExists)
	case "InvalidHeaderValue", "InvalidQueryParameterValue", "InvalidUri", "InvalidBlockId", "InvalidBlockList", "Md5Mismatch":
		return fmt.Errorf("azureblob %s (%s: %s): %w", op, errCode, errMsg, domain.ErrInvalidInput)
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("azureblob %s (HTTP 404): %w", op, domain.ErrNotFound)
	case http.StatusConflict:
		return fmt.Errorf("azureblob %s (HTTP 409): %w", op, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("azureblob %s (HTTP 400): %w", op, domain.ErrInvalidInput)
	case http.StatusUnauthorized, http.StatusForbidden:
		if errCode != "" {
			return fmt.Errorf("azureblob %s: access denied (%d %s)", op, resp.StatusCode, errCode)
		}
		return fmt.Errorf("azureblob %s: access denied (HTTP %d)", op, resp.StatusCode)
	default:
		if errCode != "" {
			return fmt.Errorf("azureblob %s: HTTP %d %s: %s", op, resp.StatusCode, errCode, errMsg)
		}
		return fmt.Errorf("azureblob %s: unexpected HTTP status %d", op, resp.StatusCode)
	}
}
