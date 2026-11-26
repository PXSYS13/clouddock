package pcloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime/multipart"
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
	euBaseURL          = "https://eapi.pcloud.com"
	usBaseURL          = "https://api.pcloud.com"
	defaultMetaTimeout = 60 * time.Second
	maxErrorBodyBytes  = 64 << 10
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider for the pCloud REST API (EU & US).
type Provider struct {
	id           string
	baseURL      string
	baseParsed   *url.URL
	rootPrefix   string
	accessToken  string
	allowedHosts []string
	metaClient   *http.Client
	ioClient     *http.Client
	nowFunc      func() time.Time
}

type pcBaseResponse struct {
	Result int    `json:"result"`
	Error  string `json:"error"`
}

type userInfoResponse struct {
	pcBaseResponse
	Quota     int64 `json:"quota"`
	UsedQuota int64 `json:"usedquota"`
}

type pcMetadata struct {
	Name        string       `json:"name"`
	Path        string       `json:"path"`
	IsFolder    bool         `json:"isfolder"`
	Size        int64        `json:"size"`
	Modified    string       `json:"modified"`
	Created     string       `json:"created"`
	FileID      int64        `json:"fileid"`
	FolderID    int64        `json:"folderid"`
	ContentType string       `json:"contenttype"`
	Hash        uint64       `json:"hash"`
	Contents    []pcMetadata `json:"contents,omitempty"`
}

type metadataResponse struct {
	pcBaseResponse
	Metadata pcMetadata `json:"metadata"`
}

type checksumFileResponse struct {
	pcBaseResponse
	SHA256 string `json:"sha256"`
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
}

type fileLinkResponse struct {
	pcBaseResponse
	Path    string   `json:"path"`
	Hosts   []string `json:"hosts"`
	Expires string   `json:"expires"`
}

type uploadFileResponse struct {
	pcBaseResponse
	FileIDs  []int64      `json:"fileids"`
	Metadata []pcMetadata `json:"metadata"`
}

// New constructs a pCloud REST API StorageProvider using the provided NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}
	if creds.AccessToken == "" {
		return nil, fmt.Errorf("%w: access_token is required", domain.ErrInvalidInput)
	}

	rawBase := strings.TrimSpace(cfg.Config["base_url"])
	if rawBase == "" {
		region := strings.ToLower(strings.TrimSpace(cfg.Config["region"]))
		switch region {
		case "", "eu":
			rawBase = euBaseURL
		case "us":
			rawBase = usBaseURL
		default:
			return nil, fmt.Errorf("%w: invalid pcloud region %q (must be eu or us)", domain.ErrInvalidInput, region)
		}
	}

	parsed, err := url.Parse(rawBase)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid base_url %q", domain.ErrInvalidInput, rawBase)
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
		return nil, fmt.Errorf("invalid root_prefix: %w", err)
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:           cfg.ID,
		baseURL:      parsed.String(),
		baseParsed:   parsed,
		rootPrefix:   rootPrefix,
		accessToken:  creds.AccessToken,
		allowedHosts: computeAllowedHosts(parsed),
		metaClient:   metaClient,
		ioClient:     ioClient,
		nowFunc:      time.Now,
	}, nil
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
	if lower == "api.pcloud.com" || lower == "eapi.pcloud.com" || strings.HasSuffix(lower, ".pcloud.com") {
		return []string{
			"api.pcloud.com:443",
			"eapi.pcloud.com:443",
			"*.pcloud.com:443",
		}
	}
	return []string{net.JoinHostPort(hostname, port)}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderPCloud }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA256, domain.HashMD5},
		ChunkSize:          0,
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
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	var info userInfoResponse
	if err := p.doAPIGet(ctx, "/userinfo", nil, &info); err != nil {
		return domain.Quota{}, fmt.Errorf("pcloud quota: %w", err)
	}
	if err := checkResult("quota", info.pcBaseResponse); err != nil {
		return domain.Quota{}, err
	}
	total := int64(-1)
	free := int64(-1)
	if info.Quota > 0 {
		total = info.Quota
		free = max(total-info.UsedQuota, 0)
	}
	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  info.UsedQuota,
		FreeBytes:  free,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	q := url.Values{}
	q.Set("path", remotePath)
	var resp metadataResponse
	if err := p.doAPIGet(ctx, "/stat", q, &resp); err != nil {
		return domain.Entry{}, fmt.Errorf("pcloud stat %q: %w", rel, err)
	}
	if err := checkResult("stat", resp.pcBaseResponse); err != nil {
		return domain.Entry{}, err
	}

	entry := metadataToEntry(rel, resp.Metadata)
	if !entry.IsDir && rel != "" {
		if hashes, csErr := p.fetchChecksum(ctx, remotePath); csErr == nil && (hashes.SHA256 != "" || hashes.MD5 != "") {
			entry.Hashes = hashes
		}
	}
	return entry, nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	relDir, remotePath, err := p.toRemotePath(dirPath)
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set("path", remotePath)
	if opts.Recursive {
		q.Set("recursive", "1")
	} else {
		q.Set("recursive", "0")
	}

	var resp metadataResponse
	if err := p.doAPIGet(ctx, "/listfolder", q, &resp); err != nil {
		return nil, fmt.Errorf("pcloud list %q: %w", relDir, err)
	}
	if err := checkResult("list", resp.pcBaseResponse); err != nil {
		return nil, err
	}
	if !resp.Metadata.IsFolder {
		return nil, fmt.Errorf("pcloud list %q: %w: target is not a directory", relDir, domain.ErrInvalidInput)
	}

	entries := make([]domain.Entry, 0)
	var walk func(items []pcMetadata, parentRemote string, depth int)
	walk = func(items []pcMetadata, parentRemote string, depth int) {
		for _, item := range items {
			itemRemote := item.Path
			if itemRemote == "" {
				if parentRemote == "/" {
					itemRemote = "/" + item.Name
				} else {
					itemRemote = parentRemote + "/" + item.Name
				}
			}
			rel, valErr := p.fromRemotePath(itemRemote)
			if valErr != nil || rel == "" || rel == relDir {
				continue
			}
			if !opts.Recursive && depth > 1 {
				continue
			}
			if opts.Recursive && opts.MaxDepth > 0 && depth > opts.MaxDepth {
				continue
			}
			entries = append(entries, metadataToEntry(rel, item))
			if item.IsFolder && opts.Recursive && (opts.MaxDepth <= 0 || depth < opts.MaxDepth) {
				walk(item.Contents, itemRemote, depth+1)
			}
		}
	}

	walk(resp.Metadata.Contents, remotePath, 1)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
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
		return nil, domain.Entry{}, fmt.Errorf("pcloud open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	// Step 1: obtain temporary download link from API host (with Bearer token).
	q := url.Values{}
	q.Set("path", remotePath)
	var link fileLinkResponse
	if err := p.doAPIGet(ctx, "/getfilelink", q, &link); err != nil {
		return nil, domain.Entry{}, fmt.Errorf("pcloud getfilelink %q: %w", rel, err)
	}
	if err := checkResult("getfilelink", link.pcBaseResponse); err != nil {
		return nil, domain.Entry{}, err
	}
	if len(link.Hosts) == 0 || link.Hosts[0] == "" || link.Path == "" {
		return nil, domain.Entry{}, errors.New("pcloud getfilelink: empty hosts or path")
	}
	host := strings.TrimSpace(link.Hosts[0])
	if strings.ContainsAny(host, "/\\@ \t\r\n?#") {
		return nil, domain.Entry{}, fmt.Errorf("pcloud getfilelink: invalid download host %q", host)
	}
	dlPath := link.Path
	if !strings.HasPrefix(dlPath, "/") {
		dlPath = "/" + dlPath
	}

	scheme := "https"
	if p.baseParsed.Scheme == "http" {
		scheme = "http"
	}
	dlURL := scheme + "://" + host + dlPath

	// Step 2: download from file host WITHOUT Authorization header.
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("pcloud create download request: %w", err)
	}
	if offset > 0 {
		dlReq.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	dlResp, err := p.ioClient.Do(dlReq)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("pcloud download %q: %w", rel, err)
	}

	if dlResp.StatusCode == http.StatusOK || dlResp.StatusCode == http.StatusPartialContent {
		if dlResp.StatusCode == http.StatusOK && offset > 0 {
			if _, skipErr := io.CopyN(io.Discard, dlResp.Body, offset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
				_ = dlResp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("pcloud open %q skip offset %d: %w", rel, offset, skipErr)
			}
		}
		return dlResp.Body, entry, nil
	}

	if dlResp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = dlResp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	defer dlResp.Body.Close()
	return nil, domain.Entry{}, mapHTTPError("download", dlResp)
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, remotePath, err := p.toRemotePath(relPath)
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
			return domain.Entry{}, fmt.Errorf("pcloud put %q: %w", rel, domain.ErrAlreadyExists)
		}
		if !errors.Is(statErr, domain.ErrNotFound) {
			return domain.Entry{}, statErr
		}
	}

	fullRel := joinRoot(p.rootPrefix, rel)
	parentFull := provider.ParentRel(fullRel)
	if parentFull != "" {
		if err := p.mkdirFullRel(ctx, parentFull); err != nil {
			return domain.Entry{}, err
		}
	}

	parentRemote := "/"
	if parentFull != "" {
		parentRemote = "/" + parentFull
	}
	fileName := path.Base(rel)

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()
	hr := &hashingReader{r: r, h: sha256.New()}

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

		part, partErr := mw.CreateFormFile("file", fileName)
		if partErr != nil {
			writeErr = partErr
			return
		}
		if _, copyErr := io.Copy(part, hr); copyErr != nil {
			writeErr = copyErr
			return
		}
		gotSHA256 := hex.EncodeToString(hr.h.Sum(nil))
		if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, gotSHA256) {
			writeErr = fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA256, opts.ExpectedSHA256)
			return
		}
		if closeErr := mw.Close(); closeErr != nil {
			writeErr = closeErr
			return
		}
	}()

	q := url.Values{}
	q.Set("path", parentRemote)
	q.Set("filename", fileName)
	q.Set("nopartial", "1")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/uploadfile?"+q.Encode(), pr)
	if err != nil {
		_ = pr.Close()
		<-writeErrCh
		return domain.Entry{}, fmt.Errorf("pcloud create upload request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")

	resp, doErr := p.ioClient.Do(req)
	_ = pr.Close()
	writeErr := <-writeErrCh

	if writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return domain.Entry{}, fmt.Errorf("pcloud upload %q: %w", rel, writeErr)
	}
	if doErr != nil {
		return domain.Entry{}, fmt.Errorf("pcloud upload %q: %w", rel, doErr)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapHTTPError("upload", resp)
	}
	var upResp uploadFileResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&upResp); err != nil {
		return domain.Entry{}, fmt.Errorf("pcloud decode upload response: %w", err)
	}
	if err := checkResult("upload", upResp.pcBaseResponse); err != nil {
		return domain.Entry{}, err
	}
	if writeErr != nil {
		return domain.Entry{}, fmt.Errorf("pcloud upload %q: %w", rel, writeErr)
	}

	gotSHA256 := hex.EncodeToString(hr.h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, gotSHA256) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA256, opts.ExpectedSHA256)
	}

	var entry domain.Entry
	if len(upResp.Metadata) > 0 {
		entry = metadataToEntry(rel, upResp.Metadata[0])
	} else {
		entry = domain.Entry{
			Path:     rel,
			Name:     fileName,
			IsDir:    false,
			Size:     hr.n,
			ModTime:  p.nowFunc().UTC(),
			MimeType: opts.ContentType,
		}
		if len(upResp.FileIDs) > 0 {
			entry.NativeID = strconv.FormatInt(upResp.FileIDs[0], 10)
		}
	}
	if entry.Size != hr.n {
		return domain.Entry{}, fmt.Errorf("%w: pcloud upload %q size mismatch: server=%d client=%d",
			domain.ErrInvalidInput, rel, entry.Size, hr.n)
	}

	// Verify server-side digest via /checksumfile and fail closed on checksum errors.
	srvHashes, err := p.fetchChecksum(ctx, remotePath)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("pcloud put %q verify checksum: %w", rel, err)
	}
	if srvHashes.SHA256 == "" {
		return domain.Entry{}, fmt.Errorf("%w: pcloud put %q: server did not return sha256 checksum", domain.ErrInvalidInput, rel)
	}
	if !strings.EqualFold(srvHashes.SHA256, gotSHA256) {
		return domain.Entry{}, fmt.Errorf("%w: server sha256 mismatch: server=%s client=%s", domain.ErrInvalidInput, srvHashes.SHA256, gotSHA256)
	}
	entry.Hashes = srvHashes
	return entry, nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	fullRel := joinRoot(p.rootPrefix, rel)
	if fullRel == "" {
		return nil
	}
	return p.mkdirFullRel(ctx, fullRel)
}

func (p *Provider) mkdirFullRel(ctx context.Context, fullRel string) error {
	parts := strings.Split(fullRel, "/")
	for i := 1; i <= len(parts); i++ {
		segPath := "/" + strings.Join(parts[:i], "/")
		q := url.Values{}
		q.Set("path", segPath)
		var resp metadataResponse
		if err := p.doAPIGet(ctx, "/createfolderifnotexists", q, &resp); err != nil {
			return fmt.Errorf("pcloud mkdir %q: %w", segPath, err)
		}
		if err := checkResult("mkdir", resp.pcBaseResponse); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, remotePath, err := p.toRemotePath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	entry, err := p.Stat(ctx, rel)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("path", remotePath)

	if !entry.IsDir {
		var resp pcBaseResponse
		if err := p.doAPIGet(ctx, "/deletefile", q, &resp); err != nil {
			return fmt.Errorf("pcloud delete file %q: %w", rel, err)
		}
		return checkResult("deletefile", resp)
	}

	if recursive {
		var resp pcBaseResponse
		if err := p.doAPIGet(ctx, "/deletefolderrecursive", q, &resp); err != nil {
			return fmt.Errorf("pcloud delete folder recursive %q: %w", rel, err)
		}
		return checkResult("deletefolderrecursive", resp)
	}

	// Non-recursive folder delete: verify directory is empty first.
	listQ := url.Values{}
	listQ.Set("path", remotePath)
	listQ.Set("recursive", "0")
	var listResp metadataResponse
	if err := p.doAPIGet(ctx, "/listfolder", listQ, &listResp); err != nil {
		return fmt.Errorf("pcloud check dir empty %q: %w", rel, err)
	}
	if err := checkResult("listfolder", listResp.pcBaseResponse); err != nil {
		return err
	}
	if len(listResp.Metadata.Contents) > 0 {
		return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
	}

	var resp pcBaseResponse
	if err := p.doAPIGet(ctx, "/deletefolder", q, &resp); err != nil {
		return fmt.Errorf("pcloud delete folder %q: %w", rel, err)
	}
	return checkResult("deletefolder", resp)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcRemote, err := p.toRemotePath(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstRemote, err := p.toRemotePath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}
	if srcRemote == dstRemote {
		_, statErr := p.Stat(ctx, srcRel)
		return statErr
	}

	srcEntry, err := p.Stat(ctx, srcRel)
	if err != nil {
		return err
	}

	fullDst := joinRoot(p.rootPrefix, dstRel)
	if parent := provider.ParentRel(fullDst); parent != "" {
		if err := p.mkdirFullRel(ctx, parent); err != nil {
			return err
		}
	}

	q := url.Values{}
	q.Set("path", srcRemote)
	q.Set("topath", dstRemote)

	endpoint := "/renamefile"
	if srcEntry.IsDir {
		endpoint = "/renamefolder"
	}
	var resp metadataResponse
	if err := p.doAPIGet(ctx, endpoint, q, &resp); err != nil {
		return fmt.Errorf("pcloud move %q -> %q: %w", srcRel, dstRel, err)
	}
	return checkResult("move", resp.pcBaseResponse)
}

func (p *Provider) fetchChecksum(ctx context.Context, remotePath string) (domain.FileHashes, error) {
	q := url.Values{}
	q.Set("path", remotePath)
	var cs checksumFileResponse
	if err := p.doAPIGet(ctx, "/checksumfile", q, &cs); err != nil {
		return domain.FileHashes{}, fmt.Errorf("pcloud checksumfile: %w", err)
	}
	if err := checkResult("checksumfile", cs.pcBaseResponse); err != nil {
		return domain.FileHashes{}, err
	}
	var out domain.FileHashes
	if s256 := normalizeHex(cs.SHA256, 64); s256 != "" {
		out.SHA256 = s256
		out.NativeAlgo = domain.HashSHA256
		out.NativeHash = s256
	}
	if md5Hex := normalizeHex(cs.MD5, 32); md5Hex != "" {
		out.MD5 = md5Hex
		if out.NativeAlgo == domain.HashNone {
			out.NativeAlgo = domain.HashMD5
			out.NativeHash = md5Hex
		}
	}
	return out, nil
}

func (p *Provider) doAPIGet(ctx context.Context, endpoint string, query url.Values, dst any) error {
	rawURL := p.baseURL + endpoint
	if len(query) > 0 {
		rawURL += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHTTPError(endpoint, resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(dst); err != nil {
		return fmt.Errorf("decode %s: %w", endpoint, err)
	}
	return nil
}

func (p *Provider) toRemotePath(relPath string) (string, string, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	full := joinRoot(p.rootPrefix, rel)
	if full == "" {
		return "", "/", nil
	}
	return rel, "/" + full, nil
}

func (p *Provider) fromRemotePath(apiPath string) (string, error) {
	trimmed := strings.TrimPrefix(apiPath, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")

	if p.rootPrefix != "" {
		if trimmed == p.rootPrefix {
			return "", nil
		}
		prefix := p.rootPrefix + "/"
		if !strings.HasPrefix(trimmed, prefix) {
			return "", fmt.Errorf("%w: remote path %q outside root_prefix", domain.ErrPathTraversal, apiPath)
		}
		trimmed = strings.TrimPrefix(trimmed, prefix)
	}
	return provider.ValidateRelPath(trimmed)
}

func joinRoot(rootPrefix, rel string) string {
	if rootPrefix == "" {
		return rel
	}
	if rel == "" {
		return rootPrefix
	}
	return rootPrefix + "/" + rel
}

func metadataToEntry(rel string, m pcMetadata) domain.Entry {
	name := path.Base(rel)
	if rel == "" {
		name = ""
	}
	nativeID := ""
	if m.IsFolder && m.FolderID > 0 {
		nativeID = strconv.FormatInt(m.FolderID, 10)
	} else if !m.IsFolder && m.FileID > 0 {
		nativeID = strconv.FormatInt(m.FileID, 10)
	}
	etag := ""
	if m.Hash > 0 {
		etag = strconv.FormatUint(m.Hash, 10)
	}
	modTime := parsePCloudTime(m.Modified)
	if modTime.IsZero() {
		modTime = parsePCloudTime(m.Created)
	}
	return domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    m.IsFolder,
		Size:     m.Size,
		ModTime:  modTime,
		NativeID: nativeID,
		ETag:     etag,
		MimeType: m.ContentType,
	}
}

func parsePCloudTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC3339Nano,
		time.RFC3339,
		http.TimeFormat,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func normalizeHex(raw string, wantLen int) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != wantLen {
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

func checkResult(op string, base pcBaseResponse) error {
	if base.Result == 0 {
		return nil
	}
	switch base.Result {
	case 2002, 2005, 2009, 2055:
		return fmt.Errorf("pcloud %s (code %d: %s): %w", op, base.Result, base.Error, domain.ErrNotFound)
	case 2004:
		return fmt.Errorf("pcloud %s (code %d: %s): %w", op, base.Result, base.Error, domain.ErrAlreadyExists)
	case 2001, 2006, 2010:
		return fmt.Errorf("pcloud %s (code %d: %s): %w", op, base.Result, base.Error, domain.ErrInvalidInput)
	default:
		return fmt.Errorf("pcloud %s: api error %d: %s", op, base.Result, base.Error)
	}
}

func mapHTTPError(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var base pcBaseResponse
	if len(raw) > 0 && json.Unmarshal(raw, &base) == nil && base.Result != 0 {
		return checkResult(op, base)
	}
	msg := strings.TrimSpace(string(raw))
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("pcloud %s (HTTP 404 %s): %w", op, msg, domain.ErrNotFound)
	case http.StatusConflict:
		return fmt.Errorf("pcloud %s (HTTP 409 %s): %w", op, msg, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("pcloud %s (HTTP 400 %s): %w", op, msg, domain.ErrInvalidInput)
	default:
		return fmt.Errorf("pcloud %s: unexpected HTTP status %d: %s", op, resp.StatusCode, msg)
	}
}

type hashingReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (hr *hashingReader) Read(p []byte) (int, error) {
	n, err := hr.r.Read(p)
	if n > 0 {
		hr.n += int64(n)
		_, _ = hr.h.Write(p[:n])
	}
	return n, err
}
