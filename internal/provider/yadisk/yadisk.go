package yadisk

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
	defaultBaseURL     = "https://cloud-api.yandex.net/v1/disk"
	defaultAPIHost     = "cloud-api.yandex.net"
	defaultPageLimit   = 100
	defaultMetaTimeout = 30 * time.Second
	maxErrorBodyBytes  = 64 << 10
	initialPollBackoff = 20 * time.Millisecond
	maxPollBackoff     = 2 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider for Yandex Disk REST API v1.
type Provider struct {
	id           string
	baseURL      string
	baseParsed   *url.URL
	rootPrefix   string
	permanently  bool
	pageLimit    int
	accessToken  string
	allowedHosts []string
	apiClient    *http.Client
	ioClient     *http.Client
	nowFunc      func() time.Time
}

// New constructs a Yandex Disk REST API v1 StorageProvider using the provided NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}
	if creds.AccessToken == "" {
		return nil, fmt.Errorf("%w: access_token is required", domain.ErrInvalidInput)
	}

	rawBase := strings.TrimSpace(cfg.Config["base_url"])
	if rawBase == "" {
		rawBase = defaultBaseURL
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

	permanently := false
	if raw := strings.TrimSpace(cfg.Config["permanently"]); raw != "" {
		b, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: invalid permanently %q", domain.ErrInvalidInput, raw)
		}
		permanently = b
	}

	pageLimit := defaultPageLimit
	if raw := strings.TrimSpace(cfg.Config["page_limit"]); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 || v > 1000 {
			return nil, fmt.Errorf("%w: invalid page_limit %q", domain.ErrInvalidInput, raw)
		}
		pageLimit = v
	}

	apiClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if apiClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:           cfg.ID,
		baseURL:      parsed.String(),
		baseParsed:   parsed,
		rootPrefix:   rootPrefix,
		permanently:  permanently,
		pageLimit:    pageLimit,
		accessToken:  creds.AccessToken,
		allowedHosts: computeAllowedHosts(parsed),
		apiClient:    apiClient,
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
	apiHostPort := net.JoinHostPort(hostname, port)
	if strings.EqualFold(hostname, defaultAPIHost) {
		return []string{
			apiHostPort,
			"oauth.yandex.ru:443",
			"downloader.disk.yandex.ru:443",
			"*.disk.yandex.net:443",
			"*.dst.yandex.net:443",
			"*.storage.yandex.net:443",
		}
	}
	return []string{apiHostPort}
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderYaDisk }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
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
	p.apiClient.CloseIdleConnections()
	p.ioClient.CloseIdleConnections()
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	req, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/", nil)
	if err != nil {
		return domain.Quota{}, err
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		return domain.Quota{}, fmt.Errorf("yadisk quota: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Quota{}, mapAPIError("quota", resp)
	}
	var info diskInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return domain.Quota{}, fmt.Errorf("yadisk decode quota: %w", err)
	}
	free := info.TotalSpace - info.UsedSpace
	if free < 0 {
		free = 0
	}
	return domain.Quota{
		TotalBytes: info.TotalSpace,
		UsedBytes:  info.UsedSpace,
		FreeBytes:  free,
		TrashBytes: info.TrashSize,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, diskPath, err := p.toDiskPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	q := url.Values{}
	q.Set("path", diskPath)
	q.Set("limit", "0")

	req, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/resources?"+q.Encode(), nil)
	if err != nil {
		return domain.Entry{}, err
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("yadisk stat %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapAPIError("stat", resp)
	}
	var res resource
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return domain.Entry{}, fmt.Errorf("yadisk decode stat: %w", err)
	}
	if res.Path != "" {
		if _, pathErr := p.fromDiskPath(res.Path); pathErr != nil {
			return domain.Entry{}, fmt.Errorf("yadisk stat invalid path %q: %w", res.Path, pathErr)
		}
	}
	return p.resourceToEntry(res, rel)
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	_, startDiskPath, err := p.toDiskPath(dirPath)
	if err != nil {
		return nil, err
	}

	if !opts.Recursive {
		entries, listErr := p.listSingleDir(ctx, startDiskPath)
		if listErr != nil {
			return nil, listErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		return entries, nil
	}

	type queueItem struct {
		diskPath string
		depth    int
	}
	queue := []queueItem{{diskPath: startDiskPath, depth: 1}}
	entries := make([]domain.Entry, 0)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		children, listErr := p.listSingleDir(ctx, cur.diskPath)
		if listErr != nil {
			return nil, listErr
		}
		for _, child := range children {
			entries = append(entries, child)
			if child.IsDir && (opts.MaxDepth == 0 || cur.depth < opts.MaxDepth) {
				_, childDiskPath, pathErr := p.toDiskPath(child.Path)
				if pathErr != nil {
					return nil, pathErr
				}
				queue = append(queue, queueItem{diskPath: childDiskPath, depth: cur.depth + 1})
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func (p *Provider) listSingleDir(ctx context.Context, diskPath string) ([]domain.Entry, error) {
	entries := make([]domain.Entry, 0)
	offset := 0

	for {
		q := url.Values{}
		q.Set("path", diskPath)
		q.Set("limit", strconv.Itoa(p.pageLimit))
		q.Set("offset", strconv.Itoa(offset))

		req, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/resources?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := p.apiClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("yadisk list %q: %w", diskPath, err)
		}
		var res resource
		var decErr error
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			decErr = json.NewDecoder(resp.Body).Decode(&res)
		} else {
			apiErr := mapAPIError("list", resp)
			_ = resp.Body.Close()
			return nil, apiErr
		}
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("yadisk decode list: %w", decErr)
		}

		if res.Type != "" && res.Type != "dir" {
			return nil, fmt.Errorf("yadisk list %q: %w: target is not a directory", diskPath, domain.ErrInvalidInput)
		}
		if res.Embedded == nil || len(res.Embedded.Items) == 0 {
			break
		}

		for _, item := range res.Embedded.Items {
			rel, pathErr := p.fromDiskPath(item.Path)
			if pathErr != nil {
				continue
			}
			entry, convErr := p.resourceToEntry(item, rel)
			if convErr != nil {
				continue
			}
			entries = append(entries, entry)
		}

		offset += len(res.Embedded.Items)
		if res.Embedded.Total > 0 {
			if offset >= res.Embedded.Total {
				break
			}
			continue
		}
		effLimit := res.Embedded.Limit
		if effLimit <= 0 {
			effLimit = p.pageLimit
		}
		if len(res.Embedded.Items) < effLimit {
			break
		}
	}

	return entries, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, diskPath, err := p.toDiskPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		offset = 0
	}

	entry, err := p.Stat(ctx, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("yadisk open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	// Step 1: obtain signed download URL (with OAuth header).
	q := url.Values{}
	q.Set("path", diskPath)
	linkReq, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/resources/download?"+q.Encode(), nil)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	linkResp, err := p.apiClient.Do(linkReq)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("yadisk get download link %q: %w", rel, err)
	}
	var link linkResponse
	if linkResp.StatusCode < 200 || linkResp.StatusCode >= 300 {
		apiErr := mapAPIError("download link", linkResp)
		_ = linkResp.Body.Close()
		return nil, domain.Entry{}, apiErr
	}
	decErr := json.NewDecoder(linkResp.Body).Decode(&link)
	_ = linkResp.Body.Close()
	if decErr != nil {
		return nil, domain.Entry{}, fmt.Errorf("yadisk decode download link: %w", decErr)
	}
	if link.Href == "" {
		return nil, domain.Entry{}, errors.New("yadisk download link: empty href")
	}

	// Step 2: download from signed href WITHOUT Authorization header.
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, link.Href, nil)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("yadisk create download request: %w", err)
	}
	if offset > 0 {
		dlReq.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	dlResp, err := p.ioClient.Do(dlReq)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("yadisk download %q: %w", rel, err)
	}
	if dlResp.StatusCode == http.StatusOK || dlResp.StatusCode == http.StatusPartialContent {
		if dlResp.StatusCode == http.StatusOK && offset > 0 {
			if _, err := io.CopyN(io.Discard, dlResp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
				_ = dlResp.Body.Close()
				return nil, domain.Entry{}, fmt.Errorf("yadisk open %q skip offset %d: %w", rel, offset, err)
			}
		}
		return dlResp.Body, entry, nil
	}
	if dlResp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = dlResp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}
	defer dlResp.Body.Close()
	return nil, domain.Entry{}, mapAPIError("download", dlResp)
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, diskPath, err := p.toDiskPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	// Ensure parent directories (including rootPrefix if configured) exist.
	fullRel := joinRoot(p.rootPrefix, rel)
	if parent := provider.ParentRel(fullRel); parent != "" {
		if err := p.mkdirFullRel(ctx, parent); err != nil {
			return domain.Entry{}, err
		}
	}

	// Step 1: request signed upload href (with OAuth header).
	q := url.Values{}
	q.Set("path", diskPath)
	q.Set("overwrite", strconv.FormatBool(opts.Overwrite))
	linkReq, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/resources/upload?"+q.Encode(), nil)
	if err != nil {
		return domain.Entry{}, err
	}
	linkResp, err := p.apiClient.Do(linkReq)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("yadisk get upload link %q: %w", rel, err)
	}
	var link linkResponse
	if linkResp.StatusCode < 200 || linkResp.StatusCode >= 300 {
		apiErr := mapAPIError("upload link", linkResp)
		_ = linkResp.Body.Close()
		return domain.Entry{}, apiErr
	}
	decErr := json.NewDecoder(linkResp.Body).Decode(&link)
	_ = linkResp.Body.Close()
	if decErr != nil {
		return domain.Entry{}, fmt.Errorf("yadisk decode upload link: %w", decErr)
	}
	if link.Href == "" {
		return domain.Entry{}, errors.New("yadisk upload link: empty href")
	}

	// Step 2: stream PUT to signed href WITHOUT Authorization header, hashing on the fly.
	hr := &hashingReader{r: r, h: sha256.New()}
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPut, link.Href, hr)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("yadisk create upload request: %w", err)
	}
	if size >= 0 {
		upReq.ContentLength = size
	}
	if opts.ContentType != "" {
		upReq.Header.Set("Content-Type", opts.ContentType)
	}

	upResp, err := p.ioClient.Do(upReq)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("yadisk upload %q: %w", rel, err)
	}
	defer upResp.Body.Close()
	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		return domain.Entry{}, mapAPIError("upload", upResp)
	}

	gotSHA256 := hex.EncodeToString(hr.h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, gotSHA256) {
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA256, opts.ExpectedSHA256)
	}

	// Fetch authoritative server metadata (native sha256/md5/modtime) when available.
	// Never populate Hashes.SHA256 with the client-computed hash if Stat fails or omits it,
	// so callers know whether the server actually confirmed the content digest.
	if st, statErr := p.Stat(ctx, rel); statErr == nil {
		return st, nil
	}

	return domain.Entry{
		Path:     rel,
		Name:     path.Base(rel),
		IsDir:    false,
		Size:     hr.n,
		ModTime:  p.nowFunc().UTC(),
		MimeType: opts.ContentType,
	}, nil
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
		segPath := "disk:/" + strings.Join(parts[:i], "/")
		q := url.Values{}
		q.Set("path", segPath)
		req, err := p.newAPIRequest(ctx, http.MethodPut, p.baseURL+"/resources?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		resp, err := p.apiClient.Do(req)
		if err != nil {
			return fmt.Errorf("yadisk mkdir %q: %w", segPath, err)
		}
		status := resp.StatusCode
		if status == http.StatusCreated || status == http.StatusOK || status == http.StatusConflict {
			_ = resp.Body.Close()
			continue
		}
		apiErr := mapAPIError("mkdir", resp)
		_ = resp.Body.Close()
		return apiErr
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, diskPath, err := p.toDiskPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	if !recursive {
		isDir, hasChildren, checkErr := p.checkDirHasChildren(ctx, diskPath)
		if checkErr != nil {
			return checkErr
		}
		if isDir && hasChildren {
			return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
		}
	}

	q := url.Values{}
	q.Set("path", diskPath)
	q.Set("permanently", strconv.FormatBool(p.permanently))

	req, err := p.newAPIRequest(ctx, http.MethodDelete, p.baseURL+"/resources?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("yadisk delete %q: %w", rel, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusAccepted:
		var link linkResponse
		if err := json.NewDecoder(resp.Body).Decode(&link); err != nil {
			return fmt.Errorf("yadisk decode async delete link: %w", err)
		}
		return p.pollOperation(ctx, link.Href)
	default:
		return mapAPIError("delete", resp)
	}
}

func (p *Provider) checkDirHasChildren(ctx context.Context, diskPath string) (isDir bool, hasChildren bool, err error) {
	q := url.Values{}
	q.Set("path", diskPath)
	q.Set("limit", "1")

	req, err := p.newAPIRequest(ctx, http.MethodGet, p.baseURL+"/resources?"+q.Encode(), nil)
	if err != nil {
		return false, false, err
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		return false, false, fmt.Errorf("yadisk stat before delete %q: %w", diskPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, false, mapAPIError("delete", resp)
	}
	var res resource
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return false, false, fmt.Errorf("yadisk decode resource before delete: %w", err)
	}
	if res.Type != "dir" {
		return false, false, nil
	}
	nonEmpty := res.Embedded != nil && (res.Embedded.Total > 0 || len(res.Embedded.Items) > 0)
	return true, nonEmpty, nil
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcDiskPath, err := p.toDiskPath(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstDiskPath, err := p.toDiskPath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}

	fullDst := joinRoot(p.rootPrefix, dstRel)
	if parent := provider.ParentRel(fullDst); parent != "" {
		if err := p.mkdirFullRel(ctx, parent); err != nil {
			return err
		}
	}

	q := url.Values{}
	q.Set("from", srcDiskPath)
	q.Set("path", dstDiskPath)
	q.Set("overwrite", "true")

	req, err := p.newAPIRequest(ctx, http.MethodPost, p.baseURL+"/resources/move?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := p.apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("yadisk move %q -> %q: %w", srcRel, dstRel, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusCreated, http.StatusOK:
		return nil
	case http.StatusAccepted:
		var link linkResponse
		if err := json.NewDecoder(resp.Body).Decode(&link); err != nil {
			return fmt.Errorf("yadisk decode async move link: %w", err)
		}
		return p.pollOperation(ctx, link.Href)
	default:
		return mapAPIError("move", resp)
	}
}

func (p *Provider) pollOperation(ctx context.Context, opHref string) error {
	if opHref == "" {
		return errors.New("yadisk async operation: empty href")
	}
	opURL, err := url.Parse(opHref)
	if err != nil || !strings.EqualFold(opURL.Host, p.baseParsed.Host) {
		return fmt.Errorf("yadisk async operation: untrusted operation host %q", opHref)
	}

	backoff := initialPollBackoff
	for {
		req, reqErr := p.newAPIRequest(ctx, http.MethodGet, opHref, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := p.apiClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("yadisk poll operation: %w", doErr)
		}
		var st operationStatus
		var decErr error
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			decErr = json.NewDecoder(resp.Body).Decode(&st)
		} else {
			apiErr := mapAPIError("poll operation", resp)
			_ = resp.Body.Close()
			return apiErr
		}
		_ = resp.Body.Close()
		if decErr != nil {
			return fmt.Errorf("yadisk decode operation status: %w", decErr)
		}

		switch st.Status {
		case "success":
			return nil
		case "failed":
			return errors.New("yadisk async operation failed")
		case "in-progress", "":
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxPollBackoff {
				backoff = maxPollBackoff
			}
		default:
			return fmt.Errorf("yadisk async operation unexpected status %q", st.Status)
		}
	}
}

func (p *Provider) newAPIRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("yadisk create request: %w", err)
	}
	req.Header.Set("Authorization", "OAuth "+p.accessToken)
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (p *Provider) toDiskPath(relPath string) (string, string, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return "", "", err
	}
	full := joinRoot(p.rootPrefix, rel)
	if full == "" {
		return "", "disk:/", nil
	}
	return rel, "disk:/" + full, nil
}

func (p *Provider) fromDiskPath(apiPath string) (string, error) {
	trimmed := strings.TrimPrefix(apiPath, "disk:")
	trimmed = strings.TrimPrefix(trimmed, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")

	if p.rootPrefix != "" {
		if strings.EqualFold(trimmed, p.rootPrefix) {
			return "", nil
		}
		rest, ok := trimPrefixFold(trimmed, p.rootPrefix)
		if !ok {
			return "", fmt.Errorf("%w: remote path %q outside root_prefix", domain.ErrPathTraversal, apiPath)
		}
		trimmed = rest
	}
	return provider.ValidateRelPath(trimmed)
}

func trimPrefixFold(full, prefix string) (string, bool) {
	targetSlashes := strings.Count(prefix, "/") + 1
	slashes := 0
	for i := 0; i < len(full); i++ {
		if full[i] == '/' {
			slashes++
			if slashes == targetSlashes {
				if strings.EqualFold(full[:i], prefix) {
					return full[i+1:], true
				}
				return "", false
			}
		}
	}
	return "", false
}

func (p *Provider) resourceToEntry(res resource, rel string) (domain.Entry, error) {
	isDir := res.Type == "dir"
	name := res.Name
	if rel == "" {
		name = ""
		isDir = true
	} else if name == "" {
		name = path.Base(rel)
	}

	var modTime time.Time
	if res.Modified != "" {
		if t, err := time.Parse(time.RFC3339Nano, res.Modified); err == nil {
			modTime = t.UTC()
		} else if t, err := time.Parse(time.RFC3339, res.Modified); err == nil {
			modTime = t.UTC()
		}
	}

	sha := strings.ToLower(strings.TrimSpace(res.SHA256))
	md5Sum := strings.ToLower(strings.TrimSpace(res.MD5))
	hashes := domain.FileHashes{
		SHA256: sha,
		MD5:    md5Sum,
	}
	if sha != "" {
		hashes.NativeAlgo = domain.HashSHA256
		hashes.NativeHash = sha
	} else if md5Sum != "" {
		hashes.NativeAlgo = domain.HashMD5
		hashes.NativeHash = md5Sum
	}

	return domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    isDir,
		Size:     res.Size,
		ModTime:  modTime,
		NativeID: res.ResourceID,
		ETag:     md5Sum,
		Hashes:   hashes,
		MimeType: res.MimeType,
	}, nil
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

func mapAPIError(op string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var ae apiError
	_ = json.Unmarshal(raw, &ae)

	detail := ae.ErrorCode
	if ae.Message != "" {
		if detail != "" {
			detail += ": " + ae.Message
		} else {
			detail = ae.Message
		}
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("yadisk %s (%s): %w", op, detail, domain.ErrNotFound)
	case http.StatusConflict:
		return fmt.Errorf("yadisk %s (%s): %w", op, detail, domain.ErrAlreadyExists)
	case http.StatusBadRequest:
		return fmt.Errorf("yadisk %s (%s): %w", op, detail, domain.ErrInvalidInput)
	case http.StatusUnauthorized:
		return fmt.Errorf("yadisk %s: unauthorized (HTTP 401 %s)", op, detail)
	case http.StatusForbidden:
		return fmt.Errorf("yadisk %s: forbidden (HTTP 403 %s)", op, detail)
	case http.StatusInsufficientStorage:
		return fmt.Errorf("yadisk %s: insufficient storage (HTTP 507 %s)", op, detail)
	default:
		if detail != "" {
			return fmt.Errorf("yadisk %s: HTTP %d (%s)", op, resp.StatusCode, detail)
		}
		return fmt.Errorf("yadisk %s: unexpected HTTP status %d", op, resp.StatusCode)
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
		_, _ = hr.h.Write(p[:n])
		hr.n += int64(n)
	}
	return n, err
}
