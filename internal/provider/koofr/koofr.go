package koofr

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
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultBaseURL     = "https://app.koofr.net"
	defaultMetaTimeout = 60 * time.Second
	maxErrorBodyBytes  = 64 << 10
	maxJSONBodyBytes   = 16 << 20
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

type mountsResponse struct {
	Mounts []mountInfo `json:"mounts"`
}

type mountInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	IsPrimary  bool   `json:"isPrimary"`
	Online     bool   `json:"online"`
	CanWrite   bool   `json:"canWrite"`
	SpaceTotal int64  `json:"spaceTotal"`
	SpaceUsed  int64  `json:"spaceUsed"`
}

type fileListResponse struct {
	Files []fileInfo `json:"files"`
}

type fileInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "file" or "dir"
	Modified    int64  `json:"modified"`
	Size        int64  `json:"size"`
	ContentType string `json:"contentType"`
	Hash        string `json:"hash"`
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Provider implements provider.StorageProvider for Koofr REST API v2.
type Provider struct {
	id           string
	baseURL      string
	rootPrefix   string
	username     string
	password     string
	accessToken  string
	allowedHosts []string

	metaClient *http.Client
	ioClient   *http.Client

	mountMu sync.Mutex
	mountID string
	nowFunc func() time.Time
}

// New constructs a pure-Go Koofr REST API v2 StorageProvider using NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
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

	username := strings.TrimSpace(cfg.Config["username"])
	hasBearer := creds.AccessToken != ""
	hasBasic := username != "" && creds.Password != ""
	if !hasBearer && !hasBasic {
		return nil, fmt.Errorf("%w: either access_token or username+password is required", domain.ErrInvalidInput)
	}

	rawRoot := cfg.Config["root_prefix"]
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("koofr: invalid root_prefix: %w", err)
	}

	metaClient := transport.HTTPClient(cfg.ID, defaultMetaTimeout, nil)
	ioClient := transport.HTTPClient(cfg.ID, 0, nil)
	if metaClient == nil || ioClient == nil {
		return nil, fmt.Errorf("%w: net transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	return &Provider{
		id:           cfg.ID,
		baseURL:      parsed.String(),
		rootPrefix:   rootPrefix,
		username:     username,
		password:     creds.Password,
		accessToken:  creds.AccessToken,
		allowedHosts: []string{hostPortFromURL(parsed)},
		metaClient:   metaClient,
		ioClient:     ioClient,
		mountID:      strings.TrimSpace(cfg.Config["mount_id"]),
		nowFunc:      time.Now,
	}, nil
}

func hostPortFromURL(u *url.URL) string {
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
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderKoofr }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      false,
		NativeHashes:       []domain.HashAlgo{domain.HashMD5},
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
	mounts, err := p.fetchMounts(ctx)
	if err != nil {
		return domain.Quota{}, err
	}
	m, err := p.selectMount(mounts)
	if err != nil {
		return domain.Quota{}, err
	}

	total := m.SpaceTotal
	used := m.SpaceUsed
	if used < 0 {
		used = 0
	}
	var free int64
	if total <= 0 {
		total = -1
		free = -1
	} else {
		free = max(total-used, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  p.nowFunc().UTC(),
	}, nil
}

func (p *Provider) fetchMounts(ctx context.Context) ([]mountInfo, error) {
	req, err := p.newRequest(ctx, http.MethodGet, p.baseURL+"/api/v2/mounts", nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("koofr mounts: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapHTTPError("mounts", resp)
	}
	var mr mountsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&mr); err != nil {
		return nil, fmt.Errorf("koofr decode mounts: %w", err)
	}
	return mr.Mounts, nil
}

func (p *Provider) selectMount(mounts []mountInfo) (mountInfo, error) {
	if len(mounts) == 0 {
		return mountInfo{}, fmt.Errorf("koofr: no mounts returned")
	}

	p.mountMu.Lock()
	configured := p.mountID
	p.mountMu.Unlock()

	if configured != "" {
		for _, m := range mounts {
			if m.ID == configured {
				return m, nil
			}
		}
		return mountInfo{}, fmt.Errorf("koofr: mount %q: %w", configured, domain.ErrNotFound)
	}

	chosen := mounts[0]
	foundPrimary := false
	for _, m := range mounts {
		if m.IsPrimary {
			chosen = m
			foundPrimary = true
			break
		}
	}
	if !foundPrimary {
		for _, m := range mounts {
			if m.Online && m.CanWrite {
				chosen = m
				break
			}
		}
	}
	if chosen.ID == "" {
		return mountInfo{}, fmt.Errorf("koofr: selected mount has empty id")
	}

	p.mountMu.Lock()
	if p.mountID == "" {
		p.mountID = chosen.ID
	}
	p.mountMu.Unlock()
	return chosen, nil
}

func (p *Provider) ensureMountID(ctx context.Context) (string, error) {
	p.mountMu.Lock()
	id := p.mountID
	p.mountMu.Unlock()
	if id != "" {
		return id, nil
	}
	mounts, err := p.fetchMounts(ctx)
	if err != nil {
		return "", err
	}
	m, err := p.selectMount(mounts)
	if err != nil {
		return "", err
	}
	return m.ID, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, kPath, err := p.toKoofrPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return domain.Entry{}, err
	}
	info, err := p.statPath(ctx, mountID, kPath)
	if err != nil {
		return domain.Entry{}, err
	}
	return fileInfoToEntry(rel, info), nil
}

func (p *Provider) statPath(ctx context.Context, mountID, kPath string) (fileInfo, error) {
	q := url.Values{}
	q.Set("path", kPath)
	endpoint := fmt.Sprintf("%s/api/v2/mounts/%s/files/info?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	req, err := p.newRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fileInfo{}, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fileInfo{}, fmt.Errorf("koofr stat %q: %w", kPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fileInfo{}, mapHTTPError("stat", resp)
	}
	var info fileInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&info); err != nil {
		return fileInfo{}, fmt.Errorf("koofr decode stat: %w", err)
	}
	return info, nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	rel, startKPath, err := p.toKoofrPath(dirPath)
	if err != nil {
		return nil, err
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return nil, err
	}

	if !opts.Recursive {
		entries, listErr := p.listSingleDir(ctx, mountID, rel, startKPath)
		if listErr != nil {
			return nil, listErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		return entries, nil
	}

	type queueItem struct {
		rel   string
		kPath string
		depth int
	}
	visited := map[string]struct{}{rel: {}}
	queue := []queueItem{{rel: rel, kPath: startKPath, depth: 1}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		children, listErr := p.listSingleDir(ctx, mountID, cur.rel, cur.kPath)
		if listErr != nil {
			return nil, listErr
		}
		for _, child := range children {
			out = append(out, child)
			if child.IsDir && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				if _, seen := visited[child.Path]; seen {
					continue
				}
				visited[child.Path] = struct{}{}
				_, childKPath, pathErr := p.toKoofrPath(child.Path)
				if pathErr != nil {
					return nil, pathErr
				}
				queue = append(queue, queueItem{
					rel:   child.Path,
					kPath: childKPath,
					depth: cur.depth + 1,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) listSingleDir(ctx context.Context, mountID, dirRel, kPath string) ([]domain.Entry, error) {
	q := url.Values{}
	q.Set("path", kPath)
	endpoint := fmt.Sprintf("%s/api/v2/mounts/%s/files/list?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	req, err := p.newRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("koofr list %q: %w", kPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, mapHTTPError("list", resp)
	}
	var listResp fileListResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&listResp); err != nil {
		return nil, fmt.Errorf("koofr decode list: %w", err)
	}

	entries := make([]domain.Entry, 0, len(listResp.Files))
	for _, f := range listResp.Files {
		name := f.Name
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		if _, nameErr := provider.ValidateRelPath(name); nameErr != nil {
			continue
		}
		childRel, joinErr := provider.JoinRel(dirRel, name)
		if joinErr != nil {
			continue
		}
		canonicalRel, vErr := provider.ValidateRelPath(childRel)
		if vErr != nil || canonicalRel == "" {
			continue
		}
		entries = append(entries, fileInfoToEntry(canonicalRel, f))
	}
	return entries, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, kPath, err := p.toKoofrPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	info, err := p.statPath(ctx, mountID, kPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	entry := fileInfoToEntry(rel, info)
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("koofr open %q: %w: is a directory", rel, domain.ErrInvalidInput)
	}

	q := url.Values{}
	q.Set("path", kPath)
	endpoint := fmt.Sprintf("%s/content/api/v2/mounts/%s/files/get?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	req, err := p.newRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}

	resp, err := p.ioClient.Do(req)
	if err != nil {
		return nil, domain.Entry{}, fmt.Errorf("koofr open %q: %w", rel, err)
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		defer resp.Body.Close()
		return nil, domain.Entry{}, mapHTTPError("open", resp)
	}
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, skipErr := io.CopyN(io.Discard, resp.Body, offset); skipErr != nil && !errors.Is(skipErr, io.EOF) {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("koofr open %q skip offset %d: %w", rel, offset, skipErr)
		}
	}
	return resp.Body, entry, nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, _, err := p.toKoofrPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	fullRel := joinRoot(p.rootPrefix, rel)
	parentRel := provider.ParentRel(fullRel)
	if parentRel != "" {
		if err := p.mkdirFullRel(ctx, mountID, parentRel); err != nil {
			return domain.Entry{}, err
		}
	}

	parentKPath := "/"
	if parentRel != "" {
		parentKPath = "/" + parentRel
	}
	fileName := path.Base(fullRel)

	if !opts.Overwrite {
		if existing, stErr := p.statPath(ctx, mountID, "/"+fullRel); stErr == nil {
			if existing.Type == "dir" {
				return domain.Entry{}, fmt.Errorf("%w: target %q is a directory", domain.ErrInvalidInput, rel)
			}
			return domain.Entry{}, fmt.Errorf("%w: %q already exists", domain.ErrAlreadyExists, rel)
		} else if !errors.Is(stErr, domain.ErrNotFound) {
			return domain.Entry{}, stErr
		}
	}

	q := url.Values{}
	q.Set("path", parentKPath)
	q.Set("filename", fileName)
	q.Set("overwrite", strconv.FormatBool(opts.Overwrite))
	if !opts.ModTime.IsZero() {
		q.Set("modified", strconv.FormatInt(opts.ModTime.UTC().UnixMilli(), 10))
	}
	endpoint := fmt.Sprintf("%s/content/api/v2/mounts/%s/files/put?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	hr := &hashingReader{r: r, h: sha256.New()}
	pipeErrCh := make(chan error, 1)
	go func() {
		var writeErr error
		defer func() {
			if writeErr != nil {
				_ = pw.CloseWithError(writeErr)
			} else {
				_ = pw.Close()
			}
			pipeErrCh <- writeErr
		}()

		part, pErr := mw.CreateFormFile("file", fileName)
		if pErr != nil {
			writeErr = fmt.Errorf("koofr put %q: create multipart part: %w", rel, pErr)
			return
		}
		if _, cErr := io.Copy(part, hr); cErr != nil {
			writeErr = fmt.Errorf("koofr put %q: stream body: %w", rel, cErr)
			return
		}
		gotHex := hex.EncodeToString(hr.h.Sum(nil))
		if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), gotHex) {
			writeErr = fmt.Errorf("%w: koofr put %q sha256 mismatch: got %s, expected %s",
				domain.ErrInvalidInput, rel, gotHex, opts.ExpectedSHA256)
			return
		}
		if closeErr := mw.Close(); closeErr != nil {
			writeErr = fmt.Errorf("koofr put %q: close multipart writer: %w", rel, closeErr)
			return
		}
	}()

	req, err := p.newRequest(ctx, http.MethodPost, endpoint, pr)
	if err != nil {
		_ = pr.Close()
		<-pipeErrCh
		return domain.Entry{}, err
	}
	req.Header.Set("Content-Type", contentType)

	resp, doErr := p.ioClient.Do(req)
	_ = pr.Close()
	pipeErr := <-pipeErrCh

	if pipeErr != nil && !errors.Is(pipeErr, io.ErrClosedPipe) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return domain.Entry{}, pipeErr
	}
	if doErr != nil {
		return domain.Entry{}, fmt.Errorf("koofr put %q: %w", rel, doErr)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return domain.Entry{}, mapHTTPError("put", resp)
	}
	if pipeErr != nil {
		return domain.Entry{}, pipeErr
	}

	gotSHA256 := hex.EncodeToString(hr.h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), gotSHA256) {
		return domain.Entry{}, fmt.Errorf("%w: koofr put %q sha256 mismatch: got %s, expected %s",
			domain.ErrInvalidInput, rel, gotSHA256, opts.ExpectedSHA256)
	}

	var uploaded fileInfo
	if decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&uploaded); decErr == nil && uploaded.Name != "" {
		entry := fileInfoToEntry(rel, uploaded)
		entry.Hashes.SHA256 = gotSHA256
		return entry, nil
	}

	if info, statErr := p.statPath(ctx, mountID, "/"+fullRel); statErr == nil {
		entry := fileInfoToEntry(rel, info)
		entry.Hashes.SHA256 = gotSHA256
		return entry, nil
	}

	modTime := opts.ModTime.UTC()
	if modTime.IsZero() {
		modTime = p.nowFunc().UTC()
	}
	return domain.Entry{
		Path:     rel,
		Name:     fileName,
		IsDir:    false,
		Size:     hr.n,
		ModTime:  modTime,
		MimeType: opts.ContentType,
		Hashes: domain.FileHashes{
			SHA256: gotSHA256,
		},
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
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return err
	}
	return p.mkdirFullRel(ctx, mountID, fullRel)
}

func (p *Provider) mkdirFullRel(ctx context.Context, mountID, fullRel string) error {
	parts := strings.Split(fullRel, "/")
	for i := 0; i < len(parts); i++ {
		parentKPath := "/"
		if i > 0 {
			parentKPath = "/" + strings.Join(parts[:i], "/")
		}
		seg := parts[i]

		q := url.Values{}
		q.Set("path", parentKPath)
		endpoint := fmt.Sprintf("%s/api/v2/mounts/%s/files/folder?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

		payload, err := json.Marshal(struct {
			Name string `json:"name"`
		}{Name: seg})
		if err != nil {
			return fmt.Errorf("koofr mkdir marshal: %w", err)
		}

		req, err := p.newRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := p.metaClient.Do(req)
		if err != nil {
			return fmt.Errorf("koofr mkdir %q: %w", seg, err)
		}
		status := resp.StatusCode
		if status >= 200 && status < 300 {
			_ = resp.Body.Close()
			continue
		}
		if status == http.StatusConflict {
			_ = resp.Body.Close()
			segPath := "/" + strings.Join(parts[:i+1], "/")
			st, stErr := p.statPath(ctx, mountID, segPath)
			if stErr != nil {
				return stErr
			}
			if st.Type != "dir" {
				return fmt.Errorf("%w: %q exists and is not a directory", domain.ErrInvalidInput, segPath)
			}
			continue
		}
		apiErr := mapHTTPError("mkdir", resp)
		_ = resp.Body.Close()
		return apiErr
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, kPath, err := p.toKoofrPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return err
	}

	if !recursive {
		info, stErr := p.statPath(ctx, mountID, kPath)
		if stErr != nil {
			return stErr
		}
		if info.Type == "dir" {
			children, listErr := p.listSingleDir(ctx, mountID, rel, kPath)
			if listErr != nil {
				return listErr
			}
			if len(children) > 0 {
				return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, rel)
			}
		}
	}

	q := url.Values{}
	q.Set("path", kPath)
	endpoint := fmt.Sprintf("%s/api/v2/mounts/%s/files/remove?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	req, err := p.newRequest(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("koofr delete %q: %w", rel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHTTPError("delete", resp)
	}
	return nil
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, srcKPath, err := p.toKoofrPath(srcPath)
	if err != nil {
		return err
	}
	dstRel, dstKPath, err := p.toKoofrPath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}
	mountID, err := p.ensureMountID(ctx)
	if err != nil {
		return err
	}

	if _, stErr := p.statPath(ctx, mountID, srcKPath); stErr != nil {
		return stErr
	}
	if srcKPath == dstKPath {
		return nil
	}

	fullDst := joinRoot(p.rootPrefix, dstRel)
	if parent := provider.ParentRel(fullDst); parent != "" {
		if err := p.mkdirFullRel(ctx, mountID, parent); err != nil {
			return err
		}
	}

	q := url.Values{}
	q.Set("path", srcKPath)
	endpoint := fmt.Sprintf("%s/api/v2/mounts/%s/files/move?%s", p.baseURL, url.PathEscape(mountID), q.Encode())

	payload, err := json.Marshal(struct {
		To string `json:"to"`
	}{To: dstKPath})
	if err != nil {
		return fmt.Errorf("koofr move marshal: %w", err)
	}

	req, err := p.newRequest(ctx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.metaClient.Do(req)
	if err != nil {
		return fmt.Errorf("koofr move %q -> %q: %w", srcRel, dstRel, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHTTPError("move", resp)
	}
	return nil
}

func (p *Provider) newRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("koofr create request: %w", err)
	}
	if p.accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.accessToken)
	} else {
		req.SetBasicAuth(p.username, p.password)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (p *Provider) toKoofrPath(relPath string) (string, string, error) {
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

func joinRoot(rootPrefix, rel string) string {
	switch {
	case rootPrefix == "":
		return rel
	case rel == "":
		return rootPrefix
	default:
		return rootPrefix + "/" + rel
	}
}

func fileInfoToEntry(rel string, f fileInfo) domain.Entry {
	isDir := f.Type == "dir"
	size := f.Size
	if isDir || size < 0 {
		size = 0
	}
	var modTime time.Time
	if f.Modified > 0 {
		modTime = time.UnixMilli(f.Modified).UTC()
	}
	name := f.Name
	if rel != "" {
		name = path.Base(rel)
	}
	entry := domain.Entry{
		Path:     rel,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		MimeType: f.ContentType,
	}
	if !isDir && f.Hash != "" {
		entry.ETag = f.Hash
		entry.Hashes = domain.FileHashes{
			MD5:        f.Hash,
			NativeAlgo: domain.HashMD5,
			NativeHash: f.Hash,
		}
	}
	return entry
}

func mapHTTPError(op string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var apiErr apiErrorBody
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &apiErr) == nil && (apiErr.Error.Message != "" || apiErr.Error.Code != "") {
		if apiErr.Error.Code != "" && apiErr.Error.Message != "" {
			msg = apiErr.Error.Code + ": " + apiErr.Error.Message
		} else if apiErr.Error.Message != "" {
			msg = apiErr.Error.Message
		} else {
			msg = apiErr.Error.Code
		}
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("koofr %s: %w (%s)", op, domain.ErrNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("koofr %s: %w (%s)", op, domain.ErrAlreadyExists, msg)
	case http.StatusBadRequest:
		return fmt.Errorf("koofr %s: %w (%s)", op, domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("koofr %s: HTTP %d: %s", op, resp.StatusCode, msg)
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
