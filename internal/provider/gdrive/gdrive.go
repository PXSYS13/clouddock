package gdrive

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultAPIBaseURL    = "https://www.googleapis.com/drive/v3"
	defaultUploadBaseURL = "https://www.googleapis.com/upload/drive/v3"
	defaultTokenURL      = "https://oauth2.googleapis.com/token"
	defaultRootFolderID  = "root"

	mimeFolder   = "application/vnd.google-apps.folder"
	mimeShortcut = "application/vnd.google-apps.shortcut"

	fileFields = "id,name,mimeType,size,modifiedTime,md5Checksum,sha256Checksum,parents"
	listFields = "nextPageToken,files(" + fileFields + ")"

	apiTimeout = 60 * time.Second
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New
)

// Provider implements provider.StorageProvider backed by Google Drive REST API v3.
type Provider struct {
	id            string
	apiBaseURL    string
	uploadBaseURL string
	tokenURL      string
	rootFolderID  string
	rootPrefix    string
	allowedHosts  []string

	apiClient    *http.Client
	streamClient *http.Client
	oauth        *tokenManager
	cache        *pathCache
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

type driveFile struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	MimeType       string    `json:"mimeType"`
	Size           flexInt64 `json:"size"`
	ModifiedTime   string    `json:"modifiedTime"`
	MD5Checksum    string    `json:"md5Checksum"`
	SHA256Checksum string    `json:"sha256Checksum"`
	Parents        []string  `json:"parents"`
}

type driveFileList struct {
	NextPageToken string      `json:"nextPageToken"`
	Files         []driveFile `json:"files"`
}

type aboutResponse struct {
	StorageQuota struct {
		Limit             flexInt64 `json:"limit"`
		Usage             flexInt64 `json:"usage"`
		UsageInDrive      flexInt64 `json:"usageInDrive"`
		UsageInDriveTrash flexInt64 `json:"usageInDriveTrash"`
	} `json:"storageQuota"`
}

type driveErrorResponse struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Errors  []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"errors"`
	} `json:"error"`
}

// New constructs a Google Drive v3 StorageProvider using NetTransport for all egress.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: transport is required", domain.ErrInvalidInput)
	}

	apiBase := strings.TrimRight(cfgValue(cfg.Config, "api_base_url", defaultAPIBaseURL), "/")
	uploadBase := strings.TrimRight(cfgValue(cfg.Config, "upload_base_url", defaultUploadBaseURL), "/")
	tokenURL := strings.TrimRight(cfgValue(cfg.Config, "token_url", defaultTokenURL), "/")

	for _, rawURL := range []string{apiBase, uploadBase, tokenURL} {
		if err := validateHTTPURL(rawURL); err != nil {
			return nil, err
		}
	}

	rootFolderID := cfgValue(cfg.Config, "root_folder_id", defaultRootFolderID)
	rawPrefix := cfg.Config["root_prefix"]
	if rawPrefix == "" {
		rawPrefix = cfg.RootPath
	}
	rootPrefix, err := provider.ValidateRelPath(rawPrefix)
	if err != nil {
		return nil, fmt.Errorf("gdrive: invalid root_prefix: %w", err)
	}

	apiClient := transport.HTTPClient(cfg.ID, apiTimeout, nil)
	streamClient := transport.HTTPClient(cfg.ID, 0, nil)
	if apiClient == nil || streamClient == nil {
		return nil, fmt.Errorf("%w: transport returned nil HTTP client", domain.ErrInvalidInput)
	}

	hosts := computeAllowedHosts(apiBase, uploadBase, tokenURL)

	return &Provider{
		id:            cfg.ID,
		apiBaseURL:    apiBase,
		uploadBaseURL: uploadBase,
		tokenURL:      tokenURL,
		rootFolderID:  rootFolderID,
		rootPrefix:    rootPrefix,
		allowedHosts:  hosts,
		apiClient:     apiClient,
		streamClient:  streamClient,
		oauth:         newTokenManager(apiClient, tokenURL, cfg.Config["client_id"], creds),
		cache:         newPathCache(),
	}, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderGDrive }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      true,
		NativeHashes:       []domain.HashAlgo{domain.HashSHA256, domain.HashMD5},
		ChunkSize:          8 << 20,
	}
}

func (p *Provider) AllowedHosts() []string {
	out := make([]string, len(p.allowedHosts))
	copy(out, p.allowedHosts)
	return out
}

func (p *Provider) Close() error {
	p.apiClient.CloseIdleConnections()
	p.streamClient.CloseIdleConnections()
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	_, err := p.Quota(ctx)
	return err
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	endpoint := p.apiBaseURL + "/about?fields=storageQuota"
	var about aboutResponse
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &about); err != nil {
		return domain.Quota{}, err
	}

	limit := int64(about.StorageQuota.Limit)
	used := int64(about.StorageQuota.Usage)
	trash := int64(about.StorageQuota.UsageInDriveTrash)

	total := int64(-1)
	free := int64(-1)
	if limit > 0 {
		total = limit
		free = max(limit-used, 0)
	}

	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		TrashBytes: trash,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return domain.Entry{}, err
	}
	if fullRel == "" {
		return domain.Entry{
			Path:     "",
			Name:     "",
			IsDir:    true,
			NativeID: p.rootFolderID,
			MimeType: mimeFolder,
			ModTime:  time.Now().UTC(),
		}, nil
	}

	f, err := p.resolveFile(ctx, fullRel)
	if err != nil {
		return domain.Entry{}, err
	}
	return driveFileToEntry(rel, f), nil
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return nil, err
	}

	startID := p.rootFolderID
	if fullRel != "" {
		dirFile, err := p.resolveFile(ctx, fullRel)
		if err != nil {
			return nil, err
		}
		if dirFile.MimeType != mimeFolder {
			return nil, fmt.Errorf("%w: %s is not a directory", domain.ErrInvalidInput, rel)
		}
		startID = dirFile.ID
	}

	type queueItem struct {
		folderID string
		relDir   string
		fullDir  string
		depth    int
	}

	queue := []queueItem{{
		folderID: startID,
		relDir:   rel,
		fullDir:  fullRel,
		depth:    1,
	}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		children, err := p.listChildren(ctx, cur.folderID)
		if err != nil {
			return nil, err
		}
		for _, f := range children {
			if f.MimeType == mimeShortcut {
				continue
			}
			// Reject hostile remote names containing slashes or invalid path segments.
			if f.Name == "" || strings.ContainsAny(f.Name, `/\`) {
				continue
			}
			if _, err := provider.ValidateRelPath(f.Name); err != nil {
				continue
			}
			childRel, err := provider.JoinRel(cur.relDir, f.Name)
			if err != nil {
				continue
			}
			childFull, err := provider.JoinRel(cur.fullDir, f.Name)
			if err != nil {
				continue
			}

			isDir := f.MimeType == mimeFolder
			p.cache.Set(childFull, cachedNode{
				id:       f.ID,
				isDir:    isDir,
				parentID: cur.folderID,
			})

			out = append(out, driveFileToEntry(childRel, f))

			if isDir && opts.Recursive && (opts.MaxDepth <= 0 || cur.depth < opts.MaxDepth) {
				queue = append(queue, queueItem{
					folderID: f.ID,
					relDir:   childRel,
					fullDir:  childFull,
					depth:    cur.depth + 1,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	f, err := p.resolveFile(ctx, fullRel)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if f.MimeType == mimeFolder {
		return nil, domain.Entry{}, fmt.Errorf("%w: %s is a directory", domain.ErrInvalidInput, rel)
	}
	entry := driveFileToEntry(rel, f)

	endpoint := fmt.Sprintf("%s/files/%s?alt=media&supportsAllDrives=true", p.apiBaseURL, url.PathEscape(f.ID))
	resp, err := p.doWithAuth(ctx, p.streamClient, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		return req, nil
	})
	if err != nil {
		return nil, domain.Entry{}, err
	}

	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset >= entry.Size {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		defer resp.Body.Close()
		return nil, domain.Entry{}, mapDriveError(resp)
	}
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && !errors.Is(err, io.EOF) {
			_ = resp.Body.Close()
			return nil, domain.Entry{}, fmt.Errorf("gdrive open: skip offset: %w", err)
		}
	}
	return resp.Body, entry, nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, size int64, opts provider.PutOptions) (domain.Entry, error) {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty target path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: reader is nil", domain.ErrInvalidInput)
	}

	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return domain.Entry{}, err
	}
	parentRel := provider.ParentRel(fullRel)
	fileName := path.Base(fullRel)

	parentID, err := p.ensureFolderPath(ctx, parentRel)
	if err != nil {
		return domain.Entry{}, err
	}

	existing, found, err := p.findChild(ctx, parentID, fileName)
	if err != nil {
		return domain.Entry{}, err
	}
	if found {
		if existing.MimeType == mimeFolder {
			return domain.Entry{}, fmt.Errorf("%w: destination %s is a directory", domain.ErrAlreadyExists, rel)
		}
		if !opts.Overwrite {
			return domain.Entry{}, domain.ErrAlreadyExists
		}
	}

	meta := map[string]any{
		"name": fileName,
	}
	if !found {
		meta["parents"] = []string{parentID}
	}
	if !opts.ModTime.IsZero() {
		meta["modifiedTime"] = opts.ModTime.UTC().Format(time.RFC3339Nano)
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gdrive put: marshal metadata: %w", err)
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	boundary, err := randomBoundary()
	if err != nil {
		return domain.Entry{}, fmt.Errorf("gdrive put: generate boundary: %w", err)
	}

	prefix := fmt.Sprintf("--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n%s\r\n--%s\r\nContent-Type: %s\r\n\r\n",
		boundary, metaJSON, boundary, contentType)
	suffix := fmt.Sprintf("\r\n--%s--\r\n", boundary)

	method := http.MethodPost
	endpoint := p.uploadBaseURL + "/files?uploadType=multipart&supportsAllDrives=true&fields=" + url.QueryEscape(fileFields)
	if found {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("%s/files/%s?uploadType=multipart&supportsAllDrives=true&fields=%s",
			p.uploadBaseURL, url.PathEscape(existing.ID), url.QueryEscape(fileFields))
	}

	// Track seek position when available so a 401 token refresh can cleanly replay the upload.
	var seekStart int64
	seeker, canSeek := r.(io.ReadSeeker)
	if canSeek {
		if pos, seekErr := seeker.Seek(0, io.SeekCurrent); seekErr == nil {
			seekStart = pos
		} else {
			canSeek = false
		}
	}

	attempt := 0
	resp, err := p.doWithAuth(ctx, p.streamClient, func() (*http.Request, error) {
		if attempt > 0 {
			if !canSeek {
				return nil, errors.New("gdrive put: cannot replay non-seekable upload after 401")
			}
			if _, seekErr := seeker.Seek(seekStart, io.SeekStart); seekErr != nil {
				return nil, fmt.Errorf("gdrive put: rewind reader: %w", seekErr)
			}
		}
		attempt++

		body := io.MultiReader(strings.NewReader(prefix), r, strings.NewReader(suffix))
		req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "multipart/related; boundary="+boundary)
		if size >= 0 {
			req.ContentLength = int64(len(prefix)) + size + int64(len(suffix))
		}
		return req, nil
	})
	if err != nil {
		return domain.Entry{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return domain.Entry{}, mapDriveError(resp)
	}

	var uploaded driveFile
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&uploaded); err != nil {
		return domain.Entry{}, fmt.Errorf("gdrive put: decode response: %w", err)
	}

	p.cache.Invalidate(fullRel)
	p.cache.Set(fullRel, cachedNode{
		id:       uploaded.ID,
		isDir:    false,
		parentID: parentID,
	})

	entry := driveFileToEntry(rel, uploaded)
	if opts.ExpectedSHA256 != "" && entry.Hashes.SHA256 != "" && !strings.EqualFold(entry.Hashes.SHA256, opts.ExpectedSHA256) {
		return domain.Entry{}, fmt.Errorf("gdrive put: sha256 mismatch: got %s want %s", entry.Hashes.SHA256, opts.ExpectedSHA256)
	}
	return entry, nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return err
	}
	if fullRel == "" {
		return nil
	}
	_, err = p.ensureFolderPath(ctx, fullRel)
	return err
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	fullRel, err := provider.JoinRel(p.rootPrefix, rel)
	if err != nil {
		return err
	}

	f, err := p.resolveFile(ctx, fullRel)
	if err != nil {
		return err
	}
	if f.MimeType == mimeFolder && !recursive {
		hasChildren, err := p.folderHasChildren(ctx, f.ID)
		if err != nil {
			return err
		}
		if hasChildren {
			return fmt.Errorf("%w: directory %s is not empty", domain.ErrInvalidInput, rel)
		}
	}

	if err := p.deleteFileByID(ctx, f.ID); err != nil {
		return err
	}

	p.cache.Invalidate(fullRel)
	return nil
}

func (p *Provider) deleteFileByID(ctx context.Context, fileID string) error {
	endpoint := fmt.Sprintf("%s/files/%s?supportsAllDrives=true", p.apiBaseURL, url.PathEscape(fileID))
	resp, err := p.doWithAuth(ctx, p.apiClient, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return mapDriveError(resp)
	}
	return nil
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	srcRel, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dstRel, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	if srcRel == "" || dstRel == "" {
		return fmt.Errorf("%w: source and destination paths must be non-empty", domain.ErrInvalidInput)
	}

	srcFull, err := provider.JoinRel(p.rootPrefix, srcRel)
	if err != nil {
		return err
	}
	dstFull, err := provider.JoinRel(p.rootPrefix, dstRel)
	if err != nil {
		return err
	}

	srcFile, err := p.resolveFile(ctx, srcFull)
	if err != nil {
		return err
	}
	if srcFull == dstFull {
		return nil
	}

	dstParentRel := provider.ParentRel(dstFull)
	dstName := path.Base(dstFull)
	dstParentID, err := p.ensureFolderPath(ctx, dstParentRel)
	if err != nil {
		return err
	}

	// Remove any existing non-folder collision at destination so Move never creates
	// duplicate same-name siblings in Google Drive.
	existing, found, err := p.findChild(ctx, dstParentID, dstName)
	if err != nil {
		return err
	}
	if found && existing.ID != srcFile.ID {
		if existing.MimeType == mimeFolder {
			return fmt.Errorf("%w: destination %s is a directory", domain.ErrAlreadyExists, dstRel)
		}
		if err := p.deleteFileByID(ctx, existing.ID); err != nil {
			return err
		}
		p.cache.Invalidate(dstFull)
	}

	q := url.Values{}
	q.Set("supportsAllDrives", "true")
	q.Set("fields", fileFields)

	sameParent := len(srcFile.Parents) == 1 && srcFile.Parents[0] == dstParentID
	if !sameParent {
		q.Set("addParents", dstParentID)
		if len(srcFile.Parents) > 0 {
			q.Set("removeParents", strings.Join(srcFile.Parents, ","))
		}
	}

	bodyMap := map[string]any{}
	if srcFile.Name != dstName {
		bodyMap["name"] = dstName
	}

	endpoint := fmt.Sprintf("%s/files/%s?%s", p.apiBaseURL, url.PathEscape(srcFile.ID), q.Encode())
	var updated driveFile
	if err := p.doJSON(ctx, http.MethodPatch, endpoint, bodyMap, &updated); err != nil {
		return err
	}

	p.cache.Invalidate(srcFull)
	p.cache.Invalidate(dstFull)
	p.cache.Set(dstFull, cachedNode{
		id:       updated.ID,
		isDir:    updated.MimeType == mimeFolder,
		parentID: dstParentID,
	})
	return nil
}

func (p *Provider) resolveFile(ctx context.Context, fullRel string) (driveFile, error) {
	if cached, ok := p.cache.Get(fullRel); ok {
		f, err := p.getFileByID(ctx, cached.id)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return driveFile{}, err
		}
		p.cache.Invalidate(fullRel)
	}

	segments := strings.Split(fullRel, "/")
	parentID := p.rootFolderID
	var curPath string
	var lastFile driveFile

	for i, seg := range segments {
		if i == 0 {
			curPath = seg
		} else {
			curPath = curPath + "/" + seg
		}

		isLast := i == len(segments)-1
		if !isLast {
			if cached, ok := p.cache.Get(curPath); ok && cached.isDir {
				parentID = cached.id
				continue
			}
		}

		child, found, err := p.findChild(ctx, parentID, seg)
		if err != nil {
			return driveFile{}, err
		}
		if !found {
			return driveFile{}, domain.ErrNotFound
		}

		isDir := child.MimeType == mimeFolder
		p.cache.Set(curPath, cachedNode{
			id:       child.ID,
			isDir:    isDir,
			parentID: parentID,
		})

		if !isLast && !isDir {
			return driveFile{}, domain.ErrNotFound
		}
		parentID = child.ID
		lastFile = child
	}
	return lastFile, nil
}

func (p *Provider) ensureFolderPath(ctx context.Context, fullDir string) (string, error) {
	if fullDir == "" {
		return p.rootFolderID, nil
	}
	if cached, ok := p.cache.Get(fullDir); ok && cached.isDir {
		return cached.id, nil
	}

	segments := strings.Split(fullDir, "/")
	parentID := p.rootFolderID
	var curPath string

	for i, seg := range segments {
		if i == 0 {
			curPath = seg
		} else {
			curPath = curPath + "/" + seg
		}

		if cached, ok := p.cache.Get(curPath); ok && cached.isDir {
			parentID = cached.id
			continue
		}

		child, found, err := p.findChild(ctx, parentID, seg)
		if err != nil {
			return "", err
		}
		if found {
			if child.MimeType != mimeFolder {
				return "", fmt.Errorf("%w: %s already exists and is not a folder", domain.ErrAlreadyExists, curPath)
			}
			p.cache.Set(curPath, cachedNode{id: child.ID, isDir: true, parentID: parentID})
			parentID = child.ID
			continue
		}

		created, err := p.createFolder(ctx, parentID, seg)
		if err != nil {
			return "", err
		}
		p.cache.Set(curPath, cachedNode{id: created.ID, isDir: true, parentID: parentID})
		parentID = created.ID
	}
	return parentID, nil
}

func (p *Provider) createFolder(ctx context.Context, parentID, name string) (driveFile, error) {
	endpoint := p.apiBaseURL + "/files?supportsAllDrives=true&fields=" + url.QueryEscape(fileFields)
	payload := map[string]any{
		"name":     name,
		"mimeType": mimeFolder,
		"parents":  []string{parentID},
	}
	var created driveFile
	if err := p.doJSON(ctx, http.MethodPost, endpoint, payload, &created); err != nil {
		return driveFile{}, err
	}
	return created, nil
}

func (p *Provider) getFileByID(ctx context.Context, fileID string) (driveFile, error) {
	endpoint := fmt.Sprintf("%s/files/%s?supportsAllDrives=true&fields=%s",
		p.apiBaseURL, url.PathEscape(fileID), url.QueryEscape(fileFields))
	var f driveFile
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &f); err != nil {
		return driveFile{}, err
	}
	return f, nil
}

func (p *Provider) findChild(ctx context.Context, parentID, name string) (driveFile, bool, error) {
	q := url.Values{}
	q.Set("q", buildChildQuery(parentID, name))
	q.Set("fields", listFields)
	q.Set("pageSize", "10")
	q.Set("supportsAllDrives", "true")
	q.Set("includeItemsFromAllDrives", "true")

	endpoint := p.apiBaseURL + "/files?" + q.Encode()
	var list driveFileList
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &list); err != nil {
		return driveFile{}, false, err
	}
	for _, f := range list.Files {
		if f.MimeType == mimeShortcut {
			continue
		}
		return f, true, nil
	}
	return driveFile{}, false, nil
}

func (p *Provider) listChildren(ctx context.Context, parentID string) ([]driveFile, error) {
	var all []driveFile
	pageToken := ""

	for {
		q := url.Values{}
		q.Set("q", buildListChildrenQuery(parentID))
		q.Set("fields", listFields)
		q.Set("pageSize", "1000")
		q.Set("supportsAllDrives", "true")
		q.Set("includeItemsFromAllDrives", "true")
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}

		endpoint := p.apiBaseURL + "/files?" + q.Encode()
		var page driveFileList
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Files...)
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return all, nil
}

func (p *Provider) folderHasChildren(ctx context.Context, folderID string) (bool, error) {
	q := url.Values{}
	q.Set("q", buildListChildrenQuery(folderID))
	q.Set("fields", "files(id)")
	q.Set("pageSize", "1")
	q.Set("supportsAllDrives", "true")
	q.Set("includeItemsFromAllDrives", "true")

	endpoint := p.apiBaseURL + "/files?" + q.Encode()
	var page driveFileList
	if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &page); err != nil {
		return false, err
	}
	return len(page.Files) > 0, nil
}

func (p *Provider) doJSON(ctx context.Context, method, endpoint string, reqBody any, out any) error {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("gdrive: marshal request body: %w", err)
		}
	}

	resp, err := p.doWithAuth(ctx, p.apiClient, func() (*http.Request, error) {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		}
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapDriveError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("gdrive: decode response: %w", err)
	}
	return nil
}

func (p *Provider) doWithAuth(ctx context.Context, client *http.Client, makeReq func() (*http.Request, error)) (*http.Response, error) {
	token, err := p.oauth.Token(ctx)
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

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<10))
	_ = resp.Body.Close()

	newToken, refreshErr := p.oauth.ForceRefresh(ctx, token)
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

func driveFileToEntry(relPath string, f driveFile) domain.Entry {
	isDir := f.MimeType == mimeFolder
	var modTime time.Time
	if f.ModifiedTime != "" {
		if t, err := time.Parse(time.RFC3339Nano, f.ModifiedTime); err == nil {
			modTime = t.UTC()
		} else if t, err := time.Parse(time.RFC3339, f.ModifiedTime); err == nil {
			modTime = t.UTC()
		}
	}

	name := f.Name
	if relPath != "" {
		name = path.Base(relPath)
	}

	size := int64(f.Size)
	if isDir {
		size = 0
	}

	var hashes domain.FileHashes
	if !isDir {
		hashes.MD5 = f.MD5Checksum
		hashes.SHA256 = f.SHA256Checksum
		switch {
		case f.SHA256Checksum != "":
			hashes.NativeAlgo = domain.HashSHA256
			hashes.NativeHash = f.SHA256Checksum
		case f.MD5Checksum != "":
			hashes.NativeAlgo = domain.HashMD5
			hashes.NativeHash = f.MD5Checksum
		}
	}

	return domain.Entry{
		Path:     relPath,
		Name:     name,
		IsDir:    isDir,
		Size:     size,
		ModTime:  modTime,
		NativeID: f.ID,
		ETag:     f.MD5Checksum,
		Hashes:   hashes,
		MimeType: f.MimeType,
	}
}

func mapDriveError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var derr driveErrorResponse
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &derr) == nil && derr.Error.Message != "" {
		msg = derr.Error.Message
	}
	if msg == "" {
		msg = resp.Status
	}

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("%w: gdrive: %s", domain.ErrNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("%w: gdrive: %s", domain.ErrAlreadyExists, msg)
	case http.StatusBadRequest:
		return fmt.Errorf("%w: gdrive: %s", domain.ErrInvalidInput, msg)
	default:
		return fmt.Errorf("gdrive api error (%d): %s", resp.StatusCode, msg)
	}
}

func cfgValue(m map[string]string, key, fallback string) string {
	if m != nil {
		if v := strings.TrimSpace(m[key]); v != "" {
			return v
		}
	}
	return fallback
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid url %q: %v", domain.ErrInvalidInput, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: invalid url %q", domain.ErrInvalidInput, raw)
	}
	return nil
}

func computeAllowedHosts(apiBase, uploadBase, tokenURL string) []string {
	if apiBase == defaultAPIBaseURL && uploadBase == defaultUploadBaseURL && tokenURL == defaultTokenURL {
		return []string{
			"www.googleapis.com:443",
			"oauth2.googleapis.com:443",
			"accounts.google.com:443",
			"*.googleusercontent.com:443",
		}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 4)
	for _, raw := range []string{apiBase, uploadBase, tokenURL} {
		hp := hostPortFromURL(raw)
		if hp == "" {
			continue
		}
		if _, dup := seen[hp]; !dup {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	return out
}

func hostPortFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}

func randomBoundary() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "clouddock_" + hex.EncodeToString(b[:]), nil
}
