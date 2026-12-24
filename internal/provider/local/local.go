package local

import (
	"context"
	"crypto/md5" // #nosec G501 -- secondary non-cryptographic ETag compatibility checksum; SHA-256 enforces integrity
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const tempFilePrefix = ".clouddock.tmp."

// dirPerm keeps file names in a backup as private as the files themselves, which are created with 0600.
const dirPerm = 0o750

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.LocalRootLister = (*Provider)(nil)
)

// SystemDirEntry describes a directory or file returned by BrowseSystemDir for OS folder selection UI.
type SystemDirEntry struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	IsDir       bool      `json:"is_dir"`
	Size        int64     `json:"size"`
	ModTime     time.Time `json:"mod_time"`
	HasChildren bool      `json:"has_children,omitempty"`
}

// Provider implements provider.StorageProvider and provider.LocalRootLister backed by Go 1.27 os.Root.
type Provider struct {
	id         string
	absRoot    string
	root       *os.Root
	excludeAll bool
	excludeRel string

	closeMu sync.Mutex
	closed  bool
}

// New constructs a local filesystem provider confined to cfg.RootPath (or cfg.Config["root_path"])
// via os.OpenRoot so symlinks and relative traversals cannot escape the root directory.
func New(cfg provider.EndpointConfig, _ domain.EndpointCredentials, _ provider.NetTransport) (provider.StorageProvider, error) {
	rawRoot := strings.TrimSpace(cfg.RootPath)
	if rawRoot == "" && cfg.Config != nil {
		rawRoot = strings.TrimSpace(cfg.Config["root_path"])
	}
	if rawRoot == "" {
		return nil, fmt.Errorf("%w: local root_path is required", domain.ErrInvalidInput)
	}

	allowUNC := cfg.Config != nil && strings.EqualFold(strings.TrimSpace(cfg.Config["allow_unc"]), "true")
	if err := validateOSRootInput(rawRoot, allowUNC); err != nil {
		return nil, err
	}

	normalizedInput := normalizeWindowsDriveRoot(rawRoot)
	absRoot, err := filepath.Abs(normalizedInput)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve root_path: %v", domain.ErrInvalidInput, err)
	}
	absRoot = filepath.Clean(absRoot)

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, fmt.Errorf("open local root %q: %w", absRoot, err)
	}

	excludeAll, excludeRel, err := computeExclusion(absRoot, cfg.Config)
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	return &Provider{
		id:         cfg.ID,
		absRoot:    absRoot,
		root:       root,
		excludeAll: excludeAll,
		excludeRel: excludeRel,
	}, nil
}

// ValidateLocalOSPath rejects Windows device/NT prefixes and UNC network paths
// (including mixed-slash forms like \/host\share and /\host\share) to prevent NetGuard bypass.
func ValidateLocalOSPath(raw string) error {
	return validateOSRootInput(raw, false)
}

func validateOSRootInput(raw string, allowUNC bool) error {
	trimmed := strings.TrimSpace(raw)
	if isDevicePrefix(trimmed) {
		return fmt.Errorf("%w: windows device prefix rejected (%w)", domain.ErrPathTraversal, domain.ErrInvalidInput)
	}
	if isUNCPath(trimmed) && !allowUNC {
		return fmt.Errorf("%w: UNC path rejected unless allow_unc=true (%w)", domain.ErrPathTraversal, domain.ErrInvalidInput)
	}
	return nil
}

func isDevicePrefix(p string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	return strings.HasPrefix(norm, `\\?\`) ||
		strings.HasPrefix(norm, `\\.\`) ||
		strings.HasPrefix(norm, `\??\`)
}

func isUNCPath(p string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if strings.HasPrefix(norm, `\\`) {
		return true
	}
	return strings.HasPrefix(filepath.VolumeName(filepath.Clean(norm)), `\\`)
}

func normalizeWindowsDriveRoot(p string) string {
	if runtime.GOOS == "windows" && len(p) == 2 && p[1] == ':' {
		return p + `\`
	}
	return p
}

func resolvePathBestEffort(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	// Resolve existing ancestor so symlinked prefixes (e.g. /var -> /private/var) match
	// even if the target leaf directory does not exist yet.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func computeExclusion(absRoot string, cfg map[string]string) (excludeAll bool, excludeRel string, err error) {
	if cfg == nil {
		return false, "", nil
	}
	rawExcl := strings.TrimSpace(cfg["exclude_data_dir"])
	if rawExcl == "" {
		return false, "", nil
	}

	resolvedRoot := resolvePathBestEffort(absRoot)
	resolvedExcl := resolvePathBestEffort(normalizeWindowsDriveRoot(rawExcl))

	if sameOSPath(resolvedRoot, resolvedExcl) {
		return true, "", nil
	}

	// Check if root itself lies inside exclude_data_dir.
	if relRootInExcl, relErr := filepath.Rel(resolvedExcl, resolvedRoot); relErr == nil {
		relRootInExcl = filepath.ToSlash(filepath.Clean(relRootInExcl))
		if relRootInExcl == "." || (relRootInExcl != ".." && !strings.HasPrefix(relRootInExcl, "../")) {
			return true, "", nil
		}
	}

	// Check if exclude_data_dir lies inside root.
	relExclInRoot, relErr := filepath.Rel(resolvedRoot, resolvedExcl)
	if relErr != nil {
		return false, "", nil
	}
	relExclInRoot = filepath.ToSlash(filepath.Clean(relExclInRoot))
	if relExclInRoot == "." {
		return true, "", nil
	}
	if relExclInRoot == ".." || strings.HasPrefix(relExclInRoot, "../") {
		return false, "", nil
	}
	return false, strings.Trim(relExclInRoot, "/"), nil
}

func sameOSPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (p *Provider) isExcluded(rel string) bool {
	if p.excludeAll {
		return true
	}
	if p.excludeRel == "" {
		return false
	}
	return matchPrefix(rel, p.excludeRel)
}

func (p *Provider) containsExcluded(rel string) bool {
	if p.excludeAll {
		return true
	}
	if p.excludeRel == "" {
		return false
	}
	if rel == "" {
		return true
	}
	return matchPrefix(p.excludeRel, rel)
}

func matchPrefix(candidate, prefix string) bool {
	if runtime.GOOS == "windows" {
		candidate = strings.ToLower(candidate)
		prefix = strings.ToLower(prefix)
	}
	return candidate == prefix || strings.HasPrefix(candidate, prefix+"/")
}

func toRootPath(rel string) string {
	if rel == "" {
		return "."
	}
	return filepath.FromSlash(rel)
}

func isUnsafeMode(mode fs.FileMode) bool {
	return mode&(os.ModeSymlink|os.ModeIrregular|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0
}

func mapFSError(err error, rel string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", domain.ErrNotFound, rel)
	}
	return err
}

func (p *Provider) ensureOpen() error {
	p.closeMu.Lock()
	closed := p.closed
	p.closeMu.Unlock()
	if closed || p.root == nil {
		return fmt.Errorf("%w: local provider is closed", domain.ErrInvalidInput)
	}
	return nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderLocal }
func (p *Provider) AllowedHosts() []string    { return nil }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    true,
		ModTimeGranularity: time.Millisecond,
		CaseSensitive:      runtime.GOOS != "windows" && runtime.GOOS != "darwin",
		NativeHashes:       nil,
		ChunkSize:          4 << 20,
	}
}

func (p *Provider) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	info, err := p.root.Stat(".")
	if err != nil {
		return fmt.Errorf("local root ping: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: root is not a directory", domain.ErrInvalidInput)
	}
	return nil
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	if err := ctx.Err(); err != nil {
		return domain.Quota{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Quota{}, err
	}
	total, free, err := volumeQuota(p.absRoot)
	if err != nil {
		return domain.Quota{}, err
	}
	used := total - free
	if used < 0 {
		used = 0
	}
	return domain.Quota{
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  free,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if p.isExcluded(rel) {
		return domain.Entry{}, fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, rel)
	}
	if rel == "" {
		info, err := p.root.Stat(".")
		if err != nil {
			return domain.Entry{}, mapFSError(err, "")
		}
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: info.ModTime().UTC(),
		}, nil
	}
	info, err := p.root.Lstat(toRootPath(rel))
	if err != nil {
		return domain.Entry{}, mapFSError(err, rel)
	}
	if isUnsafeMode(info.Mode()) {
		return domain.Entry{}, fmt.Errorf("%w: symlink or special file not permitted: %s", domain.ErrPathTraversal, rel)
	}
	return entryFromFileInfo(rel, info), nil
}

func entryFromFileInfo(rel string, info fs.FileInfo) domain.Entry {
	size := info.Size()
	if info.IsDir() {
		size = 0
	}
	name := ""
	if rel != "" {
		name = path.Base(rel)
	}
	return domain.Entry{
		Path:    rel,
		Name:    name,
		IsDir:   info.IsDir(),
		Size:    size,
		ModTime: info.ModTime().UTC(),
	}
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.ensureOpen(); err != nil {
		return nil, err
	}
	baseRel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}
	if p.isExcluded(baseRel) {
		return nil, fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, baseRel)
	}

	if baseRel != "" {
		info, err := p.root.Lstat(toRootPath(baseRel))
		if err != nil {
			return nil, mapFSError(err, baseRel)
		}
		if isUnsafeMode(info.Mode()) {
			return nil, fmt.Errorf("%w: symlink or special file not permitted: %s", domain.ErrPathTraversal, baseRel)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", domain.ErrInvalidInput, baseRel)
		}
	}

	type dirTask struct {
		rel   string
		depth int
	}
	queue := []dirTask{{rel: baseRel, depth: 0}}
	out := make([]domain.Entry, 0)

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := queue[0]
		queue = queue[1:]

		f, err := p.root.Open(toRootPath(cur.rel))
		if err != nil {
			if cur.rel == baseRel {
				return nil, mapFSError(err, cur.rel)
			}
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, mapFSError(err, cur.rel)
		}
		dirEntries, readErr := f.ReadDir(-1)
		_ = f.Close()
		if readErr != nil {
			if cur.rel != baseRel && errors.Is(readErr, fs.ErrNotExist) {
				continue
			}
			return nil, mapFSError(readErr, cur.rel)
		}

		for _, de := range dirEntries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if isUnsafeMode(de.Type()) {
				continue
			}
			name := de.Name()
			childRel := name
			if cur.rel != "" {
				childRel = cur.rel + "/" + name
			}
			if _, validErr := provider.ValidateRelPath(childRel); validErr != nil {
				continue
			}
			if p.isExcluded(childRel) {
				continue
			}

			info, statErr := p.root.Lstat(toRootPath(childRel))
			if statErr != nil {
				if errors.Is(statErr, fs.ErrNotExist) {
					continue
				}
				return nil, mapFSError(statErr, childRel)
			}
			if isUnsafeMode(info.Mode()) {
				continue
			}

			out = append(out, entryFromFileInfo(childRel, info))
			if info.IsDir() && opts.Recursive {
				childDepth := cur.depth + 1
				if opts.MaxDepth <= 0 || childDepth < opts.MaxDepth {
					queue = append(queue, dirTask{rel: childRel, depth: childDepth})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return nil, domain.Entry{}, err
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if rel == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory as file", domain.ErrInvalidInput)
	}
	if p.isExcluded(rel) {
		return nil, domain.Entry{}, fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, rel)
	}

	rootRel := toRootPath(rel)
	info, err := p.root.Lstat(rootRel)
	if err != nil {
		return nil, domain.Entry{}, mapFSError(err, rel)
	}
	if isUnsafeMode(info.Mode()) {
		return nil, domain.Entry{}, fmt.Errorf("%w: symlink or special file not permitted: %s", domain.ErrPathTraversal, rel)
	}
	if info.IsDir() {
		return nil, domain.Entry{}, fmt.Errorf("%w: %s is a directory", domain.ErrInvalidInput, rel)
	}

	f, err := p.root.Open(rootRel)
	if err != nil {
		return nil, domain.Entry{}, mapFSError(err, rel)
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, domain.Entry{}, fmt.Errorf("seek %s to %d: %w", rel, offset, err)
		}
	}
	return f, entryFromFileInfo(rel, info), nil
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}
	if err := p.ensureOpen(); err != nil {
		return domain.Entry{}, err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if rel == "" {
		return domain.Entry{}, fmt.Errorf("%w: cannot put to root path", domain.ErrInvalidInput)
	}
	if p.isExcluded(rel) {
		return domain.Entry{}, fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, rel)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}

	targetRootRel := toRootPath(rel)
	if err := p.checkPutTarget(targetRootRel, rel, opts.Overwrite); err != nil {
		return domain.Entry{}, err
	}

	parent := provider.ParentRel(rel)
	if parent != "" {
		if err := p.root.MkdirAll(toRootPath(parent), dirPerm); err != nil {
			return domain.Entry{}, fmt.Errorf("mkdir parent %s: %w", parent, err)
		}
	}

	randHex, err := randomHex(8)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("generate temp name: %w", err)
	}
	tmpName := tempFilePrefix + randHex
	tmpRel := tmpName
	if parent != "" {
		tmpRel = parent + "/" + tmpName
	}
	tmpRootRel := toRootPath(tmpRel)

	tmpFile, err := p.root.OpenFile(tmpRootRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = p.root.Remove(tmpRootRel)
		}
	}()

	h256 := sha256.New()
	hMD5 := md5.New() // #nosec G401 -- secondary cloud ETag checksum alongside SHA-256
	written, copyErr := copyWithContext(ctx, io.MultiWriter(tmpFile, h256, hMD5), r)
	if copyErr != nil {
		_ = tmpFile.Close()
		return domain.Entry{}, fmt.Errorf("write temp file for %s: %w", rel, copyErr)
	}

	gotSHA256 := hex.EncodeToString(h256.Sum(nil))
	gotMD5 := hex.EncodeToString(hMD5.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotSHA256, opts.ExpectedSHA256) {
		_ = tmpFile.Close()
		return domain.Entry{}, fmt.Errorf("%w: sha256 mismatch: got %s want %s", domain.ErrInvalidInput, gotSHA256, opts.ExpectedSHA256)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return domain.Entry{}, fmt.Errorf("sync temp file for %s: %w", rel, err)
	}
	if err := tmpFile.Close(); err != nil {
		return domain.Entry{}, fmt.Errorf("close temp file for %s: %w", rel, err)
	}

	if !opts.ModTime.IsZero() {
		mt := opts.ModTime.UTC()
		if err := p.root.Chtimes(tmpRootRel, mt, mt); err != nil {
			return domain.Entry{}, fmt.Errorf("set modtime for %s: %w", rel, err)
		}
	}

	// Re-verify target is not a symlink or directory right before atomic rename.
	if err := p.checkPutTarget(targetRootRel, rel, opts.Overwrite); err != nil {
		return domain.Entry{}, err
	}

	if err := p.root.Rename(tmpRootRel, targetRootRel); err != nil {
		return domain.Entry{}, fmt.Errorf("rename temp file to %s: %w", rel, err)
	}
	cleanup = false

	modTime := opts.ModTime.UTC()
	if st, statErr := p.root.Lstat(targetRootRel); statErr == nil {
		modTime = st.ModTime().UTC()
	} else if modTime.IsZero() {
		modTime = time.Now().UTC()
	}

	return domain.Entry{
		Path:    rel,
		Name:    path.Base(rel),
		IsDir:   false,
		Size:    written,
		ModTime: modTime,
		Hashes: domain.FileHashes{
			SHA256:     gotSHA256,
			MD5:        gotMD5,
			NativeAlgo: domain.HashSHA256,
			NativeHash: gotSHA256,
		},
	}, nil
}

func (p *Provider) checkPutTarget(targetRootRel, rel string, overwrite bool) error {
	info, err := p.root.Lstat(targetRootRel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if isUnsafeMode(info.Mode()) {
		return fmt.Errorf("%w: target is a symlink or special file: %s", domain.ErrPathTraversal, rel)
	}
	if info.IsDir() {
		return fmt.Errorf("%w: target is a directory: %s", domain.ErrInvalidInput, rel)
	}
	if !overwrite {
		return fmt.Errorf("%w: %s", domain.ErrAlreadyExists, rel)
	}
	return nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return nil
	}
	if p.isExcluded(rel) {
		return fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, rel)
	}
	rootRel := toRootPath(rel)
	if info, statErr := p.root.Lstat(rootRel); statErr == nil {
		if isUnsafeMode(info.Mode()) {
			return fmt.Errorf("%w: symlink or special file not permitted: %s", domain.ErrPathTraversal, rel)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %s exists as file", domain.ErrAlreadyExists, rel)
		}
		return nil
	}
	return p.root.MkdirAll(rootRel, dirPerm)
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	rel, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if rel == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}
	if p.isExcluded(rel) || p.containsExcluded(rel) {
		return fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, rel)
	}

	rootRel := toRootPath(rel)
	info, err := p.root.Lstat(rootRel)
	if err != nil {
		return mapFSError(err, rel)
	}
	if !info.IsDir() || isUnsafeMode(info.Mode()) {
		return mapFSError(p.root.Remove(rootRel), rel)
	}
	if !recursive {
		return mapFSError(p.root.Remove(rootRel), rel)
	}
	return p.removeDirRecursive(ctx, rel)
}

func (p *Provider) removeDirRecursive(ctx context.Context, dirRel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.isExcluded(dirRel) {
		return fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, dirRel)
	}

	rootRel := toRootPath(dirRel)
	f, err := p.root.Open(rootRel)
	if err != nil {
		return mapFSError(err, dirRel)
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		childRel := dirRel + "/" + de.Name()
		if p.isExcluded(childRel) {
			return fmt.Errorf("%w: excluded path %q", domain.ErrPathTraversal, childRel)
		}
		childRootRel := toRootPath(childRel)
		info, lstatErr := p.root.Lstat(childRootRel)
		if lstatErr != nil {
			if errors.Is(lstatErr, fs.ErrNotExist) {
				continue
			}
			return lstatErr
		}
		if info.IsDir() && !isUnsafeMode(info.Mode()) {
			if err := p.removeDirRecursive(ctx, childRel); err != nil {
				return err
			}
		} else {
			if err := p.root.Remove(childRootRel); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return mapFSError(p.root.Remove(rootRel), dirRel)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.ensureOpen(); err != nil {
		return err
	}
	src, err := provider.ValidateRelPath(srcPath)
	if err != nil {
		return err
	}
	dst, err := provider.ValidateRelPath(dstPath)
	if err != nil {
		return err
	}
	if src == "" || dst == "" {
		return fmt.Errorf("%w: move requires non-empty source and destination", domain.ErrInvalidInput)
	}
	if p.isExcluded(src) || p.containsExcluded(src) || p.isExcluded(dst) || p.containsExcluded(dst) {
		return fmt.Errorf("%w: excluded path in move", domain.ErrPathTraversal)
	}

	srcRootRel := toRootPath(src)
	srcInfo, err := p.root.Lstat(srcRootRel)
	if err != nil {
		return mapFSError(err, src)
	}
	if isUnsafeMode(srcInfo.Mode()) {
		return fmt.Errorf("%w: symlink or special file move not permitted: %s", domain.ErrPathTraversal, src)
	}
	if src == dst {
		return nil
	}

	dstRootRel := toRootPath(dst)
	if dstInfo, dstErr := p.root.Lstat(dstRootRel); dstErr == nil && isUnsafeMode(dstInfo.Mode()) {
		return fmt.Errorf("%w: destination is a symlink or special file: %s", domain.ErrPathTraversal, dst)
	}

	if parent := provider.ParentRel(dst); parent != "" {
		if err := p.root.MkdirAll(toRootPath(parent), dirPerm); err != nil {
			return fmt.Errorf("mkdir move destination parent %s: %w", parent, err)
		}
	}
	return mapFSError(p.root.Rename(srcRootRel, dstRootRel), src)
}

func (p *Provider) ListRoots(ctx context.Context) ([]provider.LocalRoot, error) {
	return ListSystemRoots(ctx)
}

func (p *Provider) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.root != nil {
		return p.root.Close()
	}
	return nil
}

// BrowseSystemDir lists immediate children of an OS directory for the SugarSync local folder picker.
// Returns sorted entries (directories first), parent path (empty at volume/filesystem root), and error.
func BrowseSystemDir(osPath string) ([]SystemDirEntry, string, error) {
	raw := strings.TrimSpace(osPath)
	if raw == "" {
		return nil, "", fmt.Errorf("%w: directory path is required", domain.ErrInvalidInput)
	}
	if err := validateOSRootInput(raw, false); err != nil {
		return nil, "", err
	}

	absPath, err := filepath.Abs(normalizeWindowsDriveRoot(raw))
	if err != nil {
		return nil, "", fmt.Errorf("%w: resolve path: %v", domain.ErrInvalidInput, err)
	}
	absPath = filepath.Clean(absPath)

	info, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("%w: %s", domain.ErrNotFound, absPath)
		}
		return nil, "", err
	}
	if !info.IsDir() {
		return nil, "", fmt.Errorf("%w: %s is not a directory", domain.ErrInvalidInput, absPath)
	}

	parent := filepath.Dir(absPath)
	if sameOSPath(parent, absPath) {
		parent = ""
	}

	dirEntries, err := os.ReadDir(absPath)
	if err != nil {
		return nil, parent, err
	}

	out := make([]SystemDirEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		if isUnsafeMode(de.Type()) {
			continue
		}
		name := de.Name()
		childPath := filepath.Join(absPath, name)
		fi, infoErr := de.Info()
		if infoErr != nil {
			continue
		}
		if isUnsafeMode(fi.Mode()) {
			continue
		}
		isDir := fi.IsDir()
		size := fi.Size()
		hasChildren := false
		if isDir {
			size = 0
			hasChildren = dirHasSubdirs(childPath)
		}
		out = append(out, SystemDirEntry{
			Name:        name,
			Path:        childPath,
			IsDir:       isDir,
			Size:        size,
			ModTime:     fi.ModTime().UTC(),
			HasChildren: hasChildren,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].Name < out[j].Name
	})

	return out, parent, nil
}

func dirHasSubdirs(dirPath string) bool {
	// #nosec G304 -- dirPath already validated by BrowseSystemDir / ValidateLocalOSPath
	f, err := os.Open(dirPath)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(64)
	if err != nil && len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 && e.IsDir() {
			return true
		}
	}
	return false
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}
