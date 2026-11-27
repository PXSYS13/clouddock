package smb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cloudsoda/go-smb2"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultPort       = "445"
	defaultChunkSize  = 4 << 20
	smbCloseTimeout   = 3 * time.Second
	smbCleanupTimeout = 5 * time.Second
	maxDeleteDepth    = 128

	// NTSTATUS codes from [MS-ERREF] returned via *smb2.ResponseError.
	ntStatusNoSuchFile             uint32 = 0xC000000F
	ntStatusObjectNameNotFound     uint32 = 0xC0000034
	ntStatusObjectNameCollision    uint32 = 0xC0000035
	ntStatusObjectPathNotFound     uint32 = 0xC000003A
	ntStatusNotSupported           uint32 = 0xC00000BB
	ntStatusNetworkNameDeleted     uint32 = 0xC00000C9
	ntStatusDirectoryNotEmpty      uint32 = 0xC0000101
	ntStatusLocalDisconnect        uint32 = 0xC000013B
	ntStatusRemoteDisconnect       uint32 = 0xC000013C
	ntStatusUserSessionDeleted     uint32 = 0xC0000203
	ntStatusConnectionDisconnected uint32 = 0xC000020C
	ntStatusConnectionReset        uint32 = 0xC000020D
	ntStatusNetworkUnreachable     uint32 = 0xC000023C
	ntStatusConnectionAborted      uint32 = 0xC0000241
)

var (
	_ provider.StorageProvider = (*Provider)(nil)
	_ provider.Factory         = New

	errSMBProtocolPanic = errors.New("smb: malformed server response panic")
)

// smbFile is the file handle contract satisfied directly by *smb2.File.
type smbFile interface {
	io.ReadWriteCloser
	io.Seeker
	Stat() (os.FileInfo, error)
}

// smbFS abstracts the SMB2 share filesystem operations backed by *smb2.Share.
type smbFS interface {
	WithContext(ctx context.Context) smbFS
	Lstat(name string) (os.FileInfo, error)
	ReadDir(dirname string) ([]os.FileInfo, error)
	Open(name string) (smbFile, error)
	OpenFile(name string, flag int, perm os.FileMode) (smbFile, error)
	MkdirAll(path string, perm os.FileMode) error
	Remove(name string) error
	Rename(oldpath, newpath string) error
	Chtimes(name string, atime time.Time, mtime time.Time) error
	Statfs(name string) (smb2.FileFsInfo, error)
	Umount() error
}

// shareAdapter adapts *smb2.Share to smbFS while normalizing POSIX paths to SMB backslashes.
type shareAdapter struct {
	share     *smb2.Share
	readDirFn func(string) ([]os.FileInfo, error)
}

func toSMBPath(p string) string {
	if p == "" || p == "." {
		return ""
	}
	return strings.ReplaceAll(p, "/", `\`)
}

func (a *shareAdapter) WithContext(ctx context.Context) smbFS {
	if a.share == nil {
		return &shareAdapter{readDirFn: a.readDirFn}
	}
	return &shareAdapter{share: a.share.WithContext(ctx), readDirFn: a.readDirFn}
}

func (a *shareAdapter) Lstat(name string) (os.FileInfo, error) {
	return a.share.Lstat(toSMBPath(name))
}

func (a *shareAdapter) ReadDir(dirname string) (entries []os.FileInfo, err error) {
	defer func() {
		if r := recover(); r != nil {
			entries = nil
			err = fmt.Errorf("%w: go-smb2 ReadDir(%q) panicked: %v", errSMBProtocolPanic, dirname, r)
		}
	}()
	smbPath := toSMBPath(dirname)
	if a.readDirFn != nil {
		return a.readDirFn(smbPath)
	}
	return a.share.ReadDir(smbPath)
}

func (a *shareAdapter) Open(name string) (smbFile, error) {
	return a.share.Open(toSMBPath(name))
}

func (a *shareAdapter) OpenFile(name string, flag int, perm os.FileMode) (smbFile, error) {
	return a.share.OpenFile(toSMBPath(name), flag, perm)
}

func (a *shareAdapter) MkdirAll(dir string, perm os.FileMode) error {
	return a.share.MkdirAll(toSMBPath(dir), perm)
}

func (a *shareAdapter) Remove(name string) error {
	return a.share.Remove(toSMBPath(name))
}

func (a *shareAdapter) Rename(oldpath, newpath string) error {
	return a.share.Rename(toSMBPath(oldpath), toSMBPath(newpath))
}

func (a *shareAdapter) Chtimes(name string, atime time.Time, mtime time.Time) error {
	return a.share.Chtimes(toSMBPath(name), atime, mtime)
}

func (a *shareAdapter) Statfs(name string) (smb2.FileFsInfo, error) {
	return a.share.Statfs(toSMBPath(name))
}

func (a *shareAdapter) Umount() error {
	return a.share.Umount()
}

type smbMount struct {
	fs      smbFS
	closeFn func() error
}

// Provider implements provider.StorageProvider over SMB2/SMB3 using NetTransport.
type Provider struct {
	id             string
	host           string
	port           string
	addr           string
	share          string
	domainName     string
	username       string
	password       string
	rootPrefix     string
	requireSigning bool
	transport      provider.NetTransport

	dialFn func(ctx context.Context) (*smbMount, error)

	mu     sync.Mutex
	mount  *smbMount
	closed bool
}

// New constructs an SMB2/SMB3 StorageProvider. All TCP connections are dialed
// exclusively through transport.DialContext (default-deny NetGuard).
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	host := strings.TrimSpace(cfgValue(cfg.Config, "host"))
	if host == "" {
		return nil, fmt.Errorf("%w: smb host is required", domain.ErrInvalidInput)
	}

	port := strings.TrimSpace(cfgValue(cfg.Config, "port"))
	if port == "" {
		port = defaultPort
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid smb port %q", domain.ErrInvalidInput, port)
	}

	share := strings.Trim(strings.Trim(cfgValue(cfg.Config, "share"), " \t"), `/\`)
	if share == "" || strings.ContainsAny(share, `/\`) || share == "." || share == ".." {
		return nil, fmt.Errorf("%w: smb share is required and must be a single share name", domain.ErrInvalidInput)
	}
	for _, r := range share {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: invalid control character in smb share", domain.ErrInvalidInput)
		}
	}

	rawRoot := strings.TrimSpace(cfgValue(cfg.Config, "root_prefix"))
	if rawRoot == "" {
		rawRoot = strings.TrimSpace(cfg.RootPath)
	}
	rootPrefix, err := provider.ValidateRelPath(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("invalid smb root_prefix: %w", err)
	}

	requireSigning := strings.EqualFold(strings.TrimSpace(cfgValue(cfg.Config, "require_signing")), "true")

	p := &Provider{
		id:             cfg.ID,
		host:           host,
		port:           port,
		addr:           net.JoinHostPort(host, port),
		share:          share,
		domainName:     strings.TrimSpace(cfgValue(cfg.Config, "domain")),
		username:       strings.TrimSpace(cfgValue(cfg.Config, "username")),
		password:       creds.Password,
		rootPrefix:     rootPrefix,
		requireSigning: requireSigning,
		transport:      transport,
	}
	p.dialFn = p.dialRealSMB
	return p, nil
}

func cfgValue(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return domain.ProviderSMB }
func (p *Provider) AllowedHosts() []string    { return []string{p.addr} }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		SupportsVolumes:    false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      false,
		NativeHashes:       nil,
		ChunkSize:          defaultChunkSize,
	}
}

func (p *Provider) remotePath(cleanRel string) string {
	if cleanRel == "" {
		return p.rootPrefix
	}
	if p.rootPrefix == "" {
		return cleanRel
	}
	return p.rootPrefix + "/" + cleanRel
}

func (p *Provider) dialRealSMB(ctx context.Context) (*smbMount, error) {
	conn, err := p.transport.DialContext(ctx, p.id, "tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("smb dial %s: %w", p.addr, err)
	}

	user := p.username
	if user == "" {
		// go-smb2 rejects empty NTLM username and recommends guest for anonymous/guest shares.
		user = "guest"
	}

	d := &smb2.Dialer{
		Negotiator: smb2.Negotiator{
			RequireMessageSigning: p.requireSigning,
		},
		Initiator: &smb2.NTLMInitiator{
			User:     user,
			Password: p.password,
			Domain:   p.domainName,
		},
	}

	sess, err := d.DialConn(ctx, conn, p.addr)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("smb session setup %s: %w", p.addr, err)
	}

	share, err := sess.WithContext(ctx).Mount(p.share)
	if err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), smbCloseTimeout)
		_ = sess.WithContext(closeCtx).Logoff()
		cancel()
		_ = conn.Close()
		return nil, fmt.Errorf("smb mount %s/%s: %w", p.addr, p.share, err)
	}

	adapter := &shareAdapter{share: share}
	return &smbMount{
		fs: adapter,
		closeFn: func() error {
			closeCtx, cancel := context.WithTimeout(context.Background(), smbCloseTimeout)
			defer cancel()
			umountErr := share.WithContext(closeCtx).Umount()
			logoffErr := sess.WithContext(closeCtx).Logoff()
			connErr := conn.Close()
			return joinCloseErrors(umountErr, logoffErr, connErr)
		},
	}, nil
}

func closeMount(m *smbMount) error {
	if m == nil {
		return nil
	}
	if m.closeFn != nil {
		return m.closeFn()
	}
	if m.fs != nil {
		return m.fs.Umount()
	}
	return nil
}

func joinCloseErrors(errs ...error) error {
	var out []error
	for _, err := range errs {
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			out = append(out, err)
		}
	}
	return errors.Join(out...)
}

func (p *Provider) getMount(ctx context.Context) (*smbMount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("smb provider is closed")
	}
	if p.mount != nil {
		m := p.mount
		p.mu.Unlock()
		return m, nil
	}
	p.mu.Unlock()

	m, err := p.dialFn(ctx)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = closeMount(m)
		return nil, errors.New("smb provider is closed")
	}
	if p.mount != nil {
		existing := p.mount
		p.mu.Unlock()
		_ = closeMount(m)
		return existing, nil
	}
	p.mount = m
	p.mu.Unlock()
	return m, nil
}

func (p *Provider) dropMount(bad *smbMount) {
	p.mu.Lock()
	if p.mount != bad || p.mount == nil {
		p.mu.Unlock()
		return
	}
	p.mount = nil
	p.mu.Unlock()

	_ = closeMount(bad)
}

func (p *Provider) withMount(ctx context.Context, fn func(m *smbMount, fsys smbFS) error) error {
	for attempt := range 2 {
		m, err := p.getMount(ctx)
		if err != nil {
			return err
		}
		err = fn(m, m.fs.WithContext(ctx))
		if err == nil {
			return nil
		}
		if errors.Is(err, errSMBProtocolPanic) {
			p.dropMount(m)
			return err
		}
		if isConnError(err) {
			p.dropMount(m)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return err
		}
		return mapSMBError(err)
	}
	return nil
}

func (p *Provider) withFS(ctx context.Context, fn func(fsys smbFS) error) error {
	return p.withMount(ctx, func(_ *smbMount, fsys smbFS) error {
		return fn(fsys)
	})
}

func (p *Provider) Ping(ctx context.Context) error {
	return p.withFS(ctx, func(fsys smbFS) error {
		_, err := fsys.Lstat("")
		return err
	})
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	var out domain.Quota
	err := p.withFS(ctx, func(fsys smbFS) error {
		info, stErr := fsys.Statfs("")
		if stErr != nil {
			if !isConnError(stErr) && errors.Is(mapSMBError(stErr), domain.ErrUnsupported) {
				out = domain.Quota{
					TotalBytes: -1,
					UsedBytes:  0,
					FreeBytes:  -1,
					UpdatedAt:  time.Now().UTC(),
				}
				return nil
			}
			return stErr
		}

		unit := info.BlockSize()
		if frag := info.FragmentSize(); frag > 0 {
			if unit == 0 {
				unit = frag
			} else if unit <= math.MaxUint64/frag {
				unit *= frag
			} else {
				unit = math.MaxUint64
			}
		}

		total := safeMulInt64(info.TotalBlockCount(), unit)
		free := safeMulInt64(info.AvailableBlockCount(), unit)
		used := total - free
		if used < 0 {
			used = 0
		}

		out = domain.Quota{
			TotalBytes: total,
			UsedBytes:  used,
			FreeBytes:  free,
			UpdatedAt:  time.Now().UTC(),
		}
		return nil
	})
	return out, err
}

func safeMulInt64(blocks, unit uint64) int64 {
	if blocks == 0 || unit == 0 {
		return 0
	}
	if blocks > uint64(math.MaxInt64)/unit {
		return math.MaxInt64
	}
	// #nosec G115 -- product explicitly bounded to math.MaxInt64 above.
	return int64(blocks * unit)
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	var out domain.Entry
	err = p.withFS(ctx, func(fsys smbFS) error {
		info, stErr := fsys.Lstat(p.remotePath(clean))
		if stErr != nil {
			return stErr
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return domain.ErrNotFound
		}
		out = fileInfoToEntry(clean, info)
		return nil
	})
	return out, err
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	clean, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}

	var out []domain.Entry
	err = p.withFS(ctx, func(fsys smbFS) error {
		if clean != "" {
			info, stErr := fsys.Lstat(p.remotePath(clean))
			if stErr != nil {
				return stErr
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				return domain.ErrNotFound
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: %q is not a directory", domain.ErrInvalidInput, clean)
			}
		}

		type queueItem struct {
			rel   string
			depth int
		}
		queue := []queueItem{{rel: clean, depth: 0}}
		collected := make([]domain.Entry, 0)

		for len(queue) > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			cur := queue[0]
			queue = queue[1:]

			infos, rdErr := fsys.ReadDir(p.remotePath(cur.rel))
			if rdErr != nil {
				return rdErr
			}

			for _, fi := range infos {
				name := fi.Name()
				if name == "" || name == "." || name == ".." {
					continue
				}
				if fi.Mode()&fs.ModeSymlink != 0 {
					continue
				}
				if strings.ContainsAny(name, `/\`) {
					continue
				}
				if _, valErr := provider.ValidateRelPath(name); valErr != nil {
					continue
				}
				childRel, joinErr := provider.JoinRel(cur.rel, name)
				if joinErr != nil {
					continue
				}

				entry := fileInfoToEntry(childRel, fi)
				collected = append(collected, entry)

				if entry.IsDir && opts.Recursive {
					nextDepth := cur.depth + 1
					if opts.MaxDepth <= 0 || nextDepth < opts.MaxDepth {
						queue = append(queue, queueItem{rel: childRel, depth: nextDepth})
					}
				}
			}
		}

		sort.Slice(collected, func(i, j int) bool {
			return collected[i].Path < collected[j].Path
		})
		out = collected
		return nil
	})
	return out, err
}

type smbReadCloser struct {
	ctx       context.Context
	file      smbFile
	cancel    context.CancelFunc
	onConnErr func()
	closed    atomic.Bool
}

func (r *smbReadCloser) Read(p []byte) (int, error) {
	if r.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.file.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && isConnError(err) && r.onConnErr != nil {
		r.onConnErr()
	}
	return n, err
}

func (r *smbReadCloser) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	timer := time.AfterFunc(smbCloseTimeout, r.cancel)
	err := r.file.Close()
	timer.Stop()
	r.cancel()
	if err != nil && isConnError(err) && r.onConnErr != nil {
		r.onConnErr()
	}
	return err
}

func (p *Provider) Open(ctx context.Context, relPath string, offset int64) (io.ReadCloser, domain.Entry, error) {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if clean == "" {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open root directory", domain.ErrInvalidInput)
	}
	if offset < 0 {
		return nil, domain.Entry{}, fmt.Errorf("%w: negative offset %d", domain.ErrInvalidInput, offset)
	}

	var (
		rc    io.ReadCloser
		entry domain.Entry
	)
	err = p.withMount(ctx, func(m *smbMount, fsys smbFS) error {
		remote := p.remotePath(clean)
		info, stErr := fsys.Lstat(remote)
		if stErr != nil {
			return stErr
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return domain.ErrNotFound
		}
		if info.IsDir() {
			return fmt.Errorf("%w: cannot open directory %q", domain.ErrInvalidInput, clean)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		// Open with a detached context so Close() can still send SMB2_CLOSE cleanly
		// after the caller cancels ctx, while smbReadCloser enforces ctx on Read().
		fileCtx, fileCancel := context.WithCancel(context.WithoutCancel(ctx))
		f, openErr := m.fs.WithContext(fileCtx).Open(remote)
		if openErr != nil {
			fileCancel()
			return openErr
		}

		if offset > 0 {
			if _, seekErr := f.Seek(offset, io.SeekStart); seekErr != nil {
				timer := time.AfterFunc(smbCloseTimeout, fileCancel)
				_ = f.Close()
				timer.Stop()
				fileCancel()
				return fmt.Errorf("smb seek %q to %d: %w", clean, offset, seekErr)
			}
		}

		rc = &smbReadCloser{
			ctx:       ctx,
			file:      f,
			cancel:    fileCancel,
			onConnErr: func() { p.dropMount(m) },
		}
		entry = fileInfoToEntry(clean, info)
		return nil
	})
	if err != nil {
		return nil, domain.Entry{}, err
	}
	return rc, entry, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

func (p *Provider) Put(ctx context.Context, relPath string, r io.Reader, _ int64, opts provider.PutOptions) (domain.Entry, error) {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}
	if clean == "" {
		return domain.Entry{}, fmt.Errorf("%w: empty upload path", domain.ErrInvalidInput)
	}
	if r == nil {
		return domain.Entry{}, fmt.Errorf("%w: nil reader", domain.ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return domain.Entry{}, err
	}

	var (
		m      *smbMount
		fsys   smbFS
		parent = provider.ParentRel(clean)
		remote = p.remotePath(clean)
		f      smbFile
	)

	tmpName, err := tempFileName()
	if err != nil {
		return domain.Entry{}, err
	}
	tmpRel := tmpName
	if parent != "" {
		tmpRel = parent + "/" + tmpName
	}
	tmpRemote := p.remotePath(tmpRel)

	// Setup parent directories and open temp file with stale-connection retry before reading r.
	for attempt := range 2 {
		m, err = p.getMount(ctx)
		if err != nil {
			return domain.Entry{}, err
		}
		fsys = m.fs.WithContext(ctx)

		var setupErr error
		if parentDir := p.remotePath(parent); parentDir != "" {
			setupErr = fsys.MkdirAll(parentDir, 0755)
		}
		if setupErr == nil && !opts.Overwrite {
			if _, stErr := fsys.Lstat(remote); stErr == nil {
				return domain.Entry{}, domain.ErrAlreadyExists
			} else if !isNotExistError(stErr) {
				setupErr = stErr
			}
		}
		if setupErr == nil {
			f, setupErr = fsys.OpenFile(tmpRemote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
		}
		if setupErr == nil {
			break
		}
		if isConnError(setupErr) {
			p.dropMount(m)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
		}
		return domain.Entry{}, mapSMBError(setupErr)
	}

	removeTemp := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), smbCleanupTimeout)
		defer cancel()
		_ = m.fs.WithContext(cleanupCtx).Remove(tmpRemote)
	}

	h := sha256.New()
	written, copyErr := io.Copy(f, io.TeeReader(&ctxReader{ctx: ctx, r: r}, h))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		removeTemp()
		if isConnError(copyErr) || isConnError(closeErr) {
			p.dropMount(m)
		}
		if copyErr != nil {
			return domain.Entry{}, fmt.Errorf("smb write %q: %w", clean, copyErr)
		}
		return domain.Entry{}, fmt.Errorf("smb close %q: %w", clean, closeErr)
	}

	gotHex := hex.EncodeToString(h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotHex, strings.TrimSpace(opts.ExpectedSHA256)) {
		removeTemp()
		return domain.Entry{}, fmt.Errorf("%w: smb put %q sha256 mismatch: got %s, expected %s", domain.ErrInvalidInput, clean, gotHex, opts.ExpectedSHA256)
	}

	if !opts.ModTime.IsZero() {
		mt := opts.ModTime.UTC()
		_ = fsys.Chtimes(tmpRemote, mt, mt)
	}

	if err := renameRemote(fsys, tmpRemote, remote, opts.Overwrite); err != nil {
		removeTemp()
		if isConnError(err) {
			p.dropMount(m)
			return domain.Entry{}, err
		}
		return domain.Entry{}, mapSMBError(err)
	}

	modTime := opts.ModTime.UTC()
	if info, stErr := fsys.Lstat(remote); stErr == nil {
		modTime = info.ModTime().UTC()
	} else {
		if isConnError(stErr) {
			p.dropMount(m)
		}
		if modTime.IsZero() {
			modTime = time.Now().UTC()
		}
	}

	return domain.Entry{
		Path:    clean,
		Name:    path.Base(clean),
		IsDir:   false,
		Size:    written,
		ModTime: modTime,
		Hashes: domain.FileHashes{
			SHA256: gotHex,
		},
	}, nil
}

func tempFileName() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate temp filename: %w", err)
	}
	return ".clouddock-tmp-" + hex.EncodeToString(raw[:]), nil
}

func renameRemote(fsys smbFS, src, dst string, overwrite bool) error {
	err := fsys.Rename(src, dst)
	if err == nil || !overwrite || !isAlreadyExistsError(err) {
		return err
	}

	// SMB2 Rename sets ReplaceIfExists=0 in go-smb2; swap via a sibling backup
	// so a failed rename never destroys the pre-existing destination file.
	bakName, tmpErr := tempFileName()
	if tmpErr != nil {
		return tmpErr
	}
	bakPath := bakName + ".bak"
	if dstParent := provider.ParentRel(dst); dstParent != "" {
		bakPath = dstParent + "/" + bakPath
	}

	if bakErr := fsys.Rename(dst, bakPath); bakErr != nil {
		if isNotExistError(bakErr) {
			return fsys.Rename(src, dst)
		}
		return bakErr
	}

	if renameErr := fsys.Rename(src, dst); renameErr != nil {
		if restoreErr := fsys.Rename(bakPath, dst); restoreErr != nil {
			return errors.Join(renameErr, fmt.Errorf("smb restore backup %q -> %q: %w", bakPath, dst, restoreErr))
		}
		return renameErr
	}

	_ = fsys.Remove(bakPath)
	return nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	clean, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	target := p.remotePath(clean)
	if target == "" {
		return nil
	}
	return p.withFS(ctx, func(fsys smbFS) error {
		return fsys.MkdirAll(target, 0755)
	})
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if clean == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	return p.withFS(ctx, func(fsys smbFS) error {
		remote := p.remotePath(clean)
		info, stErr := fsys.Lstat(remote)
		if stErr != nil {
			return stErr
		}

		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			return fsys.Remove(remote)
		}

		if !recursive {
			infos, rdErr := fsys.ReadDir(remote)
			if rdErr != nil {
				return rdErr
			}
			for _, fi := range infos {
				name := fi.Name()
				if name != "" && name != "." && name != ".." {
					return fmt.Errorf("%w: directory %q is not empty", domain.ErrInvalidInput, clean)
				}
			}
			return fsys.Remove(remote)
		}

		return removeDirBottomUp(ctx, fsys, remote, 0)
	})
}

func removeDirBottomUp(ctx context.Context, fsys smbFS, dir string, depth int) error {
	if depth > maxDeleteDepth {
		return fmt.Errorf("%w: smb recursive delete exceeded maximum depth %d at %q", domain.ErrInvalidInput, maxDeleteDepth, dir)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanDir, err := provider.ValidateRelPath(dir)
	if err != nil || cleanDir == "" {
		return fmt.Errorf("%w: invalid delete directory %q", domain.ErrPathTraversal, dir)
	}
	infos, err := fsys.ReadDir(cleanDir)
	if err != nil {
		return err
	}
	prefix := cleanDir + "/"
	for _, fi := range infos {
		name := fi.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		if strings.ContainsAny(name, `/\`) {
			return fmt.Errorf("%w: smb directory %q contains unsafe entry name %q", domain.ErrPathTraversal, cleanDir, name)
		}
		validName, valErr := provider.ValidateRelPath(name)
		if valErr != nil || validName == "" || validName != name {
			return fmt.Errorf("%w: smb directory %q contains invalid entry name %q", domain.ErrPathTraversal, cleanDir, name)
		}
		child, joinErr := provider.JoinRel(cleanDir, validName)
		if joinErr != nil || !strings.HasPrefix(child, prefix) {
			return fmt.Errorf("%w: smb child %q escapes directory %q", domain.ErrPathTraversal, child, cleanDir)
		}
		if fi.IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
			if err := removeDirBottomUp(ctx, fsys, child, depth+1); err != nil {
				return err
			}
		} else if err := fsys.Remove(child); err != nil {
			return err
		}
	}
	return fsys.Remove(cleanDir)
}

func (p *Provider) Move(ctx context.Context, srcPath, dstPath string) error {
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

	return p.withFS(ctx, func(fsys smbFS) error {
		srcRemote := p.remotePath(src)
		info, stErr := fsys.Lstat(srcRemote)
		if stErr != nil {
			return stErr
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return domain.ErrNotFound
		}
		if src == dst {
			return nil
		}
		if parentDir := p.remotePath(provider.ParentRel(dst)); parentDir != "" {
			if err := fsys.MkdirAll(parentDir, 0755); err != nil {
				return err
			}
		}
		return renameRemote(fsys, srcRemote, p.remotePath(dst), true)
	})
}

func (p *Provider) Close() error {
	p.mu.Lock()
	p.closed = true
	m := p.mount
	p.mount = nil
	p.mu.Unlock()

	return closeMount(m)
}

func fileInfoToEntry(relPath string, fi os.FileInfo) domain.Entry {
	isDir := fi.IsDir()
	size := fi.Size()
	if isDir {
		size = 0
	}
	name := ""
	if relPath != "" {
		name = path.Base(relPath)
	}
	return domain.Entry{
		Path:    relPath,
		Name:    name,
		IsDir:   isDir,
		Size:    size,
		ModTime: fi.ModTime().UTC(),
	}
}

func isNotExistError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) {
		return true
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.Code {
		case ntStatusObjectNameNotFound, ntStatusObjectPathNotFound, ntStatusNoSuchFile:
			return true
		}
	}
	return false
}

func isAlreadyExistsError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrExist) || errors.Is(err, fs.ErrExist) || errors.Is(err, syscall.EEXIST) {
		return true
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		return respErr.Code == ntStatusObjectNameCollision
	}
	return false
}

func mapSMBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, domain.ErrNotFound) ||
		errors.Is(err, domain.ErrAlreadyExists) ||
		errors.Is(err, domain.ErrInvalidInput) ||
		errors.Is(err, domain.ErrPathTraversal) ||
		errors.Is(err, domain.ErrUnsupported) {
		return err
	}
	if isNotExistError(err) {
		return domain.ErrNotFound
	}
	if isAlreadyExistsError(err) {
		return domain.ErrAlreadyExists
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.Code {
		case ntStatusDirectoryNotEmpty:
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case ntStatusNotSupported:
			return fmt.Errorf("%w: %v", domain.ErrUnsupported, err)
		}
	}
	return err
}

func isConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var trErr *smb2.TransportError
	if errors.As(err, &trErr) {
		return true
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.Code {
		case ntStatusConnectionDisconnected,
			ntStatusConnectionReset,
			ntStatusConnectionAborted,
			ntStatusUserSessionDeleted,
			ntStatusNetworkNameDeleted,
			ntStatusNetworkUnreachable,
			ntStatusLocalDisconnect,
			ntStatusRemoteDisconnect:
			return true
		}
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}
