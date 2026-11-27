package sftp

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
	"syscall"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultPort        = "22"
	defaultDialTimeout = 30 * time.Second
	defaultChunkSize   = 4 << 20
)

var _ provider.StorageProvider = (*Provider)(nil)

// Provider implements provider.StorageProvider over SFTP with strict pinned host key verification.
type Provider struct {
	id          string
	kind        domain.ProviderKind
	host        string
	port        string
	addr        string
	username    string
	rootPrefix  string
	hostKeyType string
	hostKeyFP   string
	authMethods []ssh.AuthMethod
	transport   provider.NetTransport

	mu        sync.Mutex
	sshClient *ssh.Client
	client    *pkgsftp.Client
	closed    bool
}

// New constructs an SFTP StorageProvider. It fails closed with domain.ErrHostKeyUntrusted
// if host_key_fingerprint is omitted.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	host := strings.TrimSpace(cfgValue(cfg.Config, "host"))
	if host == "" {
		return nil, fmt.Errorf("%w: sftp host is required", domain.ErrInvalidInput)
	}

	port := strings.TrimSpace(cfgValue(cfg.Config, "port"))
	if port == "" {
		port = defaultPort
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid sftp port %q", domain.ErrInvalidInput, port)
	}

	username := strings.TrimSpace(cfgValue(cfg.Config, "username"))
	if username == "" {
		return nil, fmt.Errorf("%w: sftp username is required", domain.ErrInvalidInput)
	}

	hostKeyFP := strings.TrimSpace(cfgValue(cfg.Config, "host_key_fingerprint"))
	if hostKeyFP == "" {
		return nil, fmt.Errorf("%w: host_key_fingerprint is required", domain.ErrHostKeyUntrusted)
	}
	hostKeyType := strings.TrimSpace(cfgValue(cfg.Config, "host_key_type"))

	rawRoot := cfgValue(cfg.Config, "root_prefix")
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := normalizeRootPrefix(rawRoot)
	if err != nil {
		return nil, err
	}

	authMethods, err := buildAuthMethods(creds)
	if err != nil {
		return nil, err
	}

	kind := cfg.Kind
	if kind == "" {
		kind = domain.ProviderSFTP
	}

	return &Provider{
		id:          cfg.ID,
		kind:        kind,
		host:        host,
		port:        port,
		addr:        net.JoinHostPort(host, port),
		username:    username,
		rootPrefix:  rootPrefix,
		hostKeyType: hostKeyType,
		hostKeyFP:   hostKeyFP,
		authMethods: authMethods,
		transport:   transport,
	}, nil
}

func cfgValue(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return m[key]
}

func normalizeRootPrefix(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed == "/" {
		return "/", nil
	}
	isAbs := strings.HasPrefix(trimmed, "/")
	clean, err := provider.ValidateRelPath(strings.Trim(trimmed, "/"))
	if err != nil {
		return "", fmt.Errorf("invalid sftp root_prefix: %w", err)
	}
	if clean == "" {
		if isAbs {
			return "/", nil
		}
		return "", nil
	}
	if isAbs {
		return "/" + clean, nil
	}
	return clean, nil
}

func buildAuthMethods(creds domain.EndpointCredentials) ([]ssh.AuthMethod, error) {
	methods := make([]ssh.AuthMethod, 0, 3)

	if strings.TrimSpace(creds.PrivateKey) != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if creds.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(creds.PrivateKey), []byte(creds.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(creds.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: invalid sftp private key: %w", domain.ErrInvalidInput, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if creds.Password != "" {
		pw := creds.Password
		methods = append(methods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	}

	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: sftp requires password or private_key credentials", domain.ErrInvalidInput)
	}
	return methods, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return p.kind }
func (p *Provider) AllowedHosts() []string    { return []string{p.addr} }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      true,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: true,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		ChunkSize:          defaultChunkSize,
	}
}

func (p *Provider) remotePath(rel string) string {
	if rel == "" {
		if p.rootPrefix == "" {
			return "."
		}
		return p.rootPrefix
	}
	if p.rootPrefix == "" {
		return rel
	}
	if p.rootPrefix == "/" {
		return "/" + rel
	}
	return p.rootPrefix + "/" + rel
}

func (p *Provider) getClient(ctx context.Context) (*pkgsftp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, errors.New("sftp provider is closed")
	}
	if p.client != nil {
		return p.client, nil
	}

	rawConn, err := p.transport.DialContext(ctx, p.id, "tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("sftp dial %s: %w", p.addr, err)
	}

	timeout := defaultDialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
		if rem := time.Until(deadline); rem > 0 {
			timeout = rem
		}
	}
	stopCancel := watchConnCancel(ctx, rawConn)

	sshCfg := &ssh.ClientConfig{
		User:            p.username,
		Auth:            p.authMethods,
		HostKeyCallback: PinnedHostKeyCallback(p.hostKeyType, p.hostKeyFP),
		Timeout:         timeout,
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, p.addr, sshCfg)
	stopCancel()
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("sftp handshake %s: %w", p.addr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	sshClient := ssh.NewClient(c, chans, reqs)
	sftpClient, err := pkgsftp.NewClient(sshClient)
	if err != nil {
		_ = sshClient.Close()
		return nil, fmt.Errorf("sftp subsystem %s: %w", p.addr, err)
	}

	p.sshClient = sshClient
	p.client = sftpClient
	return sftpClient, nil
}

func (p *Provider) dropClient(bad *pkgsftp.Client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != bad || p.client == nil {
		return
	}
	_ = p.client.Close()
	if p.sshClient != nil {
		_ = p.sshClient.Close()
	}
	p.client = nil
	p.sshClient = nil
}

func (p *Provider) withClient(ctx context.Context, fn func(c *pkgsftp.Client) error) error {
	for attempt := range 2 {
		c, err := p.getClient(ctx)
		if err != nil {
			return err
		}
		err = fn(c)
		if err == nil {
			return nil
		}
		if isConnError(err) {
			p.dropClient(c)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
		}
		return err
	}
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	return p.withClient(ctx, func(c *pkgsftp.Client) error {
		_, err := c.Getwd()
		return err
	})
}

func (p *Provider) Quota(ctx context.Context) (domain.Quota, error) {
	var out domain.Quota
	err := p.withClient(ctx, func(c *pkgsftp.Client) error {
		vfs, vfsErr := c.StatVFS(p.remotePath(""))
		if vfsErr != nil {
			if isConnError(vfsErr) {
				return vfsErr
			}
			// Graceful fallback when server does not support statvfs@openssh.com.
			out = domain.Quota{
				TotalBytes: -1,
				UsedBytes:  0,
				FreeBytes:  -1,
				UpdatedAt:  time.Now().UTC(),
			}
			return nil
		}

		total := clampUint64ToInt64(vfs.TotalSpace())
		free := clampUint64ToInt64(vfs.FreeSpace())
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

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	var out domain.Entry
	err = p.withClient(ctx, func(c *pkgsftp.Client) error {
		info, stErr := c.Lstat(p.remotePath(clean))
		if stErr != nil {
			if isConnError(stErr) {
				return stErr
			}
			return mapSFTPError(stErr)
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
	err = p.withClient(ctx, func(c *pkgsftp.Client) error {
		if clean != "" {
			info, stErr := c.Lstat(p.remotePath(clean))
			if stErr != nil {
				if isConnError(stErr) {
					return stErr
				}
				return mapSFTPError(stErr)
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

			infos, rdErr := c.ReadDirContext(ctx, p.remotePath(cur.rel))
			if rdErr != nil {
				if isConnError(rdErr) {
					return rdErr
				}
				return mapSFTPError(rdErr)
			}

			for _, fi := range infos {
				name := fi.Name()
				if name == "" || name == "." || name == ".." {
					continue
				}
				if fi.Mode()&fs.ModeSymlink != 0 {
					continue
				}
				if strings.Contains(name, "/") {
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

	c, err := p.getClient(ctx)
	if err != nil {
		return nil, domain.Entry{}, err
	}

	remote := p.remotePath(clean)
	info, err := c.Lstat(remote)
	if err != nil {
		if isConnError(err) {
			p.dropClient(c)
		}
		return nil, domain.Entry{}, mapSFTPError(err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, domain.Entry{}, domain.ErrNotFound
	}
	if info.IsDir() {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open directory %q", domain.ErrInvalidInput, clean)
	}

	f, err := c.Open(remote)
	if err != nil {
		if isConnError(err) {
			p.dropClient(c)
		}
		return nil, domain.Entry{}, mapSFTPError(err)
	}

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			if isConnError(err) {
				p.dropClient(c)
			}
			return nil, domain.Entry{}, fmt.Errorf("sftp seek %q to %d: %w", clean, offset, err)
		}
	}

	return f, fileInfoToEntry(clean, info), nil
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

	c, err := p.getClient(ctx)
	if err != nil {
		return domain.Entry{}, err
	}

	parent := provider.ParentRel(clean)
	if parent != "" {
		if err := c.MkdirAll(p.remotePath(parent)); err != nil {
			if isConnError(err) {
				p.dropClient(c)
			}
			return domain.Entry{}, mapSFTPError(err)
		}
	} else if p.rootPrefix != "" && p.rootPrefix != "/" {
		if err := c.MkdirAll(p.rootPrefix); err != nil {
			if isConnError(err) {
				p.dropClient(c)
			}
			return domain.Entry{}, mapSFTPError(err)
		}
	}

	remote := p.remotePath(clean)
	if !opts.Overwrite {
		if _, err := c.Lstat(remote); err == nil {
			return domain.Entry{}, domain.ErrAlreadyExists
		} else if !isNotExistError(err) {
			if isConnError(err) {
				p.dropClient(c)
			}
			return domain.Entry{}, mapSFTPError(err)
		}
	}

	tmpName, err := tempFileName()
	if err != nil {
		return domain.Entry{}, err
	}
	var tmpRel string
	if parent == "" {
		tmpRel = tmpName
	} else {
		tmpRel = parent + "/" + tmpName
	}
	tmpRemote := p.remotePath(tmpRel)

	f, err := c.OpenFile(tmpRemote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		if isConnError(err) {
			p.dropClient(c)
		}
		return domain.Entry{}, mapSFTPError(err)
	}

	h := sha256.New()
	written, copyErr := io.Copy(f, io.TeeReader(&ctxReader{ctx: ctx, r: r}, h))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = c.Remove(tmpRemote)
		if isConnError(copyErr) || isConnError(closeErr) {
			p.dropClient(c)
		}
		if copyErr != nil {
			return domain.Entry{}, fmt.Errorf("sftp write %q: %w", clean, copyErr)
		}
		return domain.Entry{}, fmt.Errorf("sftp close %q: %w", clean, closeErr)
	}

	gotHex := hex.EncodeToString(h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotHex, strings.TrimSpace(opts.ExpectedSHA256)) {
		_ = c.Remove(tmpRemote)
		return domain.Entry{}, fmt.Errorf("sftp put %q sha256 mismatch: got %s, expected %s", clean, gotHex, opts.ExpectedSHA256)
	}

	if !opts.ModTime.IsZero() {
		mt := opts.ModTime.UTC()
		_ = c.Chtimes(tmpRemote, mt, mt)
	}

	if err := renameRemote(c, tmpRemote, remote, opts.Overwrite); err != nil {
		_ = c.Remove(tmpRemote)
		if isConnError(err) {
			p.dropClient(c)
		}
		return domain.Entry{}, err
	}

	modTime := opts.ModTime.UTC()
	if info, stErr := c.Lstat(remote); stErr == nil {
		modTime = info.ModTime().UTC()
	} else {
		if isConnError(stErr) {
			p.dropClient(c)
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

func renameRemote(c *pkgsftp.Client, src, dst string, overwrite bool) error {
	if !overwrite {
		if err := c.Rename(src, dst); err != nil {
			if isAlreadyExistsError(err) {
				return domain.ErrAlreadyExists
			}
			return mapSFTPError(err)
		}
		return nil
	}

	if err := c.PosixRename(src, dst); err == nil {
		return nil
	} else if isConnError(err) {
		return err
	}
	if err := c.Rename(src, dst); err == nil {
		return nil
	} else if isConnError(err) {
		return err
	}
	// Fallback for SFTP servers without posix-rename@openssh.com when dst exists.
	if rmErr := c.Remove(dst); rmErr != nil && !isNotExistError(rmErr) {
		return mapSFTPError(rmErr)
	}
	if err := c.Rename(src, dst); err != nil {
		return mapSFTPError(err)
	}
	return nil
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	clean, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	if clean == "" {
		if p.rootPrefix == "" || p.rootPrefix == "/" {
			return nil
		}
		return p.withClient(ctx, func(c *pkgsftp.Client) error {
			return mapSFTPError(c.MkdirAll(p.rootPrefix))
		})
	}

	return p.withClient(ctx, func(c *pkgsftp.Client) error {
		if err := c.MkdirAll(p.remotePath(clean)); err != nil {
			if isConnError(err) {
				return err
			}
			return mapSFTPError(err)
		}
		return nil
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

	return p.withClient(ctx, func(c *pkgsftp.Client) error {
		remote := p.remotePath(clean)
		info, stErr := c.Lstat(remote)
		if stErr != nil {
			if isConnError(stErr) {
				return stErr
			}
			return mapSFTPError(stErr)
		}

		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			if err := c.Remove(remote); err != nil {
				if isConnError(err) {
					return err
				}
				return mapSFTPError(err)
			}
			return nil
		}

		if !recursive {
			if err := c.RemoveDirectory(remote); err != nil {
				if isConnError(err) {
					return err
				}
				return mapSFTPError(err)
			}
			return nil
		}

		return removeDirBottomUp(ctx, c, remote)
	})
}

func removeDirBottomUp(ctx context.Context, c *pkgsftp.Client, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	infos, err := c.ReadDirContext(ctx, dir)
	if err != nil {
		if isConnError(err) {
			return err
		}
		return mapSFTPError(err)
	}
	for _, fi := range infos {
		name := fi.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		child := path.Join(dir, name)
		if fi.IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
			if err := removeDirBottomUp(ctx, c, child); err != nil {
				return err
			}
		} else {
			if err := c.Remove(child); err != nil {
				if isConnError(err) {
					return err
				}
				return mapSFTPError(err)
			}
		}
	}
	if err := c.RemoveDirectory(dir); err != nil {
		if isConnError(err) {
			return err
		}
		return mapSFTPError(err)
	}
	return nil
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

	return p.withClient(ctx, func(c *pkgsftp.Client) error {
		srcRemote := p.remotePath(src)
		if _, stErr := c.Lstat(srcRemote); stErr != nil {
			if isConnError(stErr) {
				return stErr
			}
			return mapSFTPError(stErr)
		}
		if src == dst {
			return nil
		}
		if parent := provider.ParentRel(dst); parent != "" {
			if err := c.MkdirAll(p.remotePath(parent)); err != nil {
				if isConnError(err) {
					return err
				}
				return mapSFTPError(err)
			}
		}
		return renameRemote(c, srcRemote, p.remotePath(dst), true)
	})
}

func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true

	var errs []error
	if p.client != nil {
		if err := p.client.Close(); err != nil && !errors.Is(err, io.EOF) {
			errs = append(errs, err)
		}
		p.client = nil
	}
	if p.sshClient != nil {
		if err := p.sshClient.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		p.sshClient = nil
	}
	return errors.Join(errs...)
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
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, pkgsftp.ErrSSHFxNoSuchFile) {
		return true
	}
	var stErr *pkgsftp.StatusError
	if errors.As(err, &stErr) {
		return stErr.FxCode() == pkgsftp.ErrSSHFxNoSuchFile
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
	return false
}

func mapSFTPError(err error) error {
	if err == nil {
		return nil
	}
	if isNotExistError(err) {
		return domain.ErrNotFound
	}
	if isAlreadyExistsError(err) {
		return domain.ErrAlreadyExists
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
	if errors.Is(err, pkgsftp.ErrSSHFxConnectionLost) || errors.Is(err, pkgsftp.ErrSSHFxNoConnection) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}
