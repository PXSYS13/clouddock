package ftp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/textproto"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	jftp "github.com/jlaffaye/ftp"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

const (
	defaultPort         = "21"
	defaultImplicitPort = "990"
	defaultUsername     = "anonymous"
	defaultTLSMode      = "explicit"
	defaultShutTimeout  = 15 * time.Second
	defaultChunkSize    = 4 << 20
)

var _ provider.StorageProvider = (*Provider)(nil)

// Provider implements provider.StorageProvider for FTP and FTPS endpoints.
type Provider struct {
	id         string
	kind       domain.ProviderKind
	host       string
	port       string
	addr       string
	username   string
	password   string
	rootPrefix string // "" or "/clean/prefix"
	tlsMode    string // "explicit", "implicit", "none"
	tlsCfg     *tls.Config
	transport  provider.NetTransport

	mu      sync.Mutex
	session *ftpSession
	closed  bool
}

type ftpSession struct {
	conn *jftp.ServerConn

	ctxMu     sync.RWMutex
	activeCtx context.Context
}

func (s *ftpSession) setActiveCtx(ctx context.Context) {
	s.ctxMu.Lock()
	s.activeCtx = ctx
	s.ctxMu.Unlock()
}

func (s *ftpSession) clearActiveCtx() {
	s.ctxMu.Lock()
	s.activeCtx = nil
	s.ctxMu.Unlock()
}

func (s *ftpSession) getActiveCtx() context.Context {
	s.ctxMu.RLock()
	ctx := s.activeCtx
	s.ctxMu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (s *ftpSession) close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Quit()
}

// New creates a new FTP/FTPS StorageProvider backed by the provided NetTransport.
func New(cfg provider.EndpointConfig, creds domain.EndpointCredentials, transport provider.NetTransport) (provider.StorageProvider, error) {
	if transport == nil {
		return nil, fmt.Errorf("%w: net transport is required", domain.ErrInvalidInput)
	}

	host := strings.TrimSpace(cfgValue(cfg.Config, "host"))
	if host == "" {
		return nil, fmt.Errorf("%w: ftp host is required", domain.ErrInvalidInput)
	}

	tlsMode := strings.ToLower(strings.TrimSpace(cfgValue(cfg.Config, "tls_mode")))
	if tlsMode == "" {
		tlsMode = defaultTLSMode
	}

	var (
		tlsCfg *tls.Config
		err    error
	)
	switch tlsMode {
	case "explicit", "implicit":
		pinned := strings.TrimSpace(cfgValue(cfg.Config, "pinned_cert_sha256"))
		tlsCfg, err = buildTLSConfig(host, pinned)
		if err != nil {
			return nil, err
		}
	case "none":
		if strings.TrimSpace(cfgValue(cfg.Config, "allow_insecure_plaintext")) != "true" {
			return nil, fmt.Errorf("%w: plaintext FTP (tls_mode=none) is refused; use tls_mode=explicit or tls_mode=implicit, or explicitly set allow_insecure_plaintext=true", domain.ErrInvalidInput)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported ftp tls_mode %q", domain.ErrInvalidInput, tlsMode)
	}

	port := strings.TrimSpace(cfgValue(cfg.Config, "port"))
	if port == "" {
		if tlsMode == "implicit" {
			port = defaultImplicitPort
		} else {
			port = defaultPort
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid ftp port %q", domain.ErrInvalidInput, port)
	}

	username := strings.TrimSpace(cfgValue(cfg.Config, "username"))
	if username == "" {
		username = defaultUsername
	}

	rawRoot := cfgValue(cfg.Config, "root_prefix")
	if rawRoot == "" {
		rawRoot = cfg.RootPath
	}
	rootPrefix, err := normalizeRootPrefix(rawRoot)
	if err != nil {
		return nil, err
	}

	kind := cfg.Kind
	if kind == "" {
		if tlsMode == "none" {
			kind = domain.ProviderFTP
		} else {
			kind = domain.ProviderFTPS
		}
	}

	return &Provider{
		id:         cfg.ID,
		kind:       kind,
		host:       host,
		port:       port,
		addr:       net.JoinHostPort(host, port),
		username:   username,
		password:   creds.Password,
		rootPrefix: rootPrefix,
		tlsMode:    tlsMode,
		tlsCfg:     tlsCfg,
		transport:  transport,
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
	if trimmed == "" || trimmed == "/" {
		return "", nil
	}
	clean, err := provider.ValidateRelPath(strings.Trim(trimmed, "/"))
	if err != nil {
		return "", fmt.Errorf("invalid ftp root_prefix: %w", err)
	}
	if clean == "" {
		return "", nil
	}
	return "/" + clean, nil
}

func buildTLSConfig(host, pinnedSHA256 string) (*tls.Config, error) {
	if pinnedSHA256 == "" {
		return &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}, nil
	}

	expected, err := parseSHA256Fingerprint(pinnedSHA256)
	if err != nil {
		return nil, err
	}

	// Self-signed NAS certificates require skipping CA chain verification only
	// when paired with explicit leaf certificate SHA-256 pinning via VerifyConnection
	// (which also runs on resumed sessions) with session tickets disabled.
	return &tls.Config{
		ServerName:             host,
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // #nosec G402 -- self-signed NAS cert verified via VerifyConnection SHA-256 leaf pin
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("ftps server presented no TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
				return fmt.Errorf("ftps certificate SHA-256 mismatch: got %s, expected %s",
					hex.EncodeToString(sum[:]), hex.EncodeToString(expected))
			}
			return nil
		},
	}, nil
}

func parseSHA256Fingerprint(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("%w: pinned_cert_sha256 must be a 64-char hex SHA-256 digest", domain.ErrInvalidInput)
	}
	return b, nil
}

func (p *Provider) ID() string                { return p.id }
func (p *Provider) Kind() domain.ProviderKind { return p.kind }
func (p *Provider) AllowedHosts() []string    { return []string{p.host} }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportsQuota:      false,
		SupportsServerMove: true,
		SupportsRangeRead:  true,
		SupportsSetModTime: false,
		ModTimeGranularity: time.Second,
		CaseSensitive:      true,
		ChunkSize:          defaultChunkSize,
	}
}

func (p *Provider) remotePath(rel string) string {
	if rel == "" {
		if p.rootPrefix == "" {
			return "/"
		}
		return p.rootPrefix
	}
	if p.rootPrefix == "" {
		return "/" + rel
	}
	return p.rootPrefix + "/" + rel
}

func (p *Provider) dialSession(ctx context.Context) (*ftpSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sess := &ftpSession{activeCtx: ctx}
	var (
		controlDialed atomic.Bool
		controlIPMu   sync.RWMutex
		controlIP     net.IP
	)

	dialFn := func(network, addr string) (net.Conn, error) {
		dialCtx := sess.getActiveCtx()
		isControl := !controlDialed.Swap(true)
		dialAddr := addr

		if !isControl {
			dataHost, dataPort, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, fmt.Errorf("ftp invalid data address %q: %w", addr, splitErr)
			}
			portNum, portErr := strconv.Atoi(dataPort)
			if portErr != nil || portNum < 1 || portNum > 65535 {
				return nil, fmt.Errorf("ftp invalid data port %q", dataPort)
			}

			controlIPMu.RLock()
			ctrlIP := controlIP
			controlIPMu.RUnlock()
			if ctrlIP == nil {
				return nil, errors.New("ftp data connection rejected: control remote IP unavailable")
			}

			dataIP := net.ParseIP(dataHost)
			if dataIP != nil {
				if !dataIP.Equal(ctrlIP) {
					return nil, fmt.Errorf("ftp data connection bounce blocked: data host %s != control IP %s", dataHost, ctrlIP.String())
				}
			} else if !strings.EqualFold(dataHost, p.host) {
				return nil, fmt.Errorf("ftp data connection bounce blocked: data host %s != configured host %s", dataHost, p.host)
			}

			// Dial configured host with the PASV/EPSV port so domain-named FTP
			// servers match NetGuard's host allowlist while blocking IP bounces.
			dialAddr = net.JoinHostPort(p.host, dataPort)
		}

		rawConn, err := p.transport.DialContext(dialCtx, p.id, network, dialAddr)
		if err != nil {
			return nil, err
		}

		if isControl {
			var ctrlIP net.IP
			if remoteAddr := rawConn.RemoteAddr(); remoteAddr != nil {
				if tcpAddr, ok := remoteAddr.(*net.TCPAddr); ok && tcpAddr.IP != nil {
					ctrlIP = tcpAddr.IP
				} else if h, _, splitErr := net.SplitHostPort(remoteAddr.String()); splitErr == nil {
					ctrlIP = net.ParseIP(h)
				}
			}
			controlIPMu.Lock()
			controlIP = ctrlIP
			controlIPMu.Unlock()
		}

		switch p.tlsMode {
		case "implicit":
			tlsConn := tls.Client(rawConn, p.tlsCfg.Clone())
			if isControl {
				if err := tlsConn.HandshakeContext(dialCtx); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
			}
			return tlsConn, nil
		case "explicit":
			// Control connection starts plaintext and is upgraded by jlaffaye/ftp via AUTH TLS.
			// Subsequent data connections must be wrapped in TLS because DialWithDialFunc bypasses
			// jlaffaye/ftp's internal TLS wrapping in openDataConn.
			if isControl {
				return rawConn, nil
			}
			return tls.Client(rawConn, p.tlsCfg.Clone()), nil
		default:
			return rawConn, nil
		}
	}

	opts := []jftp.DialOption{
		jftp.DialWithContext(ctx),
		jftp.DialWithDialFunc(dialFn),
		jftp.DialWithTrustPasvIP(false),
		jftp.DialWithLocation(time.UTC),
		jftp.DialWithShutTimeout(defaultShutTimeout),
	}
	switch p.tlsMode {
	case "explicit":
		opts = append(opts, jftp.DialWithExplicitTLS(p.tlsCfg.Clone()))
	case "implicit":
		opts = append(opts, jftp.DialWithTLS(p.tlsCfg.Clone()))
	}

	conn, err := jftp.Dial(p.addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("ftp dial %s: %w", p.addr, err)
	}
	if err := conn.Login(p.username, p.password); err != nil {
		_ = conn.Quit()
		return nil, mapLoginError(err)
	}

	sess.conn = conn
	return sess, nil
}

func (p *Provider) ensureSessionLocked(ctx context.Context) error {
	if p.closed {
		return errors.New("ftp provider is closed")
	}
	if p.session != nil {
		return nil
	}
	sess, err := p.dialSession(ctx)
	if err != nil {
		return err
	}
	p.session = sess
	return nil
}

func (p *Provider) dropSessionLocked() {
	if p.session != nil {
		_ = p.session.close()
		p.session = nil
	}
}

func (p *Provider) withConn(ctx context.Context, fn func(c *jftp.ServerConn) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for attempt := range 2 {
		if err := p.ensureSessionLocked(ctx); err != nil {
			return err
		}
		p.session.setActiveCtx(ctx)
		err := fn(p.session.conn)
		if p.session != nil {
			p.session.clearActiveCtx()
		}
		if err == nil {
			return nil
		}
		if attempt == 0 && isConnBrokenError(err) && ctx.Err() == nil {
			p.dropSessionLocked()
			continue
		}
		if isConnBrokenError(err) {
			p.dropSessionLocked()
		}
		return err
	}
	return nil
}

func (p *Provider) Ping(ctx context.Context) error {
	return p.withConn(ctx, func(c *jftp.ServerConn) error {
		return c.NoOp()
	})
}

func (p *Provider) Quota(_ context.Context) (domain.Quota, error) {
	return domain.Quota{
		TotalBytes: -1,
		UsedBytes:  0,
		FreeBytes:  -1,
		UpdatedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) Stat(ctx context.Context, relPath string) (domain.Entry, error) {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return domain.Entry{}, err
	}

	var out domain.Entry
	err = p.withConn(ctx, func(c *jftp.ServerConn) error {
		st, stErr := p.statLocked(c, clean)
		if stErr != nil {
			return stErr
		}
		out = st
		return nil
	})
	return out, err
}

func (p *Provider) statLocked(c *jftp.ServerConn, clean string) (domain.Entry, error) {
	if clean == "" {
		if err := c.NoOp(); err != nil {
			return domain.Entry{}, err
		}
		return domain.Entry{
			Path:    "",
			Name:    "",
			IsDir:   true,
			ModTime: time.Now().UTC(),
		}, nil
	}

	remote := p.remotePath(clean)
	fe, err := c.GetEntry(remote)
	if err == nil && fe != nil {
		if fe.Type == jftp.EntryTypeLink {
			return domain.Entry{}, domain.ErrNotFound
		}
		return ftpEntryToDomain(clean, fe), nil
	}
	if err != nil && isConnBrokenError(err) {
		return domain.Entry{}, err
	}
	if err != nil && isFTPNotFound(err) {
		return domain.Entry{}, domain.ErrNotFound
	}

	// Fallback for FTP servers without MLST support: list parent directory.
	parentRel := provider.ParentRel(clean)
	targetName := path.Base(clean)
	entries, listErr := c.List(p.remotePath(parentRel))
	if listErr != nil {
		if isConnBrokenError(listErr) {
			return domain.Entry{}, listErr
		}
		if isFTPNotFound(listErr) {
			return domain.Entry{}, domain.ErrNotFound
		}
		return domain.Entry{}, fmt.Errorf("ftp stat %q: %w", clean, listErr)
	}
	for _, item := range entries {
		if item.Name != targetName {
			continue
		}
		if item.Type == jftp.EntryTypeLink {
			return domain.Entry{}, domain.ErrNotFound
		}
		return ftpEntryToDomain(clean, item), nil
	}
	return domain.Entry{}, domain.ErrNotFound
}

func (p *Provider) List(ctx context.Context, dirPath string, opts provider.ListOptions) ([]domain.Entry, error) {
	clean, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return nil, err
	}

	var out []domain.Entry
	err = p.withConn(ctx, func(c *jftp.ServerConn) error {
		if clean != "" {
			st, stErr := p.statLocked(c, clean)
			if stErr != nil {
				return stErr
			}
			if !st.IsDir {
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

			entries, listErr := c.List(p.remotePath(cur.rel))
			if listErr != nil {
				if isConnBrokenError(listErr) {
					return listErr
				}
				if isFTPNotFound(listErr) {
					return domain.ErrNotFound
				}
				return fmt.Errorf("ftp list %q: %w", cur.rel, listErr)
			}

			for _, fe := range entries {
				if fe == nil || fe.Name == "" || fe.Name == "." || fe.Name == ".." {
					continue
				}
				if fe.Type == jftp.EntryTypeLink {
					continue
				}
				if strings.Contains(fe.Name, "/") {
					continue
				}
				if _, valErr := provider.ValidateRelPath(fe.Name); valErr != nil {
					continue
				}
				childRel, joinErr := provider.JoinRel(cur.rel, fe.Name)
				if joinErr != nil {
					continue
				}

				entry := ftpEntryToDomain(childRel, fe)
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

	entry, err := p.Stat(ctx, clean)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	if entry.IsDir {
		return nil, domain.Entry{}, fmt.Errorf("%w: cannot open directory %q", domain.ErrInvalidInput, clean)
	}
	if offset > 0 && offset >= entry.Size {
		return io.NopCloser(bytes.NewReader(nil)), entry, nil
	}

	// Open a dedicated FTP control+data connection per reader so concurrent readers
	// never corrupt or serialize against the shared control connection.
	sess, err := p.dialSession(ctx)
	if err != nil {
		return nil, domain.Entry{}, err
	}
	sess.setActiveCtx(ctx)

	remote := p.remotePath(clean)
	var resp *jftp.Response
	if offset > 0 {
		resp, err = sess.conn.RetrFrom(remote, uint64(offset))
	} else {
		resp, err = sess.conn.Retr(remote)
	}
	sess.clearActiveCtx()
	if err != nil {
		_ = sess.close()
		if isFTPNotFound(err) {
			return nil, domain.Entry{}, domain.ErrNotFound
		}
		return nil, domain.Entry{}, fmt.Errorf("ftp open %q: %w", clean, err)
	}

	return &ftpReadCloser{resp: resp, sess: sess}, entry, nil
}

type ftpReadCloser struct {
	resp *jftp.Response
	sess *ftpSession
	once sync.Once
	err  error
}

func (r *ftpReadCloser) Read(b []byte) (int, error) {
	return r.resp.Read(b)
}

func (r *ftpReadCloser) Close() error {
	r.once.Do(func() {
		respErr := r.resp.Close()
		quitErr := r.sess.close()
		if respErr != nil {
			r.err = respErr
		} else {
			r.err = quitErr
		}
	})
	return r.err
}

type countingReader struct {
	ctx context.Context
	r   io.Reader
	n   int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func (p *Provider) isClosed() bool {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	return closed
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
	if p.isClosed() {
		return domain.Entry{}, errors.New("ftp provider is closed")
	}

	if parent := provider.ParentRel(clean); parent != "" {
		if err := p.MkdirAll(ctx, parent); err != nil {
			return domain.Entry{}, err
		}
	} else if p.rootPrefix != "" {
		if err := p.ensureRootPrefix(ctx); err != nil {
			return domain.Entry{}, err
		}
	}

	if !opts.Overwrite {
		_, err := p.Stat(ctx, clean)
		if err == nil {
			return domain.Entry{}, domain.ErrAlreadyExists
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return domain.Entry{}, err
		}
	}

	// Open a dedicated transfer session so p.mu is never held across blocking uploads.
	sess, err := p.dialSession(ctx)
	if err != nil {
		return domain.Entry{}, err
	}
	defer func() { _ = sess.close() }()
	sess.setActiveCtx(ctx)
	defer sess.clearActiveCtx()

	h := sha256.New()
	cr := &countingReader{ctx: ctx, r: io.TeeReader(r, h)}

	remote := p.remotePath(clean)
	if err := sess.conn.Stor(remote, cr); err != nil {
		return domain.Entry{}, fmt.Errorf("ftp put %q: %w", clean, err)
	}

	gotHex := hex.EncodeToString(h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(gotHex, strings.TrimSpace(opts.ExpectedSHA256)) {
		_ = sess.conn.Delete(remote)
		return domain.Entry{}, fmt.Errorf("ftp put %q sha256 mismatch: got %s, expected %s", clean, gotHex, opts.ExpectedSHA256)
	}

	modTime := opts.ModTime.UTC()
	setTimeOK := false
	if !modTime.IsZero() && sess.conn.IsSetTimeSupported() {
		if setErr := sess.conn.SetTime(remote, modTime); setErr == nil {
			setTimeOK = true
		}
	}
	if !setTimeOK {
		if st, stErr := p.statLocked(sess.conn, clean); stErr == nil && !st.ModTime.IsZero() {
			modTime = st.ModTime
		} else if modTime.IsZero() {
			modTime = time.Now().UTC()
		}
	}

	return domain.Entry{
		Path:    clean,
		Name:    path.Base(clean),
		IsDir:   false,
		Size:    cr.n,
		ModTime: modTime,
		Hashes: domain.FileHashes{
			SHA256: gotHex,
		},
	}, nil
}

func (p *Provider) ensureRootPrefix(ctx context.Context) error {
	if p.rootPrefix == "" {
		return nil
	}
	return p.withConn(ctx, func(c *jftp.ServerConn) error {
		return mkdirAllRaw(ctx, c, p.rootPrefix)
	})
}

func (p *Provider) MkdirAll(ctx context.Context, dirPath string) error {
	clean, err := provider.ValidateRelPath(dirPath)
	if err != nil {
		return err
	}
	if clean == "" {
		return p.ensureRootPrefix(ctx)
	}

	return p.withConn(ctx, func(c *jftp.ServerConn) error {
		if p.rootPrefix != "" {
			if err := mkdirAllRaw(ctx, c, p.rootPrefix); err != nil {
				return err
			}
		}

		parts := strings.Split(clean, "/")
		for i := range parts {
			if err := ctx.Err(); err != nil {
				return err
			}
			curRel := strings.Join(parts[:i+1], "/")
			remote := p.remotePath(curRel)
			mkErr := c.MakeDir(remote)
			if mkErr == nil {
				continue
			}
			if isConnBrokenError(mkErr) {
				return mkErr
			}
			st, stErr := p.statLocked(c, curRel)
			if stErr == nil {
				if st.IsDir {
					continue
				}
				return fmt.Errorf("%w: %q exists as file", domain.ErrAlreadyExists, curRel)
			}
			return fmt.Errorf("ftp mkdir %q: %w", curRel, mkErr)
		}
		return nil
	})
}

func mkdirAllRaw(ctx context.Context, c *jftp.ServerConn, absPath string) error {
	trimmed := strings.Trim(absPath, "/")
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, "/")
	for i := range parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		cur := "/" + strings.Join(parts[:i+1], "/")
		mkErr := c.MakeDir(cur)
		if mkErr == nil {
			continue
		}
		if isConnBrokenError(mkErr) {
			return mkErr
		}
		// Check if directory already exists via CWD.
		if cwdErr := c.ChangeDir(cur); cwdErr == nil {
			_ = c.ChangeDir("/")
			continue
		}
		return fmt.Errorf("ftp mkdir %q: %w", cur, mkErr)
	}
	return nil
}

func (p *Provider) Delete(ctx context.Context, relPath string, recursive bool) error {
	clean, err := provider.ValidateRelPath(relPath)
	if err != nil {
		return err
	}
	if clean == "" {
		return fmt.Errorf("%w: cannot delete root directory", domain.ErrInvalidInput)
	}

	return p.withConn(ctx, func(c *jftp.ServerConn) error {
		st, stErr := p.statLocked(c, clean)
		if stErr != nil {
			return stErr
		}
		remote := p.remotePath(clean)
		if !st.IsDir {
			if err := c.Delete(remote); err != nil {
				if isConnBrokenError(err) {
					return err
				}
				if isFTPNotFound(err) {
					return domain.ErrNotFound
				}
				return fmt.Errorf("ftp delete %q: %w", clean, err)
			}
			return nil
		}

		if recursive {
			err := c.RemoveDirRecur(remote)
			_ = c.ChangeDir("/")
			if err != nil {
				if isConnBrokenError(err) {
					return err
				}
				if isFTPNotFound(err) {
					return domain.ErrNotFound
				}
				return fmt.Errorf("ftp remove dir recursive %q: %w", clean, err)
			}
			return nil
		}

		if err := c.RemoveDir(remote); err != nil {
			if isConnBrokenError(err) {
				return err
			}
			return fmt.Errorf("ftp remove dir %q: %w", clean, err)
		}
		return nil
	})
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

	if parent := provider.ParentRel(dst); parent != "" {
		if err := p.MkdirAll(ctx, parent); err != nil {
			return err
		}
	}

	return p.withConn(ctx, func(c *jftp.ServerConn) error {
		if _, stErr := p.statLocked(c, src); stErr != nil {
			return stErr
		}
		if src == dst {
			return nil
		}
		if err := c.Rename(p.remotePath(src), p.remotePath(dst)); err != nil {
			if isConnBrokenError(err) {
				return err
			}
			if isFTPNotFound(err) {
				return domain.ErrNotFound
			}
			return fmt.Errorf("ftp move %q -> %q: %w", src, dst, err)
		}
		return nil
	})
}

func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.session == nil {
		return nil
	}
	err := p.session.close()
	p.session = nil
	return err
}

func ftpEntryToDomain(relPath string, fe *jftp.Entry) domain.Entry {
	isDir := fe.Type == jftp.EntryTypeFolder
	var size int64
	if !isDir {
		if fe.Size > math.MaxInt64 {
			size = math.MaxInt64
		} else {
			size = int64(fe.Size)
		}
	}
	return domain.Entry{
		Path:    relPath,
		Name:    path.Base(relPath),
		IsDir:   isDir,
		Size:    size,
		ModTime: fe.Time.UTC(),
	}
}

func mapLoginError(err error) error {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) && tpErr.Code == jftp.StatusNotLoggedIn {
		return fmt.Errorf("ftp authentication failed: %w", err)
	}
	return fmt.Errorf("ftp login failed: %w", err)
}

func isFTPNotFound(err error) bool {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		return tpErr.Code == jftp.StatusFileUnavailable
	}
	return false
}

func isConnBrokenError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		return tpErr.Code == jftp.StatusNotAvailable
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}
