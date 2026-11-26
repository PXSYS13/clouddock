package smb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hirochachacha/go-smb2"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

type mockNetTransport struct {
	mu           sync.Mutex
	dialedAddrs  []string
	dialedIDs    []string
	dialOverride func(ctx context.Context, endpointID, network, addr string) (net.Conn, error)
}

func (m *mockNetTransport) HTTPClient(_ string, timeout time.Duration, _ *tls.Config) *http.Client {
	return &http.Client{Timeout: timeout}
}

func (m *mockNetTransport) DialContext(ctx context.Context, endpointID, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	m.dialedIDs = append(m.dialedIDs, endpointID)
	m.dialedAddrs = append(m.dialedAddrs, addr)
	override := m.dialOverride
	m.mu.Unlock()
	if override != nil {
		return override(ctx, endpointID, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// --- In-memory mock SMB2 share filesystem ---

type memNode struct {
	name    string
	isDir   bool
	symlink bool
	data    []byte
	modTime time.Time
}

type memFileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
}

func (fi memFileInfo) Name() string       { return fi.name }
func (fi memFileInfo) Size() int64        { return fi.size }
func (fi memFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi memFileInfo) ModTime() time.Time { return fi.modTime }
func (fi memFileInfo) IsDir() bool        { return fi.mode.IsDir() }
func (fi memFileInfo) Sys() any           { return nil }

type mockFileFsInfo struct {
	blockSize uint64
	fragSize  uint64
	total     uint64
	free      uint64
	available uint64
}

func (f mockFileFsInfo) BlockSize() uint64           { return f.blockSize }
func (f mockFileFsInfo) FragmentSize() uint64        { return f.fragSize }
func (f mockFileFsInfo) TotalBlockCount() uint64     { return f.total }
func (f mockFileFsInfo) FreeBlockCount() uint64      { return f.free }
func (f mockFileFsInfo) AvailableBlockCount() uint64 { return f.available }

type mockMemFS struct {
	mu              sync.Mutex
	nodes           map[string]*memNode
	fsInfo          smb2.FileFsInfo
	statfsErr       error
	nextErr         error
	extraDirEntries map[string][]os.FileInfo
	umountCount     atomic.Int64
	renameCount     atomic.Int64
	tempFilesSeen   []string
	failWriteErr    error
}

func newMockMemFS() *mockMemFS {
	return &mockMemFS{
		nodes: map[string]*memNode{
			"": {name: "", isDir: true, modTime: time.Now().UTC()},
		},
		fsInfo: mockFileFsInfo{
			blockSize: 512,
			fragSize:  8, // 4096 bytes per allocation unit
			total:     1_000_000,
			free:      750_000,
			available: 700_000,
		},
		extraDirEntries: make(map[string][]os.FileInfo),
	}
}

func normMockPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.Trim(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func (m *mockMemFS) popFaultLocked() error {
	if m.nextErr != nil {
		err := m.nextErr
		m.nextErr = nil
		return err
	}
	return nil
}

func (m *mockMemFS) setNextError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextErr = err
}

func (m *mockMemFS) addSymlink(p string, isDir bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p = normMockPath(p)
	m.nodes[p] = &memNode{
		name:    path.Base(p),
		isDir:   isDir,
		symlink: true,
		modTime: time.Now().UTC(),
	}
}

func (m *mockMemFS) WithContext(_ context.Context) smbFS { return m }

func (m *mockMemFS) nodeToInfo(n *memNode) os.FileInfo {
	var mode fs.FileMode = 0644
	if n.isDir {
		mode = fs.ModeDir | 0755
	}
	if n.symlink {
		mode |= fs.ModeSymlink
	}
	return memFileInfo{
		name:    n.name,
		size:    int64(len(n.data)),
		mode:    mode,
		modTime: n.modTime,
	}
}

func (m *mockMemFS) Lstat(name string) (os.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return nil, err
	}
	key := normMockPath(name)
	n, ok := m.nodes[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return m.nodeToInfo(n), nil
}

func (m *mockMemFS) ReadDir(dirname string) ([]os.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return nil, err
	}
	key := normMockPath(dirname)
	dirNode, ok := m.nodes[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	if !dirNode.isDir {
		return nil, errors.New("not a directory")
	}

	var out []os.FileInfo
	for k, n := range m.nodes {
		if k == "" || k == key {
			continue
		}
		parent := path.Dir(k)
		if parent == "." {
			parent = ""
		}
		if parent == key {
			out = append(out, m.nodeToInfo(n))
		}
	}
	if extras, ok := m.extraDirEntries[key]; ok {
		out = append(out, extras...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (m *mockMemFS) Open(name string) (smbFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return nil, err
	}
	key := normMockPath(name)
	n, ok := m.nodes[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	if n.isDir {
		return nil, errors.New("is a directory")
	}
	cp := append([]byte(nil), n.data...)
	return &memReadFile{
		reader: bytes.NewReader(cp),
		info:   m.nodeToInfo(n),
	}, nil
}

func (m *mockMemFS) OpenFile(name string, flag int, _ os.FileMode) (smbFile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return nil, err
	}
	key := normMockPath(name)
	parent := path.Dir(key)
	if parent == "." {
		parent = ""
	}
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		return nil, os.ErrNotExist
	}
	base := path.Base(key)
	if strings.HasPrefix(base, ".clouddock-tmp-") {
		m.tempFilesSeen = append(m.tempFilesSeen, key)
	}
	if flag&os.O_WRONLY != 0 || flag&os.O_RDWR != 0 {
		node := &memNode{
			name:    base,
			isDir:   false,
			data:    nil,
			modTime: time.Now().UTC(),
		}
		m.nodes[key] = node
		return &memWriteFile{
			fs:      m,
			key:     key,
			failErr: m.failWriteErr,
		}, nil
	}
	n, ok := m.nodes[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &memReadFile{reader: bytes.NewReader(append([]byte(nil), n.data...)), info: m.nodeToInfo(n)}, nil
}

func (m *mockMemFS) MkdirAll(dir string, _ os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return err
	}
	key := normMockPath(dir)
	if key == "" {
		return nil
	}
	parts := strings.Split(key, "/")
	for i := 1; i <= len(parts); i++ {
		cur := strings.Join(parts[:i], "/")
		if existing, ok := m.nodes[cur]; ok {
			if !existing.isDir {
				return os.ErrExist
			}
			continue
		}
		m.nodes[cur] = &memNode{
			name:    parts[i-1],
			isDir:   true,
			modTime: time.Now().UTC(),
		}
	}
	return nil
}

func (m *mockMemFS) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return err
	}
	key := normMockPath(name)
	n, ok := m.nodes[key]
	if !ok {
		return os.ErrNotExist
	}
	if n.isDir && !n.symlink {
		prefix := key + "/"
		for k := range m.nodes {
			if strings.HasPrefix(k, prefix) {
				return &smb2.ResponseError{Code: ntStatusDirectoryNotEmpty}
			}
		}
	}
	delete(m.nodes, key)
	return nil
}

func (m *mockMemFS) RemoveAll(dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := normMockPath(dir)
	prefix := key + "/"
	for k := range m.nodes {
		if k == key || strings.HasPrefix(k, prefix) {
			delete(m.nodes, k)
		}
	}
	return nil
}

// Rename mirrors go-smb2 ReplaceIfExists=0 semantics: fails with os.ErrExist if dst already exists.
func (m *mockMemFS) Rename(oldpath, newpath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return err
	}
	src := normMockPath(oldpath)
	dst := normMockPath(newpath)
	n, ok := m.nodes[src]
	if !ok {
		return os.ErrNotExist
	}
	if _, exists := m.nodes[dst]; exists {
		return os.ErrExist
	}
	parent := path.Dir(dst)
	if parent == "." {
		parent = ""
	}
	if pNode, ok := m.nodes[parent]; !ok || !pNode.isDir {
		return os.ErrNotExist
	}

	m.renameCount.Add(1)
	if n.isDir {
		prefix := src + "/"
		moved := make(map[string]*memNode)
		for k, v := range m.nodes {
			if k == src {
				cp := *v
				cp.name = path.Base(dst)
				moved[dst] = &cp
				delete(m.nodes, k)
			} else if strings.HasPrefix(k, prefix) {
				newKey := dst + "/" + strings.TrimPrefix(k, prefix)
				moved[newKey] = v
				delete(m.nodes, k)
			}
		}
		for k, v := range moved {
			m.nodes[k] = v
		}
		return nil
	}

	cp := *n
	cp.name = path.Base(dst)
	m.nodes[dst] = &cp
	delete(m.nodes, src)
	return nil
}

func (m *mockMemFS) Chtimes(name string, _ time.Time, mtime time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := normMockPath(name)
	n, ok := m.nodes[key]
	if !ok {
		return os.ErrNotExist
	}
	n.modTime = mtime.UTC()
	return nil
}

func (m *mockMemFS) Statfs(_ string) (smb2.FileFsInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.popFaultLocked(); err != nil {
		return nil, err
	}
	if m.statfsErr != nil {
		return nil, m.statfsErr
	}
	return m.fsInfo, nil
}

func (m *mockMemFS) Umount() error {
	m.umountCount.Add(1)
	return nil
}

type memReadFile struct {
	reader *bytes.Reader
	info   os.FileInfo
	closed bool
}

func (f *memReadFile) Read(p []byte) (int, error)           { return f.reader.Read(p) }
func (f *memReadFile) Write(_ []byte) (int, error)          { return 0, errors.New("read-only") }
func (f *memReadFile) Seek(off int64, w int) (int64, error) { return f.reader.Seek(off, w) }
func (f *memReadFile) Stat() (os.FileInfo, error)           { return f.info, nil }
func (f *memReadFile) Close() error                         { f.closed = true; return nil }

type memWriteFile struct {
	fs      *mockMemFS
	key     string
	buf     bytes.Buffer
	failErr error
}

func (f *memWriteFile) Read(_ []byte) (int, error)     { return 0, errors.New("write-only") }
func (f *memWriteFile) Seek(int64, int) (int64, error) { return 0, errors.New("not seekable") }
func (f *memWriteFile) Stat() (os.FileInfo, error)     { return nil, errors.New("not implemented") }
func (f *memWriteFile) Write(p []byte) (int, error) {
	if f.failErr != nil {
		return 0, f.failErr
	}
	return f.buf.Write(p)
}
func (f *memWriteFile) Close() error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if n, ok := f.fs.nodes[f.key]; ok {
		n.data = append([]byte(nil), f.buf.Bytes()...)
		n.modTime = time.Now().UTC()
	}
	return nil
}

func newTestSMBProvider(t *testing.T, rootPrefix string, mem *mockMemFS) (*Provider, *atomic.Int64) {
	t.Helper()
	tr := &mockNetTransport{}
	raw, err := New(provider.EndpointConfig{
		ID:   "ep-smb-1",
		Name: "Test NAS SMB",
		Kind: domain.ProviderSMB,
		Config: map[string]string{
			"host":        "192.168.1.50",
			"port":        "445",
			"share":       "backups",
			"domain":      "WORKGROUP",
			"username":    "nasuser",
			"root_prefix": rootPrefix,
		},
	}, domain.EndpointCredentials{Password: "secret"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p := raw.(*Provider)
	var dials atomic.Int64
	p.dialFn = func(_ context.Context) (*smbMount, error) {
		dials.Add(1)
		return &smbMount{
			fs:      mem,
			closeFn: mem.Umount,
		}, nil
	}
	return p, &dials
}

// --- Tests ---

func TestSMB_ContractSuite(t *testing.T) {
	mem := newMockMemFS()
	p, dials := newTestSMBProvider(t, "", mem)
	defer func() { _ = p.Close() }()

	if p.ID() != "ep-smb-1" {
		t.Fatalf("ID() = %q; want ep-smb-1", p.ID())
	}
	if p.Kind() != domain.ProviderSMB {
		t.Fatalf("Kind() = %q; want %q", p.Kind(), domain.ProviderSMB)
	}
	if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != "192.168.1.50:445" {
		t.Fatalf("AllowedHosts() = %v; want [192.168.1.50:445]", hosts)
	}
	caps := p.Capabilities()
	if !caps.SupportsQuota || !caps.SupportsServerMove || !caps.SupportsRangeRead || !caps.SupportsSetModTime {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	providertest.RunContractSuite(t, p)

	if dials.Load() != 1 {
		t.Fatalf("expected single reused mount across contract suite, got %d dials", dials.Load())
	}
}

func TestSMB_ConstructorValidation(t *testing.T) {
	tr := &mockNetTransport{}

	cases := []struct {
		name      string
		cfg       provider.EndpointConfig
		transport provider.NetTransport
		wantErr   error
	}{
		{
			name:      "nil transport",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "share": "data"}},
			transport: nil,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "missing host",
			cfg:       provider.EndpointConfig{Config: map[string]string{"share": "data"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "invalid port non-numeric",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "port": "abc", "share": "data"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "invalid port out of range",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "port": "70000", "share": "data"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "missing share",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "share with path separator",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "share": "data/sub"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "share with control char",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "share": "data\x00"}},
			transport: tr,
			wantErr:   domain.ErrInvalidInput,
		},
		{
			name:      "traversal root_prefix",
			cfg:       provider.EndpointConfig{Config: map[string]string{"host": "nas", "share": "data", "root_prefix": "../escape"}},
			transport: tr,
			wantErr:   domain.ErrPathTraversal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg, domain.EndpointCredentials{}, tc.transport)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() err = %v; want %v", err, tc.wantErr)
			}
		})
	}

	// Default port 445 and RootPath fallback.
	p, err := New(provider.EndpointConfig{
		ID:       "ep-default",
		RootPath: "/team/archive/",
		Config: map[string]string{
			"host":  "nas.local",
			"share": "/public/",
		},
	}, domain.EndpointCredentials{}, tr)
	if err != nil {
		t.Fatalf("New() valid default port failed: %v", err)
	}
	if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != "nas.local:445" {
		t.Fatalf("AllowedHosts() = %v; want [nas.local:445]", hosts)
	}
	sp := p.(*Provider)
	if sp.share != "public" || sp.rootPrefix != "team/archive" {
		t.Fatalf("unexpected share=%q rootPrefix=%q", sp.share, sp.rootPrefix)
	}
}

func TestSMB_RealDialViaNetTransport(t *testing.T) {
	t.Run("DialsThroughNetTransportListener", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen error = %v", err)
		}
		defer ln.Close()

		accepted := make(chan struct{}, 1)
		go func() {
			conn, aErr := ln.Accept()
			if aErr == nil {
				accepted <- struct{}{}
				// Immediately close to abort SMB2 negotiate cleanly without hanging.
				_ = conn.Close()
			}
		}()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		tr := &mockNetTransport{}
		p, err := New(provider.EndpointConfig{
			ID: "ep-real-dial",
			Config: map[string]string{
				"host":  host,
				"port":  port,
				"share": "share1",
				// Empty username tests guest fallback path inside dialRealSMB.
			},
		}, domain.EndpointCredentials{}, tr)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer p.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err = p.Ping(ctx)
		if err == nil {
			t.Fatal("expected SMB handshake error against closing dummy listener, got nil")
		}

		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("listener never received TCP connection from NetTransport")
		}

		tr.mu.Lock()
		defer tr.mu.Unlock()
		if len(tr.dialedAddrs) == 0 || tr.dialedAddrs[0] != ln.Addr().String() {
			t.Fatalf("dialedAddrs = %v; want [%s]", tr.dialedAddrs, ln.Addr().String())
		}
		if len(tr.dialedIDs) == 0 || tr.dialedIDs[0] != "ep-real-dial" {
			t.Fatalf("dialedIDs = %v; want [ep-real-dial]", tr.dialedIDs)
		}
	})

	t.Run("NetGuardBlockedPropagated", func(t *testing.T) {
		tr := &mockNetTransport{
			dialOverride: func(_ context.Context, _, _, _ string) (net.Conn, error) {
				return nil, domain.ErrNetGuardBlocked
			},
		}
		p, err := New(provider.EndpointConfig{
			ID: "ep-blocked",
			Config: map[string]string{
				"host":     "10.0.0.5",
				"port":     "445",
				"share":    "docs",
				"username": "alice",
			},
		}, domain.EndpointCredentials{Password: "pw"}, tr)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if err := p.Ping(context.Background()); !errors.Is(err, domain.ErrNetGuardBlocked) {
			t.Fatalf("Ping() err = %v; want ErrNetGuardBlocked", err)
		}
	})

	t.Run("NetPipeHandshakeCleanup", func(t *testing.T) {
		var sawClientNegotiate atomic.Bool
		tr := &mockNetTransport{
			dialOverride: func(_ context.Context, _, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					buf := make([]byte, 256)
					if n, _ := c2.Read(buf); n > 0 {
						sawClientNegotiate.Store(true)
					}
					_ = c2.Close()
				}()
				return c1, nil
			},
		}
		p, err := New(provider.EndpointConfig{
			ID: "ep-pipe",
			Config: map[string]string{
				"host":     "127.0.0.1",
				"port":     "445",
				"share":    "docs",
				"username": "bob",
				"domain":   "CORP",
			},
		}, domain.EndpointCredentials{Password: "pw"}, tr)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if err := p.Ping(context.Background()); err == nil {
			t.Fatal("expected error from closed SMB pipe")
		}
		if !sawClientNegotiate.Load() {
			t.Fatal("expected SMB2 negotiate bytes written over NetTransport net.Conn")
		}
	})
}

func TestSMB_ReconnectOnDroppedConnection(t *testing.T) {
	mem := newMockMemFS()
	p, dials := newTestSMBProvider(t, "", mem)
	ctx := context.Background()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("initial Ping error = %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d; want 1", dials.Load())
	}

	// Simulate TransportError on Ping -> triggers unmount + reconnect.
	mem.setNextError(&smb2.TransportError{Err: syscall.ECONNRESET})
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping after TransportError reconnect failed: %v", err)
	}
	if dials.Load() != 2 || mem.umountCount.Load() != 1 {
		t.Fatalf("expected reconnect (dials=2, umount=1), got dials=%d umount=%d", dials.Load(), mem.umountCount.Load())
	}

	// Simulate NTSTATUS STATUS_CONNECTION_DISCONNECTED on Put setup before reading body.
	mem.setNextError(&smb2.ResponseError{Code: ntStatusConnectionDisconnected})
	if _, err := p.Put(ctx, "reconnect/file.txt", bytes.NewReader([]byte("ok")), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put after disconnected session failed: %v", err)
	}
	if dials.Load() != 3 {
		t.Fatalf("expected dials=3 after Put reconnect, got %d", dials.Load())
	}

	// Simulate io.EOF on Open -> reconnects and opens cleanly.
	mem.setNextError(io.EOF)
	rc, st, err := p.Open(ctx, "reconnect/file.txt", 0)
	if err != nil {
		t.Fatalf("Open after io.EOF reconnect failed: %v", err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(data) != "ok" || st.Size != 2 {
		t.Fatalf("unexpected open result data=%q st=%+v", data, st)
	}
	if dials.Load() != 4 {
		t.Fatalf("expected dials=4 after Open reconnect, got %d", dials.Load())
	}

	// Close unmounts and subsequent ops fail cleanly.
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close() should be idempotent, got %v", err)
	}
	if err := p.Ping(ctx); err == nil {
		t.Fatal("expected error after Close()")
	}
}

func TestSMB_RangeOpen(t *testing.T) {
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "", mem)
	defer p.Close()
	ctx := context.Background()

	payload := []byte("0123456789abcdef")
	if _, err := p.Put(ctx, "range.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	rc, st, err := p.Open(ctx, "range.bin", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "abcdef" || st.Size != 16 {
		t.Fatalf("Open(offset=10) got %q size=%d; want 'abcdef' size=16", got, st.Size)
	}

	// Negative offset, root path, and directory rejected.
	if _, _, err := p.Open(ctx, "range.bin", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	_ = p.MkdirAll(ctx, "adir")
	if _, _, err := p.Open(ctx, "adir", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
}

func TestSMB_PutAtomicTempRenameAndValidation(t *testing.T) {
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "nasroot", mem)
	defer p.Close()
	ctx := context.Background()

	// Empty path / nil reader rejected.
	if _, err := p.Put(ctx, "", bytes.NewReader(nil), 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "a.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put nil reader err = %v; want ErrInvalidInput", err)
	}

	data := []byte("atomic payload")
	sum := sha256.Sum256(data)
	wantHex := hex.EncodeToString(sum[:])
	mod := time.Date(2026, 8, 15, 10, 20, 30, 0, time.UTC)

	entry, err := p.Put(ctx, "sub/file.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{
		Overwrite:      false,
		ModTime:        mod,
		ExpectedSHA256: wantHex,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != wantHex || !entry.ModTime.Equal(mod) {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if len(mem.tempFilesSeen) == 0 {
		t.Fatal("expected atomic temp file .clouddock-tmp-* during Put")
	}

	// Overwrite=false must reject existing file.
	if _, err := p.Put(ctx, "sub/file.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// SHA-256 mismatch must fail and leave no temp file or corrupted overwrite.
	if _, err := p.Put(ctx, "sub/mismatch.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put SHA256 mismatch err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "sub/mismatch.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("mismatched file should not exist; Stat err = %v", err)
	}
	items, err := p.List(ctx, "sub", provider.ListOptions{})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	if len(items) != 1 || items[0].Name != "file.txt" {
		t.Fatalf("stray temp files remained after failed Put: %+v", items)
	}

	// Write failure cleans up temp file.
	mem.failWriteErr = errors.New("disk full")
	if _, err := p.Put(ctx, "sub/fail.txt", bytes.NewReader([]byte("abc")), 3, provider.PutOptions{Overwrite: true}); err == nil {
		t.Fatal("expected write failure")
	}
	mem.failWriteErr = nil
	items, _ = p.List(ctx, "sub", provider.ListOptions{})
	if len(items) != 1 {
		t.Fatalf("expected temp file cleaned up after write error, got %+v", items)
	}
}

func TestSMB_SymlinkSkipHostileNamesAndListDepth(t *testing.T) {
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "", mem)
	defer p.Close()
	ctx := context.Background()

	_ = p.MkdirAll(ctx, "a/b/c")
	_, _ = p.Put(ctx, "a/top.txt", bytes.NewReader([]byte("1")), 1, provider.PutOptions{Overwrite: true})
	_, _ = p.Put(ctx, "a/b/mid.txt", bytes.NewReader([]byte("2")), 1, provider.PutOptions{Overwrite: true})
	_, _ = p.Put(ctx, "a/b/c/deep.txt", bytes.NewReader([]byte("3")), 1, provider.PutOptions{Overwrite: true})

	// Add symlinks and hostile ReadDir names.
	mem.addSymlink("a/link_file", false)
	mem.addSymlink("a/link_dir", true)
	mem.mu.Lock()
	mem.extraDirEntries["a"] = []os.FileInfo{
		memFileInfo{name: "../escape.txt", size: 1, mode: 0644},
		memFileInfo{name: "CON.txt", size: 1, mode: 0644},
		memFileInfo{name: "bad:ads", size: 1, mode: 0644},
		memFileInfo{name: `sub\bad`, size: 1, mode: 0644},
		memFileInfo{name: ".", size: 0, mode: fs.ModeDir | 0755},
		memFileInfo{name: "..", size: 0, mode: fs.ModeDir | 0755},
	}
	mem.mu.Unlock()

	// Stat/Open/Move reject symlinks as ErrNotFound.
	if _, err := p.Stat(ctx, "a/link_file"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat symlink err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "a/link_file", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open symlink err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "a/link_file", "a/moved"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move symlink err = %v; want ErrNotFound", err)
	}
	if _, err := p.List(ctx, "a/link_dir", provider.ListOptions{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("List symlink dir err = %v; want ErrNotFound", err)
	}
	if _, err := p.List(ctx, "a/top.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List on file err = %v; want ErrInvalidInput", err)
	}

	// List recursive with MaxDepth=2 should include a/b and a/b/c and a/b/mid.txt, but NOT a/b/c/deep.txt, symlinks, or hostile names.
	entries, err := p.List(ctx, "a", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List(MaxDepth=2) error = %v", err)
	}
	gotPaths := make([]string, len(entries))
	for i, e := range entries {
		gotPaths[i] = e.Path
	}
	want := []string{"a/b", "a/b/c", "a/b/mid.txt", "a/top.txt"}
	if strings.Join(gotPaths, ",") != strings.Join(want, ",") {
		t.Fatalf("List(MaxDepth=2) = %v; want %v", gotPaths, want)
	}
}

func TestSMB_DeleteGuardAndMove(t *testing.T) {
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "", mem)
	defer p.Close()
	ctx := context.Background()

	_, _ = p.Put(ctx, "folder/sub/item.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true})
	mem.addSymlink("folder/sym", false)

	// Root delete rejected.
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}

	// Non-empty directory delete with recursive=false MUST fail with ErrInvalidInput.
	if err := p.Delete(ctx, "folder", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(non-empty, false) err = %v; want ErrInvalidInput", err)
	}

	// Empty directory delete with recursive=false succeeds.
	_ = p.MkdirAll(ctx, "empty_dir")
	if err := p.Delete(ctx, "empty_dir", false); err != nil {
		t.Fatalf("Delete(empty_dir, false) error = %v", err)
	}

	// Recursive delete removes nested tree & symlink safely.
	if err := p.Delete(ctx, "folder", true); err != nil {
		t.Fatalf("Delete(folder, true) error = %v", err)
	}
	if _, err := p.Stat(ctx, "folder"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}

	// Move tests (auto parent mkdir, overwrite existing target, noop self-move, invalid inputs).
	_, _ = p.Put(ctx, "src/a.txt", bytes.NewReader([]byte("v1")), 2, provider.PutOptions{Overwrite: true})
	_, _ = p.Put(ctx, "dst/b.txt", bytes.NewReader([]byte("old")), 3, provider.PutOptions{Overwrite: true})

	if err := p.Move(ctx, "src/a.txt", "src/a.txt"); err != nil {
		t.Fatalf("self Move error = %v", err)
	}
	if err := p.Move(ctx, "src/a.txt", "dst/b.txt"); err != nil {
		t.Fatalf("Move overwrite error = %v", err)
	}
	rc, _, err := p.Open(ctx, "dst/b.txt", 0)
	if err != nil {
		t.Fatalf("Open moved file error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "v1" {
		t.Fatalf("moved content = %q; want v1", got)
	}
	if err := p.Move(ctx, "dst/b.txt", "nested/dir/renamed.txt"); err != nil {
		t.Fatalf("Move into new nested dir error = %v", err)
	}
	if err := p.Move(ctx, "", "x"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "missing.txt", "y.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing err = %v; want ErrNotFound", err)
	}
}

func TestSMB_QuotaAndErrorHelpers(t *testing.T) {
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "", mem)
	defer p.Close()
	ctx := context.Background()

	q, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	wantTotal := int64(1_000_000 * 4096)
	wantFree := int64(700_000 * 4096)
	wantUsed := wantTotal - wantFree
	if q.TotalBytes != wantTotal || q.FreeBytes != wantFree || q.UsedBytes != wantUsed {
		t.Fatalf("Quota() = %+v; want total=%d used=%d free=%d", q, wantTotal, wantUsed, wantFree)
	}

	// Graceful fallback when server returns STATUS_NOT_SUPPORTED.
	mem.statfsErr = &smb2.ResponseError{Code: ntStatusNotSupported}
	q2, err := p.Quota(ctx)
	if err != nil {
		t.Fatalf("Quota() unsupported fallback err = %v", err)
	}
	if q2.TotalBytes != -1 || q2.FreeBytes != -1 || q2.UsedBytes != 0 {
		t.Fatalf("unexpected fallback quota: %+v", q2)
	}

	// Direct helper checks for NTSTATUS mapping, path normalization, overflow protection.
	if toSMBPath("") != "" || toSMBPath(".") != "" || toSMBPath("a/b/c") != `a\b\c` {
		t.Fatalf("unexpected toSMBPath outputs")
	}
	if safeMulInt64(0, 4096) != 0 || safeMulInt64(1<<62, 16) != (1<<63-1) {
		t.Fatalf("unexpected safeMulInt64 outputs")
	}
	if !errors.Is(mapSMBError(&smb2.ResponseError{Code: ntStatusObjectNameNotFound}), domain.ErrNotFound) {
		t.Fatal("STATUS_OBJECT_NAME_NOT_FOUND should map to ErrNotFound")
	}
	if !errors.Is(mapSMBError(&smb2.ResponseError{Code: ntStatusObjectNameCollision}), domain.ErrAlreadyExists) {
		t.Fatal("STATUS_OBJECT_NAME_COLLISION should map to ErrAlreadyExists")
	}
	if !errors.Is(mapSMBError(&smb2.ResponseError{Code: ntStatusDirectoryNotEmpty}), domain.ErrInvalidInput) {
		t.Fatal("STATUS_DIRECTORY_NOT_EMPTY should map to ErrInvalidInput")
	}
	if !isConnError(&smb2.TransportError{Err: errors.New("broken")}) {
		t.Fatal("TransportError must be recognized as conn error")
	}
	if !isConnError(&smb2.ResponseError{Code: ntStatusNetworkNameDeleted}) {
		t.Fatal("STATUS_NETWORK_NAME_DELETED must be recognized as conn error")
	}
	if cfgValue(nil, "host") != "" {
		t.Fatal("cfgValue(nil) should return empty")
	}
	if joinCloseErrors(nil, net.ErrClosed, io.EOF) != nil {
		t.Fatal("joinCloseErrors should ignore nil, net.ErrClosed, and io.EOF")
	}
	if joinCloseErrors(errors.New("boom")) == nil {
		t.Fatal("joinCloseErrors should return real close errors")
	}
	if !errors.Is(mapSMBError(os.ErrExist), domain.ErrAlreadyExists) {
		t.Fatal("os.ErrExist should map to ErrAlreadyExists")
	}
	if isAlreadyExistsError(nil) || isNotExistError(nil) || isConnError(nil) || mapSMBError(nil) != nil {
		t.Fatal("nil error helpers should return false/nil")
	}

	// Extra edge cases: MkdirAll noop & traversal, canceled context, Delete/Move/Open traversal.
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll('') error = %v", err)
	}
	if err := p.MkdirAll(ctx, "../bad"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("MkdirAll traversal err = %v", err)
	}
	if err := p.Delete(ctx, "../bad", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete traversal err = %v", err)
	}
	if err := p.Delete(ctx, "does_not_exist", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing err = %v", err)
	}
	if err := p.Move(ctx, "../bad", "ok"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move src traversal err = %v", err)
	}
	if err := p.Move(ctx, "ok", "../bad"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move dst traversal err = %v", err)
	}
	if _, _, err := p.Open(ctx, "../bad", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open traversal err = %v", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open missing err = %v", err)
	}
	if _, err := p.List(ctx, "../bad", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List traversal err = %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Put(canceled, "c.txt", bytes.NewReader([]byte("x")), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled err = %v; want context.Canceled", err)
	}
	if err := p.Ping(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping canceled err = %v; want context.Canceled", err)
	}
}

// --- Audit Regression Tests ---

func TestSMB_ReadDirPanicRecoveryDropsMount(t *testing.T) {
	ctx := context.Background()
	tr := &mockNetTransport{}
	raw, err := New(provider.EndpointConfig{
		ID:     "ep-panic",
		Kind:   domain.ProviderSMB,
		Config: map[string]string{"host": "192.168.1.99", "share": "data", "require_signing": "true"},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p := raw.(*Provider)
	if !p.requireSigning {
		t.Fatal("expected requireSigning=true when require_signing='true'")
	}

	var closeCount atomic.Int32
	p.dialFn = func(_ context.Context) (*smbMount, error) {
		return &smbMount{
			fs: &shareAdapter{
				readDirFn: func(_ string) ([]os.FileInfo, error) {
					// Simulate GO-2026-5051 malformed QUERY_DIRECTORY NextEntryOffset panic in go-smb2.
					panic("runtime error: slice bounds out of range [256:64]")
				},
			},
			closeFn: func() error {
				closeCount.Add(1)
				return nil
			},
		}, nil
	}

	_, listErr := p.List(ctx, "", provider.ListOptions{})
	if !errors.Is(listErr, errSMBProtocolPanic) {
		t.Fatalf("List() panic recovery err = %v; want errSMBProtocolPanic", listErr)
	}
	if closeCount.Load() != 1 {
		t.Fatalf("expected mount closed/dropped after recovered panic, closeCount = %d", closeCount.Load())
	}
	p.mu.Lock()
	mountAfter := p.mount
	p.mu.Unlock()
	if mountAfter != nil {
		t.Fatal("expected p.mount == nil after recovered ReadDir panic")
	}
}

func TestSMB_RemoveDirBottomUpRejectsTraversalAndMaxDepth(t *testing.T) {
	ctx := context.Background()
	mem := newMockMemFS()
	p, _ := newTestSMBProvider(t, "", mem)
	defer p.Close()

	if _, err := p.Put(ctx, "outside.txt", bytes.NewReader([]byte("safe")), 4, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put outside error = %v", err)
	}
	if err := p.MkdirAll(ctx, "victim/sub"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}

	mem.mu.Lock()
	mem.extraDirEntries["victim/sub"] = []os.FileInfo{
		memFileInfo{name: "../../escape", size: 1, mode: 0644},
	}
	mem.mu.Unlock()

	if err := p.Delete(ctx, "victim", true); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(traversal child) err = %v; want ErrPathTraversal", err)
	}
	if _, err := p.Stat(ctx, "outside.txt"); err != nil {
		t.Fatalf("outside.txt must remain intact after rejected traversal delete: %v", err)
	}

	// Enforce max recursion depth 128.
	if err := removeDirBottomUp(ctx, mem, "victim", maxDeleteDepth+1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("removeDirBottomUp(depth>128) err = %v; want ErrInvalidInput", err)
	}
}

type renameFaultFS struct {
	*mockMemFS
	renameFn func(oldpath, newpath string) error
}

func (f *renameFaultFS) WithContext(_ context.Context) smbFS { return f }

func (f *renameFaultFS) Rename(oldpath, newpath string) error {
	if f.renameFn != nil {
		return f.renameFn(oldpath, newpath)
	}
	return f.mockMemFS.Rename(oldpath, newpath)
}

func TestSMB_RenameRemotePreservesExistingDst(t *testing.T) {
	t.Run("NonCollisionErrorPreservesDst", func(t *testing.T) {
		mem := newMockMemFS()
		mem.nodes["src.txt"] = &memNode{name: "src.txt", data: []byte("new")}
		mem.nodes["dst.txt"] = &memNode{name: "dst.txt", data: []byte("original-dst")}

		faultFS := &renameFaultFS{
			mockMemFS: mem,
			renameFn: func(_, _ string) error {
				return syscall.EACCES
			},
		}

		if err := renameRemote(faultFS, "src.txt", "dst.txt", true); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("renameRemote(EACCES) err = %v; want EACCES", err)
		}
		if got := string(mem.nodes["dst.txt"].data); got != "original-dst" {
			t.Fatalf("dst.txt was clobbered on non-collision rename error: got %q", got)
		}
	})

	t.Run("FailedSwapRestoresBackupDst", func(t *testing.T) {
		mem := newMockMemFS()
		mem.nodes["src.txt"] = &memNode{name: "src.txt", data: []byte("new")}
		mem.nodes["dst.txt"] = &memNode{name: "dst.txt", data: []byte("original-dst")}

		var calls int
		faultFS := &renameFaultFS{
			mockMemFS: mem,
			renameFn: func(oldpath, newpath string) error {
				calls++
				// Call 1: src -> dst (fails with os.ErrExist via mem.Rename)
				// Call 2: dst -> bak (succeeds)
				// Call 3: src -> dst (fail artificially to trigger backup restore)
				// Call 4: bak -> dst (restores backup)
				if calls == 3 {
					return errors.New("sharing violation")
				}
				return mem.Rename(oldpath, newpath)
			},
		}

		if err := renameRemote(faultFS, "src.txt", "dst.txt", true); err == nil {
			t.Fatal("expected rename error on failed swap")
		}
		n, ok := mem.nodes["dst.txt"]
		if !ok || string(n.data) != "original-dst" {
			t.Fatalf("expected backup restored to dst.txt='original-dst', got ok=%v node=%+v", ok, n)
		}
	})
}

type ctxBoundFS struct {
	*mockMemFS
	ctx          context.Context
	closeCtxErrs *atomic.Int32
}

func (c *ctxBoundFS) WithContext(ctx context.Context) smbFS {
	return &ctxBoundFS{
		mockMemFS:    c.mockMemFS,
		ctx:          ctx,
		closeCtxErrs: c.closeCtxErrs,
	}
}

func (c *ctxBoundFS) Remove(name string) error {
	if c.ctx != nil && c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	return c.mockMemFS.Remove(name)
}

func (c *ctxBoundFS) Open(name string) (smbFile, error) {
	f, err := c.mockMemFS.Open(name)
	if err != nil {
		return nil, err
	}
	return &ctxBoundFile{smbFile: f, ctx: c.ctx, closeCtxErrs: c.closeCtxErrs}, nil
}

type ctxBoundFile struct {
	smbFile
	ctx          context.Context
	closeCtxErrs *atomic.Int32
}

func (f *ctxBoundFile) Close() error {
	if f.ctx != nil && f.ctx.Err() != nil {
		if f.closeCtxErrs != nil {
			f.closeCtxErrs.Add(1)
		}
		return f.ctx.Err()
	}
	return f.smbFile.Close()
}

type cancelMidwayReader struct {
	data   []byte
	sent   bool
	cancel context.CancelFunc
}

func (r *cancelMidwayReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.data)
		r.cancel()
		return n, nil
	}
	return 0, io.EOF
}

func TestSMB_PutTempCleanupAndOpenCloseOnCanceledCtx(t *testing.T) {
	mem := newMockMemFS()
	var closeCtxErrs atomic.Int32
	bound := &ctxBoundFS{mockMemFS: mem, ctx: context.Background(), closeCtxErrs: &closeCtxErrs}

	tr := &mockNetTransport{}
	raw, err := New(provider.EndpointConfig{
		ID:     "ep-ctx-cleanup",
		Kind:   domain.ProviderSMB,
		Config: map[string]string{"host": "192.168.1.50", "share": "backups"},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p := raw.(*Provider)
	p.dialFn = func(_ context.Context) (*smbMount, error) {
		return &smbMount{fs: bound, closeFn: mem.Umount}, nil
	}
	defer p.Close()

	// Cancel ctx mid-Put: Remove(tmpRemote) must still run with WithoutCancel context!
	putCtx, putCancel := context.WithCancel(context.Background())
	_, putErr := p.Put(putCtx, "dir/canceled.bin", &cancelMidwayReader{
		data:   []byte("partial"),
		cancel: putCancel,
	}, -1, provider.PutOptions{Overwrite: true})
	if !errors.Is(putErr, context.Canceled) {
		t.Fatalf("Put(canceled mid-stream) err = %v; want context.Canceled", putErr)
	}
	entries, listErr := p.List(context.Background(), "dir", provider.ListOptions{})
	if listErr != nil {
		t.Fatalf("List(dir) error = %v", listErr)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp file cleaned up after canceled Put, remaining = %+v", entries)
	}

	// Open file, cancel caller ctx, verify Read observes cancel while Close() detaches cleanly.
	if _, err := p.Put(context.Background(), "dir/read.txt", bytes.NewReader([]byte("hello world")), 11, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put(read.txt) error = %v", err)
	}
	openCtx, openCancel := context.WithCancel(context.Background())
	rc, _, err := p.Open(openCtx, "dir/read.txt", 0)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	openCancel()
	buf := make([]byte, 5)
	if _, readErr := rc.Read(buf); !errors.Is(readErr, context.Canceled) {
		t.Fatalf("Read after ctx cancel err = %v; want context.Canceled", readErr)
	}
	if closeErr := rc.Close(); closeErr != nil {
		t.Fatalf("Close() after ctx cancel err = %v; want nil", closeErr)
	}
	if closeCtxErrs.Load() != 0 {
		t.Fatalf("underlying smbFile.Close() received canceled context (%d times)", closeCtxErrs.Load())
	}
}

func TestSMB_CloseDoesNotBlockOnHungDial(t *testing.T) {
	tr := &mockNetTransport{}
	raw, err := New(provider.EndpointConfig{
		ID:     "ep-dial-race",
		Kind:   domain.ProviderSMB,
		Config: map[string]string{"host": "192.168.1.50", "share": "backups"},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p := raw.(*Provider)

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var redundantClosed atomic.Int32
	p.dialFn = func(_ context.Context) (*smbMount, error) {
		close(dialStarted)
		<-releaseDial
		return &smbMount{
			fs: newMockMemFS(),
			closeFn: func() error {
				redundantClosed.Add(1)
				return nil
			},
		}, nil
	}

	pingDone := make(chan error, 1)
	go func() {
		pingDone <- p.Ping(context.Background())
	}()

	<-dialStarted

	// Close() must not deadlock while dialFn is in flight!
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- p.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Provider.Close() deadlocked on hung dialFn")
	}

	close(releaseDial)
	if err := <-pingDone; err == nil {
		t.Fatal("expected Ping to fail after Provider.Close() during dial")
	}
	if redundantClosed.Load() != 1 {
		t.Fatalf("expected late-arriving mount closed immediately, got %d", redundantClosed.Load())
	}
}
