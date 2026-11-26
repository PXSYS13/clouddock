package ftp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/provider"
)

type mockNetTransport struct {
	dialer net.Dialer

	mu    sync.Mutex
	dials []string
}

func newMockNetTransport() *mockNetTransport {
	return &mockNetTransport{
		dialer: net.Dialer{Timeout: 5 * time.Second},
	}
}

func (m *mockNetTransport) HTTPClient(_ string, _ time.Duration, _ *tls.Config) *http.Client {
	return nil
}

func (m *mockNetTransport) DialContext(ctx context.Context, endpointID, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	m.dials = append(m.dials, endpointID+"|"+network+"|"+addr)
	m.mu.Unlock()
	return m.dialer.DialContext(ctx, network, addr)
}

func (m *mockNetTransport) DialCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.dials)
}

var _ provider.NetTransport = (*mockNetTransport)(nil)

type mockFTPNode struct {
	isDir   bool
	isLink  bool
	target  string
	data    []byte
	modTime time.Time
}

type mockFTPConfig struct {
	username    string
	password    string
	tlsConfig   *tls.Config
	implicitTLS bool
	disableMLST bool
}

type mockFTPServer struct {
	cfg      mockFTPConfig
	listener net.Listener
	host     string
	port     string

	mu       sync.RWMutex
	nodes    map[string]*mockFTPNode
	extraRaw map[string][]string // dir -> extra raw Unix LIST lines for security tests
	connsMu  sync.Mutex
	conns    map[net.Conn]struct{}
	closed   atomic.Bool
	wg       sync.WaitGroup
}

func newSelfSignedCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return cert, hex.EncodeToString(sum[:])
}

func startMockFTPServer(t *testing.T, cfg mockFTPConfig) *mockFTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ftp: %v", err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split addr: %v", err)
	}

	s := &mockFTPServer{
		cfg:      cfg,
		listener: ln,
		host:     host,
		port:     port,
		nodes: map[string]*mockFTPNode{
			"/": {isDir: true, modTime: time.Now().UTC()},
		},
		extraRaw: make(map[string][]string),
		conns:    make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.trackConn(conn)
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer s.untrackConn(c)
				s.handleConn(c)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		s.Close()
	})
	return s
}

func (s *mockFTPServer) Close() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.listener.Close()
	s.DropConnections()
	s.wg.Wait()
}

func (s *mockFTPServer) DropConnections() {
	s.connsMu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *mockFTPServer) trackConn(c net.Conn) {
	s.connsMu.Lock()
	s.conns[c] = struct{}{}
	s.connsMu.Unlock()
}

func (s *mockFTPServer) untrackConn(c net.Conn) {
	s.connsMu.Lock()
	delete(s.conns, c)
	s.connsMu.Unlock()
	_ = c.Close()
}

func (s *mockFTPServer) addSymlink(p, target string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[path.Clean("/"+p)] = &mockFTPNode{
		isLink:  true,
		target:  target,
		modTime: time.Now().UTC(),
	}
}

func (s *mockFTPServer) addExtraRawLine(dir, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := path.Clean("/" + dir)
	s.extraRaw[d] = append(s.extraRaw[d], line)
}

type mockFTPSession struct {
	srv         *mockFTPServer
	conn        net.Conn
	reader      *bufio.Reader
	cwd         string
	user        string
	authed      bool
	protectData bool
	restOffset  int64
	renameFrom  string
	dataLn      net.Listener
}

func (s *mockFTPServer) handleConn(rawConn net.Conn) {
	conn := rawConn
	if s.cfg.implicitTLS && s.cfg.tlsConfig != nil {
		tlsConn := tls.Server(rawConn, s.cfg.tlsConfig.Clone())
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
	}

	sess := &mockFTPSession{
		srv:    s,
		conn:   conn,
		reader: bufio.NewReader(conn),
		cwd:    "/",
	}
	defer sess.closeDataListener()

	sess.reply(220, "Mock FTP ready")

	for {
		line, err := sess.reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(strings.TrimSpace(cmd))
		arg = strings.TrimSpace(arg)

		if !sess.dispatch(cmd, arg) {
			return
		}
	}
}

func (ms *mockFTPSession) reply(code int, msg string) {
	_, _ = fmt.Fprintf(ms.conn, "%d %s\r\n", code, msg)
}

func (ms *mockFTPSession) closeDataListener() {
	if ms.dataLn != nil {
		_ = ms.dataLn.Close()
		ms.dataLn = nil
	}
}

func (ms *mockFTPSession) resolve(arg string) string {
	if arg == "" || arg == "." {
		return ms.cwd
	}
	if strings.HasPrefix(arg, "/") {
		return path.Clean(arg)
	}
	return path.Clean(path.Join(ms.cwd, arg))
}

func (ms *mockFTPSession) openDataListener() (int, error) {
	ms.closeDataListener()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	ms.dataLn = ln
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ms.closeDataListener()
		return 0, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		ms.closeDataListener()
		return 0, err
	}
	return p, nil
}

func (ms *mockFTPSession) acceptDataConn() (net.Conn, error) {
	if ms.dataLn == nil {
		return nil, fmt.Errorf("no passive listener")
	}
	ln := ms.dataLn
	ms.dataLn = nil
	defer func() { _ = ln.Close() }()

	if tcpLn, ok := ln.(*net.TCPListener); ok {
		_ = tcpLn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	dc, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	if ms.protectData && ms.srv.cfg.tlsConfig != nil {
		dc = tls.Server(dc, ms.srv.cfg.tlsConfig.Clone())
	}
	return dc, nil
}

func (ms *mockFTPSession) dispatch(cmd, arg string) bool {
	switch cmd {
	case "AUTH":
		if strings.EqualFold(arg, "TLS") && ms.srv.cfg.tlsConfig != nil {
			ms.reply(234, "Proceed with negotiation")
			tlsConn := tls.Server(ms.conn, ms.srv.cfg.tlsConfig.Clone())
			if err := tlsConn.Handshake(); err != nil {
				return false
			}
			ms.conn = tlsConn
			ms.reader = bufio.NewReader(tlsConn)
			return true
		}
		ms.reply(502, "AUTH not supported")
		return true

	case "USER":
		ms.user = arg
		ms.reply(331, "Password required")
		return true

	case "PASS":
		wantUser := ms.srv.cfg.username
		wantPass := ms.srv.cfg.password
		if (wantUser == "" || ms.user == wantUser) && (wantPass == "" || arg == wantPass) {
			ms.authed = true
			ms.reply(230, "Logged in")
		} else {
			ms.authed = false
			ms.reply(530, "Login incorrect")
		}
		return true

	case "QUIT":
		ms.reply(221, "Bye")
		return false
	}

	if !ms.authed {
		ms.reply(530, "Please login with USER and PASS")
		return true
	}

	switch cmd {
	case "SYST":
		ms.reply(215, "UNIX Type: L8")
	case "FEAT":
		var b strings.Builder
		b.WriteString("211-Features:\r\n")
		b.WriteString(" UTF8\r\n")
		if !ms.srv.cfg.disableMLST {
			b.WriteString(" MLST type*;size*;modify*;\r\n")
			b.WriteString(" MLSD\r\n")
		}
		b.WriteString(" SIZE\r\n")
		b.WriteString(" REST STREAM\r\n")
		b.WriteString("211 End\r\n")
		_, _ = io.WriteString(ms.conn, b.String())
	case "OPTS":
		ms.reply(200, "OPTS accepted")
	case "TYPE":
		ms.reply(200, "Type set")
	case "PBSZ":
		ms.reply(200, "PBSZ=0")
	case "PROT":
		if strings.EqualFold(arg, "P") {
			ms.protectData = true
		} else {
			ms.protectData = false
		}
		ms.reply(200, "PROT accepted")
	case "NOOP":
		ms.reply(200, "OK")
	case "PWD":
		ms.reply(257, fmt.Sprintf("%q is current directory", ms.cwd))
	case "CWD":
		target := ms.resolve(arg)
		ms.srv.mu.RLock()
		n, ok := ms.srv.nodes[target]
		isDir := ok && n.isDir
		ms.srv.mu.RUnlock()
		if !isDir {
			ms.reply(550, "No such directory")
		} else {
			ms.cwd = target
			ms.reply(250, "Directory changed")
		}
	case "CDUP":
		ms.cwd = path.Dir(ms.cwd)
		ms.reply(250, "Directory changed")
	case "EPSV":
		port, err := ms.openDataListener()
		if err != nil {
			ms.reply(425, "Cannot open passive port")
			return true
		}
		ms.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", port))
	case "PASV":
		port, err := ms.openDataListener()
		if err != nil {
			ms.reply(425, "Cannot open passive port")
			return true
		}
		ms.reply(227, fmt.Sprintf("Entering Passive Mode (127,0,0,1,%d,%d)", port/256, port%256))
	case "REST":
		off, err := strconv.ParseInt(arg, 10, 64)
		if err != nil || off < 0 {
			ms.reply(501, "Invalid REST offset")
			return true
		}
		ms.restOffset = off
		ms.reply(350, fmt.Sprintf("Restarting at %d", off))
	case "MKD":
		ms.handleMKD(arg)
	case "RMD":
		ms.handleRMD(arg)
	case "DELE":
		ms.handleDELE(arg)
	case "SIZE":
		ms.handleSIZE(arg)
	case "MLST":
		ms.handleMLST(arg)
	case "MLSD":
		ms.handleList(arg, true)
	case "LIST":
		ms.handleList(arg, false)
	case "RETR":
		ms.handleRETR(arg)
	case "STOR":
		ms.handleSTOR(arg)
	case "RNFR":
		target := ms.resolve(arg)
		ms.srv.mu.RLock()
		_, ok := ms.srv.nodes[target]
		ms.srv.mu.RUnlock()
		if !ok {
			ms.reply(550, "Not found")
		} else {
			ms.renameFrom = target
			ms.reply(350, "Ready for RNTO")
		}
	case "RNTO":
		ms.handleRNTO(arg)
	default:
		ms.reply(502, "Command not implemented")
	}
	return true
}

func (ms *mockFTPSession) handleMKD(arg string) {
	target := ms.resolve(arg)
	ms.srv.mu.Lock()
	defer ms.srv.mu.Unlock()
	if _, exists := ms.srv.nodes[target]; exists {
		ms.reply(550, "Already exists")
		return
	}
	parent := path.Dir(target)
	pn, ok := ms.srv.nodes[parent]
	if !ok || !pn.isDir {
		ms.reply(550, "Parent directory does not exist")
		return
	}
	ms.srv.nodes[target] = &mockFTPNode{isDir: true, modTime: time.Now().UTC()}
	ms.reply(257, fmt.Sprintf("%q created", target))
}

func (ms *mockFTPSession) handleRMD(arg string) {
	target := ms.resolve(arg)
	if target == "/" {
		ms.reply(550, "Cannot remove root")
		return
	}
	ms.srv.mu.Lock()
	defer ms.srv.mu.Unlock()
	n, ok := ms.srv.nodes[target]
	if !ok || !n.isDir {
		ms.reply(550, "No such directory")
		return
	}
	prefix := target + "/"
	for k := range ms.srv.nodes {
		if strings.HasPrefix(k, prefix) {
			ms.reply(550, "Directory not empty")
			return
		}
	}
	delete(ms.srv.nodes, target)
	ms.reply(250, "Directory removed")
}

func (ms *mockFTPSession) handleDELE(arg string) {
	target := ms.resolve(arg)
	ms.srv.mu.Lock()
	defer ms.srv.mu.Unlock()
	n, ok := ms.srv.nodes[target]
	if !ok || n.isDir {
		ms.reply(550, "No such file")
		return
	}
	delete(ms.srv.nodes, target)
	ms.reply(250, "File deleted")
}

func (ms *mockFTPSession) handleSIZE(arg string) {
	target := ms.resolve(arg)
	ms.srv.mu.RLock()
	n, ok := ms.srv.nodes[target]
	ms.srv.mu.RUnlock()
	if !ok || n.isDir {
		ms.reply(550, "No such file")
		return
	}
	ms.reply(213, strconv.Itoa(len(n.data)))
}

func (ms *mockFTPSession) handleMLST(arg string) {
	if ms.srv.cfg.disableMLST {
		ms.reply(502, "MLST disabled")
		return
	}
	target := ms.resolve(arg)
	ms.srv.mu.RLock()
	n, ok := ms.srv.nodes[target]
	ms.srv.mu.RUnlock()
	if !ok {
		ms.reply(550, "Not found")
		return
	}
	name := path.Base(target)
	if target == "/" {
		name = "/"
	}
	line := formatMLSDLine(name, n)
	_, _ = fmt.Fprintf(ms.conn, "250-Listing %s\r\n %s\r\n250 End\r\n", target, line)
}

func (ms *mockFTPSession) handleList(arg string, mlsd bool) {
	// Strip optional "-a" flag if present.
	if strings.HasPrefix(arg, "-a") {
		arg = strings.TrimSpace(strings.TrimPrefix(arg, "-a"))
	}
	target := ms.resolve(arg)

	ms.srv.mu.RLock()
	dirNode, ok := ms.srv.nodes[target]
	if !ok || !dirNode.isDir {
		ms.srv.mu.RUnlock()
		ms.closeDataListener()
		ms.reply(550, "Directory not found")
		return
	}

	type childItem struct {
		name string
		node *mockFTPNode
	}
	var children []childItem
	for k, v := range ms.srv.nodes {
		if k == target {
			continue
		}
		if path.Dir(k) == target {
			cp := *v
			children = append(children, childItem{name: path.Base(k), node: &cp})
		}
	}
	extra := append([]string(nil), ms.srv.extraRaw[target]...)
	ms.srv.mu.RUnlock()

	sort.Slice(children, func(i, j int) bool { return children[i].name < children[j].name })

	dc, err := ms.acceptDataConn()
	if err != nil {
		ms.reply(425, "Failed to accept data connection")
		return
	}

	ms.reply(150, "Opening data connection")
	var buf bytes.Buffer
	for _, ch := range children {
		if mlsd {
			buf.WriteString(formatMLSDLine(ch.name, ch.node))
		} else {
			buf.WriteString(formatUnixListLine(ch.name, ch.node))
		}
		buf.WriteString("\r\n")
	}
	for _, raw := range extra {
		buf.WriteString(raw)
		buf.WriteString("\r\n")
	}
	_, _ = dc.Write(buf.Bytes())
	_ = dc.Close()
	ms.reply(226, "Transfer complete")
}

func formatMLSDLine(name string, n *mockFTPNode) string {
	ts := n.modTime.UTC().Format("20060102150405")
	if n.isDir {
		return fmt.Sprintf("type=dir;modify=%s; %s", ts, name)
	}
	return fmt.Sprintf("type=file;size=%d;modify=%s; %s", len(n.data), ts, name)
}

func formatUnixListLine(name string, n *mockFTPNode) string {
	ts := n.modTime.UTC().Format("Jan _2 15:04")
	switch {
	case n.isLink:
		return fmt.Sprintf("lrwxrwxrwx 1 user group 0 %s %s -> %s", ts, name, n.target)
	case n.isDir:
		return fmt.Sprintf("drwxr-xr-x 1 user group 0 %s %s", ts, name)
	default:
		return fmt.Sprintf("-rw-r--r-- 1 user group %d %s %s", len(n.data), ts, name)
	}
}

func (ms *mockFTPSession) handleRETR(arg string) {
	target := ms.resolve(arg)
	off := ms.restOffset
	ms.restOffset = 0

	ms.srv.mu.RLock()
	n, ok := ms.srv.nodes[target]
	var data []byte
	if ok && !n.isDir {
		data = bytes.Clone(n.data)
	}
	ms.srv.mu.RUnlock()

	if !ok || n.isDir {
		ms.closeDataListener()
		ms.reply(550, "File not found")
		return
	}

	dc, err := ms.acceptDataConn()
	if err != nil {
		ms.reply(425, "Failed to accept data connection")
		return
	}
	ms.reply(150, "Opening data connection")
	if off < int64(len(data)) {
		_, _ = dc.Write(data[off:])
	}
	_ = dc.Close()
	ms.reply(226, "Transfer complete")
}

func (ms *mockFTPSession) handleSTOR(arg string) {
	target := ms.resolve(arg)
	ms.restOffset = 0

	ms.srv.mu.RLock()
	parent := path.Dir(target)
	pn, ok := ms.srv.nodes[parent]
	parentOK := ok && pn.isDir
	ms.srv.mu.RUnlock()

	if !parentOK {
		ms.closeDataListener()
		ms.reply(550, "Parent directory does not exist")
		return
	}

	dc, err := ms.acceptDataConn()
	if err != nil {
		ms.reply(425, "Failed to accept data connection")
		return
	}
	ms.reply(150, "Opening data connection")
	payload, readErr := io.ReadAll(dc)
	_ = dc.Close()
	if readErr != nil {
		ms.reply(426, "Transfer aborted")
		return
	}

	ms.srv.mu.Lock()
	ms.srv.nodes[target] = &mockFTPNode{
		isDir:   false,
		data:    payload,
		modTime: time.Now().UTC(),
	}
	ms.srv.mu.Unlock()
	ms.reply(226, "Transfer complete")
}

func (ms *mockFTPSession) handleRNTO(arg string) {
	if ms.renameFrom == "" {
		ms.reply(503, "RNFR required first")
		return
	}
	src := ms.renameFrom
	ms.renameFrom = ""
	dst := ms.resolve(arg)

	ms.srv.mu.Lock()
	defer ms.srv.mu.Unlock()
	n, ok := ms.srv.nodes[src]
	if !ok {
		ms.reply(550, "Source not found")
		return
	}
	parent := path.Dir(dst)
	if pn, pok := ms.srv.nodes[parent]; !pok || !pn.isDir {
		ms.reply(550, "Destination parent missing")
		return
	}

	if n.isDir {
		prefix := src + "/"
		toMove := make(map[string]*mockFTPNode)
		for k, v := range ms.srv.nodes {
			if k == src || strings.HasPrefix(k, prefix) {
				toMove[k] = v
			}
		}
		for k, v := range toMove {
			delete(ms.srv.nodes, k)
			newKey := dst + strings.TrimPrefix(k, src)
			ms.srv.nodes[newKey] = v
		}
	} else {
		ms.srv.nodes[dst] = n
		delete(ms.srv.nodes, src)
	}
	ms.reply(250, "Renamed")
}
