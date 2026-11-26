package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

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

type mockSFTPConfig struct {
	username       string
	password       string
	allowedPubKeys []ssh.PublicKey
	rootDir        string
}

type mockSFTPServer struct {
	listener    net.Listener
	host        string
	port        string
	addr        string
	rootDir     string
	hostKeyType string
	hostKeyFP   string
	sshCfg      *ssh.ServerConfig

	authAttempts atomic.Int64
	connsMu      sync.Mutex
	conns        map[net.Conn]struct{}
	closed       atomic.Bool
	wg           sync.WaitGroup
}

func generateTestED25519Key(t *testing.T, passphrase string) (pemData string, pub ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return string(pem.EncodeToMemory(block)), signer.PublicKey()
}

func startMockSFTPServer(t *testing.T, cfg mockSFTPConfig) *mockSFTPServer {
	t.Helper()

	if cfg.rootDir == "" {
		cfg.rootDir = t.TempDir()
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host ed25519 key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("create host signer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock sftp: %v", err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split addr: %v", err)
	}

	srv := &mockSFTPServer{
		listener:    ln,
		host:        host,
		port:        port,
		addr:        ln.Addr().String(),
		rootDir:     cfg.rootDir,
		hostKeyType: hostSigner.PublicKey().Type(),
		hostKeyFP:   ssh.FingerprintSHA256(hostSigner.PublicKey()),
		conns:       make(map[net.Conn]struct{}),
	}

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			srv.authAttempts.Add(1)
			if cfg.password != "" && c.User() == cfg.username && subtle.ConstantTimeCompare(pass, []byte(cfg.password)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid credentials")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			srv.authAttempts.Add(1)
			if c.User() != cfg.username {
				return nil, errors.New("unknown user")
			}
			gotBytes := key.Marshal()
			for _, allowed := range cfg.allowedPubKeys {
				if subtle.ConstantTimeCompare(gotBytes, allowed.Marshal()) == 1 {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("unauthorized public key")
		},
	}
	sshCfg.AddHostKey(hostSigner)
	srv.sshCfg = sshCfg

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.trackConn(conn)
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer srv.untrackConn(c)
				srv.handleConn(c)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		srv.Close()
	})
	return srv
}

func (s *mockSFTPServer) AuthAttempts() int64 {
	return s.authAttempts.Load()
}

func (s *mockSFTPServer) Close() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.listener.Close()
	s.DropConnections()
	s.wg.Wait()
}

func (s *mockSFTPServer) DropConnections() {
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

func (s *mockSFTPServer) trackConn(c net.Conn) {
	s.connsMu.Lock()
	s.conns[c] = struct{}{}
	s.connsMu.Unlock()
}

func (s *mockSFTPServer) untrackConn(c net.Conn) {
	s.connsMu.Lock()
	delete(s.conns, c)
	s.connsMu.Unlock()
	_ = c.Close()
}

func (s *mockSFTPServer) handleConn(rawConn net.Conn) {
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshCfg)
	if err != nil {
		return
	}
	defer func() { _ = sshConn.Close() }()

	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		s.wg.Add(1)
		go func(channel ssh.Channel, in <-chan *ssh.Request) {
			defer s.wg.Done()
			defer func() { _ = channel.Close() }()

			for req := range in {
				if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
					_ = req.Reply(true, nil)
					server, srvErr := pkgsftp.NewServer(channel, pkgsftp.WithServerWorkingDirectory(s.rootDir))
					if srvErr != nil {
						return
					}
					if serveErr := server.Serve(); serveErr != nil && !errors.Is(serveErr, io.EOF) {
						return
					}
					return
				}
				_ = req.Reply(false, nil)
			}
		}(ch, requests)
	}
}
