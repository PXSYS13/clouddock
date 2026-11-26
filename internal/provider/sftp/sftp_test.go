package sftp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func TestSFTP_ProbeHostKey_ZeroAuthSent(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{
		username: "nas",
		password: "super-secret-password",
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return tr.DialContext(ctx, "probe-ep", network, addr)
	}

	keyType, fp, err := ProbeHostKey(ctx, dialFn, srv.addr)
	if err != nil {
		t.Fatalf("ProbeHostKey() error = %v", err)
	}
	if keyType != srv.hostKeyType {
		t.Fatalf("ProbeHostKey keyType = %q; want %q", keyType, srv.hostKeyType)
	}
	if fp != srv.hostKeyFP {
		t.Fatalf("ProbeHostKey fingerprint = %q; want %q", fp, srv.hostKeyFP)
	}
	if attempts := srv.AuthAttempts(); attempts != 0 {
		t.Fatalf("ProbeHostKey triggered %d auth attempts; want 0 (zero credentials sent)", attempts)
	}
	if tr.DialCount() != 1 {
		t.Fatalf("DialCount = %d; want 1", tr.DialCount())
	}
}

func TestSFTP_ContractSuite(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{
		username: "nas",
		password: "secret",
	})
	tr := newMockNetTransport()

	p, err := New(provider.EndpointConfig{
		ID:   "ep-sftp-1",
		Name: "Mock SFTP",
		Kind: domain.ProviderSFTP,
		Config: map[string]string{
			"host":                 srv.host,
			"port":                 srv.port,
			"username":             "nas",
			"host_key_type":        srv.hostKeyType,
			"host_key_fingerprint": srv.hostKeyFP,
		},
	}, domain.EndpointCredentials{Password: "secret"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ID() != "ep-sftp-1" {
		t.Fatalf("ID() = %q; want ep-sftp-1", p.ID())
	}
	if p.Kind() != domain.ProviderSFTP {
		t.Fatalf("Kind() = %q; want sftp", p.Kind())
	}
	wantHost := net.JoinHostPort(srv.host, srv.port)
	if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != wantHost {
		t.Fatalf("AllowedHosts() = %v; want [%s]", hosts, wantHost)
	}

	providertest.RunContractSuite(t, p)

	if tr.DialCount() == 0 {
		t.Fatal("expected all dials to route through NetTransport")
	}
}

func TestSFTP_HostKeySecurity(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{
		username: "nas",
		password: "secret",
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	t.Run("MissingFingerprintRejected", func(t *testing.T) {
		_, err := New(provider.EndpointConfig{
			ID: "ep-sftp-untrusted",
			Config: map[string]string{
				"host":     srv.host,
				"port":     srv.port,
				"username": "nas",
			},
		}, domain.EndpointCredentials{Password: "secret"}, tr)
		if !errors.Is(err, domain.ErrHostKeyUntrusted) {
			t.Fatalf("New() without fingerprint err = %v; want ErrHostKeyUntrusted", err)
		}

		// PinnedHostKeyCallback also fails closed independently when expectedFP is empty.
		cb := PinnedHostKeyCallback("", "")
		if err := cb(srv.addr, nil, nil); !errors.Is(err, domain.ErrHostKeyUntrusted) {
			t.Fatalf("PinnedHostKeyCallback('', '') err = %v; want ErrHostKeyUntrusted", err)
		}
	})

	t.Run("WrongFingerprintMismatch", func(t *testing.T) {
		p, err := New(provider.EndpointConfig{
			ID: "ep-sftp-mismatch",
			Config: map[string]string{
				"host":                 srv.host,
				"port":                 srv.port,
				"username":             "nas",
				"host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			},
		}, domain.EndpointCredentials{Password: "secret"}, tr)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = p.Close() }()

		err = p.Ping(ctx)
		if !errors.Is(err, domain.ErrHostKeyMismatch) {
			t.Fatalf("Ping() with wrong fingerprint err = %v; want ErrHostKeyMismatch", err)
		}
	})

	t.Run("WrongKeyTypeMismatch", func(t *testing.T) {
		p, err := New(provider.EndpointConfig{
			ID: "ep-sftp-type-mismatch",
			Config: map[string]string{
				"host":                 srv.host,
				"port":                 srv.port,
				"username":             "nas",
				"host_key_type":        "ssh-rsa",
				"host_key_fingerprint": srv.hostKeyFP,
			},
		}, domain.EndpointCredentials{Password: "secret"}, tr)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = p.Close() }()

		err = p.Ping(ctx)
		if !errors.Is(err, domain.ErrHostKeyMismatch) {
			t.Fatalf("Ping() with wrong key type err = %v; want ErrHostKeyMismatch", err)
		}
	})
}

func TestSFTP_PrivateKeyAuth(t *testing.T) {
	plainPEM, plainPub := generateTestED25519Key(t, "")
	encPEM, encPub := generateTestED25519Key(t, "passphrase-42")

	srv := startMockSFTPServer(t, mockSFTPConfig{
		username:       "keyuser",
		allowedPubKeys: []ssh.PublicKey{plainPub, encPub},
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	for _, tc := range []struct {
		name       string
		privKey    string
		passphrase string
	}{
		{name: "unencrypted_ed25519", privKey: plainPEM},
		{name: "encrypted_ed25519", privKey: encPEM, passphrase: "passphrase-42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(provider.EndpointConfig{
				ID: "ep-sftp-key-" + tc.name,
				Config: map[string]string{
					"host":                 srv.host,
					"port":                 srv.port,
					"username":             "keyuser",
					"host_key_type":        srv.hostKeyType,
					"host_key_fingerprint": srv.hostKeyFP,
				},
			}, domain.EndpointCredentials{
				PrivateKey: tc.privKey,
				Passphrase: tc.passphrase,
			}, tr)
			if err != nil {
				t.Fatalf("New(%s) error = %v", tc.name, err)
			}
			defer func() { _ = p.Close() }()

			if err := p.Ping(ctx); err != nil {
				t.Fatalf("Ping(%s) error = %v", tc.name, err)
			}
			content := []byte("private key authenticated content " + tc.name)
			rel := tc.name + "/hello.txt"
			if _, err := p.Put(ctx, rel, bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
				t.Fatalf("Put(%s) error = %v", tc.name, err)
			}
			rc, _, err := p.Open(ctx, rel, 0)
			if err != nil {
				t.Fatalf("Open(%s) error = %v", tc.name, err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, content) {
				t.Fatalf("content mismatch: got %q want %q", got, content)
			}
		})
	}
}

func TestSFTP_RangeReadMoveRecursiveDeleteAndReconnect(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{
		username: "nas",
		password: "pw",
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	p, err := New(provider.EndpointConfig{
		ID: "ep-sftp-ops",
		Config: map[string]string{
			"host":                 srv.host,
			"port":                 srv.port,
			"username":             "nas",
			"root_prefix":          "backups/vol1",
			"host_key_fingerprint": srv.hostKeyFP,
		},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	entry, err := p.Put(ctx, "dir1/sub/file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantHash,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != wantHash {
		t.Fatalf("Put SHA256 = %q; want %q", entry.Hashes.SHA256, wantHash)
	}

	// Overwrite=false fails with ErrAlreadyExists.
	if _, err := p.Put(ctx, "dir1/sub/file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// Bad ExpectedSHA256 fails and removes temp file.
	if _, err := p.Put(ctx, "dir1/sub/bad.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("f", 64),
	}); err == nil {
		t.Fatal("Put with bad ExpectedSHA256 succeeded; want error")
	}
	if _, err := p.Stat(ctx, "dir1/sub/bad.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat bad.bin err = %v; want ErrNotFound", err)
	}

	// Range read with offset > 0.
	rc, st, err := p.Open(ctx, "dir1/sub/file.bin", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "ABCDEFGHIJKLMNOPQRSTUVWXYZ" || st.Size != int64(len(payload)) {
		t.Fatalf("range read got %q size %d", got, st.Size)
	}

	// List with MaxDepth=1 returns only top-level "dir1".
	depth1, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List MaxDepth=1 error = %v", err)
	}
	if len(depth1) != 1 || depth1[0].Path != "dir1" {
		t.Fatalf("List MaxDepth=1 = %+v; want [dir1]", depth1)
	}

	// Move file and overwrite an existing destination via PosixRename/Rename.
	if _, err := p.Put(ctx, "dest/target.bin", bytes.NewReader([]byte("old")), 3, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put dest error = %v", err)
	}
	if err := p.Move(ctx, "dir1/sub/file.bin", "dest/target.bin"); err != nil {
		t.Fatalf("Move overwrite error = %v", err)
	}
	if _, err := p.Stat(ctx, "dir1/sub/file.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat old path after Move err = %v; want ErrNotFound", err)
	}
	rc2, _, err := p.Open(ctx, "dest/target.bin", 0)
	if err != nil {
		t.Fatalf("Open moved target error = %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(got2, payload) {
		t.Fatalf("moved target content mismatch: got %q", got2)
	}

	// Drop SSH connection and confirm automatic reconnect works.
	srv.DropConnections()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping after dropped connection failed: %v", err)
	}

	// Non-recursive delete on non-empty directory must fail; recursive delete must succeed.
	if err := p.Delete(ctx, "dest", false); err == nil {
		t.Fatal("Delete non-empty dir with recursive=false succeeded; want error")
	}
	if err := p.Delete(ctx, "dest", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "dest"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}
}

func TestSFTP_ValidationAndEdgeCases(t *testing.T) {
	tr := newMockNetTransport()
	ctx := context.Background()

	// ProbeHostKey input checks.
	if _, _, err := ProbeHostKey(ctx, nil, "127.0.0.1:22"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ProbeHostKey nil dial err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := ProbeHostKey(ctx, func(ctx context.Context, n, a string) (net.Conn, error) {
		return tr.DialContext(ctx, "p", n, a)
	}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("ProbeHostKey empty addr err = %v; want ErrInvalidInput", err)
	}
	if err := PinnedHostKeyCallback("", "SHA256:abc")("host", nil, nil); !errors.Is(err, domain.ErrHostKeyMismatch) {
		t.Fatalf("PinnedHostKeyCallback nil key err = %v; want ErrHostKeyMismatch", err)
	}

	// Constructor validation checks.
	baseCfg := func() map[string]string {
		return map[string]string{
			"host":                 "127.0.0.1",
			"port":                 "22",
			"username":             "nas",
			"host_key_fingerprint": "SHA256:test",
		}
	}
	if _, err := New(provider.EndpointConfig{Config: baseCfg()}, domain.EndpointCredentials{Password: "pw"}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil transport err = %v; want ErrInvalidInput", err)
	}
	c := baseCfg()
	c["host"] = ""
	if _, err := New(provider.EndpointConfig{Config: c}, domain.EndpointCredentials{Password: "pw"}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty host err = %v; want ErrInvalidInput", err)
	}
	c = baseCfg()
	c["port"] = "70000"
	if _, err := New(provider.EndpointConfig{Config: c}, domain.EndpointCredentials{Password: "pw"}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad port err = %v; want ErrInvalidInput", err)
	}
	c = baseCfg()
	c["username"] = ""
	if _, err := New(provider.EndpointConfig{Config: c}, domain.EndpointCredentials{Password: "pw"}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty username err = %v; want ErrInvalidInput", err)
	}
	c = baseCfg()
	c["root_prefix"] = "../bad"
	if _, err := New(provider.EndpointConfig{Config: c}, domain.EndpointCredentials{Password: "pw"}, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("bad root_prefix err = %v; want ErrPathTraversal", err)
	}
	if _, err := New(provider.EndpointConfig{Config: baseCfg()}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty creds err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{Config: baseCfg()}, domain.EndpointCredentials{PrivateKey: "not-a-key"}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid private key err = %v; want ErrInvalidInput", err)
	}

	// normalizeRootPrefix variations.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ""},
		{"/", "/"},
		{"/nas/share/", "/nas/share"},
		{"nas/share/", "nas/share"},
	} {
		got, err := normalizeRootPrefix(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("normalizeRootPrefix(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}

	// Live server edge cases.
	srv := startMockSFTPServer(t, mockSFTPConfig{username: "nas", password: "pw"})
	p, err := New(provider.EndpointConfig{
		ID: "ep-sftp-edge",
		Config: map[string]string{
			"host":                 srv.host,
			"port":                 srv.port,
			"username":             "nas",
			"host_key_fingerprint": srv.hostKeyFP,
		},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if st, err := p.Stat(ctx, ""); err != nil || !st.IsDir {
		t.Fatalf("Stat root = %+v, %v", st, err)
	}
	if err := p.MkdirAll(ctx, "d1/d2"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := p.Delete(ctx, "d1/d2", false); err != nil {
		t.Fatalf("Delete empty dir non-recursive error = %v", err)
	}
	if _, err := p.Put(ctx, "f.txt", bytes.NewReader([]byte("hello")), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put f.txt error = %v", err)
	}
	if _, err := p.List(ctx, "f.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List file err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.List(ctx, "missing-dir", provider.ListOptions{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("List missing dir err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "f.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "d1", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open missing err = %v; want ErrNotFound", err)
	}
	if _, err := p.Put(ctx, "", bytes.NewReader(nil), 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put empty path err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", false); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete root err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "missing.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete missing err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "", "x"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move empty src err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "missing.txt", "x"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move missing src err = %v; want ErrNotFound", err)
	}
	if err := p.Move(ctx, "f.txt", "f.txt"); err != nil {
		t.Fatalf("Move same path error = %v", err)
	}
	if _, err := p.List(ctx, "../escape", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List traversal err = %v; want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "../escape", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete traversal err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "f.txt", "../escape"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move traversal err = %v; want ErrPathTraversal", err)
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := p.Ping(ctx); err == nil {
		t.Fatal("Ping() after Close() succeeded; want error")
	}

	// Auth failure with wrong password.
	pWrong, err := New(provider.EndpointConfig{
		ID: "ep-sftp-wrongpw",
		Config: map[string]string{
			"host":                 srv.host,
			"port":                 srv.port,
			"username":             "nas",
			"host_key_fingerprint": srv.hostKeyFP,
		},
	}, domain.EndpointCredentials{Password: "wrong-password"}, tr)
	if err != nil {
		t.Fatalf("New wrongpw error = %v", err)
	}
	defer func() { _ = pWrong.Close() }()
	if err := pWrong.Ping(ctx); err == nil {
		t.Fatal("Ping with wrong password succeeded; want error")
	}
}

type cancelAfterReader struct {
	data   []byte
	offset int
	cancel context.CancelFunc
}

func (c *cancelAfterReader) Read(p []byte) (int, error) {
	if c.offset >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.offset:min(c.offset+4, len(c.data))])
	c.offset += n
	if c.cancel != nil {
		c.cancel()
	}
	return n, nil
}

func TestSFTP_PutNilReaderCtxCancelAndDropOnConnError(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{username: "nas", password: "pw"})
	tr := newMockNetTransport()
	ctx := context.Background()

	p, err := New(provider.EndpointConfig{
		ID: "ep-sftp-drop",
		Config: map[string]string{
			"host":                 srv.host,
			"port":                 srv.port,
			"username":             "nas",
			"host_key_fingerprint": srv.hostKeyFP,
		},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if _, err := p.Put(ctx, "nil.bin", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}

	// Mid-copy context cancellation must abort Put cleanly.
	cancelCtx, cancel := context.WithCancel(ctx)
	r := &cancelAfterReader{data: bytes.Repeat([]byte("A"), 64), cancel: cancel}
	if _, err := p.Put(cancelCtx, "cancelled.bin", r, 64, provider.PutOptions{Overwrite: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put(mid-cancel) err = %v; want context.Canceled", err)
	}
	if _, err := p.Stat(ctx, "cancelled.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("cancelled.bin should not exist, Stat err = %v", err)
	}

	// Ensure dead cached client is dropped on Put error (e.g. Overwrite=false Lstat) so next call reconnects.
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("initial Ping error = %v", err)
	}
	srv.DropConnections()
	_, putErr := p.Put(ctx, "after-drop.bin", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: false})
	if putErr == nil {
		t.Fatal("expected Put on dropped SSH connection to fail")
	}
	sp := p.(*Provider)
	sp.mu.Lock()
	cachedAfterErr := sp.client
	sp.mu.Unlock()
	if cachedAfterErr != nil {
		t.Fatal("expected dead cached SFTP client to be dropped on Put connection error")
	}
	if _, err := p.Put(ctx, "after-drop.bin", strings.NewReader("abc"), 3, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put after client drop failed to reconnect: %v", err)
	}
}
