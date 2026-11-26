package ftp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
	"github.com/PXSYS13/clouddock/internal/security"
)

func TestFTP_ContractSuite(t *testing.T) {
	srv := startMockFTPServer(t, mockFTPConfig{
		username: "nasuser",
		password: "secret",
	})
	tr := newMockNetTransport()

	p, err := New(provider.EndpointConfig{
		ID:   "ep-ftp-1",
		Name: "Mock FTP",
		Kind: domain.ProviderFTP,
		Config: map[string]string{
			"host":                     srv.host,
			"port":                     srv.port,
			"username":                 "nasuser",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "secret"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.ID() != "ep-ftp-1" {
		t.Fatalf("ID() = %q; want ep-ftp-1", p.ID())
	}
	if p.Kind() != domain.ProviderFTP {
		t.Fatalf("Kind() = %q; want ftp", p.Kind())
	}
	if hosts := p.AllowedHosts(); len(hosts) != 1 || hosts[0] != srv.host {
		t.Fatalf("AllowedHosts() = %v; want [%s]", hosts, srv.host)
	}
	if p.Capabilities().SupportsQuota {
		t.Fatal("SupportsQuota = true; want false for FTP")
	}

	providertest.RunContractSuite(t, p)

	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota() error = %v", err)
	}
	if q.TotalBytes != -1 || q.FreeBytes != -1 {
		t.Fatalf("Quota() = %+v; want TotalBytes=-1 FreeBytes=-1", q)
	}
	if tr.DialCount() == 0 {
		t.Fatal("expected all dials to route through NetTransport")
	}
}

func TestFTP_PlaintextRejectedByDefault(t *testing.T) {
	tr := newMockNetTransport()

	cases := []struct {
		name string
		cfg  map[string]string
	}{
		{
			name: "missing allow_insecure_plaintext",
			cfg: map[string]string{
				"host":     "127.0.0.1",
				"tls_mode": "none",
			},
		},
		{
			name: "allow_insecure_plaintext false",
			cfg: map[string]string{
				"host":                     "127.0.0.1",
				"tls_mode":                 "none",
				"allow_insecure_plaintext": "false",
			},
		},
		{
			name: "unsupported tls_mode",
			cfg: map[string]string{
				"host":     "127.0.0.1",
				"tls_mode": "bogus",
			},
		},
		{
			name: "invalid pinned_cert_sha256",
			cfg: map[string]string{
				"host":               "127.0.0.1",
				"tls_mode":           "explicit",
				"pinned_cert_sha256": "not-valid-hex",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(provider.EndpointConfig{
				ID:     "ep-bad",
				Config: tc.cfg,
			}, domain.EndpointCredentials{}, tr)
			if err == nil {
				t.Fatalf("New(%s) succeeded; want error", tc.name)
			}
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("New(%s) err = %v; want ErrInvalidInput", tc.name, err)
			}
		})
	}
}

func TestFTP_ExplicitFTPS_AndCertPinning(t *testing.T) {
	cert, certHex := newSelfSignedCert(t)
	srv := startMockFTPServer(t, mockFTPConfig{
		username:  "ftpsuser",
		password:  "ftpspass",
		tlsConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	// Matching pinned certificate SHA-256 succeeds for control + data connections.
	p, err := New(provider.EndpointConfig{
		ID:   "ep-ftps-exp",
		Kind: domain.ProviderFTPS,
		Config: map[string]string{
			"host":               srv.host,
			"port":               srv.port,
			"username":           "ftpsuser",
			"tls_mode":           "explicit",
			"pinned_cert_sha256": "sha256:" + certHex,
		},
	}, domain.EndpointCredentials{Password: "ftpspass"}, tr)
	if err != nil {
		t.Fatalf("New explicit FTPS error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Explicit FTPS Ping error = %v", err)
	}
	payload := []byte("encrypted explicit FTPS data channel payload")
	if _, err := p.Put(ctx, "secure/file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Explicit FTPS Put error = %v", err)
	}
	rc, _, err := p.Open(ctx, "secure/file.bin", 0)
	if err != nil {
		t.Fatalf("Explicit FTPS Open error = %v", err)
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Explicit FTPS Open mismatch: got %q err %v", got, readErr)
	}

	// Wrong certificate pin must fail TLS verification.
	badPin := strings.Repeat("a", 64)
	if badPin == certHex {
		badPin = strings.Repeat("b", 64)
	}
	pBad, err := New(provider.EndpointConfig{
		ID: "ep-ftps-badpin",
		Config: map[string]string{
			"host":               srv.host,
			"port":               srv.port,
			"username":           "ftpsuser",
			"tls_mode":           "explicit",
			"pinned_cert_sha256": badPin,
		},
	}, domain.EndpointCredentials{Password: "ftpspass"}, tr)
	if err != nil {
		t.Fatalf("New bad pin error = %v", err)
	}
	defer func() { _ = pBad.Close() }()

	if err := pBad.Ping(ctx); err == nil {
		t.Fatal("Ping with mismatched cert pin succeeded; want TLS error")
	}
}

func TestFTP_ImplicitFTPS(t *testing.T) {
	cert, certHex := newSelfSignedCert(t)
	srv := startMockFTPServer(t, mockFTPConfig{
		username:    "impuser",
		password:    "imppass",
		tlsConfig:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		implicitTLS: true,
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	p, err := New(provider.EndpointConfig{
		ID: "ep-ftps-imp",
		Config: map[string]string{
			"host":               srv.host,
			"port":               srv.port,
			"username":           "impuser",
			"tls_mode":           "implicit",
			"pinned_cert_sha256": certHex,
		},
	}, domain.EndpointCredentials{Password: "imppass"}, tr)
	if err != nil {
		t.Fatalf("New implicit FTPS error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Implicit FTPS Ping error = %v", err)
	}
	payload := []byte("implicit ftps payload")
	if _, err := p.Put(ctx, "imp.txt", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Implicit FTPS Put error = %v", err)
	}
	rc, _, err := p.Open(ctx, "imp.txt", 0)
	if err != nil {
		t.Fatalf("Implicit FTPS Open error = %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("Implicit FTPS payload mismatch: got %q want %q", got, payload)
	}
}

func TestFTP_AuthFailure(t *testing.T) {
	srv := startMockFTPServer(t, mockFTPConfig{
		username: "admin",
		password: "correct-password",
	})
	tr := newMockNetTransport()

	p, err := New(provider.EndpointConfig{
		ID: "ep-ftp-auth",
		Config: map[string]string{
			"host":                     srv.host,
			"port":                     srv.port,
			"username":                 "admin",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "wrong-password"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if err := p.Ping(context.Background()); err == nil {
		t.Fatal("Ping() with wrong password succeeded; want error")
	}
}

func TestFTP_RangeReadMoveDeleteConcurrentAndReconnect(t *testing.T) {
	srv := startMockFTPServer(t, mockFTPConfig{
		username: "user",
		password: "pw",
	})
	tr := newMockNetTransport()
	ctx := context.Background()

	p, err := New(provider.EndpointConfig{
		ID: "ep-ftp-ops",
		Config: map[string]string{
			"host":                     srv.host,
			"port":                     srv.port,
			"username":                 "user",
			"root_prefix":              "/nas/backups",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "pw"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	data := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	sum := sha256.Sum256(data)
	wantHash := hex.EncodeToString(sum[:])

	entry, err := p.Put(ctx, "a/b/data.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: wantHash,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != wantHash {
		t.Fatalf("Put hash = %q; want %q", entry.Hashes.SHA256, wantHash)
	}

	// Overwrite=false must fail with ErrAlreadyExists.
	if _, err := p.Put(ctx, "a/b/data.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put Overwrite=false err = %v; want ErrAlreadyExists", err)
	}

	// ExpectedSHA256 mismatch must reject and clean up.
	if _, err := p.Put(ctx, "a/b/corrupt.txt", bytes.NewReader(data), int64(len(data)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatal("Put with bad ExpectedSHA256 succeeded; want error")
	}
	if _, err := p.Stat(ctx, "a/b/corrupt.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("corrupt file should be cleaned up, Stat err = %v", err)
	}

	// Range read (offset > 0).
	rc, _, err := p.Open(ctx, "a/b/data.txt", 10)
	if err != nil {
		t.Fatalf("Open(offset=10) error = %v", err)
	}
	partial, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(partial) != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("range read = %q; want abcdefghijklmnopqrstuvwxyz", partial)
	}

	// Concurrent Open calls must not corrupt control channel.
	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _, openErr := p.Open(ctx, "a/b/data.txt", int64(idx))
			if openErr != nil {
				errCh <- openErr
				return
			}
			got, readErr := io.ReadAll(r)
			closeErr := r.Close()
			if readErr != nil {
				errCh <- readErr
				return
			}
			if closeErr != nil {
				errCh <- closeErr
				return
			}
			if !bytes.Equal(got, data[idx:]) {
				errCh <- errors.New("concurrent read content mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent Open failed: %v", e)
	}

	// MaxDepth=1 should return only "a", not "a/b" or "a/b/data.txt".
	depth1, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 1})
	if err != nil {
		t.Fatalf("List MaxDepth=1 error = %v", err)
	}
	if len(depth1) != 1 || depth1[0].Path != "a" {
		t.Fatalf("List MaxDepth=1 = %+v; want [a]", depth1)
	}

	// Move file into new nested directory.
	if err := p.Move(ctx, "a/b/data.txt", "moved/sub/renamed.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "a/b/data.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat old moved path err = %v; want ErrNotFound", err)
	}
	if st, err := p.Stat(ctx, "moved/sub/renamed.txt"); err != nil || st.Size != int64(len(data)) {
		t.Fatalf("Stat moved path = %+v, %v", st, err)
	}

	// Auto-reconnect after server forcibly drops control connection.
	srv.DropConnections()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping after connection drop failed: %v", err)
	}

	// Non-recursive delete of non-empty dir must fail; recursive delete must succeed.
	if err := p.Delete(ctx, "moved", false); err == nil {
		t.Fatal("Delete non-empty dir with recursive=false succeeded; want error")
	}
	if err := p.Delete(ctx, "moved", true); err != nil {
		t.Fatalf("Delete recursive error = %v", err)
	}
	if _, err := p.Stat(ctx, "moved"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive delete err = %v; want ErrNotFound", err)
	}
}

func TestFTP_TraversalAndSymlinkSkipped(t *testing.T) {
	// Disable MLST so server uses Unix LIST format supporting EntryTypeLink.
	srv := startMockFTPServer(t, mockFTPConfig{
		username:    "u",
		password:    "p",
		disableMLST: true,
	})
	srv.addSymlink("/escape-link", "/etc/passwd")
	srv.addExtraRawLine("/", "-rw-r--r-- 1 user group 10 May 10 12:30 ../malicious.txt")
	srv.addExtraRawLine("/", "-rw-r--r-- 1 user group 10 May 10 12:30 CON")

	tr := newMockNetTransport()
	ctx := context.Background()

	p, err := New(provider.EndpointConfig{
		ID: "ep-ftp-sec",
		Config: map[string]string{
			"host":                     srv.host,
			"port":                     srv.port,
			"username":                 "u",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "p"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = p.Close() }()

	if _, err := p.Put(ctx, "safe.txt", bytes.NewReader([]byte("ok")), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put safe.txt error = %v", err)
	}

	// Stat on symlink must return ErrNotFound.
	if _, err := p.Stat(ctx, "escape-link"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(symlink) err = %v; want ErrNotFound", err)
	}

	// List must skip symlinks and invalid/traversal entry names.
	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "safe.txt" {
		t.Fatalf("List entries = %+v; want only [safe.txt]", entries)
	}

	// Direct traversal paths must be rejected with ErrPathTraversal.
	if _, err := p.List(ctx, "../secret", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List traversal err = %v; want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "..\\evil", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete traversal err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "safe.txt", "../outside.txt"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move traversal err = %v; want ErrPathTraversal", err)
	}
}

func TestFTP_ValidationAndEdgeCases(t *testing.T) {
	tr := newMockNetTransport()

	// Constructor validation cases.
	if _, err := New(provider.EndpointConfig{Config: map[string]string{"host": "127.0.0.1"}}, domain.EndpointCredentials{}, nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("nil transport err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{Config: map[string]string{}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty host err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{Config: map[string]string{"host": "127.0.0.1", "port": "99999"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad port err = %v; want ErrInvalidInput", err)
	}
	if _, err := New(provider.EndpointConfig{Config: map[string]string{"host": "127.0.0.1", "root_prefix": "../escape"}}, domain.EndpointCredentials{}, tr); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("bad root_prefix err = %v; want ErrPathTraversal", err)
	}

	srv := startMockFTPServer(t, mockFTPConfig{username: "u", password: "p"})
	p, err := New(provider.EndpointConfig{
		ID: "ep-ftp-edge",
		Config: map[string]string{
			"host":                     srv.host,
			"port":                     srv.port,
			"username":                 "u",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "p"}, tr)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx := context.Background()
	if st, err := p.Stat(ctx, ""); err != nil || !st.IsDir {
		t.Fatalf("Stat root = %+v, %v", st, err)
	}
	if err := p.MkdirAll(ctx, "empty/nested"); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := p.MkdirAll(ctx, "empty/nested"); err != nil {
		t.Fatalf("MkdirAll idempotent error = %v", err)
	}
	if err := p.Delete(ctx, "empty/nested", false); err != nil {
		t.Fatalf("Delete empty dir non-recursive error = %v", err)
	}
	if _, err := p.Put(ctx, "f.txt", bytes.NewReader([]byte("abc")), 3, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put f.txt error = %v", err)
	}
	if err := p.MkdirAll(ctx, "f.txt"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll on existing file err = %v; want ErrAlreadyExists", err)
	}
	if _, err := p.List(ctx, "f.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List file err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.List(ctx, "no-such-dir", provider.ListOptions{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("List missing dir err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open root err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "f.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open negative offset err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "empty", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open dir err = %v; want ErrInvalidInput", err)
	}
	rcEOF, _, err := p.Open(ctx, "f.txt", 100)
	if err != nil {
		t.Fatalf("Open past EOF error = %v", err)
	}
	eofBytes, _ := io.ReadAll(rcEOF)
	_ = rcEOF.Close()
	if len(eofBytes) != 0 {
		t.Fatalf("Open past EOF returned %d bytes; want 0", len(eofBytes))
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

	// Zero-byte upload check.
	zeroEntry, err := p.Put(ctx, "zero.bin", bytes.NewReader(nil), 0, provider.PutOptions{Overwrite: true})
	if err != nil || zeroEntry.Size != 0 {
		t.Fatalf("Put zero-byte = %+v, %v", zeroEntry, err)
	}

	// Close is idempotent and subsequent operations fail.
	if err := p.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := p.Ping(ctx); err == nil {
		t.Fatal("Ping() after Close() succeeded; want error")
	}
}

func TestFTP_ImplicitDefaultPort990_NetGuardDomainPASV_AndPutConcurrency(t *testing.T) {
	tr := newMockNetTransport()

	// Implicit FTPS without explicit port must default to 990; explicit defaults to 21.
	pImp, err := New(provider.EndpointConfig{
		ID: "ep-imp-port",
		Config: map[string]string{
			"host":     "ftp.example.com",
			"tls_mode": "implicit",
		},
	}, domain.EndpointCredentials{}, tr)
	if err != nil {
		t.Fatalf("New implicit error = %v", err)
	}
	if fp := pImp.(*Provider); fp.port != "990" || fp.addr != "ftp.example.com:990" {
		t.Fatalf("implicit default port/addr = %s / %s; want 990 / ftp.example.com:990", fp.port, fp.addr)
	}
	if hosts := pImp.AllowedHosts(); len(hosts) != 1 || hosts[0] != "ftp.example.com" {
		t.Fatalf("implicit AllowedHosts = %v; want [ftp.example.com]", hosts)
	}
	_ = pImp.Close()

	pExp, err := New(provider.EndpointConfig{
		ID: "ep-exp-port",
		Config: map[string]string{
			"host":     "ftp.example.com",
			"tls_mode": "explicit",
		},
	}, domain.EndpointCredentials{}, tr)
	if err != nil {
		t.Fatalf("New explicit error = %v", err)
	}
	if fp := pExp.(*Provider); fp.port != "21" || fp.addr != "ftp.example.com:21" {
		t.Fatalf("explicit default port/addr = %s / %s; want 21 / ftp.example.com:21", fp.port, fp.addr)
	}
	_ = pExp.Close()

	// Domain-named FTP server ("localhost") routed through real NetGuard with bare host allowlist.
	srv := startMockFTPServer(t, mockFTPConfig{username: "u", password: "p"})
	ng, err := security.NewNetGuard("", nil)
	if err != nil {
		t.Fatalf("NewNetGuard error = %v", err)
	}
	defer ng.Close()

	pDom, err := New(provider.EndpointConfig{
		ID: "ep-ftp-domain",
		Config: map[string]string{
			"host":                     "localhost",
			"port":                     srv.port,
			"username":                 "u",
			"tls_mode":                 "none",
			"allow_insecure_plaintext": "true",
		},
	}, domain.EndpointCredentials{Password: "p"}, ng)
	if err != nil {
		t.Fatalf("New domain FTP error = %v", err)
	}
	defer func() { _ = pDom.Close() }()

	ng.SyncEndpointRules("ep-ftp-domain", pDom.AllowedHosts(), true)

	ctx := context.Background()
	if err := pDom.Ping(ctx); err != nil {
		t.Fatalf("domain FTP Ping via NetGuard error = %v", err)
	}

	// Put nil reader rejected.
	if _, err := pDom.Put(ctx, "nil.txt", nil, 0, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v; want ErrInvalidInput", err)
	}

	// Put without MFMT must Stat after upload and return real server mtime, NOT the requested old opts.ModTime.
	oldMod := time.Date(2001, 1, 2, 3, 4, 5, 0, time.UTC)
	entry, err := pDom.Put(ctx, "mtime.txt", strings.NewReader("hello"), 5, provider.PutOptions{
		Overwrite: true,
		ModTime:   oldMod,
	})
	if err != nil {
		t.Fatalf("Put through NetGuard error = %v", err)
	}
	if entry.ModTime.Year() == 2001 {
		t.Fatalf("Put returned unapplied opts.ModTime %v instead of real server mtime", entry.ModTime)
	}
	if time.Since(entry.ModTime) > 10*time.Second {
		t.Fatalf("Put ModTime = %v; expected recent server mtime", entry.ModTime)
	}

	// Put uses dedicated session and does not hold p.mu across blocking uploads.
	pr, pw := io.Pipe()
	putDone := make(chan error, 1)
	go func() {
		_, putErr := pDom.Put(ctx, "blocking.txt", pr, -1, provider.PutOptions{Overwrite: true})
		putDone <- putErr
	}()
	// Write a partial chunk to ensure STOR is actively blocked reading from pr.
	_, _ = pw.Write([]byte("part1-"))

	pingDone := make(chan error, 1)
	go func() {
		pingDone <- pDom.Ping(ctx)
	}()
	select {
	case pingErr := <-pingDone:
		if pingErr != nil {
			t.Fatalf("concurrent Ping during active Put failed: %v", pingErr)
		}
	case <-time.After(3 * time.Second):
		_ = pw.CloseWithError(errors.New("timeout"))
		t.Fatal("Ping blocked while Put was in progress (p.mu held across upload)")
	}
	_, _ = pw.Write([]byte("part2"))
	_ = pw.Close()
	if putErr := <-putDone; putErr != nil {
		t.Fatalf("blocking Put failed: %v", putErr)
	}

	// Context cancellation stops countingReader during Put.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := pDom.Put(cancelCtx, "cancelled.txt", strings.NewReader("data"), 4, provider.PutOptions{Overwrite: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put with cancelled ctx err = %v; want context.Canceled", err)
	}
	// Also test countingReader directly when ctx cancels mid-read.
	midCtx, midCancel := context.WithCancel(ctx)
	cr := &countingReader{ctx: midCtx, r: strings.NewReader("abcdef")}
	buf := make([]byte, 3)
	if n, err := cr.Read(buf); err != nil || n != 3 {
		t.Fatalf("first countingReader.Read = %d, %v", n, err)
	}
	midCancel()
	if _, err := cr.Read(buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled countingReader.Read err = %v; want context.Canceled", err)
	}
}
