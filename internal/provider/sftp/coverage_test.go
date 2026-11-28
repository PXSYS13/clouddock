package sftp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
)

func newLiveTestProvider(t *testing.T, srv *mockSFTPServer, rootPrefix string) *Provider {
	t.Helper()
	cfg := map[string]string{
		"host":                 srv.host,
		"port":                 srv.port,
		"username":             "nas",
		"host_key_fingerprint": srv.hostKeyFP,
	}
	if rootPrefix != "" {
		cfg["root_prefix"] = rootPrefix
	}
	sp, err := New(provider.EndpointConfig{ID: "ep-cov", Config: cfg}, domain.EndpointCredentials{Password: "pw"}, newMockNetTransport())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	p, ok := sp.(*Provider)
	if !ok {
		t.Fatalf("New() returned %T, want *Provider", sp)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestClampUint64ToInt64(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   uint64
		want int64
	}{
		{in: 0, want: 0},
		{in: 1 << 40, want: 1 << 40},
		{in: math.MaxInt64, want: math.MaxInt64},
		{in: math.MaxInt64 + 1, want: math.MaxInt64},
		{in: math.MaxUint64, want: math.MaxInt64},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.in), func(t *testing.T) {
			t.Parallel()
			if got := clampUint64ToInt64(tc.in); got != tc.want {
				t.Fatalf("clampUint64ToInt64(%d) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestCfgValueNilMap(t *testing.T) {
	t.Parallel()

	if got := cfgValue(nil, "host"); got != "" {
		t.Fatalf("cfgValue(nil) = %q, want empty", got)
	}
	if got := cfgValue(map[string]string{"host": "nas"}, "host"); got != "nas" {
		t.Fatalf("cfgValue = %q, want nas", got)
	}
}

func TestSFTPErrorMapping(t *testing.T) {
	t.Parallel()

	noSuchFile := &pkgsftp.StatusError{Code: uint32(pkgsftp.ErrSSHFxNoSuchFile)}
	permDenied := &pkgsftp.StatusError{Code: uint32(pkgsftp.ErrSSHFxPermissionDenied)}
	plain := errors.New("boom")

	tests := []struct {
		name        string
		err         error
		wantNotEx   bool
		wantExists  bool
		wantMapped  error
		wantMapSelf bool
	}{
		{name: "nil", err: nil},
		{name: "os not exist", err: os.ErrNotExist, wantNotEx: true, wantMapped: domain.ErrNotFound},
		{name: "fx no such file", err: pkgsftp.ErrSSHFxNoSuchFile, wantNotEx: true, wantMapped: domain.ErrNotFound},
		{name: "status no such file", err: fmt.Errorf("wrap: %w", noSuchFile), wantNotEx: true, wantMapped: domain.ErrNotFound},
		{name: "status permission", err: permDenied, wantMapSelf: true},
		{name: "os exist", err: os.ErrExist, wantExists: true, wantMapped: domain.ErrAlreadyExists},
		{name: "fs exist", err: &fs.PathError{Op: "mkdir", Path: "x", Err: fs.ErrExist}, wantExists: true, wantMapped: domain.ErrAlreadyExists},
		{name: "eexist", err: syscall.EEXIST, wantExists: true, wantMapped: domain.ErrAlreadyExists},
		{name: "plain", err: plain, wantMapSelf: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isNotExistError(tc.err); got != tc.wantNotEx {
				t.Fatalf("isNotExistError = %v, want %v", got, tc.wantNotEx)
			}
			if got := isAlreadyExistsError(tc.err); got != tc.wantExists {
				t.Fatalf("isAlreadyExistsError = %v, want %v", got, tc.wantExists)
			}
			got := mapSFTPError(tc.err)
			switch {
			case tc.err == nil:
				if got != nil {
					t.Fatalf("mapSFTPError(nil) = %v", got)
				}
			case tc.wantMapSelf:
				if got != tc.err {
					t.Fatalf("mapSFTPError = %v, want original error", got)
				}
			default:
				if !errors.Is(got, tc.wantMapped) {
					t.Fatalf("mapSFTPError = %v, want %v", got, tc.wantMapped)
				}
			}
		})
	}
}

func TestSFTPQuotaReportsOrFallsBack(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{username: "nas", password: "pw"})
	p := newLiveTestProvider(t, srv, "")

	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota: %v", err)
	}
	if q.UpdatedAt.IsZero() {
		t.Fatalf("Quota.UpdatedAt must be set")
	}
	// Servers without statvfs@openssh.com report the documented -1 fallback.
	if q.TotalBytes == -1 {
		if q.FreeBytes != -1 || q.UsedBytes != 0 {
			t.Fatalf("fallback Quota = %+v, want total/free -1 and used 0", q)
		}
		return
	}
	if q.TotalBytes <= 0 || q.FreeBytes < 0 || q.UsedBytes < 0 || q.UsedBytes+q.FreeBytes != q.TotalBytes {
		t.Fatalf("Quota = %+v, want consistent totals", q)
	}
}

func TestSFTPRootPrefixPutAndMkdir(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{username: "nas", password: "pw"})
	ctx := context.Background()

	p := newLiveTestProvider(t, srv, "base/share")

	// MkdirAll("") creates the configured root prefix.
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll(root prefix): %v", err)
	}
	if st, err := os.Stat(filepath.Join(srv.rootDir, "base", "share")); err != nil || !st.IsDir() {
		t.Fatalf("root prefix dir not created: %v", err)
	}
	if err := p.MkdirAll(ctx, "../up"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("MkdirAll traversal err = %v, want ErrPathTraversal", err)
	}

	// Top-level Put under a root prefix ensures the prefix exists.
	if err := os.RemoveAll(filepath.Join(srv.rootDir, "base")); err != nil {
		t.Fatal(err)
	}
	mt := time.Date(2021, 6, 7, 8, 9, 10, 0, time.UTC)
	entry, err := p.Put(ctx, "top.txt", strings.NewReader("top"), 3, provider.PutOptions{ModTime: mt})
	if err != nil {
		t.Fatalf("Put top-level: %v", err)
	}
	if entry.Size != 3 || entry.Hashes.SHA256 == "" {
		t.Fatalf("Put entry = %+v", entry)
	}
	if !entry.ModTime.Equal(mt) {
		t.Fatalf("Put ModTime = %v, want %v", entry.ModTime, mt)
	}
	got, err := os.ReadFile(filepath.Join(srv.rootDir, "base", "share", "top.txt"))
	if err != nil || string(got) != "top" {
		t.Fatalf("server file = %q, %v", got, err)
	}

	if _, err := p.Put(ctx, "top.txt", strings.NewReader("again"), 5, provider.PutOptions{}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put existing without overwrite err = %v, want ErrAlreadyExists", err)
	}
	if _, err := p.Put(ctx, "top.txt", strings.NewReader("newer"), 5, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put overwrite: %v", err)
	}
	got, _ = os.ReadFile(filepath.Join(srv.rootDir, "base", "share", "top.txt"))
	if string(got) != "newer" {
		t.Fatalf("overwrite content = %q, want newer", got)
	}

	if _, err := p.Put(ctx, "nested/bad.txt", strings.NewReader("data"), 4, provider.PutOptions{ExpectedSHA256: strings.Repeat("0", 64)}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("Put sha mismatch err = %v, want sha256 mismatch", err)
	}
	if _, err := p.Stat(ctx, "nested/bad.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("failed Put left target behind, Stat err = %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(srv.rootDir, "base", "share", "nested", ".clouddock-tmp-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("temp files left after failed Put: %v (%v)", leftovers, err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Put(canceled, "c.txt", strings.NewReader("x"), 1, provider.PutOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled err = %v, want context.Canceled", err)
	}
	if _, err := p.Put(ctx, "../escape.txt", strings.NewReader("x"), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Put traversal err = %v, want ErrPathTraversal", err)
	}
	if _, _, err := p.Open(ctx, "../escape.txt", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open traversal err = %v, want ErrPathTraversal", err)
	}

	// Range read through the root prefix.
	rc, _, err := p.Open(ctx, "top.txt", 2)
	if err != nil {
		t.Fatalf("Open offset: %v", err)
	}
	rest, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(rest) != "wer" {
		t.Fatalf("Open offset read %q, %v", rest, err)
	}

	// Move into a not-yet-existing parent directory.
	if err := p.Move(ctx, "top.txt", "deep/er/moved.txt"); err != nil {
		t.Fatalf("Move into new parent: %v", err)
	}
	if _, err := p.Stat(ctx, "deep/er/moved.txt"); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}
	if err := p.Move(ctx, "../x", "y"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move traversal src err = %v, want ErrPathTraversal", err)
	}

	// Non-recursive delete of a non-empty dir fails; recursive delete removes the tree.
	if err := p.Delete(ctx, "deep", false); err == nil {
		t.Fatalf("non-recursive Delete of non-empty dir must fail")
	}
	if err := p.Delete(ctx, "deep", true); err != nil {
		t.Fatalf("recursive Delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(srv.rootDir, "base", "share", "deep")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("deep dir still present: %v", err)
	}
}

func TestSFTPRenameRemoteAndRemoveDirBottomUpErrors(t *testing.T) {
	srv := startMockSFTPServer(t, mockSFTPConfig{username: "nas", password: "pw"})
	ctx := context.Background()
	p := newLiveTestProvider(t, srv, "")

	c, err := p.getClient(ctx)
	if err != nil {
		t.Fatalf("getClient: %v", err)
	}

	// Overwrite rename of a missing source walks every fallback and reports not-found.
	if err := renameRemote(c, "missing-src", "dst.txt", true); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("renameRemote(missing, overwrite) err = %v, want ErrNotFound", err)
	}
	if err := renameRemote(c, "missing-src", "dst.txt", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("renameRemote(missing) err = %v, want ErrNotFound", err)
	}

	if err := os.WriteFile(filepath.Join(srv.rootDir, "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameRemote(c, "a.txt", "b.txt", false); err != nil {
		t.Fatalf("renameRemote(a, b): %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(srv.rootDir, "b.txt")); err != nil || !bytes.Equal(b, []byte("a")) {
		t.Fatalf("renamed file = %q, %v", b, err)
	}

	if err := removeDirBottomUp(ctx, c, "no-such-dir"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("removeDirBottomUp(missing) err = %v, want ErrNotFound", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := removeDirBottomUp(canceled, c, "."); !errors.Is(err, context.Canceled) {
		t.Fatalf("removeDirBottomUp(canceled) err = %v, want context.Canceled", err)
	}
}

func TestProbeHostKeyFailures(t *testing.T) {
	t.Parallel()

	dialer := &net.Dialer{}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}

	t.Run("canceled context", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := ProbeHostKey(ctx, dial, "127.0.0.1:1"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ProbeHostKey(canceled) err = %v, want context.Canceled", err)
		}
	})

	t.Run("dial error", func(t *testing.T) {
		t.Parallel()
		failing := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
		_, _, err := ProbeHostKey(context.Background(), failing, "127.0.0.1:22")
		if err == nil || !strings.Contains(err.Error(), "sftp probe dial") {
			t.Fatalf("ProbeHostKey(dial error) err = %v, want dial error", err)
		}
	})

	t.Run("non ssh server", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = conn.Close()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, err = ProbeHostKey(ctx, dial, ln.Addr().String())
		if err == nil || !strings.Contains(err.Error(), "host key probe failed") {
			t.Fatalf("ProbeHostKey(non-ssh) err = %v, want probe failure", err)
		}
	})
}
