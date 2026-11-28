package local_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/local"
)

func TestValidateLocalOSPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{name: "plain absolute", in: filepath.Join(t.TempDir(), "x"), wantErr: false},
		{name: "relative", in: "some/dir", wantErr: false},
		{name: "device prefix", in: `\\?\C:\Windows`, wantErr: true},
		{name: "dot device prefix", in: `\\.\PhysicalDrive0`, wantErr: true},
		{name: "nt prefix", in: `\??\C:\`, wantErr: true},
		{name: "unc", in: `\\server\share`, wantErr: true},
		{name: "mixed slash unc", in: `/\server\share`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := local.ValidateLocalOSPath(tc.in)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrPathTraversal) || !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("ValidateLocalOSPath(%q) err = %v, want ErrPathTraversal+ErrInvalidInput", tc.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateLocalOSPath(%q) unexpected err: %v", tc.in, err)
			}
		})
	}
}

func TestLocalNewRootFromConfigMapAndMissingRoot(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	p, err := local.New(provider.EndpointConfig{
		ID:     "cfg-root",
		Kind:   domain.ProviderLocal,
		Config: map[string]string{"root_path": root},
	}, domain.EndpointCredentials{}, nil)
	if err != nil {
		t.Fatalf("New with config root_path: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	if _, err := local.New(provider.EndpointConfig{
		ID:       "missing",
		Kind:     domain.ProviderLocal,
		RootPath: filepath.Join(root, "does-not-exist"),
	}, domain.EndpointCredentials{}, nil); err == nil {
		t.Fatalf("New with missing root must fail")
	}
}

func TestLocalQuotaReportsVolume(t *testing.T) {
	t.Parallel()
	p := newTestLocalProvider(t, t.TempDir(), nil)

	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota: %v", err)
	}
	if q.TotalBytes <= 0 || q.FreeBytes < 0 || q.UsedBytes < 0 {
		t.Fatalf("Quota = %+v, want positive total and non-negative used/free", q)
	}
	if q.UsedBytes+q.FreeBytes != q.TotalBytes {
		t.Fatalf("Quota used+free = %d, want total %d", q.UsedBytes+q.FreeBytes, q.TotalBytes)
	}
	if q.UpdatedAt.IsZero() {
		t.Fatalf("Quota.UpdatedAt must be set")
	}
}

func TestLocalCanceledContextAndClosedProvider(t *testing.T) {
	t.Parallel()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	open := newTestLocalProvider(t, t.TempDir(), nil)
	closed := newTestLocalProvider(t, t.TempDir(), nil)
	if err := closed.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	calls := map[string]func(p provider.StorageProvider, ctx context.Context) error{
		"Ping":  func(p provider.StorageProvider, ctx context.Context) error { return p.Ping(ctx) },
		"Quota": func(p provider.StorageProvider, ctx context.Context) error { _, err := p.Quota(ctx); return err },
		"Stat":  func(p provider.StorageProvider, ctx context.Context) error { _, err := p.Stat(ctx, "a"); return err },
		"List": func(p provider.StorageProvider, ctx context.Context) error {
			_, err := p.List(ctx, "", provider.ListOptions{})
			return err
		},
		"Open": func(p provider.StorageProvider, ctx context.Context) error {
			_, _, err := p.Open(ctx, "a", 0)
			return err
		},
		"Put": func(p provider.StorageProvider, ctx context.Context) error {
			_, err := p.Put(ctx, "a", strings.NewReader("x"), 1, provider.PutOptions{})
			return err
		},
		"MkdirAll": func(p provider.StorageProvider, ctx context.Context) error { return p.MkdirAll(ctx, "d") },
		"Delete":   func(p provider.StorageProvider, ctx context.Context) error { return p.Delete(ctx, "a", false) },
		"Move":     func(p provider.StorageProvider, ctx context.Context) error { return p.Move(ctx, "a", "b") },
	}
	for name, call := range calls {
		t.Run(name+"/canceled", func(t *testing.T) {
			if err := call(open, canceled); !errors.Is(err, context.Canceled) {
				t.Fatalf("%s(canceled ctx) err = %v, want context.Canceled", name, err)
			}
		})
		t.Run(name+"/closed", func(t *testing.T) {
			if err := call(closed, context.Background()); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s(closed provider) err = %v, want ErrInvalidInput", name, err)
			}
		})
	}
}

func TestLocalPutValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)

	if _, err := p.Put(ctx, "", strings.NewReader("x"), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(root) err = %v, want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "nil.txt", nil, 0, provider.PutOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put(nil reader) err = %v, want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "../escape.txt", strings.NewReader("x"), 1, provider.PutOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Put(traversal) err = %v, want ErrPathTraversal", err)
	}

	if _, err := p.Put(ctx, "a/b/file.txt", strings.NewReader("one"), 3, provider.PutOptions{}); err != nil {
		t.Fatalf("Put nested: %v", err)
	}
	if _, err := p.Put(ctx, "a/b/file.txt", strings.NewReader("two"), 3, provider.PutOptions{}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("Put existing without overwrite err = %v, want ErrAlreadyExists", err)
	}
	if _, err := p.Put(ctx, "a/b", strings.NewReader("dir"), 3, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put onto directory err = %v, want ErrInvalidInput", err)
	}
	if _, err := p.Put(ctx, "hash.txt", strings.NewReader("data"), 4, provider.PutOptions{ExpectedSHA256: strings.Repeat("0", 64)}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Put sha mismatch err = %v, want ErrInvalidInput", err)
	}
	if _, err := p.Stat(ctx, "hash.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("failed Put must not leave the target behind, Stat err = %v", err)
	}
	assertNoTempFiles(t, root)

	mt := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	entry, err := p.Put(ctx, "dated.txt", strings.NewReader("dated"), 5, provider.PutOptions{ModTime: mt})
	if err != nil {
		t.Fatalf("Put with ModTime: %v", err)
	}
	if !entry.ModTime.Equal(mt) {
		t.Fatalf("Put ModTime = %v, want %v", entry.ModTime, mt)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	r := &cancelOnRead{cancel: cancel, data: bytes.Repeat([]byte("z"), 1<<17)}
	if _, err := p.Put(canceledCtx, "cancel.bin", r, int64(len(r.data)), provider.PutOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put canceled mid-copy err = %v, want context.Canceled", err)
	}
	assertNoTempFiles(t, root)
}

// cancelOnRead cancels its context after the first Read so copyWithContext aborts mid-stream.
type cancelOnRead struct {
	cancel context.CancelFunc
	data   []byte
	done   bool
}

func (c *cancelOnRead) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	if !c.done {
		c.done = true
		c.cancel()
	}
	return n, nil
}

func assertNoTempFiles(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".clouddock.tmp.") {
			t.Errorf("leftover temp file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func TestLocalMkdirAllMoveDeleteErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, ".clouddock-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := newTestLocalProvider(t, root, map[string]string{"exclude_data_dir": dataDir})

	if err := p.MkdirAll(ctx, "../up"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("MkdirAll(traversal) err = %v, want ErrPathTraversal", err)
	}
	if err := p.MkdirAll(ctx, ".clouddock-data/sub"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("MkdirAll(excluded) err = %v, want ErrPathTraversal", err)
	}
	if err := p.MkdirAll(ctx, "x/y/z"); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := p.MkdirAll(ctx, "x/y/z"); err != nil {
		t.Fatalf("MkdirAll existing dir must be a no-op, got %v", err)
	}

	// Move validation.
	if err := p.Move(ctx, "", "dst"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Move(empty src) err = %v, want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "../a", "dst"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(traversal src) err = %v, want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "src", "../b"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(traversal dst) err = %v, want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "missing", "dst"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Move(missing src) err = %v, want ErrNotFound", err)
	}
	if err := p.Move(ctx, "x", ".clouddock-data/x"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move into excluded err = %v, want ErrPathTraversal", err)
	}
	if _, err := p.Put(ctx, "x/y/z/f.txt", strings.NewReader("f"), 1, provider.PutOptions{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := p.Move(ctx, "x/y/z/f.txt", "new/parent/f.txt"); err != nil {
		t.Fatalf("Move creating parent: %v", err)
	}
	if _, err := p.Stat(ctx, "new/parent/f.txt"); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}

	// Delete validation.
	if err := p.Delete(ctx, "../a", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(traversal) err = %v, want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "missing", false); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Delete(missing) err = %v, want ErrNotFound", err)
	}
	if err := p.Delete(ctx, ".clouddock-data", true); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(excluded) err = %v, want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "new", false); err == nil {
		t.Fatalf("non-recursive Delete of non-empty dir must fail")
	}
	if err := p.Delete(ctx, "x/y/z", false); err != nil {
		t.Fatalf("non-recursive Delete of empty dir: %v", err)
	}
	if err := p.Delete(ctx, "new", true); err != nil {
		t.Fatalf("recursive Delete: %v", err)
	}
	if _, err := p.Stat(ctx, "new"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after recursive Delete err = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(dataDir); err != nil {
		t.Fatalf("excluded data dir must survive: %v", err)
	}
}

func TestLocalOpenErrorsAndListExcluded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := newTestLocalProvider(t, root, map[string]string{"exclude_data_dir": dataDir})

	if _, _, err := p.Open(ctx, "dir", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(dir) err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "missing.txt", 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Open(missing) err = %v, want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "../x", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open(traversal) err = %v, want ErrPathTraversal", err)
	}
	if _, _, err := p.Open(ctx, "data/inner", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open(excluded) err = %v, want ErrPathTraversal", err)
	}
	if _, err := p.Stat(ctx, "data"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Stat(excluded) err = %v, want ErrPathTraversal", err)
	}
	if _, err := p.List(ctx, "data", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List(excluded) err = %v, want ErrPathTraversal", err)
	}
	if _, err := p.List(ctx, "../x", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List(traversal) err = %v, want ErrPathTraversal", err)
	}
	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List root: %v", err)
	}
	for _, e := range entries {
		if e.Path == "data" || strings.HasPrefix(e.Path, "data/") {
			t.Fatalf("List leaked excluded entry %q", e.Path)
		}
	}

	if _, err := p.Put(ctx, "f.txt", strings.NewReader("0123456789"), 10, provider.PutOptions{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	rc, entry, err := p.Open(ctx, "f.txt", 4)
	if err != nil {
		t.Fatalf("Open offset: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "456789" || entry.Size != 10 {
		t.Fatalf("Open offset read %q (size %d), err %v", got, entry.Size, err)
	}
}
