package local_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/providertest"
)

func newTestLocalProvider(t *testing.T, rootDir string, extraCfg map[string]string) provider.StorageProvider {
	t.Helper()
	cfg := provider.EndpointConfig{
		ID:       "local-test",
		Name:     "Local Test",
		Kind:     domain.ProviderLocal,
		RootPath: rootDir,
		Config:   extraCfg,
	}
	p, err := local.New(cfg, domain.EndpointCredentials{}, nil)
	if err != nil {
		t.Fatalf("local.New(%q) error = %v", rootDir, err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestLocalProviderContractSuite(t *testing.T) {
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)
	if p.ID() != "local-test" {
		t.Fatalf("ID() = %q; want local-test", p.ID())
	}
	if p.Kind() != domain.ProviderLocal {
		t.Fatalf("Kind() = %q; want local", p.Kind())
	}
	if hosts := p.AllowedHosts(); len(hosts) != 0 {
		t.Fatalf("AllowedHosts() = %v; want empty", hosts)
	}
	providertest.RunContractSuite(t, p)
}

func TestLocalNewValidationAndUNCRejection(t *testing.T) {
	t.Run("EmptyRootRejected", func(t *testing.T) {
		_, err := local.New(provider.EndpointConfig{ID: "x", Kind: domain.ProviderLocal}, domain.EndpointCredentials{}, nil)
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("err = %v; want ErrInvalidInput", err)
		}
	})

	t.Run("RootFromConfigMap", func(t *testing.T) {
		dir := t.TempDir()
		p, err := local.New(provider.EndpointConfig{
			ID:     "cfg-root",
			Kind:   domain.ProviderLocal,
			Config: map[string]string{"root_path": dir},
		}, domain.EndpointCredentials{}, nil)
		if err != nil {
			t.Fatalf("New with config root_path error = %v", err)
		}
		defer func() { _ = p.Close() }()
		if err := p.Ping(context.Background()); err != nil {
			t.Fatalf("Ping error = %v", err)
		}
	})

	cases := []struct {
		name     string
		rootPath string
		allowUNC string
	}{
		{"UNCBackslash", `\\server\share\dir`, ""},
		{"UNCSlash", `//server/share/dir`, ""},
		{"WinDeviceQuestion", `\\?\C:\Windows`, ""},
		{"WinDeviceDot", `\\.\PhysicalDrive0`, ""},
		{"WinDeviceEvenWithAllowUNC", `\\?\C:\Windows`, "true"},
		{"WinDeviceDotEvenWithAllowUNC", `\\.\COM1`, "true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := provider.EndpointConfig{
				ID:       "bad-root",
				Kind:     domain.ProviderLocal,
				RootPath: tc.rootPath,
			}
			if tc.allowUNC != "" {
				cfg.Config = map[string]string{"allow_unc": tc.allowUNC}
			}
			_, err := local.New(cfg, domain.EndpointCredentials{}, nil)
			if err == nil {
				t.Fatalf("expected error for root %q (allow_unc=%q), got nil", tc.rootPath, tc.allowUNC)
			}
			if !errors.Is(err, domain.ErrPathTraversal) {
				t.Fatalf("err = %v; want ErrPathTraversal", err)
			}
		})
	}
}

func TestListSystemRootsAndLocalRootLister(t *testing.T) {
	ctx := context.Background()
	roots, err := local.ListSystemRoots(ctx)
	if err != nil {
		t.Fatalf("ListSystemRoots() error = %v", err)
	}
	if len(roots) == 0 {
		t.Fatal("ListSystemRoots() returned 0 roots; want >= 1")
	}

	foundPositive := false
	for _, r := range roots {
		if r.Path == "" {
			t.Errorf("root has empty Path: %+v", r)
		}
		if r.TotalBytes > 0 {
			foundPositive = true
		}
	}
	if !foundPositive {
		t.Fatalf("expected at least one root with TotalBytes > 0; got %+v", roots)
	}

	// Verify StorageProvider implements provider.LocalRootLister.
	p := newTestLocalProvider(t, t.TempDir(), nil)
	lister, ok := p.(provider.LocalRootLister)
	if !ok {
		t.Fatal("local.Provider does not implement provider.LocalRootLister")
	}
	listerRoots, err := lister.ListRoots(ctx)
	if err != nil {
		t.Fatalf("ListRoots() error = %v", err)
	}
	if len(listerRoots) == 0 {
		t.Fatal("ListRoots() returned empty")
	}
}

func TestBrowseSystemDir(t *testing.T) {
	base := t.TempDir()
	subDir := filepath.Join(base, "Alpha")
	nestedDir := filepath.Join(subDir, "Child")
	emptyDir := filepath.Join(base, "Beta")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	filePath := filepath.Join(base, "a_file.txt")
	if err := os.WriteFile(filePath, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	entries, parent, err := local.BrowseSystemDir(base)
	if err != nil {
		t.Fatalf("BrowseSystemDir(%q) error = %v", base, err)
	}
	if parent != filepath.Dir(filepath.Clean(base)) {
		t.Fatalf("parent = %q; want %q", parent, filepath.Dir(filepath.Clean(base)))
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d; want 3 (%+v)", len(entries), entries)
	}
	// Directories sorted first, then files.
	if !entries[0].IsDir || entries[0].Name != "Alpha" || !entries[0].HasChildren {
		t.Fatalf("entries[0] = %+v; want dir Alpha with HasChildren=true", entries[0])
	}
	if !entries[1].IsDir || entries[1].Name != "Beta" || entries[1].HasChildren {
		t.Fatalf("entries[1] = %+v; want dir Beta with HasChildren=false", entries[1])
	}
	if entries[2].IsDir || entries[2].Name != "a_file.txt" || entries[2].Size != 5 {
		t.Fatalf("entries[2] = %+v; want file a_file.txt size 5", entries[2])
	}

	// Reject UNC/device, empty, missing, and non-directory paths.
	if _, _, err := local.BrowseSystemDir(""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty path err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := local.BrowseSystemDir(`\\server\share`); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("UNC err = %v; want ErrPathTraversal", err)
	}
	if _, _, err := local.BrowseSystemDir(filepath.Join(base, "does-not-exist")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing err = %v; want ErrNotFound", err)
	}
	if _, _, err := local.BrowseSystemDir(filePath); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("file path err = %v; want ErrInvalidInput", err)
	}
}

func TestSymlinkAndTraversalEscapeBlocked(t *testing.T) {
	ctx := context.Background()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)

	// Path traversal & invalid path variants must always be rejected.
	badPaths := []string{
		"../secret.txt",
		"sub/../../secret.txt",
		`a\b.txt`,
		"CON.txt",
		"file.txt:ads",
	}
	for _, bp := range badPaths {
		if _, err := p.Stat(ctx, bp); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Stat(%q) err = %v; want ErrPathTraversal", bp, err)
		}
		if _, _, err := p.Open(ctx, bp, 0); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Open(%q) err = %v; want ErrPathTraversal", bp, err)
		}
		if err := p.Delete(ctx, bp, false); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Delete(%q) err = %v; want ErrPathTraversal", bp, err)
		}
	}

	// On Windows, also verify NTFS directory junctions (which require no admin rights) cannot escape root.
	if runtime.GOOS == "windows" {
		junctionPath := filepath.Join(root, "escape_junction")
		cmd := exec.Command("cmd", "/c", "mklink", "/J", junctionPath, outside)
		if out, jErr := cmd.CombinedOutput(); jErr != nil {
			t.Fatalf("mklink /J failed: %v (%s)", jErr, string(out))
		}
		defer func() { _ = os.Remove(junctionPath) }()

		entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
		if err != nil {
			t.Fatalf("List with junction error = %v", err)
		}
		for _, e := range entries {
			if strings.Contains(e.Path, "escape_junction") || strings.Contains(e.Path, "secret.txt") {
				t.Fatalf("List leaked NTFS junction target: %+v", e)
			}
		}
		if _, err := p.Stat(ctx, "escape_junction"); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("Stat(junction) err = %v; want ErrPathTraversal", err)
		}
		if _, err := p.List(ctx, "escape_junction", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
			t.Fatalf("List(junction) err = %v; want ErrPathTraversal", err)
		}
		if _, _, err := p.Open(ctx, "escape_junction/secret.txt", 0); err == nil {
			t.Fatal("Open through NTFS junction escaping root must fail")
		}
	}

	// Symlink pointing outside root must be skipped by List and blocked by Stat/Open/Put/Move.
	linkPath := filepath.Join(root, "escape_link.txt")
	if err := os.Symlink(secretFile, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink sub-assertions on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink error = %v", err)
	}

	// Also add a normal sibling so List still works.
	if _, err := p.Put(ctx, "normal.txt", strings.NewReader("ok"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put normal.txt error = %v", err)
	}

	entries, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List error = %v", err)
	}
	for _, e := range entries {
		if e.Name == "escape_link.txt" {
			t.Fatalf("List must skip symlinks, but returned %+v", e)
		}
	}

	if _, err := p.Stat(ctx, "escape_link.txt"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Stat(symlink) err = %v; want ErrPathTraversal", err)
	}
	if _, _, err := p.Open(ctx, "escape_link.txt", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open(symlink) err = %v; want ErrPathTraversal", err)
	}
	if _, err := p.Put(ctx, "escape_link.txt", strings.NewReader("overwrite"), 9, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Put(symlink) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "normal.txt", "escape_link.txt"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(->symlink) err = %v; want ErrPathTraversal", err)
	}

	// Verify outside secret file remained untouched.
	gotSecret, err := os.ReadFile(secretFile)
	if err != nil || string(gotSecret) != "top-secret" {
		t.Fatalf("outside secret was modified or unreadable: %q, err=%v", gotSecret, err)
	}
}

func TestExcludeDataDirProtection(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "app", "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "vault.key"), []byte("super-secret-key"), 0o600); err != nil {
		t.Fatalf("write vault.key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "clouddock.db"), []byte("sqlite-db"), 0o600); err != nil {
		t.Fatalf("write clouddock.db: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "app", "public.txt"), []byte("visible"), 0o600); err != nil {
		t.Fatalf("write public.txt: %v", err)
	}

	p := newTestLocalProvider(t, root, map[string]string{
		"exclude_data_dir": dataDir,
	})

	// List must omit excluded directory and everything inside it.
	all, err := p.List(ctx, "", provider.ListOptions{Recursive: true})
	if err != nil {
		t.Fatalf("List recursive error = %v", err)
	}
	foundPublic := false
	for _, e := range all {
		if strings.HasPrefix(e.Path, "app/data") {
			t.Fatalf("List leaked excluded entry: %+v", e)
		}
		if e.Path == "app/public.txt" {
			foundPublic = true
		}
	}
	if !foundPublic {
		t.Fatalf("expected app/public.txt in List; got %+v", all)
	}

	// Open, Put, Delete, Stat, Move targeting excluded paths must fail.
	if _, _, err := p.Open(ctx, "app/data/vault.key", 0); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Open(vault.key) err = %v; want ErrPathTraversal", err)
	}
	if _, err := p.Put(ctx, "app/data/injected.txt", strings.NewReader("x"), 1, provider.PutOptions{Overwrite: true}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Put(excluded) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "app/data/vault.key", false); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(vault.key) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Delete(ctx, "app", true); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Delete(parent containing dataDir) err = %v; want ErrPathTraversal", err)
	}
	if _, err := p.Stat(ctx, "app/data/clouddock.db"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Stat(clouddock.db) err = %v; want ErrPathTraversal", err)
	}
	if err := p.Move(ctx, "app/public.txt", "app/data/moved.txt"); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("Move(->excluded) err = %v; want ErrPathTraversal", err)
	}

	// Confirm vault.key still intact on disk.
	if _, err := os.Stat(filepath.Join(dataDir, "vault.key")); err != nil {
		t.Fatalf("vault.key should still exist: %v", err)
	}
}

type failingReader struct {
	payload []byte
	pos     int
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.pos < len(f.payload) {
		n := copy(p, f.payload[f.pos:])
		f.pos += n
		return n, nil
	}
	return 0, errors.New("simulated read error")
}

func TestAtomicPutLeavesNoTempFilesAndComputesHashes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)

	payload := []byte("atomic write payload with exact hashes and modtime")
	sum256 := sha256.Sum256(payload)
	sumMD5 := md5.Sum(payload)
	wantSHA := hex.EncodeToString(sum256[:])
	wantMD5 := hex.EncodeToString(sumMD5[:])
	wantMod := time.Date(2025, 11, 20, 8, 15, 30, 0, time.UTC)

	entry, err := p.Put(ctx, "nested/dir/file.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		ModTime:        wantMod,
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
	})
	if err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if entry.Hashes.SHA256 != wantSHA {
		t.Fatalf("SHA256 = %q; want %q", entry.Hashes.SHA256, wantSHA)
	}
	if entry.Hashes.MD5 != wantMD5 {
		t.Fatalf("MD5 = %q; want %q", entry.Hashes.MD5, wantMD5)
	}
	if !entry.ModTime.Truncate(time.Second).Equal(wantMod) {
		t.Fatalf("ModTime = %v; want %v", entry.ModTime, wantMod)
	}

	// Failed Put (reader error) must clean up temp file.
	if _, err := p.Put(ctx, "nested/dir/broken.bin", &failingReader{payload: []byte("partial")}, -1, provider.PutOptions{Overwrite: true}); err == nil {
		t.Fatal("expected error from failingReader Put")
	}

	// Failed Put (SHA256 mismatch) must clean up temp file.
	if _, err := p.Put(ctx, "nested/dir/badhash.bin", bytes.NewReader(payload), int64(len(payload)), provider.PutOptions{
		Overwrite:      true,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad hash err = %v; want ErrInvalidInput", err)
	}

	// Overwrite=false on existing file must return ErrAlreadyExists and leave no temp file.
	if _, err := p.Put(ctx, "nested/dir/file.bin", bytes.NewReader([]byte("new")), 3, provider.PutOptions{Overwrite: false}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("no-overwrite err = %v; want ErrAlreadyExists", err)
	}

	// Walk raw OS filesystem under root and assert zero .clouddock.tmp.* files remain.
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.HasPrefix(d.Name(), ".clouddock.tmp.") {
			t.Errorf("leftover temp file found: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir error = %v", err)
	}
}

func TestOpenOffsetMoveRecursiveDeleteAndMaxDepth(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)

	content := []byte("0123456789ABCDEF")
	if _, err := p.Put(ctx, "a/b/c/data.txt", bytes.NewReader(content), int64(len(content)), provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}

	// Open with offset.
	rc, st, err := p.Open(ctx, "a/b/c/data.txt", 10)
	if err != nil {
		t.Fatalf("Open offset error = %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll error = %v", err)
	}
	if string(got) != "ABCDEF" || st.Size != int64(len(content)) {
		t.Fatalf("got %q (size=%d); want ABCDEF (size=%d)", got, st.Size, len(content))
	}

	// List with MaxDepth=2 should include "a" and "a/b" but not "a/b/c" or "a/b/c/data.txt".
	depth2, err := p.List(ctx, "", provider.ListOptions{Recursive: true, MaxDepth: 2})
	if err != nil {
		t.Fatalf("List MaxDepth=2 error = %v", err)
	}
	for _, e := range depth2 {
		if strings.Count(e.Path, "/")+1 > 2 {
			t.Fatalf("MaxDepth=2 violated by %q", e.Path)
		}
	}

	// Move file into new parent tree.
	if err := p.Move(ctx, "a/b/c/data.txt", "moved/dest/renamed.txt"); err != nil {
		t.Fatalf("Move error = %v", err)
	}
	if _, err := p.Stat(ctx, "a/b/c/data.txt"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("old path should be ErrNotFound; got %v", err)
	}
	if _, err := p.Stat(ctx, "moved/dest/renamed.txt"); err != nil {
		t.Fatalf("moved path Stat error = %v", err)
	}

	// Non-recursive delete on non-empty dir must fail; recursive delete must succeed.
	if err := p.Delete(ctx, "moved", false); err == nil {
		t.Fatal("non-recursive Delete on non-empty dir should fail")
	}
	if err := p.Delete(ctx, "moved", true); err != nil {
		t.Fatalf("recursive Delete error = %v", err)
	}
	if _, err := p.Stat(ctx, "moved"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat(moved) after recursive delete = %v; want ErrNotFound", err)
	}
}

func TestEdgeCasesClosedProviderAndRootInsideExcludedDir(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)

	// Stat("") returns root directory entry.
	stRoot, err := p.Stat(ctx, "")
	if err != nil || !stRoot.IsDir || stRoot.Path != "" {
		t.Fatalf("Stat(\"\") = %+v, err=%v; want root dir", stRoot, err)
	}

	// MkdirAll("") is no-op; MkdirAll on existing file returns ErrAlreadyExists.
	if err := p.MkdirAll(ctx, ""); err != nil {
		t.Fatalf("MkdirAll(\"\") error = %v", err)
	}
	if _, err := p.Put(ctx, "plain.txt", strings.NewReader("hi"), 2, provider.PutOptions{Overwrite: true}); err != nil {
		t.Fatalf("Put error = %v", err)
	}
	if err := p.MkdirAll(ctx, "plain.txt"); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("MkdirAll(file) err = %v; want ErrAlreadyExists", err)
	}
	if _, err := p.List(ctx, "plain.txt", provider.ListOptions{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("List(file) err = %v; want ErrInvalidInput", err)
	}
	if _, err := p.List(ctx, "no-such-dir", provider.ListOptions{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("List(missing) err = %v; want ErrNotFound", err)
	}
	if _, _, err := p.Open(ctx, "plain.txt", -1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(negative offset) err = %v; want ErrInvalidInput", err)
	}
	if _, _, err := p.Open(ctx, "", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Open(\"\") err = %v; want ErrInvalidInput", err)
	}
	if err := p.Delete(ctx, "", true); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Delete(\"\") err = %v; want ErrInvalidInput", err)
	}
	if err := p.Move(ctx, "plain.txt", "plain.txt"); err != nil {
		t.Fatalf("Move(same) error = %v", err)
	}

	// Root inside exclude_data_dir blocks all operations.
	nestedRoot := filepath.Join(root, "subdata")
	if err := os.MkdirAll(nestedRoot, 0o755); err != nil {
		t.Fatalf("mkdir nestedRoot: %v", err)
	}
	pExclAll := newTestLocalProvider(t, nestedRoot, map[string]string{
		"exclude_data_dir": root,
	})
	if _, err := pExclAll.List(ctx, "", provider.ListOptions{}); !errors.Is(err, domain.ErrPathTraversal) {
		t.Fatalf("List inside excluded parent err = %v; want ErrPathTraversal", err)
	}

	// Close is idempotent and subsequent operations return ErrInvalidInput.
	if err := p.Close(); err != nil {
		t.Fatalf("Close #1 error = %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close #2 error = %v", err)
	}
	if err := p.Ping(ctx); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("Ping after Close err = %v; want ErrInvalidInput", err)
	}
}

// Files in a backup are created with 0600. Names of folders and files inside them deserve the
// same: they often say as much as the content.
func TestNewFoldersAreClosedToOtherUsers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits for other users")
	}
	root := t.TempDir()
	p := newTestLocalProvider(t, root, nil)
	ctx := context.Background()
	if _, err := p.Put(ctx, "put/doc.txt", strings.NewReader("ok"), 2, provider.PutOptions{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := p.MkdirAll(ctx, "made"); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := p.Move(ctx, "put/doc.txt", "moved/doc.txt"); err != nil {
		t.Fatalf("Move: %v", err)
	}
	for _, dir := range []string{"put", "made", "moved"} {
		info, err := os.Stat(filepath.Join(root, dir))
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm&0o007 != 0 {
			t.Errorf("folder %q is open to other users: %o", dir, perm)
		}
	}
}
