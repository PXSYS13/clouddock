package local

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolvePathBestEffort(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", root, err)
	}

	t.Run("existing path resolves", func(t *testing.T) {
		t.Parallel()
		if got := resolvePathBestEffort(root); !sameOSPath(got, filepath.Clean(resolvedRoot)) {
			t.Fatalf("resolvePathBestEffort(%q) = %q, want %q", root, got, resolvedRoot)
		}
	})

	t.Run("missing leaf resolves through existing ancestor", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(root, "not", "yet", "created")
		want := filepath.Join(resolvedRoot, "not", "yet", "created")
		if got := resolvePathBestEffort(missing); !sameOSPath(got, want) {
			t.Fatalf("resolvePathBestEffort(%q) = %q, want %q", missing, got, want)
		}
	})

	t.Run("relative path becomes absolute", func(t *testing.T) {
		t.Parallel()
		got := resolvePathBestEffort("some-relative-dir-that-does-not-exist")
		if !filepath.IsAbs(got) {
			t.Fatalf("resolvePathBestEffort(relative) = %q, want absolute path", got)
		}
	})
}

func TestSameOSPathCaseRules(t *testing.T) {
	t.Parallel()

	if !sameOSPath("/a/b", "/a/b") {
		t.Fatalf("identical paths must match")
	}
	if sameOSPath("/a/b", "/a/c") {
		t.Fatalf("different paths must not match")
	}
	wantCaseInsensitive := runtime.GOOS == "windows"
	if got := sameOSPath(`/Data/Dir`, `/data/dir`); got != wantCaseInsensitive {
		t.Fatalf("sameOSPath case-folding = %v, want %v on %s", got, wantCaseInsensitive, runtime.GOOS)
	}
}

func TestNormalizeWindowsDriveRoot(t *testing.T) {
	t.Parallel()

	got := normalizeWindowsDriveRoot("C:")
	want := "C:"
	if runtime.GOOS == "windows" {
		want = `C:\`
	}
	if got != want {
		t.Fatalf("normalizeWindowsDriveRoot(%q) = %q, want %q", "C:", got, want)
	}
	if got := normalizeWindowsDriveRoot("/tmp/x"); got != "/tmp/x" {
		t.Fatalf("non-drive path changed: %q", got)
	}
}

func TestContainsExcluded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		p    *Provider
		rel  string
		want bool
	}{
		{name: "exclude all", p: &Provider{excludeAll: true}, rel: "anything", want: true},
		{name: "no exclusion", p: &Provider{}, rel: "anything", want: false},
		{name: "root contains excluded", p: &Provider{excludeRel: "data/.clouddock"}, rel: "", want: true},
		{name: "parent contains excluded", p: &Provider{excludeRel: "data/.clouddock"}, rel: "data", want: true},
		{name: "exact excluded", p: &Provider{excludeRel: "data/.clouddock"}, rel: "data/.clouddock", want: true},
		{name: "sibling", p: &Provider{excludeRel: "data/.clouddock"}, rel: "docs", want: false},
		{name: "prefix lookalike", p: &Provider{excludeRel: "data/.clouddock"}, rel: "dat", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.p.containsExcluded(tc.rel); got != tc.want {
				t.Fatalf("containsExcluded(%q) = %v, want %v", tc.rel, got, tc.want)
			}
		})
	}
}

func TestRandomHexLength(t *testing.T) {
	t.Parallel()

	a, err := randomHex(8)
	if err != nil {
		t.Fatalf("randomHex: %v", err)
	}
	b, err := randomHex(8)
	if err != nil {
		t.Fatalf("randomHex: %v", err)
	}
	if len(a) != 16 || len(b) != 16 {
		t.Fatalf("randomHex(8) lengths = %d, %d, want 16", len(a), len(b))
	}
	if a == b {
		t.Fatalf("two randomHex calls returned the same value %q", a)
	}
}

func TestVolumeQuotaMissingPath(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := os.Stat(missing); err == nil {
		t.Fatalf("expected %q to be missing", missing)
	}
	if _, _, err := volumeQuota(missing); err == nil && runtime.GOOS != "windows" {
		// GetDiskFreeSpaceEx on Windows can succeed for a missing leaf on an existing volume;
		// statfs on Unix must fail.
		t.Fatalf("volumeQuota(%q) = nil error, want failure", missing)
	}
	total, free, err := volumeQuota(t.TempDir())
	if err != nil {
		t.Fatalf("volumeQuota(existing): %v", err)
	}
	if total <= 0 || free < 0 || free > total {
		t.Fatalf("volumeQuota = total %d free %d, want 0 <= free <= total and total > 0", total, free)
	}
}
