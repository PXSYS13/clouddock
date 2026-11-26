package provider_test

import (
	"strings"
	"testing"

	"github.com/PXSYS13/clouddock/internal/provider"
)

func FuzzValidateRelPath(f *testing.F) {
	seeds := []string{
		"",
		"/",
		"docs/report.pdf",
		"photos/2026/лето.jpg",
		"../etc/passwd",
		"a/../../b",
		`docs\file.txt`,
		"docs/file.txt:ads",
		"C:/Windows/win.ini",
		"docs/NUL.txt",
		"docs/com1.log",
		"docs/trailing.",
		"docs/trailing ",
		"docs/line\r\nbreak.txt",
		"docs/nul\x00byte.txt",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		got, err := provider.ValidateRelPath(raw)
		if err != nil {
			return
		}
		if strings.HasPrefix(got, "/") || strings.HasSuffix(got, "/") {
			t.Fatalf("normalized path %q has leading/trailing slash", got)
		}
		if strings.ContainsRune(got, '\\') || strings.ContainsRune(got, ':') || strings.ContainsRune(got, '\x00') {
			t.Fatalf("normalized path %q contains forbidden char", got)
		}
		if got != "" {
			for seg := range strings.SplitSeq(got, "/") {
				if seg == "" || seg == "." || seg == ".." {
					t.Fatalf("normalized path %q has forbidden segment %q", got, seg)
				}
			}
			// Idempotence invariant: re-validating an accepted path MUST succeed identically.
			got2, err2 := provider.ValidateRelPath(got)
			if err2 != nil || got2 != got {
				t.Fatalf("ValidateRelPath not idempotent: %q -> (%q, %v)", got, got2, err2)
			}
		}
	})
}

func BenchmarkValidateRelPath(b *testing.B) {
	paths := []string{
		"Documents/2026/Contracts/Договор_аренды_финал.pdf",
		"Photos/Vacation/IMG_20260715_183022.jpg",
		"Work/Projects/clouddock/internal/provider/s3/sigv4.go",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := provider.ValidateRelPath(paths[i%len(paths)]); err != nil {
			b.Fatal(err)
		}
	}
}
