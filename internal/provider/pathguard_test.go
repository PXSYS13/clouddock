package provider

import (
	"errors"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestValidateRelPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"empty root", "", "", false},
		{"slash root", "/", "", false},
		{"simple file", "docs/report.pdf", "docs/report.pdf", false},
		{"leading slash stripped", "/photos/2026/лето.jpg", "photos/2026/лето.jpg", false},
		{"trailing slash stripped", "photos/2026/", "photos/2026", false},
		{"parent traversal", "../etc/passwd", "", true},
		{"mid traversal", "docs/../../secret", "", true},
		{"dot segment", "docs/./a.txt", "", true},
		{"backslash", `docs\a.txt`, "", true},
		{"double slash", "docs//a.txt", "", true},
		{"control char crlf", "docs/a.txt\r\nDELE x", "", true},
		{"nul byte", "docs/a\x00.txt", "", true},
		{"ntfs ads", "docs/file.txt:hidden", "", true},
		{"drive letter", "C:/Windows/win.ini", "", true},
		{"reserved device NUL", "docs/NUL.txt", "", true},
		{"reserved device com1", "com1", "", true},
		{"trailing dot", "docs/file.", "", true},
		{"trailing space", "docs/file ", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateRelPath(tt.in)
			if tt.wantErr {
				if !errors.Is(err, domain.ErrPathTraversal) {
					t.Fatalf("ValidateRelPath(%q) err = %v; want ErrPathTraversal", tt.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("ValidateRelPath(%q) = %q; want %q", tt.in, got, tt.want)
			}
		})
	}
}
