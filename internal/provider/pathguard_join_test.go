package provider

import (
	"errors"
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestJoinRel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		base    string
		elem    string
		want    string
		wantErr bool
	}{
		{name: "both set", base: "docs", elem: "a/b.txt", want: "docs/a/b.txt"},
		{name: "empty base", base: "", elem: "file.txt", want: "file.txt"},
		{name: "empty elem", base: "docs/sub", elem: "", want: "docs/sub"},
		{name: "both empty", base: "", elem: "", want: ""},
		{name: "traversal in base", base: "../etc", elem: "passwd", wantErr: true},
		{name: "traversal in elem", base: "docs", elem: "../../etc", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := JoinRel(tc.base, tc.elem)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrPathTraversal) {
					t.Fatalf("JoinRel(%q, %q) err = %v, want ErrPathTraversal", tc.base, tc.elem, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("JoinRel(%q, %q) unexpected err: %v", tc.base, tc.elem, err)
			}
			if got != tc.want {
				t.Fatalf("JoinRel(%q, %q) = %q, want %q", tc.base, tc.elem, got, tc.want)
			}
		})
	}
}

func TestParentRel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{in: "", want: ""},
		{in: "file.txt", want: ""},
		{in: "a/b", want: "a"},
		{in: "a/b/c.txt", want: "a/b"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := ParentRel(tc.in); got != tc.want {
				t.Fatalf("ParentRel(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
