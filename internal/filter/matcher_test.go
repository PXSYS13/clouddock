package filter

import "testing"

func TestMatcher(t *testing.T) {
	t.Parallel()

	m := New([]string{
		"node_modules/",
		"*.log",
		"!important.log",
		"build/**/cache/*.bin",
		".git",
	}, true)

	tests := []struct {
		name  string
		path  string
		isDir bool
		want  bool
	}{
		{"default junk DS_Store", "photos/.DS_Store", false, true},
		{"default junk tmp", "docs/report.tmp", false, true},
		{"default clouddock trash", ".clouddock_trash/old.txt", false, true},
		{"normal file", "docs/contract.pdf", false, false},
		{"dir rule itself", "web/node_modules", true, true},
		{"dir rule child", "web/node_modules/pkg/index.js", false, true},
		{"wildcard ext", "logs/app.log", false, true},
		{"negated rule", "logs/important.log", false, false},
		{"doublestar match deep", "build/x/y/cache/a.bin", false, true},
		{"doublestar match zero depth", "build/cache/a.bin", false, true},
		{"doublestar mismatch", "build/cache/a.txt", false, false},
		{"git segment", "repo/.git/HEAD", false, true},
		{"windows backslash normalized", `web\node_modules\a.js`, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.Ignored(tt.path, tt.isDir); got != tt.want {
				t.Errorf("Ignored(%q, %v) = %v; want %v", tt.path, tt.isDir, got, tt.want)
			}
		})
	}
}
