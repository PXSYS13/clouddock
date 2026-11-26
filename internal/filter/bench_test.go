package filter

import "testing"

func BenchmarkMatcher(b *testing.B) {
	m := New([]string{
		"node_modules/",
		".git/",
		"*.log",
		"!important.log",
		"build/**/cache/*.bin",
		"dist/**",
	}, true)
	samples := []string{
		"src/app/main.go",
		"web/node_modules/pkg/index.js",
		"build/x/y/cache/data.bin",
		"logs/important.log",
		"photos/2026/vacation.jpg",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Ignored(samples[i%len(samples)], false)
	}
}
