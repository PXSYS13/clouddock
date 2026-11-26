package filter

import (
	"path"
	"strings"
)

// DefaultIgnoreRules are OS/editor junk patterns excluded by default unless overridden.
var DefaultIgnoreRules = []string{
	".DS_Store",
	"Thumbs.db",
	"desktop.ini",
	"*.tmp",
	"*.crdownload",
	"*.part",
	".clouddock.tmp.*",
	".clouddock_trash/**",
	".clouddock_versions/**",
}

type rule struct {
	pattern string
	negate  bool
	dirOnly bool
}

// Matcher evaluates gitignore-like glob & doublestar rules against normalized POSIX paths.
type Matcher struct {
	rules []rule
}

func New(patterns []string, includeDefaults bool) *Matcher {
	all := make([]string, 0, len(patterns)+len(DefaultIgnoreRules))
	if includeDefaults {
		all = append(all, DefaultIgnoreRules...)
	}
	all = append(all, patterns...)

	m := &Matcher{rules: make([]rule, 0, len(all))}
	for _, raw := range all {
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		r := rule{}
		if strings.HasPrefix(p, "!") {
			r.negate = true
			p = strings.TrimSpace(p[1:])
		}
		p = strings.ReplaceAll(p, "\\", "/")
		if strings.HasSuffix(p, "/") {
			r.dirOnly = true
			p = strings.TrimSuffix(p, "/")
		}
		p = strings.TrimPrefix(p, "/")
		if p == "" {
			continue
		}
		r.pattern = p
		m.rules = append(m.rules, r)
	}
	return m
}

// Ignored returns true if normalized relPath (forward slashes, no leading slash) matches an ignore rule.
func (m *Matcher) Ignored(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	norm := strings.Trim(strings.ReplaceAll(relPath, "\\", "/"), "/")
	if norm == "" {
		return false
	}
	segments := strings.Split(norm, "/")
	base := segments[len(segments)-1]

	ignored := false
	for _, r := range m.rules {
		if matchRule(r, norm, base, segments, isDir) {
			ignored = !r.negate
		}
	}
	return ignored
}

func matchRule(r rule, norm, base string, segments []string, isDir bool) bool {
	if r.dirOnly {
		// Directory rule matches the directory itself or any descendant inside it.
		if isDir && matchPattern(r.pattern, norm, base, segments) {
			return true
		}
		// Check ancestor directory prefixes.
		for i := 0; i < len(segments)-1; i++ {
			anc := strings.Join(segments[:i+1], "/")
			if matchPattern(r.pattern, anc, segments[i], segments[:i+1]) {
				return true
			}
		}
		return false
	}
	return matchPattern(r.pattern, norm, base, segments)
}

func matchPattern(pattern, norm, base string, segments []string) bool {
	if !strings.Contains(pattern, "/") {
		// Basename match OR any path segment match (e.g. "node_modules" ignores "a/node_modules/b").
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
		for _, seg := range segments {
			if ok, _ := path.Match(pattern, seg); ok {
				return true
			}
		}
		return false
	}
	if strings.Contains(pattern, "**") {
		return matchDoublestar(pattern, norm)
	}
	ok, _ := path.Match(pattern, norm)
	return ok
}

func matchDoublestar(pattern, target string) bool {
	patSegs := strings.Split(pattern, "/")
	tgtSegs := strings.Split(target, "/")
	return matchSegs(patSegs, tgtSegs)
}

func matchSegs(pat, tgt []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// Skip consecutive **
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(tgt); i++ {
				if matchSegs(pat[1:], tgt[i:]) {
					return true
				}
			}
			return false
		}
		if len(tgt) == 0 {
			return false
		}
		ok, err := path.Match(pat[0], tgt[0])
		if err != nil || !ok {
			return false
		}
		pat = pat[1:]
		tgt = tgt[1:]
	}
	return len(tgt) == 0
}
