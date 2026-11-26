package provider

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/PXSYS13/clouddock/internal/domain"
)

var winReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// ValidateRelPath enforces canonical POSIX relative paths and blocks traversal,
// control characters, NTFS ADS, drive prefixes, and Windows reserved device names.
func ValidateRelPath(raw string) (string, error) {
	if raw == "" || raw == "/" {
		return "", nil
	}
	if len(raw) > 4096 || !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: invalid encoding or length", domain.ErrPathTraversal)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: backslash not allowed", domain.ErrPathTraversal)
	}
	trimmed := strings.TrimPrefix(raw, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" {
		return "", nil
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character", domain.ErrPathTraversal)
		}
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." || len(seg) > 255 {
			return "", fmt.Errorf("%w: invalid segment %q", domain.ErrPathTraversal, seg)
		}
		if strings.ContainsRune(seg, ':') {
			return "", fmt.Errorf("%w: colon not allowed in segment %q", domain.ErrPathTraversal, seg)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", fmt.Errorf("%w: trailing dot or space in %q", domain.ErrPathTraversal, seg)
		}
		base := seg
		if dot := strings.IndexByte(seg, '.'); dot >= 0 {
			base = seg[:dot]
		}
		if _, bad := winReservedNames[strings.ToUpper(base)]; bad {
			return "", fmt.Errorf("%w: reserved device name %q", domain.ErrPathTraversal, seg)
		}
	}
	return trimmed, nil
}

// JoinRel safely joins two validated relative POSIX paths.
func JoinRel(base, elem string) (string, error) {
	b, err := ValidateRelPath(base)
	if err != nil {
		return "", err
	}
	e, err := ValidateRelPath(elem)
	if err != nil {
		return "", err
	}
	if b == "" {
		return e, nil
	}
	if e == "" {
		return b, nil
	}
	return path.Join(b, e), nil
}

// ParentRel returns the parent directory of a validated relative POSIX path.
func ParentRel(rel string) string {
	if rel == "" {
		return ""
	}
	dir := path.Dir(rel)
	if dir == "." || dir == "/" {
		return ""
	}
	return dir
}
