//go:build !windows

package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/PXSYS13/clouddock/internal/provider"
)

// ListSystemRoots enumerates Unix filesystem roots: /, user home directory, and mounted volumes under /Volumes, /mnt, /media.
func ListSystemRoots(ctx context.Context) ([]provider.LocalRoot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	roots := make([]provider.LocalRoot, 0, 8)

	addRoot := func(id, dirPath, label, driveType string) {
		clean := filepath.Clean(dirPath)
		if _, dup := seen[clean]; dup {
			return
		}
		info, err := os.Stat(clean)
		if err != nil || !info.IsDir() {
			return
		}
		total, free, err := volumeQuota(clean)
		if err != nil {
			total, free = 0, 0
		}
		seen[clean] = struct{}{}
		roots = append(roots, provider.LocalRoot{
			ID:         id,
			Path:       clean,
			Label:      label,
			DriveType:  driveType,
			TotalBytes: total,
			FreeBytes:  free,
		})
	}

	addRoot("root", "/", "Root (/)", "fixed")

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addRoot("home", home, "Home", "home")
	}

	for _, mountBase := range []string{"/Volumes", "/mnt", "/media"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(mountBase)
		if err != nil {
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, de := range entries {
			if !de.IsDir() {
				continue
			}
			full := filepath.Join(mountBase, de.Name())
			addRoot(full, full, de.Name(), "removable")
		}
	}

	return roots, nil
}

func volumeQuota(absPath string) (totalBytes, freeBytes int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(absPath, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %q: %w", absPath, err)
	}
	bsize := int64(st.Bsize)
	if bsize <= 0 {
		bsize = 4096
	}
	total := int64(st.Blocks) * bsize
	free := int64(st.Bavail) * bsize
	if total < 0 {
		total = 0
	}
	if free < 0 {
		free = 0
	}
	return total, free, nil
}
