//go:build !windows

package security

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// WriteOwnerOnlyFile atomically writes data to path with owner-only (0600) permissions.
func WriteOwnerOnlyFile(path string, data []byte) error {
	if path == "" {
		return fmt.Errorf("%w: file path must not be empty", domain.ErrInvalidInput)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create parent dir %s: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".clouddock-secret-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file %s: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp file %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false

	return EnforceOwnerOnlyPerms(path)
}

// EnforceOwnerOnlyPerms restricts an existing file to mode 0600 (owner read/write only).
func EnforceOwnerOnlyPerms(path string) error {
	if path == "" {
		return fmt.Errorf("%w: file path must not be empty", domain.ErrInvalidInput)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod 0600 on %s: %w", path, err)
	}
	return nil
}
