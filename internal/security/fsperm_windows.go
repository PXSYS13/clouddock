//go:build windows

package security

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"

	"github.com/PXSYS13/clouddock/internal/domain"
)

// WriteOwnerOnlyFile atomically writes data to path and locks its NTFS DACL to the current user only.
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

	// Lock down the NTFS DACL before writing any secret bytes to disk.
	if err := EnforceOwnerOnlyPerms(tmpPath); err != nil {
		_ = tmpFile.Close()
		return err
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

// EnforceOwnerOnlyPerms replaces the NTFS DACL on path with a protected ACL granting
// access exclusively to the current process token's user SID.
func EnforceOwnerOnlyPerms(path string) error {
	if path == "" {
		return fmt.Errorf("%w: file path must not be empty", domain.ErrInvalidInput)
	}

	token := windows.GetCurrentProcessToken()
	tokenUser, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("get current process token user: %w", err)
	}
	if tokenUser == nil || tokenUser.User.Sid == nil {
		return fmt.Errorf("current process token user SID is nil")
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(tokenUser.User.Sid)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tokenUser.User.Sid),
			},
		},
	}

	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build owner-only ACL: %w", err)
	}

	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("set protected owner-only DACL on %s: %w", path, err)
	}
	return nil
}
