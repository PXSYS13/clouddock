//go:build windows

package security

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsOwnerOnlyDACL(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "vault.key")

	if err := WriteOwnerOnlyFile(target, []byte("windows-dacl-test-key")); err != nil {
		t.Fatalf("WriteOwnerOnlyFile: %v", err)
	}

	sd, err := windows.GetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}

	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("expected SE_DACL_PROTECTED flag on DACL, got control=0x%x", ctrl)
	}

	dacl, defaulted, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if dacl == nil || defaulted {
		t.Fatalf("expected explicit non-default DACL, got dacl=%v defaulted=%v", dacl, defaulted)
	}
}
