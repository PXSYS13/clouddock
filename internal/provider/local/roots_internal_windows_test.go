package local

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsDriveTypeNamesAndLabels(t *testing.T) {
	t.Parallel()

	tests := []struct {
		dt        uint32
		wantName  string
		wantLabel string
	}{
		{dt: windows.DRIVE_FIXED, wantName: "fixed", wantLabel: "Local Disk (D:)"},
		{dt: windows.DRIVE_REMOVABLE, wantName: "removable", wantLabel: "Removable Disk (D:)"},
		{dt: windows.DRIVE_REMOTE, wantName: "network", wantLabel: "Network Drive (D:)"},
		{dt: windows.DRIVE_CDROM, wantName: "cdrom", wantLabel: "Optical Drive (D:)"},
		{dt: windows.DRIVE_RAMDISK, wantName: "ramdisk", wantLabel: "RAM Disk (D:)"},
		{dt: windows.DRIVE_UNKNOWN, wantName: "unknown", wantLabel: "D:"},
	}
	for _, tc := range tests {
		t.Run(tc.wantName, func(t *testing.T) {
			t.Parallel()
			if got := windowsDriveTypeName(tc.dt); got != tc.wantName {
				t.Fatalf("windowsDriveTypeName(%d) = %q, want %q", tc.dt, got, tc.wantName)
			}
			if got := defaultDriveLabel(tc.dt, "D:"); got != tc.wantLabel {
				t.Fatalf("defaultDriveLabel(%d) = %q, want %q", tc.dt, got, tc.wantLabel)
			}
		})
	}
}
