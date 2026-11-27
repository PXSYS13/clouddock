//go:build windows

package local

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/PXSYS13/clouddock/internal/provider"
)

// ListSystemRoots enumerates available Windows logical drives with volume labels and capacity info.
func ListSystemRoots(ctx context.Context) ([]provider.LocalRoot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	const initialBufLen uint32 = 256
	buf := make([]uint16, initialBufLen)
	n, err := windows.GetLogicalDriveStrings(initialBufLen, &buf[0])
	if err != nil {
		return nil, fmt.Errorf("GetLogicalDriveStrings: %w", err)
	}
	if n == 0 {
		return nil, nil
	}
	if n > initialBufLen {
		if n > 1<<20 {
			return nil, fmt.Errorf("GetLogicalDriveStrings returned oversized buffer length %d", n)
		}
		bufLen := n + 1
		buf = make([]uint16, bufLen)
		n, err = windows.GetLogicalDriveStrings(bufLen, &buf[0])
		if err != nil {
			return nil, fmt.Errorf("GetLogicalDriveStrings retry: %w", err)
		}
	}

	var drives []string
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] == 0 {
			if i > start {
				drives = append(drives, windows.UTF16ToString(buf[start:i]))
			}
			start = i + 1
		}
	}

	roots := make([]provider.LocalRoot, 0, len(drives))
	for _, drive := range drives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rootPtr, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		dt := windows.GetDriveType(rootPtr)
		if dt == windows.DRIVE_UNKNOWN || dt == windows.DRIVE_NO_ROOT_DIR {
			continue
		}

		var avail, total, free uint64
		spaceErr := windows.GetDiskFreeSpaceEx(rootPtr, &avail, &total, &free)
		if spaceErr != nil && (dt == windows.DRIVE_CDROM || dt == windows.DRIVE_REMOVABLE) {
			continue
		}

		label := readWindowsVolumeLabel(rootPtr)
		shortDrive := strings.TrimSuffix(drive, `\`)
		if label == "" {
			label = defaultDriveLabel(dt, shortDrive)
		}

		roots = append(roots, provider.LocalRoot{
			ID:         strings.ToLower(shortDrive),
			Path:       drive,
			Label:      label,
			DriveType:  windowsDriveTypeName(dt),
			TotalBytes: int64(total),
			FreeBytes:  int64(avail),
		})
	}
	return roots, nil
}

func readWindowsVolumeLabel(rootPtr *uint16) string {
	var volNameBuf [256]uint16
	var fsNameBuf [256]uint16
	var serial, maxComp, flags uint32
	err := windows.GetVolumeInformation(
		rootPtr,
		&volNameBuf[0], uint32(len(volNameBuf)),
		&serial, &maxComp, &flags,
		&fsNameBuf[0], uint32(len(fsNameBuf)),
	)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(volNameBuf[:]))
}

func windowsDriveTypeName(dt uint32) string {
	switch dt {
	case windows.DRIVE_FIXED:
		return "fixed"
	case windows.DRIVE_REMOVABLE:
		return "removable"
	case windows.DRIVE_REMOTE:
		return "network"
	case windows.DRIVE_CDROM:
		return "cdrom"
	case windows.DRIVE_RAMDISK:
		return "ramdisk"
	default:
		return "unknown"
	}
}

func defaultDriveLabel(dt uint32, shortDrive string) string {
	switch dt {
	case windows.DRIVE_FIXED:
		return fmt.Sprintf("Local Disk (%s)", shortDrive)
	case windows.DRIVE_REMOVABLE:
		return fmt.Sprintf("Removable Disk (%s)", shortDrive)
	case windows.DRIVE_REMOTE:
		return fmt.Sprintf("Network Drive (%s)", shortDrive)
	case windows.DRIVE_CDROM:
		return fmt.Sprintf("Optical Drive (%s)", shortDrive)
	case windows.DRIVE_RAMDISK:
		return fmt.Sprintf("RAM Disk (%s)", shortDrive)
	default:
		return shortDrive
	}
}

func volumeQuota(absPath string) (totalBytes, freeBytes int64, err error) {
	ptr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return 0, 0, fmt.Errorf("utf16 path %q: %w", absPath, err)
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &avail, &total, &free); err != nil {
		return 0, 0, fmt.Errorf("GetDiskFreeSpaceEx %q: %w", absPath, err)
	}
	return int64(total), int64(avail), nil
}
