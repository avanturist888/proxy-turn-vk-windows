//go:build !windows

package updater

import (
	"os/exec"
	"path/filepath"
	"time"
)

// WaitForPID is a no-op on non-Windows platforms.
func WaitForPID(pid uint32, timeout time.Duration) {}

// IsElevated reports false on non-Windows platforms.
func IsElevated() bool { return false }

// CurrentPriorityClass returns 0 on non-Windows platforms.
func CurrentPriorityClass() uint32 { return 0 }

// LaunchExe starts exe in its own directory.
func LaunchExe(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	return cmd.Start()
}

// StageRootForExe returns DefaultStageRoot on non-Windows platforms.
func StageRootForExe(exePath string) string { return DefaultStageRoot() }

// ReadExeVersion is only implemented for Windows PE binaries.
func ReadExeVersion(exePath string) string { return "" }
