//go:build windows

package updater

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WaitForPID waits until the given Windows process exits or timeout elapses.
func WaitForPID(pid uint32, timeout time.Duration) {
	if pid == 0 || pid == uint32(os.Getpid()) {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return // already exited or inaccessible
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

// IsElevated reports whether the current process holds an elevated administrator token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// CurrentPriorityClass returns the Win32 priority class of the current process (e.g. ABOVE_NORMAL_PRIORITY_CLASS).
func CurrentPriorityClass() uint32 {
	prio, err := windows.GetPriorityClass(windows.CurrentProcess())
	if err != nil {
		return 0
	}
	return prio
}

// LaunchExe starts exe detached in its own directory, inheriting the current token
// and preserving the current process priority class (e.g. AboveNormal).
func LaunchExe(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	if prio := CurrentPriorityClass(); prio != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: prio}
	}
	return cmd.Start()
}

// StageRootForExe returns an Administrator-protected stage directory inside the
// install folder when exePath lives under Program Files, or %LOCALAPPDATA%\wdtt\update
// for portable single-file copies so user folders stay uncluttered.
func StageRootForExe(exePath string) string {
	if isProtectedInstallPath(exePath) {
		return filepath.Join(filepath.Dir(filepath.Clean(exePath)), ".update-stage")
	}
	return DefaultStageRoot()
}

func isProtectedInstallPath(exePath string) bool {
	if exePath == "" {
		return false
	}
	cleanExe := strings.ToLower(filepath.Clean(exePath))
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		base := strings.TrimSpace(os.Getenv(envName))
		if base == "" {
			continue
		}
		cleanBase := strings.ToLower(filepath.Clean(base))
		if !strings.HasSuffix(cleanBase, `\`) {
			cleanBase += `\`
		}
		if strings.HasPrefix(cleanExe, cleanBase) {
			return true
		}
	}
	return false
}

var (
	modVersion                 = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSize = modVersion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = modVersion.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = modVersion.NewProc("VerQueryValueW")
)

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

// ReadExeVersion reads ProductVersion (or fixed FileVersion fallback) from a Windows PE binary.
func ReadExeVersion(exePath string) string {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}
	var handle uint32
	size, _, _ := procGetFileVersionInfoSize.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if size == 0 {
		return ""
	}
	buf := make([]byte, size)
	ok, _, _ := procGetFileVersionInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		size,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if ok == 0 {
		return ""
	}
	defer runtime.KeepAlive(buf)

	// Prefer StringFileInfo ProductVersion (preserves suffixes like 2.2.0-fork.captive.20).
	if lang, cp, found := queryVersionTranslation(buf); found {
		sub := fmt.Sprintf(`\StringFileInfo\%04x%04x\ProductVersion`, lang, cp)
		if v := queryVersionString(buf, sub); v != "" {
			return v
		}
	}
	for _, subBlock := range []string{
		`\StringFileInfo\040904b0\ProductVersion`,
		`\StringFileInfo\040904e4\ProductVersion`,
		`\StringFileInfo\04090000\ProductVersion`,
	} {
		if v := queryVersionString(buf, subBlock); v != "" {
			return v
		}
	}

	// Fallback to VS_FIXEDFILEINFO FileVersion.
	rootPtr, _ := windows.UTF16PtrFromString(`\`)
	var infoPtr *vsFixedFileInfo
	var infoLen uint32
	ok, _, _ = procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(rootPtr)),
		uintptr(unsafe.Pointer(&infoPtr)),
		uintptr(unsafe.Pointer(&infoLen)),
	)
	if ok == 0 || infoPtr == nil || uintptr(infoLen) < unsafe.Sizeof(vsFixedFileInfo{}) {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		infoPtr.FileVersionMS>>16,
		infoPtr.FileVersionMS&0xffff,
		infoPtr.FileVersionLS>>16,
		infoPtr.FileVersionLS&0xffff,
	)
}

func queryVersionTranslation(buf []byte) (uint16, uint16, bool) {
	subPtr, err := windows.UTF16PtrFromString(`\VarFileInfo\Translation`)
	if err != nil {
		return 0, 0, false
	}
	var valPtr *uint16
	var valLen uint32
	ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(&valPtr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if ok == 0 || valPtr == nil || valLen < 4 {
		return 0, 0, false
	}
	pair := unsafe.Slice(valPtr, 2)
	return pair[0], pair[1], true
}

func queryVersionString(buf []byte, subBlock string) string {
	subPtr, err := windows.UTF16PtrFromString(subBlock)
	if err != nil {
		return ""
	}
	var valPtr *uint16
	var valLen uint32
	ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(&valPtr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if ok == 0 || valPtr == nil || valLen == 0 {
		return ""
	}
	u16 := unsafe.Slice(valPtr, int(valLen))
	return strings.TrimSpace(windows.UTF16ToString(u16))
}
