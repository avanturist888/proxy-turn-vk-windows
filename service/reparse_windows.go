//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// isReparse — symlink, junction или другая точка повторной обработки.
func isReparse(fi os.FileInfo) bool {
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return !ok || d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// rejectLinkedPath отвергает путь, в котором ссылкой является он сам или любая
// из существующих папок над ним.
func rejectLinkedPath(path string) error {
	for cur := filepath.Clean(path); ; {
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil // корень диска
		}
		name, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return err
		}
		attr, err := windows.GetFileAttributes(name)
		switch {
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		case err != nil:
			return fmt.Errorf("%s: %w", cur, err)
		case attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
			return fmt.Errorf("небезопасный путь (ссылка): %s", cur)
		}
		cur = parent
	}
}

// verifyOpenedPath сверяет открытую папку с путём path: между проверкой пути и
// открытием в нём могла появиться ссылка.
func verifyOpenedPath(dir *os.File, path string) error {
	final, err := pathString(func(buf *uint16, n uint32) (uint32, error) {
		return windows.GetFinalPathNameByHandle(windows.Handle(dir.Fd()), buf, n, 0)
	})
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	long, err := pathString(func(buf *uint16, n uint32) (uint32, error) { // без имён 8.3
		return windows.GetLongPathName(name, buf, n)
	})
	if err != nil {
		return err
	}
	if !strings.EqualFold(plainPath(final), plainPath(long)) {
		return fmt.Errorf("небезопасный путь: %s ведёт в другую папку", path)
	}
	return nil
}

func pathString(get func(buf *uint16, n uint32) (uint32, error)) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := get(&buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", windows.ERROR_FILENAME_EXCED_RANGE
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// plainPath убирает префикс \\?\.
func plainPath(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		p = `\\` + rest
	}
	return filepath.Clean(strings.TrimPrefix(p, `\\?\`))
}
