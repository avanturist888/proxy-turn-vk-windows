//go:build !windows

package service

import "os"

func checkPrivileges(bool) error { return nil }

func secureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func rejectForeign(string) error { return nil }
