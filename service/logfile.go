package service

import "os"

const maxLogFile = 256 << 10

// OpenLog открывает лог на дозапись; разросшийся прежний уходит в .old.
func OpenLog(path string) (*os.File, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogFile {
		_ = os.Rename(path, path+".old")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}
