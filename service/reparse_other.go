//go:build !windows

package service

import "os"

func isReparse(fi os.FileInfo) bool { return fi.Mode()&os.ModeSymlink != 0 }

func rejectLinkedPath(string) error { return nil }

func verifyOpenedPath(*os.File, string) error { return nil }
