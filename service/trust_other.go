//go:build !windows

package service

import "errors"

// CheckTrustedFiles — служба есть только в Windows.
func CheckTrustedFiles(string, ...string) error { return errors.ErrUnsupported }
