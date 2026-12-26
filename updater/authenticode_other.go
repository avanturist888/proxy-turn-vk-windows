//go:build !windows

package updater

import "errors"

// Verify is only available on Windows.
func (AuthenticodeVerifier) Verify(string) error {
	return errors.New("Authenticode verification is only available on Windows")
}
