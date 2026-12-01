//go:build !windows

package backend

// startSessionEndListener — системный DNS подменяется только в Windows.
func startSessionEndListener(onEnd, onCloseApp func()) (stop func()) { return func() {} }
