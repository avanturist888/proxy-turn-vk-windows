//go:build !windows

package core

// setUnicastInterface: вне Windows туннелем управляет сама система.
func setUnicastInterface(uintptr, uint32) error { return nil }
