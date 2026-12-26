//go:build windows

package main

import (
	"fmt"
	"os"
	"testing"
)

// TestMain отводит тесты от установленного приложения: свой канал управления
// и запрет UAC действуют и там, где тест о них не подумал.
func TestMain(m *testing.M) {
	os.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-ctl-test-%d`, os.Getpid()))
	os.Setenv("WDTT_NO_ELEVATE", "1")
	os.Exit(m.Run())
}
