//go:build windows

package control

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestLockDNSExclusive(t *testing.T) {
	old := dnsMutexName
	dnsMutexName = fmt.Sprintf("wdtt-dns-lock-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { dnsMutexName = old })

	unlock, err := LockDNS(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockDNS(0); !errors.Is(err, ErrDNSLockBusy) {
		t.Fatalf("второй захват: %v, ожидалось ErrDNSLockBusy", err)
	}
	// Ожидающий захват получает мьютекс после освобождения.
	got := make(chan error, 1)
	go func() {
		u, err := LockDNS(5 * time.Second)
		if err == nil {
			u()
		}
		got <- err
	}()
	time.Sleep(50 * time.Millisecond)
	unlock()
	unlock() // повторное освобождение безвредно
	if err := <-got; err != nil {
		t.Fatalf("ожидающий захват: %v", err)
	}
	u, err := LockDNS(0)
	if err != nil {
		t.Fatalf("захват после освобождения: %v", err)
	}
	u()
}
