//go:build windows

package control

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dnsMutexName — системный мьютекс, которым приложение и «wdtt restore-dns»
// делят право менять DNS адаптеров. Приложение держит его всё время работы.
// Тесты подменяют имя, чтобы не пересекаться с установленным приложением.
var dnsMutexName = "wdtt-desktop-3f6c2a1e-dns"

// ErrDNSLockBusy — мьютекс держит другой процесс (запущенное приложение).
var ErrDNSLockBusy = errors.New("DNS адаптеров сейчас под управлением другого процесса WDTT")

// LockDNS захватывает мьютекс DNS, ожидая не дольше wait (0 — без ожидания).
// Возвращает функцию освобождения; при занятом мьютексе — ErrDNSLockBusy.
//
// Мьютекс Win32 принадлежит потоку ОС, поэтому захват и освобождение идут на
// отдельном закреплённом потоке. Брошенный мьютекс (процесс-владелец умер)
// считается захваченным.
func LockDNS(wait time.Duration) (unlock func(), err error) {
	type result struct{ err error }
	res := make(chan result, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		h, err := openDNSMutex()
		if err != nil {
			res <- result{err}
			return
		}
		defer windows.CloseHandle(h)
		ev, err := windows.WaitForSingleObject(h, uint32(wait/time.Millisecond))
		switch {
		case err != nil:
			res <- result{fmt.Errorf("ожидание мьютекса DNS: %w", err)}
			return
		case ev == uint32(windows.WAIT_TIMEOUT):
			res <- result{ErrDNSLockBusy}
			return
		case ev != windows.WAIT_OBJECT_0 && ev != windows.WAIT_ABANDONED:
			res <- result{fmt.Errorf("ожидание мьютекса DNS: код %d", ev)}
			return
		}
		res <- result{nil}
		<-release
		_ = windows.ReleaseMutex(h)
		close(done)
	}()
	if r := <-res; r.err != nil {
		return nil, r.err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			close(release)
			<-done
		})
	}, nil
}

// openDNSMutex открывает (или создаёт) мьютекс в пространстве Global\, общем
// для всех сеансов. Пространство одно для всех процессов, чтобы приложение и
// «wdtt restore-dns» никогда не разошлись по разным мьютексам.
func openDNSMutex() (windows.Handle, error) {
	// SYSTEM и администраторы — полный доступ, остальным пользователям —
	// ожидание и освобождение; метка Medium: консоль без повышения видит
	// мьютекс приложения с правами администратора.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100001;;;AU)S:(ML;;NW;;;ME)")
	if err != nil {
		return 0, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	const access = windows.SYNCHRONIZE | windows.MUTEX_MODIFY_STATE
	name, err := windows.UTF16PtrFromString(`Global\` + dnsMutexName)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutexEx(sa, name, 0, access)
	if h != 0 {
		return h, nil // в т.ч. ERROR_ALREADY_EXISTS — открыт существующий
	}
	return 0, fmt.Errorf("мьютекс DNS: %w", err)
}
