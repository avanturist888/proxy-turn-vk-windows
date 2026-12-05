//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// restoreDNSTestEnv — свой канал управления, подменённые мьютекс и
// восстановление: живые адаптеры, резервная копия в %ProgramData%, мьютекс
// и канал установленного приложения не затрагиваются. appHoldsLock — мьютекс
// DNS занят запущенным приложением.
type restoreDNSEnv struct {
	calls           int // локальных восстановлений (with fallback)
	backupOnlyCalls int // локальных восстановлений (--backup-only)
	unlocked        int
}

func restoreDNSTestEnv(t *testing.T, appHoldsLock bool, restoreErr error) *restoreDNSEnv {
	t.Helper()
	t.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-ctl-restore-dns-test-%d`, time.Now().UnixNano()))
	env := &restoreDNSEnv{}
	oldRestore, oldBackupOnly, oldLock := restoreStaleDNS, restoreStaleDNSBackupOnly, lockDNS
	restoreStaleDNS = func() ([]string, error) {
		env.calls++
		return nil, restoreErr
	}
	restoreStaleDNSBackupOnly = func() ([]string, error) {
		env.backupOnlyCalls++
		return nil, restoreErr
	}
	lockDNS = func(time.Duration) (func(), error) {
		if appHoldsLock {
			return nil, control.ErrDNSLockBusy
		}
		return func() {
			if env.calls == 0 && env.backupOnlyCalls == 0 {
				t.Error("мьютекс освобождён до восстановления")
			}
			env.unlocked++
		}, nil
	}
	t.Cleanup(func() {
		restoreStaleDNS, restoreStaleDNSBackupOnly, lockDNS = oldRestore, oldBackupOnly, oldLock
	})
	return env
}

// serveOnce поднимает приложение-заглушку на один запрос: читает строку
// запроса и отвечает reply. Возвращает ожидание обработки и число запросов.
// Слушатель закрывается без ожидающего Accept: закрытие namedpipe-слушателя
// во время Accept изредка зависает.
func serveOnce(t *testing.T, reply string) (served func() int) {
	t.Helper()
	l, err := control.Listen()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- 0
			return
		}
		defer c.Close()
		if _, err := bufio.NewReader(c).ReadBytes('\n'); err != nil {
			done <- 0
			return
		}
		_, _ = c.Write([]byte(reply + "\n"))
		done <- 1
	}()
	var n, waited = 0, false
	wait := func() int {
		if !waited {
			waited = true
			select {
			case n = <-done:
			case <-time.After(5 * time.Second):
				t.Error("заглушка приложения не получила запрос")
			}
		}
		return n
	}
	t.Cleanup(func() {
		if wait() == 1 {
			l.Close()
		}
	})
	return wait
}

func serveApp(t *testing.T, resp control.Response) func() int {
	t.Helper()
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return serveOnce(t, string(b))
}

// Приложение не запущено: консоль держит мьютекс и восстанавливает сама.
func TestRestoreDNSWhenAppNotRunning(t *testing.T) {
	env := restoreDNSTestEnv(t, false, nil)
	if code := cmdRestoreDNS(nil); code != 0 || env.calls != 1 || env.backupOnlyCalls != 0 || env.unlocked != 1 {
		t.Fatalf("код %d, вызовов %d/%d, освобождений %d", code, env.calls, env.backupOnlyCalls, env.unlocked)
	}
}

func TestRestoreDNSReportsFailure(t *testing.T) {
	env := restoreDNSTestEnv(t, false, errors.New("netsh failed"))
	if code := cmdRestoreDNS(nil); code == 0 || env.calls != 1 || env.unlocked != 1 {
		t.Fatalf("код %d, вызовов %d, освобождений %d", code, env.calls, env.unlocked)
	}
}

// --backup-only: восстанавливает строго по резервной копии, не трогая fallback.
func TestRestoreDNSBackupOnlyWhenAppNotRunning(t *testing.T) {
	env := restoreDNSTestEnv(t, false, nil)
	if code := cmdRestoreDNS([]string{"--backup-only"}); code != 0 || env.backupOnlyCalls != 1 || env.calls != 0 || env.unlocked != 1 {
		t.Fatalf("код %d, вызовов %d/%d, освобождений %d", code, env.calls, env.backupOnlyCalls, env.unlocked)
	}
}

func TestRestoreDNSBackupOnlyReportsFailure(t *testing.T) {
	env := restoreDNSTestEnv(t, false, errors.New("restore failed"))
	if code := cmdRestoreDNS([]string{"--backup-only"}); code == 0 || env.backupOnlyCalls != 1 || env.calls != 0 || env.unlocked != 1 {
		t.Fatalf("код %d, вызовов %d/%d, освобождений %d", code, env.calls, env.backupOnlyCalls, env.unlocked)
	}
}

// --backup-only при запущенном приложении: не дёргает IPC/fallback и не падает.
func TestRestoreDNSBackupOnlySkipsWhenAppRunning(t *testing.T) {
	env := restoreDNSTestEnv(t, true, nil)
	if code := cmdRestoreDNS([]string{"--backup-only"}); code != 0 || env.calls != 0 || env.backupOnlyCalls != 0 {
		t.Fatalf("код %d, вызовов %d/%d", code, env.calls, env.backupOnlyCalls)
	}
}

func TestRestoreDNSUnknownArg(t *testing.T) {
	env := restoreDNSTestEnv(t, false, nil)
	if code := cmdRestoreDNS([]string{"--bogus"}); code != 2 || env.calls != 0 || env.backupOnlyCalls != 0 {
		t.Fatalf("код %d, вызовов %d/%d", code, env.calls, env.backupOnlyCalls)
	}
}

// Приложение запущено: DNS возвращает оно, консоль адаптеры не трогает.
func TestRestoreDNSDelegatedToRunningApp(t *testing.T) {
	env := restoreDNSTestEnv(t, true, nil)
	served := serveApp(t, control.Response{OK: true, Message: "DNS возвращён: Wi-Fi"})
	if code := cmdRestoreDNS(nil); code != 0 || served() != 1 || env.calls != 0 {
		t.Fatalf("код %d, запросов к приложению %d, локальных вызовов %d", code, served(), env.calls)
	}
}

// Приложение отказало (туннель активен) — консоль сообщает об ошибке.
func TestRestoreDNSRunningAppRefuses(t *testing.T) {
	env := restoreDNSTestEnv(t, true, nil)
	served := serveApp(t, control.Response{Error: "туннель активен"})
	if code := cmdRestoreDNS(nil); code == 0 || served() != 1 || env.calls != 0 {
		t.Fatalf("код %d, запросов к приложению %d, локальных вызовов %d", code, served(), env.calls)
	}
}

// Мьютекс занят, а канал недоступен (другой WDTT_PIPE, сбой канала):
// приложение работает — DNS не трогаем.
func TestRestoreDNSRefusesWhenAppUnreachable(t *testing.T) {
	env := restoreDNSTestEnv(t, true, nil)
	if code := cmdRestoreDNS(nil); code == 0 || env.calls != 0 {
		t.Fatalf("код %d, локальных вызовов %d", code, env.calls)
	}
}

// Приложение ответило не по протоколу — DNS не трогаем.
func TestRestoreDNSRefusesBrokenApp(t *testing.T) {
	env := restoreDNSTestEnv(t, true, nil)
	served := serveOnce(t, "not json")
	if code := cmdRestoreDNS(nil); code == 0 || served() != 1 || env.calls != 0 {
		t.Fatalf("код %d, запросов к приложению %d, локальных вызовов %d", code, served(), env.calls)
	}
}

func TestRestoreDNSLockError(t *testing.T) {
	env := restoreDNSTestEnv(t, false, nil)
	lockDNS = func(time.Duration) (func(), error) { return nil, errors.New("access denied") }
	if code := cmdRestoreDNS(nil); code == 0 || env.calls != 0 {
		t.Fatalf("код %d, локальных вызовов %d", code, env.calls)
	}
}
