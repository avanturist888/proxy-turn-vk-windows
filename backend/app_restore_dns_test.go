//go:build windows

package backend

import (
	"errors"
	"testing"
	"time"

	"wdtt-desktop/control"
)

func stubDNSLock(t *testing.T, err error) {
	t.Helper()
	old := lockDNSFn
	lockDNSFn = func(time.Duration) (func(), error) {
		if err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	t.Cleanup(func() { lockDNSFn = old })
}

// stubRestoreDNS подменяет восстановление DNS: живые адаптеры не затрагиваются.
func stubRestoreDNS(t *testing.T, restored []string, err error) *int {
	t.Helper()
	calls := 0
	old := restoreStaleDNS
	restoreStaleDNS = func() ([]string, error) {
		calls++
		return restored, err
	}
	t.Cleanup(func() { restoreStaleDNS = old })
	return &calls
}

func TestControlRestoreDNSWhenIdle(t *testing.T) {
	stubDNSLock(t, nil)
	a := selectTestApp(t)
	calls := stubRestoreDNS(t, []string{"Wi-Fi"}, nil)
	resp := a.handleControl(control.Request{Cmd: control.CmdRestoreDNS})
	if !resp.OK || *calls != 1 || resp.Message != "DNS возвращён: Wi-Fi" {
		t.Fatalf("ответ %+v, вызовов %d", resp, *calls)
	}
}

func TestControlRestoreDNSRefusedWhileRunning(t *testing.T) {
	stubDNSLock(t, nil)
	a := selectTestApp(t)
	calls := stubRestoreDNS(t, nil, nil)
	a.orch.mu.Lock()
	a.orch.reconnectPending = true // для оркестратора туннель активен
	a.orch.mu.Unlock()
	resp := a.handleControl(control.Request{Cmd: control.CmdRestoreDNS})
	if resp.OK || *calls != 0 {
		t.Fatalf("restore-dns при активном туннеле: %+v, вызовов %d", resp, *calls)
	}
}

func TestControlRestoreDNSReportsFailure(t *testing.T) {
	stubDNSLock(t, nil)
	a := selectTestApp(t)
	stubRestoreDNS(t, nil, errors.New("netsh failed"))
	if resp := a.handleControl(control.Request{Cmd: control.CmdRestoreDNS}); resp.OK || resp.Error == "" {
		t.Fatalf("ошибка не передана: %+v", resp)
	}
}

func TestDNSLockRequiredForConnectAndRestore(t *testing.T) {
	stubDNSLock(t, control.ErrDNSLockBusy)
	a := selectTestApp(t)
	calls := stubRestoreDNS(t, []string{"Wi-Fi"}, nil)
	if resp := a.handleControl(control.Request{Cmd: control.CmdRestoreDNS}); resp.OK || *calls != 0 {
		t.Fatalf("restore-dns без мьютекса: %+v, вызовов %d", resp, *calls)
	}
	if err := a.Connect(ConnectParams{Profile: "test"}); !errors.Is(err, control.ErrDNSLockBusy) {
		t.Fatalf("Connect без мьютекса вернул %v, нужен ErrDNSLockBusy", err)
	}
}
