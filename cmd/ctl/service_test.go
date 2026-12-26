//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// serveService — служба на своём канале; run выполняет команду утилиты и
// возвращает её вывод. Любая попытка UAC проваливает тест.
func serveService(t *testing.T, h control.Handler) {
	t.Helper()
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("WDTT_PIPE", `\\.\pipe\wdtt-ctl-svc-test-`+strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", ""))
	oldPoll, oldWait, oldRunAs, oldLaunch := svcPoll, svcWait, restartRunAs, restartLaunch
	t.Cleanup(func() { svcPoll, svcWait, restartRunAs, restartLaunch = oldPoll, oldWait, oldRunAs, oldLaunch })
	svcPoll, svcWait = time.Millisecond, 10*time.Second
	restartRunAs = func(exe, _ string) error { t.Errorf("запрос UAC: %s", exe); return nil }
	restartLaunch = func(string) error {
		t.Error("запуск приложения рядом со службой")
		return nil
	}
	l, err := control.ListenWithOptions(control.ListenOptions{ServiceMode: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go control.Serve(l, func(r control.Request) control.Response {
		if r.Cmd == control.CmdPingService {
			return control.Response{OK: true, Service: &control.ServiceInfo{PID: 42, Version: "2.0.0.1", Ready: true}}
		}
		return h(r)
	})
}

func capture(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	out := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); out <- string(b) }()
	code := fn()
	w.Close()
	return code, <-out
}

func TestSvcStatus(t *testing.T) {
	serveService(t, func(control.Request) control.Response {
		return control.Response{OK: true, SvcUpdate: &control.UpdateState{Current: "2.0.0.1", Active: "2.0.0.1", Quarantined: []string{"2.0.0.2"}}}
	})
	code, out := capture(t, func() int { return cmdSvc([]string{"status"}) })
	if code != 0 || !strings.Contains(out, "2.0.0.1") || !strings.Contains(out, "Не прошли проверку: 2.0.0.2") {
		t.Fatalf("код %d:\n%s", code, out)
	}
	if code, _ := capture(t, func() int { return cmdSvc([]string{"install"}) }); code != 2 {
		t.Fatalf("неизвестная подкоманда: код %d", code)
	}
}

func TestSvcStatusWithoutService(t *testing.T) {
	t.Setenv("WDTT_PIPE", `\\.\pipe\wdtt-ctl-svc-nobody`)
	if code, out := capture(t, func() int { return cmdSvc(nil) }); code != 1 || !strings.Contains(out, "не установлена") {
		t.Fatalf("код %d: %s", code, out)
	}
	old := svcExpected
	svcExpected = func() bool { return true }
	defer func() { svcExpected = old }()
	if code, out := capture(t, func() int { return cmdSvc(nil) }); code != 1 || !strings.Contains(out, "sc start") {
		t.Fatalf("код %d: %s", code, out)
	}
	if code, _ := capture(t, func() int { return cmdUpdate(nil) }); code != 1 {
		t.Fatal("обновление мимо остановленной службы")
	}
}

func TestQuitAndRestartNeverTouchServiceProcess(t *testing.T) {
	var cmds []string
	serveService(t, func(r control.Request) control.Response {
		if r.Cmd != control.CmdStatus {
			cmds = append(cmds, r.Cmd+":"+r.Profile)
		}
		return control.Response{OK: true, Message: "готово", Status: &control.Status{State: control.StateConnected}}
	})
	for _, fn := range []func() int{cmdQuit, func() int { return cmdRestart("") }, func() int { return cmdRestart("beta") }} {
		if code, out := capture(t, fn); code != 0 {
			t.Fatalf("код %d: %s", code, out)
		}
	}
	if got := strings.Join(cmds, " "); got != "quit: reconnect: switch:beta" {
		t.Fatalf("команды службе: %s", got)
	}
}

// Канал службы открывается раньше, чем она готова: start ждёт Ready.
func TestStartWaitsUntilServiceIsReady(t *testing.T) {
	var ready atomic.Bool
	var early atomic.Int32
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("WDTT_PIPE", `\\.\pipe\wdtt-ctl-ready-test-`+strconv.FormatInt(time.Now().UnixNano(), 10))
	oldPoll, oldWait := svcPoll, svcWait
	t.Cleanup(func() { svcPoll, svcWait = oldPoll, oldWait })
	svcPoll, svcWait = 5*time.Millisecond, 10*time.Second
	l, err := control.ListenWithOptions(control.ListenOptions{ServiceMode: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go control.Serve(l, func(r control.Request) control.Response {
		if r.Cmd == control.CmdPingService {
			return control.Response{OK: true, Service: &control.ServiceInfo{PID: 42, Ready: ready.Load()}}
		}
		if !ready.Load() {
			early.Add(1)
			return control.Response{Error: "служба запускается"}
		}
		return control.Response{OK: true, Message: "готово", Status: &control.Status{State: control.StateConnected}}
	})
	time.AfterFunc(50*time.Millisecond, func() { ready.Store(true) })
	code, out := capture(t, func() int { return cmdConnect(control.CmdStart, "") })
	if code != 0 || !strings.Contains(out, "готово") || early.Load() != 0 {
		t.Fatalf("код %d, команд до готовности %d:\n%s", code, early.Load(), out)
	}
}

func TestServersAndLogsComeFromService(t *testing.T) {
	serveService(t, func(r control.Request) control.Response {
		switch r.Cmd {
		case control.CmdStatus:
			return control.Response{OK: true, Status: &control.Status{State: control.StateDisconnected,
				Profiles: []control.ProfileInfo{{Name: "alpha", Peer: "192.0.2.1:1"}, {Name: "beta", Peer: "192.0.2.2:1"}}}}
		case control.CmdSettings:
			return control.Response{OK: true, Data: json.RawMessage(`{"selected":"beta"}`)}
		case control.CmdLogs:
			b, _ := json.Marshal(control.LogTail{File: "session.log", Lines: []string{"строка"}})
			return control.Response{OK: true, Data: b}
		}
		return control.Response{Error: "лишняя команда " + r.Cmd}
	})
	if code, out := capture(t, cmdServers); code != 0 || !strings.Contains(out, "* beta") || !strings.Contains(out, "  alpha") {
		t.Fatalf("код %d:\n%s", code, out)
	}
	if code, out := capture(t, func() int { return cmdLogs("5") }); code != 0 || !strings.Contains(out, "строка") {
		t.Fatalf("код %d:\n%s", code, out)
	}
}

func TestUpdateApplyThroughService(t *testing.T) {
	for name, tc := range map[string]struct {
		final control.UpdateState
		code  int
		text  string
	}{
		"успех": {control.UpdateState{Current: "2.0.0.2", Active: "2.0.0.2"}, 0, "Обновлено до версии 2.0.0.2"},
		"откат": {control.UpdateState{Current: "2.0.0.1", Active: "2.0.0.1", Quarantined: []string{"2.0.0.2"}}, 1, "вернула прежнюю"},
		"отказ": {control.UpdateState{Current: "2.0.0.1", Active: "2.0.0.1"}, 1, "отложила"},
	} {
		t.Run(name, func(t *testing.T) {
			polls := 0
			serveService(t, func(r control.Request) control.Response {
				switch r.Cmd {
				case control.CmdApplyUpdate:
					if !r.Force {
						return control.Response{Error: "нет --force"}
					}
					return control.Response{OK: true, Update: &control.UpdateResult{Applying: true, LatestVersion: "2.0.0.2"}}
				case control.CmdUpdateStatus:
					if polls++; polls < 4 {
						return control.Response{OK: true, SvcUpdate: &control.UpdateState{Current: "2.0.0.1", Active: "2.0.0.1", Pending: "2.0.0.2"}}
					}
					final := tc.final
					return control.Response{OK: true, SvcUpdate: &final}
				}
				return control.Response{Error: r.Cmd}
			})
			code, out := capture(t, func() int { return cmdUpdate([]string{"apply", "--force"}) })
			if code != tc.code || !strings.Contains(out, tc.text) {
				t.Fatalf("код %d:\n%s", code, out)
			}
		})
	}
}
