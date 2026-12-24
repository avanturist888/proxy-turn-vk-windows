//go:build windows

package main

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// fakeApp имитирует завершение приложения: после quit канал закрывается
// сразу, а процесс живёт ещё exitAfter опросов (снимает туннель).
type fakeApp struct {
	pipe      bool
	process   bool
	quitErr   error // ответ на quit вместо обычного
	refuse    bool  // отвечает на quit отказом
	exitAfter int   // < 0 — процесс не выходит никогда

	quitting bool
	kills    []string
	launches int
}

func newFakeApp(t *testing.T, a *fakeApp) *fakeApp {
	t.Helper()
	oldCall, oldPIDs, oldWait, oldPoll := appControlCall, appGUIPIDs, appExitWait, appExitPoll
	oldRunAs, oldPause, oldLaunch, oldConnected := restartRunAs, restartKillPause, restartLaunch, restartWaitConnected
	t.Cleanup(func() {
		appControlCall, appGUIPIDs, appExitWait, appExitPoll = oldCall, oldPIDs, oldWait, oldPoll
		restartRunAs, restartKillPause, restartLaunch, restartWaitConnected = oldRunAs, oldPause, oldLaunch, oldConnected
	})
	appExitWait, appExitPoll, restartKillPause = 2*time.Second, time.Millisecond, 0
	appControlCall = func(req control.Request, _ time.Duration) (control.Response, error) {
		if req.Cmd == control.CmdQuit && a.quitErr != nil {
			a.pipe = a.pipe && !a.quitting // завершение закрывает канал
			return control.Response{}, a.quitErr
		}
		if !a.pipe {
			return control.Response{}, control.ErrNotRunning
		}
		if req.Cmd == control.CmdQuit && a.refuse {
			return control.Response{Error: "таймаут"}, nil
		}
		if req.Cmd == control.CmdQuit {
			a.pipe, a.quitting = false, true
		}
		return control.Response{OK: true}, nil
	}
	appGUIPIDs = func() []uint32 {
		if a.quitting && a.exitAfter >= 0 {
			if a.exitAfter == 0 {
				a.process = false
			}
			a.exitAfter--
		}
		if a.process {
			return []uint32{4242}
		}
		return nil
	}
	restartRunAs = func(exe, args string) error {
		a.kills = append(a.kills, exe+" "+args)
		a.process = false
		return nil
	}
	restartLaunch = func(string) error {
		if a.process {
			t.Error("запуск до выхода прежнего процесса")
		}
		a.launches++
		return nil
	}
	restartWaitConnected = func(time.Duration) int { return 0 }
	return a
}

func TestQuitWaitsForProcessExit(t *testing.T) {
	a := newFakeApp(t, &fakeApp{pipe: true, process: true, exitAfter: 5})
	if code := cmdQuit(); code != 0 || a.process {
		t.Fatalf("код %d, процесс жив: %v", code, a.process)
	}
}

func TestQuitTimesOut(t *testing.T) {
	newFakeApp(t, &fakeApp{pipe: true, process: true, exitAfter: -1})
	appExitWait = 20 * time.Millisecond
	if code := cmdQuit(); code != 1 {
		t.Fatalf("код %d, want 1", code)
	}
}

func TestQuitWhenNotRunning(t *testing.T) {
	newFakeApp(t, &fakeApp{})
	if code := cmdQuit(); code != 0 {
		t.Fatalf("код %d, want 0", code)
	}
}

// Канал закрыт или оборвался, а процесс ещё снимает туннель: quit ждёт выхода.
func TestQuitWaitsWhenPipeIsGone(t *testing.T) {
	for name, quitErr := range map[string]error{
		"канал закрыт": nil, // ErrNotRunning
		"EOF":          io.EOF,
		"обрыв канала": errors.New("broken pipe"),
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeApp(t, &fakeApp{process: true, quitting: true, exitAfter: 5, quitErr: quitErr})
			if code := cmdQuit(); code != 0 || a.process {
				t.Errorf("код %d, процесс жив: %v", code, a.process)
			}

			newFakeApp(t, &fakeApp{process: true, quitErr: quitErr}) // не выходит
			appExitWait = 20 * time.Millisecond
			start := time.Now()
			if code := cmdQuit(); code != 1 || time.Since(start) < appExitWait {
				t.Errorf("зависший процесс: код %d через %s", code, time.Since(start))
			}
		})
	}
}

// Ответ оборвался, потому что приложение уже вышло.
func TestQuitAppExitedDuringCall(t *testing.T) {
	newFakeApp(t, &fakeApp{quitErr: io.EOF})
	if code := cmdQuit(); code != 0 {
		t.Fatalf("код %d, want 0", code)
	}
}

// Приложение отказалось выходить (туннель не снялся): это ошибка, а не «закрыто».
func TestQuitRefused(t *testing.T) {
	a := newFakeApp(t, &fakeApp{pipe: true, process: true, refuse: true})
	if code := cmdQuit(); code != 1 || !a.process {
		t.Fatalf("код %d, процесс жив: %v", code, a.process)
	}
}

// Сроки утилиты больше срока остановки туннеля в приложении (20 с).
func TestQuitTimeoutsExceedAppStop(t *testing.T) {
	const appStop = 20 * time.Second
	if quitCallTimeout <= appStop || appExitWait <= appStop {
		t.Fatalf("quitCallTimeout=%s appExitWait=%s", quitCallTimeout, appExitWait)
	}
}

// Канал уже закрыт, но процесс ещё снимает туннель: taskkill не нужен.
func TestRestartDoesNotKillDuringShutdown(t *testing.T) {
	for name, app := range map[string]*fakeApp{
		"после quit":         {pipe: true, process: true, exitAfter: 5},
		"уже завершается":    {process: true, quitting: true, exitAfter: 5},
		"EOF при завершении": {process: true, quitting: true, exitAfter: 5, quitErr: io.EOF},
		"ответ не дождались": {pipe: true, process: true, quitting: true, exitAfter: 5, quitErr: errors.New("timeout")},
		"приложение закрыто": {},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeApp(t, app)
			if code := cmdRestart(""); code != 0 || len(a.kills) != 0 || a.launches != 1 {
				t.Fatalf("код %d, kills %v, запусков %d", code, a.kills, a.launches)
			}
		})
	}
}

func TestRestartKillsHungApp(t *testing.T) {
	for name, app := range map[string]*fakeApp{
		"не отвечает":    {pipe: true, process: true, quitErr: errors.New("timeout")},
		"не завершается": {pipe: true, process: true, exitAfter: -1},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeApp(t, app)
			appExitWait = 20 * time.Millisecond
			if code := cmdRestart(""); code != 0 || a.launches != 1 {
				t.Fatalf("код %d, запусков %d", code, a.launches)
			}
			if len(a.kills) != 1 || !strings.Contains(a.kills[0], "/pid 4242") {
				t.Fatalf("kills = %v", a.kills)
			}
		})
	}
}
