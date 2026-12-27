//go:build windows

package backend

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wg-turn-client/core"
)

// stubTeardown подменяет снятие туннеля и срок ожидания: живой туннель не
// затрагивается.
func stubTeardown(t *testing.T, timeout time.Duration, fn func()) {
	t.Helper()
	origFn, origTimeout := teardownWGFn, stopTimeout
	t.Cleanup(func() { teardownWGFn, stopTimeout = origFn, origTimeout })
	teardownWGFn, stopTimeout = fn, timeout
}

func TestStopCompletes(t *testing.T) {
	var teardowns atomic.Int32
	stubTeardown(t, 5*time.Second, func() { teardowns.Add(1) })
	done := make(chan struct{})
	close(done)
	o := NewOrchestrator(nil, nil)
	o.sess = &coreSession{c: &core.Core{}, done: done}
	if !o.Stop() {
		t.Fatal("Stop = false для завершившейся сессии")
	}
	if o.IsRunning() || teardowns.Load() != 1 {
		t.Fatalf("running=%v teardowns=%d", o.IsRunning(), teardowns.Load())
	}
}

// Сессия уже снята с учёта, а туннель ещё снимается: второй Stop ждёт.
func TestStopWithoutSessionWaitsForTeardown(t *testing.T) {
	release := make(chan struct{})
	stubTeardown(t, 5*time.Second, func() { <-release })
	o := NewOrchestrator(nil, nil)
	res := make(chan bool, 1)
	go func() { res <- o.Stop() }()
	select {
	case <-res:
		t.Fatal("Stop вернулся, пока туннель снимается")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if !<-res {
		t.Fatal("Stop = false после завершённого снятия")
	}
}

func TestStopReportsTimeout(t *testing.T) {
	release, exited := make(chan struct{}), make(chan struct{})
	stubTeardown(t, 30*time.Millisecond, func() { <-release; close(exited) })
	o := NewOrchestrator(nil, nil)
	if o.Stop() {
		t.Error("Stop = true, хотя снятие не закончилось")
	}
	close(release)
	<-exited
}

func TestStopDuringLaunchIsNotReportedAsStopped(t *testing.T) {
	stubTeardown(t, 5*time.Second, func() {})
	o := NewOrchestrator(nil, nil)
	o.sess = &coreSession{}
	if o.Stop() {
		t.Error("Stop = true, хотя подключение ещё запускается")
	}
}

// hungSession — сессия, ядро которой ещё не завершилось: done закрывает тест.
func hungSession(o *Orchestrator) (sess *coreSession, done chan struct{}) {
	done = make(chan struct{})
	sess = &coreSession{c: &core.Core{}, done: done}
	o.sess = sess
	return sess, done
}

// Пока сессия не завершилась, она остаётся текущей: повторный Stop ждёт её же,
// Start отказывает, а туннель в обход ядра не снимается.
func TestStopTimeoutKeepsSession(t *testing.T) {
	a := selectTestApp(t)
	var teardowns atomic.Int32
	stubTeardown(t, 30*time.Millisecond, func() { teardowns.Add(1) })
	sess, done := hungSession(a.orch)

	for i := 1; i <= 2; i++ {
		resp := a.handleControl(control.Request{Cmd: control.CmdStop})
		if resp.OK || !strings.Contains(resp.Error, "таймаут остановки") {
			t.Fatalf("stop №%d при зависшей сессии: %+v", i, resp)
		}
		if a.orch.sess != sess {
			t.Fatalf("stop №%d снял незавершённую сессию с учёта", i)
		}
	}
	if err := a.orch.Start(ConnectParams{Profile: "alpha"}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Start поверх незавершённой сессии: %v", err)
	}
	if n := teardowns.Load(); n != 0 {
		t.Fatalf("снятий при незавершённой сессии: %d", n)
	}

	close(done)
	stopTimeout = 5 * time.Second
	if !a.orch.Stop() || a.orch.sess != nil || teardowns.Load() != 1 {
		t.Fatalf("после завершения: sess=%v снятий=%d", a.orch.sess, teardowns.Load())
	}
}

func TestSwitchRefusedWhileSessionIsStopping(t *testing.T) {
	a := selectTestApp(t)
	stubTeardown(t, 30*time.Millisecond, func() {})
	a.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", Hashes: []string{"h"}})
	sess, _ := hungSession(a.orch)
	if err := a.orch.SwitchTo("beta"); !errors.Is(err, errStopTimeout) {
		t.Fatalf("SwitchTo = %v, want %v", err, errStopTimeout)
	}
	if a.orch.sess != sess {
		t.Fatal("запущена новая сессия")
	}
	if p, _ := a.orch.LastParams(); p.Profile != "alpha" {
		t.Fatalf("lastParams = %q", p.Profile)
	}
}

func TestControlQuitOnlyAfterStop(t *testing.T) {
	a := selectTestApp(t)
	stubTeardown(t, 30*time.Millisecond, func() {})
	quit := make(chan struct{}, 2)
	a.quitAppFn = func() { quit <- struct{}{} }
	_, done := hungSession(a.orch)

	resp := a.handleControl(control.Request{Cmd: control.CmdQuit})
	if resp.OK || !strings.Contains(resp.Error, "выход отменён") {
		t.Fatalf("quit при зависшей сессии: %+v", resp)
	}
	select {
	case <-quit:
		t.Fatal("приложение закрывается посреди снятия туннеля")
	case <-time.After(400 * time.Millisecond): // дольше паузы перед выходом
	}
	if a.allowExit.Load() {
		t.Fatal("allowExit выставлен после отказа")
	}

	close(done)
	stopTimeout = 5 * time.Second
	if resp := a.handleControl(control.Request{Cmd: control.CmdQuit}); !resp.OK || a.orch.sess != nil {
		t.Fatalf("quit после завершения сессии: %+v", resp)
	}
	select {
	case <-quit:
	case <-time.After(5 * time.Second):
		t.Fatal("приложение не закрывается")
	}
}

func TestControlListenerRetries(t *testing.T) {
	origListen, origDelay := controlListenFn, controlListenRetryDelay
	t.Cleanup(func() { controlListenFn, controlListenRetryDelay = origListen, origDelay })
	controlListenRetryDelay = time.Millisecond

	for _, tc := range []struct {
		failures, wantCalls int
		wantOpen            bool
	}{{0, 1, true}, {4, 5, true}, {100, 5, false}} {
		calls := 0
		controlListenFn = func() (net.Listener, error) {
			calls++
			if calls <= tc.failures {
				return nil, errors.New("busy")
			}
			return net.Listen("tcp", "127.0.0.1:0")
		}
		a := &App{}
		a.startControlListener()
		if open := a.controlLn != nil; open != tc.wantOpen || calls != tc.wantCalls {
			t.Errorf("отказов %d: открыт=%v попыток=%d, want %v/%d", tc.failures, open, calls, tc.wantOpen, tc.wantCalls)
		}
		a.stopControl()
	}
}

func TestStartupLogRotatesWhenLarge(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "startup.log")
	write := func(s string) {
		t.Helper()
		f, err := openStartupLog(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := io.WriteString(f, s); err != nil {
			t.Fatal(err)
		}
	}
	write("one\n")
	write("two\n")
	if b, _ := os.ReadFile(path); string(b) != "one\ntwo\n" {
		t.Fatalf("startup.log = %q", b)
	}
	write(strings.Repeat("x", startupLogMaxSize))
	write("fresh\n")
	if b, _ := os.ReadFile(path); string(b) != "fresh\n" {
		t.Fatalf("после ротации startup.log: %d байт", len(b))
	}
	if fi, err := os.Stat(path + ".old"); err != nil || fi.Size() <= startupLogMaxSize {
		t.Fatalf("startup.log.old: %v, %v", fi, err)
	}
}

// Логгер сессии, закончившись, возвращает вывод в startup.log.
func TestStartupLogRestoredAfterSession(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	orig := log.Writer()
	t.Cleanup(func() { log.SetOutput(orig) })
	f, err := openStartupLog(filepath.Join(configDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	log.SetOutput(f)

	o := NewOrchestrator(nil, nil)
	if err := o.start(ConnectParams{Profile: "missing"}, false); err == nil {
		t.Fatal("подключение к несуществующему профилю удалось")
	}
	if log.Writer() != io.Writer(f) {
		t.Fatalf("логгер не вернулся в startup.log: %T", log.Writer())
	}
	log.Print("after session")
	if b, _ := os.ReadFile(f.Name()); !strings.Contains(string(b), "after session") {
		t.Fatalf("startup.log = %q", b)
	}
}
