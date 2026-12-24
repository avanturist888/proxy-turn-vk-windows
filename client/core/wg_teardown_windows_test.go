//go:build windows

package core

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// setTestTeardown регистрирует заглушку снятия туннеля; живой туннель и
// адаптеры не затрагиваются.
func setTestTeardown(t *testing.T, fn func()) {
	t.Helper()
	wgTeardownMu.Lock()
	wgTeardownFn = fn
	wgTeardownMu.Unlock()
	t.Cleanup(func() {
		wgTeardownMu.Lock()
		wgTeardownFn, wgSetupDone, wgTeardownDone = nil, nil, nil
		wgTeardownMu.Unlock()
	})
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func TestTeardownConcurrentCallersWait(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var runs, returned atomic.Int32
	var finished atomic.Bool
	setTestTeardown(t, func() {
		runs.Add(1)
		close(started)
		<-release
		finished.Store(true)
	})

	var wg sync.WaitGroup
	call := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
			if !finished.Load() {
				t.Error("вызов вернулся до окончания снятия")
			}
			returned.Add(1)
		}()
	}
	call(TeardownWindowsWireGuard)
	waitClosed(t, started, "снятие не началось")
	for i := 0; i < 5; i++ {
		call(TeardownWindowsWireGuard)
	}
	call(func() { beginWGSetup()() }) // так ждёт SetupWindowsWireGuard
	time.Sleep(50 * time.Millisecond)
	if n := returned.Load(); n != 0 {
		t.Errorf("%d вызовов вернулись, пока снятие идёт", n)
	}
	close(release)
	wg.Wait()
	if n := runs.Load(); n != 1 {
		t.Fatalf("снятие выполнено %d раз, want 1", n)
	}

	// Новый подъём регистрирует своё снятие — оно выполняется отдельно.
	again := 0
	setTestTeardown(t, func() { again++ })
	TeardownWindowsWireGuard()
	TeardownWindowsWireGuard()
	if again != 1 {
		t.Fatalf("повторное снятие выполнено %d раз, want 1", again)
	}
}

func TestTeardownPanicUnblocksWaiters(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	setTestTeardown(t, func() {
		close(started)
		<-release
		panic("boom")
	})
	panicked := make(chan struct{})
	go func() {
		defer func() {
			if recover() != nil {
				close(panicked)
			}
		}()
		TeardownWindowsWireGuard()
	}()
	waitClosed(t, started, "снятие не началось")
	waiter := make(chan struct{})
	go func() {
		TeardownWindowsWireGuard()
		close(waiter)
	}()
	close(release)
	waitClosed(t, panicked, "паника не дошла до вызвавшего")
	waitClosed(t, waiter, "ожидающий завис после паники")
}

// Снятие, начатое во время подъёма, ждёт его конца и выполняет то, что подъём
// зарегистрировал; следующий подъём ждёт снятия.
func TestTeardownWaitsForSetup(t *testing.T) {
	setTestTeardown(t, nil)
	var setupFinished atomic.Bool
	torn := make(chan struct{})

	endSetup := beginWGSetup()
	returned := make(chan struct{})
	go func() {
		TeardownWindowsWireGuard()
		close(returned)
	}()
	select {
	case <-returned:
		t.Fatal("снятие обогнало подъём")
	case <-time.After(50 * time.Millisecond):
	}

	wgTeardownMu.Lock()
	wgTeardownFn = func() {
		if !setupFinished.Load() {
			t.Error("снятие началось до конца подъёма")
		}
		close(torn)
	}
	wgTeardownMu.Unlock()
	setupFinished.Store(true)
	endSetup()
	waitClosed(t, returned, "снятие зависло после подъёма")
	waitClosed(t, torn, "зарегистрированное снятие не выполнено")
	if wgTeardownFn != nil || wgSetupDone != nil || wgTeardownDone != nil {
		t.Error("состояние не сброшено")
	}
	beginWGSetup()() // следующий подъём не блокируется
}
