//go:build windows

package core

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	turnTestIP1 = "198.51.100.1"
	turnTestIP2 = "198.51.100.2"
)

// hostRouteStub заменяет addHostRoute: считает вызовы и не трогает живую
// таблицу маршрутов.
type hostRouteStub struct {
	mu    sync.Mutex
	calls []string
	fn    func(ip string) error // nil — успех
}

func (s *hostRouteStub) check(t *testing.T, step string, want ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) != len(want) || (len(want) > 0 && !reflect.DeepEqual(s.calls, want)) {
		t.Fatalf("%s: добавления = %v, want %v", step, s.calls, want)
	}
}

// newTurnRouteTest изолирует глобальное состояние TURN-исключений и подменяет
// все операции с маршрутами. rt ещё не опубликован, guard не запускается.
func newTurnRouteTest(t *testing.T) (*wgRuntime, *hostRouteStub, *routeOps) {
	t.Helper()
	ops := stubRouteOps(t)
	stub := &hostRouteStub{}
	origAdd := addHostRouteFn
	setState := func() {
		turnExcludeMu.Lock()
		turnExcludeIPs = nil
		turnExcludeMu.Unlock()
		activeWGMu.Lock()
		activeWG = nil
		activeWGMu.Unlock()
	}
	setState()
	t.Cleanup(func() {
		setState()
		addHostRouteFn = origAdd
	})
	addHostRouteFn = func(_, _, ip string) error {
		stub.mu.Lock()
		stub.calls = append(stub.calls, ip)
		fn := stub.fn
		stub.mu.Unlock()
		if fn != nil {
			return fn(ip)
		}
		return nil
	}
	rt := &wgRuntime{gateway: "192.0.2.1", iface: "test", turnIface: "test", turnRoutes: make(map[string]bool)}
	return rt, stub, ops
}

// TURN IP, добавленный после публикации rt, но до запуска guard'а, получает
// маршрут сразу; последующая сверка не добавляет его повторно.
func TestTurnExcludeDuringSetupInstallsRoute(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	AddTurnExcludeIP(turnTestIP1)
	activateWGRuntime(rt)
	rt.applyTurnRoutes()
	stub.check(t, "начало подъёма", turnTestIP1)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			AddTurnExcludeIP(turnTestIP2)
			rt.turnMu.Lock()
			defer rt.turnMu.Unlock()
			if !rt.turnRoutes[turnTestIP2] {
				t.Error("AddTurnExcludeIP вернулся без маршрута")
			}
		}()
	}
	wg.Wait()
	stub.check(t, "во время подъёма", turnTestIP1, turnTestIP2)

	rt.applyTurnRoutes()
	stub.check(t, "сверка перед запуском guard'а", turnTestIP1, turnTestIP2)
}

// IP, известный до туннеля, маршрута не имеет: его ставит и подъём, и повторный
// AddTurnExcludeIP.
func TestTurnExcludeKnownIPStillGetsRoute(t *testing.T) {
	t.Run("подъём", func(t *testing.T) {
		rt, stub, _ := newTurnRouteTest(t)
		AddTurnExcludeIP(turnTestIP1)
		stub.check(t, "без туннеля")
		activateWGRuntime(rt)
		rt.applyTurnRoutes()
		stub.check(t, "подъём", turnTestIP1)
	})
	t.Run("повторное добавление", func(t *testing.T) {
		rt, stub, _ := newTurnRouteTest(t)
		AddTurnExcludeIP(turnTestIP1)
		activateWGRuntime(rt)
		AddTurnExcludeIP(turnTestIP1)
		stub.check(t, "известный IP без маршрута", turnTestIP1)
		AddTurnExcludeIP(turnTestIP1)
		stub.check(t, "маршрут уже стоит", turnTestIP1)
		if ips := getTurnExcludeIPs(); len(ips) != 1 {
			t.Errorf("turnExcludeIPs = %v, want один IP", ips)
		}
	})
}

// Маршруты только IPv4: IPv6 не запоминается и не повторяется guard'ом.
func TestTurnExcludeSkipsIPv6(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	activateWGRuntime(rt)
	AddTurnExcludeIP("2001:db8::1")
	rt.applyTurnRoutes()
	stub.check(t, "IPv6")
}

// AddTurnExcludeIP не возвращается, пока маршрут не добавлен, поэтому сокет к
// TURN не может открыться раньше. Список IP при этом не заблокирован.
func TestTurnExcludeBlocksUntilRouteInstalled(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	stub.fn = func(string) error {
		close(entered)
		<-release
		return nil
	}
	activateWGRuntime(rt)

	returned := make(chan struct{})
	go func() {
		AddTurnExcludeIP(turnTestIP1)
		close(returned)
	}()
	waitClosed(t, entered, "добавление не началось")

	listed := make(chan struct{})
	go func() {
		getTurnExcludeIPs()
		close(listed)
	}()
	waitClosed(t, listed, "turnExcludeMu удерживается во время добавления маршрута")

	select {
	case <-returned:
		t.Error("AddTurnExcludeIP вернулся до установки маршрута")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	waitClosed(t, returned, "AddTurnExcludeIP завис")
}

// Маршрут, который не удалось добавить, ставит следующая сверка guard'а;
// дальше сверки к системе не обращаются.
func TestTurnRouteRetriedAfterFailure(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	stub.fn = func(string) error { return errors.New("временный сбой") }
	activateWGRuntime(rt)
	AddTurnExcludeIP(turnTestIP1)
	stub.check(t, "сбой", turnTestIP1)

	stub.mu.Lock()
	stub.fn = nil
	stub.mu.Unlock()
	rt.applyTurnRoutes()
	stub.check(t, "повтор", turnTestIP1, turnTestIP1)
	for i := 0; i < 3; i++ {
		rt.applyTurnRoutes()
	}
	stub.check(t, "маршрут стоит", turnTestIP1, turnTestIP1)
}

// Откат неудачного подъёма: guard не запускался, снятие не зависает, удаляет
// все маршруты и не даёт добавить новые.
func TestTurnRoutesRolledBackWhenGuardNeverStarted(t *testing.T) {
	rt, stub, ops := newTurnRouteTest(t)
	activateWGRuntime(rt)
	AddTurnExcludeIP(turnTestIP1)
	AddTurnExcludeIP(turnTestIP2)

	stopped := make(chan struct{})
	go func() {
		stopRouteGuard()
		close(stopped)
	}()
	waitClosed(t, stopped, "stopRouteGuard завис без запущенного guard'а")
	rt.closeTurnRoutes()
	stopRouteGuard() // повторный вызов безопасен

	if want := [][]string{{turnTestIP1 + "/32", turnTestIP2 + "/32"}}; !reflect.DeepEqual(ops.batches, want) {
		t.Errorf("batches = %v, want %v", ops.batches, want)
	}
	if len(rt.turnRoutes) != 0 {
		t.Errorf("в учёте остались %v", rt.turnRoutes)
	}
	AddTurnExcludeIP("198.51.100.3")
	rt.applyTurnRoutes()
	stub.check(t, "после отката", turnTestIP1, turnTestIP2)
}

// При обновлении кредов новый TURN IP получает /32 маршрут до публикации
// credentials: соседний воркер не может увидеть новый URL и открыть сокет,
// пока установка маршрута не завершилась.
func TestTurnExcludeInstalledBeforeRefreshedCredsPublished(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	activateWGRuntime(rt)

	initialURL := "turn:" + turnTestIP1 + ":3478"
	refreshedURL := "turn:" + turnTestIP2 + ":3478"

	route2Entered := make(chan struct{})
	route2Release := make(chan struct{})
	var route2EnteredOnce sync.Once
	var route2ReleaseOnce sync.Once
	releaseRoute2 := func() { route2ReleaseOnce.Do(func() { close(route2Release) }) }
	defer releaseRoute2()

	var route2Installed atomic.Bool
	stub.fn = func(ip string) error {
		if ip == turnTestIP2 {
			route2EnteredOnce.Do(func() { close(route2Entered) })
			<-route2Release
			route2Installed.Store(true)
		}
		return nil
	}

	var fetchCalls atomic.Int32
	fetchCreds := func(_ context.Context, _ string, _ int) (string, string, []string, error) {
		if fetchCalls.Add(1) == 1 {
			return "user-1", "pass-1", []string{initialURL}, nil
		}
		return "user-2", "pass-2", []string{refreshedURL}, nil
	}

	w2SawInitialWhileBlocked := make(chan struct{})
	w2SawRefreshed := make(chan struct{})
	var w2InitialOnce sync.Once
	var w2RefreshedOnce sync.Once
	var w1Triggered atomic.Bool
	var w2Waited atomic.Bool

	runSession := func(
		ctx context.Context, _ *TurnParams, _ *net.UDPAddr, _ *Dispatcher, _ string,
		_ bool, _ chan<- string, wid int, creds *Credentials, _, _ string, _ *Stats, _ func(bool),
	) (bool, error) {
		hasRefreshed := false
		for _, u := range creds.TurnURLs {
			if u == refreshedURL {
				hasRefreshed = true
			}
		}
		if hasRefreshed && !route2Installed.Load() {
			t.Errorf("воркер %d получил новый TURN URL %s до завершения установки /32 маршрута", wid, refreshedURL)
		}
		if wid == 1 {
			if w1Triggered.CompareAndSwap(false, true) {
				return false, errors.New("TURN allocate error 401 unauthorized")
			}
			<-ctx.Done()
			return false, ctx.Err()
		}

		// wid == 2: дожидаемся начала установки маршрута нового TURN IP,
		// переподключаемся и читаем снимок creds, пока установка заблокирована.
		if w2Waited.CompareAndSwap(false, true) {
			select {
			case <-route2Entered:
				return false, context.DeadlineExceeded
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		if !hasRefreshed {
			w2InitialOnce.Do(func() { close(w2SawInitialWhileBlocked) })
			select {
			case <-route2Release:
				return false, context.DeadlineExceeded
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}

		rt.turnMu.Lock()
		installed := rt.turnRoutes[turnTestIP2]
		rt.turnMu.Unlock()
		if !installed {
			t.Errorf("воркер %d получил %s, но маршрута нет в turnRoutes", wid, refreshedURL)
		}
		w2RefreshedOnce.Do(func() { close(w2SawRefreshed) })
		<-ctx.Done()
		return false, ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var pause int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		workerGroupWithHooks(
			ctx, 99, 0, &TurnParams{Hashes: []string{"test-hash-refresh"}},
			nil, nil, "9000", false, nil, []int{1, 2}, &pause,
			"dev", "pwd", NewStats(), nil, nil, "anonymous",
			fetchCreds, runSession, 0,
		)
	}()

	waitClosed(t, route2Entered, "обновление кредов не дошло до установки маршрута нового TURN IP")
	select {
	case <-w2SawInitialWhileBlocked:
	case <-time.After(3 * time.Second):
		t.Fatal("соседний воркер не перечитал creds во время установки нового маршрута")
	}

	releaseRoute2()

	select {
	case <-w2SawRefreshed:
	case <-time.After(3 * time.Second):
		t.Fatal("соседний воркер не получил обновлённый TURN URL после установки маршрута")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("workerGroupWithHooks не завершилась после отмены контекста")
	}
	stub.check(t, "после обновления кредов", turnTestIP1, turnTestIP2)
}
