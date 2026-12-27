//go:build windows

package core

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"wg-turn-client/wdttcore/transport"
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
	addHostRouteFn = func(_, _, ip string) (bool, error) {
		stub.mu.Lock()
		stub.calls = append(stub.calls, ip)
		fn := stub.fn
		stub.mu.Unlock()
		if fn != nil {
			err := fn(ip)
			return err == nil, err
		}
		return true, nil
	}
	rt := &wgRuntime{gateway: "192.0.2.1", iface: "test", turnIface: "test", turnRoutes: make(map[string]turnRoute)}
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
			if _, ok := rt.turnRoutes[turnTestIP2]; !ok {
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

// Сокет к TURN-серверу не открывается, пока для него не установлен /32 маршрут:
// иначе пакеты ушли бы в собственный туннель. Идёт настоящее ядро с хуками
// приложения, подменены только креды, маршрут и сам сокет.
func TestTurnSocketOpensOnlyAfterRoute(t *testing.T) {
	rt, stub, _ := newTurnRouteTest(t)
	activateWGRuntime(rt)
	stub.fn = func(string) error {
		time.Sleep(20 * time.Millisecond) // установка маршрута не мгновенна
		return nil
	}

	prevHandler := GetVkAccountCredsHandler()
	links := map[string]string{"route-order-link-1": turnTestIP1, "route-order-link-2": turnTestIP2}
	SetVkAccountCredsHandler(func(_ context.Context, link string) (string, string, []string, error) {
		return "user-" + link, "pass", []string{"turn:" + links[link] + ":3478?transport=udp"}, nil
	})
	hooks := platformHooks()
	dialed := make(chan string, 64)
	hooks.DialUDP = func(_ context.Context, address string) (net.Conn, error) {
		ip, _, _ := net.SplitHostPort(address)
		rt.turnMu.Lock()
		_, installed := rt.turnRoutes[ip]
		rt.turnMu.Unlock()
		if !installed {
			t.Errorf("сокет к %s открывается раньше маршрута", ip)
		}
		select {
		case dialed <- ip:
		default:
		}
		return nil, errors.New("тест без сети")
	}
	transport.SetPlatformHooks(hooks)
	t.Cleanup(func() {
		transport.SetPlatformHooks(platformHooks())
		SetVkAccountCredsHandler(prevHandler)
	})

	client, err := transport.NewClient(context.Background(), Config{
		PeerAddr: "127.0.0.1:9", Password: "pwd", VkAuthMode: "account", Workers: 4, AccountWorkersPerHash: 2,
		Hashes: []string{"route-order-link-1", "route-order-link-2"},
	}.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = client.Run(ctx, conn) }()
	defer func() { cancel(); waitClosed(t, done, "ядро не остановилось") }()

	seen := map[string]bool{}
	for deadline := time.After(10 * time.Second); len(seen) < 2; {
		select {
		case ip := <-dialed:
			seen[ip] = true
		case <-deadline:
			t.Fatalf("сокеты открывались только к %v", seen)
		}
	}
}
