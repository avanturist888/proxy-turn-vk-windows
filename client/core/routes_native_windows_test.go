//go:build windows

package core

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRouteForwardRowLayout(t *testing.T) {
	var r windows.MibIpForwardRow2
	var tbl windows.MibIpForwardTable2
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"sizeof(row)", unsafe.Sizeof(r), 104},
		{"InterfaceLuid", unsafe.Offsetof(r.InterfaceLuid), 0},
		{"InterfaceIndex", unsafe.Offsetof(r.InterfaceIndex), 8},
		{"DestinationPrefix", unsafe.Offsetof(r.DestinationPrefix), 12},
		{"DestinationPrefix.PrefixLength", unsafe.Offsetof(r.DestinationPrefix) + unsafe.Offsetof(r.DestinationPrefix.PrefixLength), 40},
		{"NextHop", unsafe.Offsetof(r.NextHop), 44},
		{"SitePrefixLength", unsafe.Offsetof(r.SitePrefixLength), 72},
		{"Metric", unsafe.Offsetof(r.Metric), 84},
		{"Protocol", unsafe.Offsetof(r.Protocol), 88},
		{"Origin", unsafe.Offsetof(r.Origin), 100},
		{"Table", unsafe.Offsetof(tbl.Table), 8},
		{"RawSockaddrInet4.Addr", unsafe.Offsetof(windows.RawSockaddrInet4{}.Addr), 4},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func testSockaddr(ip string) (sa windows.RawSockaddrInet) {
	sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
	sa4.Family = windows.AF_INET
	sa4.Addr = netip.MustParseAddr(ip).As4()
	return sa
}

func testRouteRow(cidr, nextHop string, proto uint32) windows.MibIpForwardRow2 {
	p := netip.MustParsePrefix(cidr)
	row := windows.MibIpForwardRow2{NextHop: testSockaddr(nextHop), Protocol: proto}
	row.DestinationPrefix.Prefix = testSockaddr(p.Addr().String())
	row.DestinationPrefix.PrefixLength = uint8(p.Bits())
	return row
}

// fakeRoutes подменяет таблицу, удаление и route.exe: живая таблица
// маршрутов в тестах не читается и не меняется.
type fakeRoutes struct {
	reads    int
	deleted  []string // «назначение via шлюз»
	fallback []string
}

func newFakeRoutes(t *testing.T, rows []windows.MibIpForwardRow2, readErr error, deleteErr map[string]error) *fakeRoutes {
	t.Helper()
	origRead, origDelete, origExe := readIPv4ForwardTableFn, deleteForwardRowFn, routeExeDeleteFn
	t.Cleanup(func() {
		readIPv4ForwardTableFn, deleteForwardRowFn, routeExeDeleteFn = origRead, origDelete, origExe
	})
	f := &fakeRoutes{}
	readIPv4ForwardTableFn = func() ([]windows.MibIpForwardRow2, error) {
		f.reads++
		return rows, readErr
	}
	deleteForwardRowFn = func(row *windows.MibIpForwardRow2) error {
		dst := netip.PrefixFrom(sockaddrIPv4(&row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength)).String()
		f.deleted = append(f.deleted, dst+" via "+sockaddrIPv4(&row.NextHop).String())
		via := dst + " via " + sockaddrIPv4(&row.NextHop).String()
		if err, ok := deleteErr[via]; ok {
			return err
		}
		return deleteErr[dst]
	}
	routeExeDeleteFn = func(cidr, gateway string) { f.fallback = append(f.fallback, cidr+"|"+gateway) }
	return f
}

func (f *fakeRoutes) check(t *testing.T, reads int, deleted, fallback []string) {
	t.Helper()
	sort.Strings(f.deleted)
	if f.reads != reads {
		t.Errorf("чтений таблицы %d, want %d", f.reads, reads)
	}
	if !reflect.DeepEqual(f.deleted, deleted) {
		t.Errorf("удалено %v, want %v", f.deleted, deleted)
	}
	if !reflect.DeepEqual(f.fallback, fallback) {
		t.Errorf("route.exe %v, want %v", f.fallback, fallback)
	}
}

func testRouteTable() []windows.MibIpForwardRow2 {
	const static = windows.MIB_IPPROTO_NETMGMT
	return []windows.MibIpForwardRow2{
		testRouteRow("0.0.0.0/0", "192.0.2.1", static),
		testRouteRow("198.51.100.1/32", "192.0.2.1", static),
		testRouteRow("198.51.100.1/32", "192.0.2.254", static),
		testRouteRow("198.51.100.2/32", "192.0.2.1", static),
		testRouteRow("198.51.100.3/32", "0.0.0.0", static),                      // on-link
		testRouteRow("198.51.100.4/32", "192.0.2.1", windows.MIB_IPPROTO_LOCAL), // системный
		testRouteRow("198.51.100.0/24", "192.0.2.1", static),                    // другая маска
		testRouteRow("203.0.113.0/24", "192.0.2.1", static),
	}
}

func TestRouteDeleteBatchMatchesOnlyRequestedStaticRoutes(t *testing.T) {
	f := newFakeRoutes(t, testRouteTable(), nil, nil)
	runRouteDeleteBatch([]string{
		"198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32", "198.51.100.4/32",
		"198.51.100.9/32", // маршрута уже нет — успех
		"203.0.113.0/24",
	})
	f.check(t, 1, []string{
		"198.51.100.1/32 via 192.0.2.1",
		"198.51.100.1/32 via 192.0.2.254",
		"198.51.100.2/32 via 192.0.2.1",
		"203.0.113.0/24 via 192.0.2.1",
	}, nil)
}

func TestRouteDeleteViaMatchesGateway(t *testing.T) {
	f := newFakeRoutes(t, testRouteTable(), nil, nil)
	runRouteDeleteVia("198.51.100.1/32", "192.0.2.254")
	f.check(t, 1, []string{"198.51.100.1/32 via 192.0.2.254"}, nil)
}

func TestRouteDeleteBatchEmptyDoesNothing(t *testing.T) {
	f := newFakeRoutes(t, testRouteTable(), nil, nil)
	runRouteDeleteBatch(nil)
	f.check(t, 0, nil, nil)
}

func TestRouteDeleteFallsBackOnlyForFailed(t *testing.T) {
	f := newFakeRoutes(t, testRouteTable(), nil, map[string]error{
		"198.51.100.1/32": windows.ERROR_NOT_FOUND, // уже удалён
		"198.51.100.2/32": windows.ERROR_ACCESS_DENIED,
	})
	runRouteDeleteBatch([]string{"198.51.100.1/32", "198.51.100.2/32", "203.0.113.0/24", "not-a-cidr"})
	f.check(t, 1, []string{
		"198.51.100.1/32 via 192.0.2.1",
		"198.51.100.1/32 via 192.0.2.254",
		"198.51.100.2/32 via 192.0.2.1",
		"203.0.113.0/24 via 192.0.2.1",
	}, []string{"198.51.100.2/32|192.0.2.1", "not-a-cidr|"})
}

// Два маршрута на один префикс, удаление одного отказало: запасной путь
// трогает только его, а чужие, loopback и on-link строки не удаляются вовсе.
func TestRouteDeleteMixedTableFallsBackPerRow(t *testing.T) {
	const (
		static = windows.MIB_IPPROTO_NETMGMT
		cidr   = "198.51.100.1/32"
	)
	loopbackRow := testRouteRow(cidr, "192.0.2.3", static)
	loopbackRow.Loopback = 1
	f := newFakeRoutes(t, []windows.MibIpForwardRow2{
		loopbackRow,
		testRouteRow(cidr, "127.0.0.1", static),
		testRouteRow(cidr, "0.0.0.0", static),
		testRouteRow(cidr, "192.0.2.4", windows.MIB_IPPROTO_LOCAL),
		testRouteRow("127.0.0.1/32", "192.0.2.1", static),
		testRouteRow(cidr, "192.0.2.1", static),
		testRouteRow(cidr, "192.0.2.2", static),
	}, nil, map[string]error{cidr + " via 192.0.2.2": windows.ERROR_ACCESS_DENIED})
	runRouteDeleteBatch([]string{cidr, "127.0.0.1/32"})
	f.check(t, 1, []string{cidr + " via 192.0.2.1", cidr + " via 192.0.2.2"}, []string{cidr + "|192.0.2.2"})
}

// Функции нет в системе: ошибка и запасной путь, а не паника обёрток.
func TestRouteDeleteFallsBackWhenProcMissing(t *testing.T) {
	f := newFakeRoutes(t, nil, nil, nil)
	orig := findRouteProcsFn
	t.Cleanup(func() { findRouteProcsFn = orig })
	findRouteProcsFn = func() error { return modRouteIphlpapi.NewProc("WdttNoSuchProc").Find() }
	readIPv4ForwardTableFn = readIPv4ForwardTable // настоящая: до таблицы не дойдёт

	if _, err := readIPv4ForwardTable(); err == nil {
		t.Fatal("нет ошибки при отсутствующей функции")
	}
	runRouteDeleteBatch([]string{"198.51.100.1/32"})
	f.check(t, 0, nil, []string{"198.51.100.1/32|"})
}

func TestRouteDeleteFallsBackWhenTableUnavailable(t *testing.T) {
	f := newFakeRoutes(t, nil, errors.New("unavailable"), nil)
	runRouteDeleteBatchVia([]string{"198.51.100.1/32", "203.0.113.0/24"}, "192.0.2.1")
	f.check(t, 1, nil, []string{"198.51.100.1/32|192.0.2.1", "203.0.113.0/24|192.0.2.1"})
}

func TestRouteGuardRemovesTurnRoutesInOneBatch(t *testing.T) {
	r := stubRouteOps(t)
	rt := &wgRuntime{turnRoutes: map[string]bool{"198.51.100.1": true, "198.51.100.2": true}}
	rt.removeTurnRoutes()
	if want := [][]string{{"198.51.100.1/32", "198.51.100.2/32"}}; !reflect.DeepEqual(r.batches, want) {
		t.Fatalf("batches = %v, want %v", r.batches, want)
	}
	if len(rt.turnRoutes) != 0 {
		t.Fatalf("turnRoutes не очищены: %v", rt.turnRoutes)
	}
}

// Добавление TURN-маршрута, начатое до снятия туннеля, попадает в удаляемый
// пакет, а начатое после — не добавляет ничего.
func TestTurnRouteLateAddLeavesNoOrphans(t *testing.T) {
	ops := stubRouteOps(t)
	entered, release := make(chan struct{}), make(chan struct{})
	added := []string{}
	origAdd := addHostRouteFn
	t.Cleanup(func() { addHostRouteFn = origAdd })
	addHostRouteFn = func(_, _, ip string) error {
		added = append(added, ip) // под turnMu
		close(entered)            // второй вызов — паника
		<-release
		return nil
	}

	rt := &wgRuntime{gateway: "192.0.2.1", iface: "test", turnRoutes: map[string]bool{"198.51.100.9": true},
		stop: make(chan struct{}), done: make(chan struct{})}
	close(rt.done) // цикл guard'а не запускаем: он читает живые адаптеры
	activeWGMu.Lock()
	activeWG = rt
	activeWGMu.Unlock()
	t.Cleanup(func() {
		activeWGMu.Lock()
		activeWG = nil
		activeWGMu.Unlock()
	})

	addDone := make(chan struct{})
	go func() {
		applyTurnHostRoute(net.IPv4(198, 51, 100, 1))
		close(addDone)
	}()
	waitClosed(t, entered, "добавление не началось")

	stopRouteGuard()
	closed := make(chan struct{})
	go func() {
		rt.closeTurnRoutes()
		close(closed)
	}()
	select {
	case <-closed:
		t.Error("снятие не дождалось начатого добавления")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	waitClosed(t, addDone, "добавление зависло")
	waitClosed(t, closed, "снятие зависло")

	// Вызов взял rt до stopRouteGuard, а до добавления дошёл после снятия.
	if rt.addTurnRoute(net.IPv4(198, 51, 100, 2)) {
		t.Error("маршрут добавлен после снятия")
	}
	if want := []string{"198.51.100.1"}; !reflect.DeepEqual(added, want) {
		t.Errorf("added = %v, want %v", added, want)
	}
	if want := [][]string{{"198.51.100.1/32", "198.51.100.9/32"}}; !reflect.DeepEqual(ops.batches, want) {
		t.Errorf("batches = %v, want %v", ops.batches, want)
	}
	if len(rt.turnRoutes) != 0 {
		t.Errorf("в учёте остались %v", rt.turnRoutes)
	}
}
