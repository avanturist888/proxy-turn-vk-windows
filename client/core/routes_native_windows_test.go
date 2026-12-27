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

	created   []windows.MibIpForwardRow2
	createErr map[string]error // по назначению
	exeAdded  []string         // добавления через route.exe
	exeAddErr error
}

func newFakeRoutes(t *testing.T, rows []windows.MibIpForwardRow2, readErr error, deleteErr map[string]error) *fakeRoutes {
	t.Helper()
	origRead, origDelete, origExe := readIPv4ForwardTableFn, deleteForwardRowFn, routeExeDeleteFn
	origCreate, origExeAdd, origAlias := createForwardRowFn, routeExeAddFn, interfaceLUIDAndGUIDByAliasFn
	forgetOwnRoutes := func() {
		ownRoutes.Lock()
		defer ownRoutes.Unlock()
		clear(ownRoutes.luids)
	}
	forgetOwnRoutes()
	t.Cleanup(func() {
		readIPv4ForwardTableFn, deleteForwardRowFn, routeExeDeleteFn = origRead, origDelete, origExe
		createForwardRowFn, routeExeAddFn, interfaceLUIDAndGUIDByAliasFn = origCreate, origExeAdd, origAlias
		forgetOwnRoutes()
	})
	interfaceLUIDAndGUIDByAliasFn = func(iface string) (uint64, windows.GUID, error) {
		if luid, ok := map[string]uint64{"test": testLUID, "test2": testLUID + 2}[iface]; ok {
			return luid, windows.GUID{}, nil
		}
		return 0, windows.GUID{}, windows.ERROR_NOT_FOUND
	}
	f := &fakeRoutes{}
	createForwardRowFn = func(row *windows.MibIpForwardRow2) error {
		f.created = append(f.created, *row)
		dst, _, _ := staticRoutePrefix(row)
		return f.createErr[dst.String()]
	}
	routeExeAddFn = func(cidr, gateway string) ([]byte, error) {
		f.exeAdded = append(f.exeAdded, cidr+"|"+gateway)
		return nil, f.exeAddErr
	}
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
	runRouteDeleteBatchVia([]string{
		"198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32", "198.51.100.4/32",
		"198.51.100.9/32", // маршрута уже нет — успех
		"203.0.113.0/24",
	}, "")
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
	runRouteDeleteBatchVia(nil, "")
	f.check(t, 0, nil, nil)
}

func TestRouteDeleteFallsBackOnlyForFailed(t *testing.T) {
	f := newFakeRoutes(t, testRouteTable(), nil, map[string]error{
		"198.51.100.1/32": windows.ERROR_NOT_FOUND, // уже удалён
		"198.51.100.2/32": windows.ERROR_ACCESS_DENIED,
	})
	runRouteDeleteBatchVia([]string{"198.51.100.1/32", "198.51.100.2/32", "203.0.113.0/24", "not-a-cidr"}, "")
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
	runRouteDeleteBatchVia([]string{cidr, "127.0.0.1/32"}, "")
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
	runRouteDeleteBatchVia([]string{"198.51.100.1/32"}, "")
	f.check(t, 0, nil, []string{"198.51.100.1/32|"})
}

func TestRouteDeleteFallsBackWhenTableUnavailable(t *testing.T) {
	f := newFakeRoutes(t, nil, errors.New("unavailable"), nil)
	runRouteDeleteBatchVia([]string{"198.51.100.1/32", "203.0.113.0/24"}, "192.0.2.1")
	f.check(t, 1, nil, []string{"198.51.100.1/32|192.0.2.1", "203.0.113.0/24|192.0.2.1"})
}

func TestRouteGuardRemovesTurnRoutesInOneBatch(t *testing.T) {
	r := stubRouteOps(t)
	rt := &wgRuntime{turnRoutes: map[string]turnRoute{
		"198.51.100.1": {gateway: "192.0.2.1", owned: true}, "198.51.100.2": {gateway: "192.0.2.1", owned: true},
		"198.51.100.3": {gateway: "192.0.2.1"}, // стоял до нас
	}}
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
	addHostRouteFn = func(_, _, ip string) (bool, error) {
		added = append(added, ip) // под turnMu
		close(entered)            // второй вызов — паника
		<-release
		return true, nil
	}

	rt := &wgRuntime{gateway: "192.0.2.1", iface: "test", turnRoutes: map[string]turnRoute{"198.51.100.9": {gateway: "192.0.2.1", owned: true}},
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

const testLUID = 0x0600_0000_0000_0001

func testRouteRowOn(luid uint64, cidr, nextHop string) windows.MibIpForwardRow2 {
	row := testRouteRow(cidr, nextHop, windows.MIB_IPPROTO_NETMGMT)
	row.InterfaceLuid = luid
	return row
}

// testAddTable — физическая сеть и туннель с маршрутом по умолчанию без шлюза.
func testAddTable() []windows.MibIpForwardRow2 {
	return []windows.MibIpForwardRow2{
		testRouteRowOn(testLUID+1, "0.0.0.0/0", "0.0.0.0"),
		testRouteRowOn(testLUID, "0.0.0.0/0", "192.0.2.1"),
		testRouteRowOn(testLUID, "192.0.2.0/24", "0.0.0.0"),
	}
}

func TestRouteAddRowFields(t *testing.T) {
	f := newFakeRoutes(t, testAddTable(), nil, nil)
	if !runRouteAdd("203.0.113.7/24", "192.0.2.1") {
		t.Fatal("маршрут не добавлен")
	}
	if _, err := addHostRoute("test", "192.0.2.1", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if len(f.created) != 2 || len(f.exeAdded) != 0 {
		t.Fatalf("создано %d, route.exe %v", len(f.created), f.exeAdded)
	}
	for i, want := range []struct {
		dst    string
		metric uint32
	}{{"203.0.113.0/24", 1}, {"198.51.100.1/32", 0}} {
		row := &f.created[i]
		// Созданный маршрут обязан узнаваться удалением.
		dst, nextHop, ok := staticRoutePrefix(row)
		if !ok || dst.String() != want.dst || nextHop.String() != "192.0.2.1" {
			t.Errorf("маршрут %s через %s, удаляемый: %v", dst, nextHop, ok)
		}
		if row.InterfaceLuid != testLUID || row.Metric != want.metric || row.Protocol != windows.MIB_IPPROTO_NETMGMT {
			t.Errorf("%s: LUID %x, метрика %d, протокол %d", want.dst, row.InterfaceLuid, row.Metric, row.Protocol)
		}
		if row.SitePrefixLength != 0 {
			t.Errorf("%s: SitePrefixLength %d", want.dst, row.SitePrefixLength)
		}
		if row.ValidLifetime != ^uint32(0) || row.PreferredLifetime != ^uint32(0) {
			t.Errorf("%s: срок жизни %d/%d", want.dst, row.ValidLifetime, row.PreferredLifetime)
		}
	}
}

// Пакет читает таблицу один раз; уже стоящий маршрут не наш, а через route.exe
// повторяются только отказавшие.
func TestRouteAddBatchFallsBackPerRoute(t *testing.T) {
	f := newFakeRoutes(t, testAddTable(), nil, nil)
	f.createErr = map[string]error{
		"198.51.100.1/32": windows.Errno(5010), // ERROR_OBJECT_ALREADY_EXISTS
		"198.51.100.2/32": windows.ERROR_ACCESS_DENIED,
	}
	cidrs := []string{"203.0.113.0/24", "198.51.100.1/32", "198.51.100.2/32"}
	if added := runRouteAddBatch(cidrs, "192.0.2.1"); !reflect.DeepEqual(added, []string{cidrs[0], cidrs[2]}) {
		t.Errorf("added = %v", added)
	}
	if want := []string{"198.51.100.2/32|192.0.2.1"}; f.reads != 1 || !reflect.DeepEqual(f.exeAdded, want) {
		t.Errorf("чтений %d, route.exe %v, want %v", f.reads, f.exeAdded, want)
	}

	f.exeAddErr = errors.New("отказ")
	if added := runRouteAddBatch(cidrs, "192.0.2.1"); !reflect.DeepEqual(added, cidrs[:1]) {
		t.Errorf("при отказе route.exe added = %v", added)
	}
}

func TestExcludeRoutesAddedInOneBatch(t *testing.T) {
	f := newFakeRoutes(t, testAddTable(), nil, nil)
	applyExcludeRoutes("192.0.2.1", "test")
	if f.reads != 1 || len(f.created) != len(vkExcludeCIDRs) || len(f.exeAdded) != 0 {
		t.Errorf("чтений %d, создано %d, route.exe %v", f.reads, len(f.created), f.exeAdded)
	}
	removeExcludeRoutes()
}

func TestRouteAddRejectsInvalid(t *testing.T) {
	f := newFakeRoutes(t, testAddTable(), nil, nil)
	f.exeAddErr = errors.New("отказ")
	if added := runRouteAddBatch([]string{"not-a-cidr", "2001:db8::/32", "203.0.113.0/33"}, "192.0.2.1"); added != nil {
		t.Errorf("приняты назначения %v", added)
	}
	for _, gw := range []string{"", "gateway", "0.0.0.0", "127.0.0.1", "2001:db8::1"} {
		if runRouteAdd("203.0.113.0/24", gw) {
			t.Errorf("принят шлюз %q", gw)
		}
		if _, err := routesViaIface("test", gw); err == nil {
			t.Errorf("/32: принят шлюз %q", gw)
		}
	}
	if _, err := addHostRoute("test", "192.0.2.1", "2001:db8::1"); err == nil {
		t.Error("/32: принят IPv6")
	}
	if len(f.created) != 0 {
		t.Errorf("создано %d маршрутов", len(f.created))
	}
}

func TestRouteAddFallsBackWithoutTable(t *testing.T) {
	want := []string{"203.0.113.0/24|192.0.2.1"}
	t.Run("таблица недоступна", func(t *testing.T) {
		f := newFakeRoutes(t, nil, errors.New("unavailable"), nil)
		if !runRouteAdd("203.0.113.0/24", "192.0.2.1") || !reflect.DeepEqual(f.exeAdded, want) {
			t.Errorf("route.exe %v, want %v", f.exeAdded, want)
		}
	})
	t.Run("нет функции", func(t *testing.T) {
		f := newFakeRoutes(t, nil, nil, nil)
		orig := findRouteProcsFn
		t.Cleanup(func() { findRouteProcsFn = orig })
		findRouteProcsFn = func() error { return modRouteIphlpapi.NewProc("WdttNoSuchProc").Find() }
		readIPv4ForwardTableFn = readIPv4ForwardTable // настоящая: до таблицы не дойдёт
		if !runRouteAdd("203.0.113.0/24", "192.0.2.1") || !reflect.DeepEqual(f.exeAdded, want) || len(f.created) != 0 {
			t.Errorf("route.exe %v, want %v; создано %d", f.exeAdded, want, len(f.created))
		}
	})
}

// Прежний созданный нами /32 на том же интерфейсе через другой шлюз снимается,
// чужие (в том числе на том же интерфейсе) — нет. Если снять не вышло, замену
// нашего маршрута делает netsh.
func TestHostRouteReplacesStaleGateway(t *testing.T) {
	const host = "198.51.100.1/32"
	hostPfx := netip.MustParsePrefix(host)
	staleGW := netip.MustParseAddr("192.0.2.254")
	rows := append(testAddTable(),
		testRouteRowOn(testLUID, host, "192.0.2.254"),
		testRouteRowOn(testLUID, host, "192.0.2.250"), // чужой на том же интерфейсе
		testRouteRowOn(testLUID+2, host, "192.0.2.253"),
		testRouteRowOn(testLUID, "198.51.100.2/32", "192.0.2.254"),
	)
	var netsh []string
	origNetsh := runNetshFn
	t.Cleanup(func() { runNetshFn = origNetsh })
	runNetshFn = func(args ...string) error { netsh = append(netsh, args[2]); return nil }

	f := newFakeRoutes(t, rows, nil, nil)
	noteOwnRoute(hostPfx, staleGW, testLUID)
	if created, err := addHostRoute("test", "192.0.2.1", "198.51.100.1"); err != nil || !created {
		t.Fatalf("created=%v, err=%v", created, err)
	}
	if want := []string{host + " via 192.0.2.254"}; !reflect.DeepEqual(f.deleted, want) || len(f.created) != 1 || netsh != nil {
		t.Errorf("удалено %v, want %v; создано %d, netsh %v", f.deleted, want, len(f.created), netsh)
	}

	f = newFakeRoutes(t, rows, nil, map[string]error{host: windows.ERROR_ACCESS_DENIED})
	noteOwnRoute(hostPfx, staleGW, testLUID)
	if created, err := addHostRoute("test", "192.0.2.1", "198.51.100.1"); err != nil || !created {
		t.Fatalf("fallback created=%v, err=%v", created, err)
	}
	if want := []string{"delete", "add"}; !reflect.DeepEqual(netsh, want) || len(f.created) != 0 {
		t.Errorf("netsh %v, want %v; создано %d", netsh, want, len(f.created))
	}
}

func TestGatewayLUID(t *testing.T) {
	loopback := testRouteRowOn(testLUID+3, "192.0.2.1/32", "0.0.0.0")
	loopback.Loopback = 1
	tunnel := testRouteRowOn(testLUID+1, "0.0.0.0/0", "0.0.0.0")
	for _, c := range []struct {
		name string
		rows []windows.MibIpForwardRow2
		want uint64 // 0 — не определён
	}{
		{"маршрут по умолчанию", testAddTable(), testLUID},
		{"только подсеть, самая узкая", []windows.MibIpForwardRow2{
			tunnel, loopback,
			testRouteRowOn(testLUID+1, "192.0.0.0/16", "0.0.0.0"),
			testRouteRowOn(testLUID, "192.0.2.0/24", "0.0.0.0"),
			testRouteRowOn(testLUID+2, "192.0.0.0/8", "0.0.0.0"),
		}, testLUID},
		{"только туннель", []windows.MibIpForwardRow2{tunnel}, 0},
		{"два интерфейса в одной сети", append(testAddTable(), testRouteRowOn(testLUID+2, "0.0.0.0/0", "192.0.2.1")), 0},
		{"пусто", nil, 0},
	} {
		got, err := gatewayLUID(c.rows, netip.MustParseAddr("192.0.2.1"))
		if got != c.want || (err == nil) != (c.want != 0) {
			t.Errorf("%s: %x, %v, want %x", c.name, got, err, c.want)
		}
	}
}
