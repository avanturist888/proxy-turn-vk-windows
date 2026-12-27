//go:build windows

package core

import (
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

// journalStub — журнал и подставная таблица маршрутов: события идут в общий
// список, чтобы был виден их порядок. Живая система не затрагивается.
type journalStub struct {
	mu     sync.Mutex
	events []string
	open   []string // записи журнала «адрес via шлюз»
	addErr error
	// diskErr — журнал не пишется.
	diskErr error
}

func (j *journalStub) log(s string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.events = append(j.events, s)
}

func (j *journalStub) take() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := j.events
	j.events = nil
	return out
}

func newJournalStub(t *testing.T, rows []windows.MibIpForwardRow2, deleteErr map[string]error) *journalStub {
	t.Helper()
	newFakeRoutes(t, rows, nil, deleteErr)
	origNetsh, origRoute := runNetshFn, routeExeAddFn
	t.Cleanup(func() {
		runNetshFn, routeExeAddFn = origNetsh, origRoute
		SetRouteJournalHook(nil, nil)
	})
	// Строка rows видна в таблице с того момента, как маршрут добавлен.
	added := map[string]bool{}
	readIPv4ForwardTableFn = func() (visible []windows.MibIpForwardRow2, _ error) {
		for _, row := range rows {
			if dst, gw, _ := staticRoutePrefix(&row); added[dst.String()+" via "+gw.String()] {
				visible = append(visible, row)
			}
		}
		return visible, nil
	}
	j := &journalStub{}
	runNetshFn = func(args ...string) error {
		if !slices.Contains(args, "add") {
			return nil
		}
		j.log("route " + args[4])
		added[args[4]+" via "+args[6]] = j.addErr == nil
		return j.addErr
	}
	routeExeAddFn = func(cidr, gw string) ([]byte, error) {
		j.log("route " + cidr)
		added[cidr+" via "+gw] = j.addErr == nil
		return nil, j.addErr
	}
	del := deleteForwardRowFn
	deleteForwardRowFn = func(row *windows.MibIpForwardRow2) error {
		j.log("delete " + sockaddrIPv4(&row.DestinationPrefix.Prefix).String())
		return del(row)
	}
	SetRouteJournalHook(func(ip, gw string) error {
		if j.diskErr != nil {
			return j.diskErr
		}
		j.log("+" + ip)
		j.open = append(j.open, ip+" via "+gw)
		return nil
	}, func(ip, gw string) {
		j.log("-" + ip)
		j.open = slices.DeleteFunc(j.open, func(s string) bool { return s == ip+" via "+gw })
	})
	return j
}

func (j *journalStub) want(t *testing.T, step string, events, open []string) {
	t.Helper()
	if got := j.take(); !slices.Equal(got, events) {
		t.Errorf("%s: %v, want %v", step, got, events)
	}
	if !slices.Equal(j.open, open) {
		t.Errorf("%s: в журнале %v, want %v", step, j.open, open)
	}
}

// TURN-маршрут записан до добавления и вычеркнут после удаления.
func TestRouteJournalTurnRoute(t *testing.T) {
	j := newJournalStub(t, []windows.MibIpForwardRow2{
		testRouteRowOn(testLUID, "198.51.100.1/32", "192.0.2.1"),
	}, nil)
	rt := &wgRuntime{gateway: "192.0.2.1", iface: "test", turnRoutes: map[string]turnRoute{}, stop: make(chan struct{})}
	if !rt.addTurnRoute(net.ParseIP("198.51.100.1")) {
		t.Fatal("маршрут не добавлен")
	}
	j.want(t, "добавление", []string{"+198.51.100.1", "route 198.51.100.1/32"}, []string{"198.51.100.1 via 192.0.2.1"})
	rt.closeTurnRoutes()
	j.want(t, "снятие", []string{"delete 198.51.100.1", "-198.51.100.1"}, nil)
}

func TestRouteJournalExcludedDomain(t *testing.T) {
	j := newJournalStub(t, []windows.MibIpForwardRow2{
		testRouteRow("198.51.100.7/32", "192.0.2.1", windows.MIB_IPPROTO_NETMGMT),
	}, nil)
	stubResolve(t, func(string) []net.IP { return []net.IP{net.IPv4(198, 51, 100, 7)} })
	de := newDomainExcluder([]string{"*.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
	de.Start()
	de.HandleExcludedDNS("a.example.com")
	j.want(t, "добавление", []string{"+198.51.100.7", "route 198.51.100.7/32"}, []string{"198.51.100.7 via 192.0.2.1"})
	de.Stop()
	j.want(t, "снятие", []string{"delete 198.51.100.7", "-198.51.100.7"}, nil)
}

func TestRouteJournalFailures(t *testing.T) {
	const cidr = "198.51.100.1/32"
	j := newJournalStub(t, []windows.MibIpForwardRow2{
		testRouteRow(cidr, "192.0.2.1", windows.MIB_IPPROTO_NETMGMT),
		testRouteRow(cidr, "192.0.2.2", windows.MIB_IPPROTO_NETMGMT),
	}, map[string]error{cidr + " via 192.0.2.2": windows.ERROR_ACCESS_DENIED})

	j.addErr = errors.New("отказ")
	_, err := addHostRoute("test", "192.0.2.1", "198.51.100.1")
	if runRouteAdd(cidr, "192.0.2.1") || err == nil {
		t.Fatal("отказ системы не замечен")
	}
	if len(j.open) != 0 {
		t.Errorf("после отказа в журнале %v", j.open)
	}

	// Повторное добавление ничего не создаёт: прежний маршрут стоит.
	j.addErr = nil
	if !runRouteAdd(cidr, "192.0.2.1") || runRouteAdd(cidr, "192.0.2.1") {
		t.Error("создан должен быть ровно один маршрут")
	}
	if want := []string{"198.51.100.1 via 192.0.2.1"}; !reflect.DeepEqual(j.open, want) {
		t.Errorf("после повтора в журнале %v, want %v", j.open, want)
	}

	// Удаление через второй шлюз не подтверждено — запись остаётся.
	j.addErr = nil
	runRouteAdd(cidr, "192.0.2.2")
	runRouteDeleteBatchVia([]string{cidr}, "")
	if want := []string{"198.51.100.1 via 192.0.2.2"}; !reflect.DeepEqual(j.open, want) {
		t.Errorf("после частичного удаления в журнале %v, want %v", j.open, want)
	}
}

// Журнал временно не пишется: маршрут всё равно ставится, а запись повторяется
// при следующей установке — и остаётся, даже если сам маршрут уже стоит.
func TestRouteJournalRetriesFailedWrite(t *testing.T) {
	const cidr = "198.51.100.1/32"
	j := newJournalStub(t, []windows.MibIpForwardRow2{testRouteRow(cidr, "192.0.2.1", windows.MIB_IPPROTO_NETMGMT)}, nil)
	j.diskErr = errors.New("диск недоступен")
	if !runRouteAdd(cidr, "192.0.2.1") {
		t.Fatal("без журнала маршрут не поставлен")
	}
	j.want(t, "отказ диска", []string{"route " + cidr}, nil)

	j.diskErr = nil
	runRouteAdd(cidr, "192.0.2.1")
	j.want(t, "повтор", []string{"+198.51.100.1"}, []string{"198.51.100.1 via 192.0.2.1"})
	runRouteAdd(cidr, "192.0.2.1")
	j.want(t, "записанный не повторяется", nil, []string{"198.51.100.1 via 192.0.2.1"})
	runRouteDeleteBatchVia([]string{cidr}, "")
	j.want(t, "удаление", []string{"delete 198.51.100.1", "-198.51.100.1"}, nil)
}

// Подсети VK в журнал не идут: он хранит только маршруты к одному адресу.
func TestRouteJournalSkipsSubnets(t *testing.T) {
	j := newJournalStub(t, nil, nil)
	runRouteAdd("203.0.113.0/24", "192.0.2.1")
	runRouteDeleteBatchVia([]string{"203.0.113.0/24"}, "")
	for _, e := range j.take() {
		if strings.HasPrefix(e, "+") || strings.HasPrefix(e, "-") {
			t.Errorf("подсеть попала в журнал: %s", e)
		}
	}
}

// Маршрут, стоявший до нас, в журнал не попадает: иначе после аварии супервизор
// удалил бы чужой.
func TestRouteJournalSkipsForeignRoute(t *testing.T) {
	const ip = "198.51.100.1"
	j := newJournalStub(t, nil, nil)
	newLiveRoutes(t, append(testAddTable(), testRouteRowOn(testLUID, ip+"/32", "192.0.2.1"))...)
	created, err := addHostRoute("test", "192.0.2.1", ip)
	if err != nil || created || runRouteAdd(ip+"/32", "192.0.2.1") {
		t.Errorf("чужой маршрут принят за свой: %v, %v", created, err)
	}
	j.want(t, "чужой маршрут", nil, nil)

	// Маршрут появился между чтением таблицы и добавлением.
	createForwardRowFn = func(*windows.MibIpForwardRow2) error { return windows.ERROR_OBJECT_ALREADY_EXISTS }
	if runRouteAdd("198.51.100.2/32", "192.0.2.1") {
		t.Error("чужой маршрут принят за свой")
	}
	j.want(t, "гонка", []string{"+198.51.100.2", "-198.51.100.2"}, nil)
}
