//go:build windows

package core

import (
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// liveRoutes — подставная таблица маршрутов, которая меняется, как настоящая:
// повторное добавление отвечает ERROR_OBJECT_ALREADY_EXISTS.
type liveRoutes struct {
	rows  []windows.MibIpForwardRow2
	netsh []string
}

func newLiveRoutes(t *testing.T, rows ...windows.MibIpForwardRow2) *liveRoutes {
	t.Helper()
	newFakeRoutes(t, nil, nil, nil)
	l := &liveRoutes{rows: rows}
	same := func(a, b *windows.MibIpForwardRow2) bool {
		return a.InterfaceLuid == b.InterfaceLuid && routeRowString(a) == routeRowString(b)
	}
	readIPv4ForwardTableFn = func() ([]windows.MibIpForwardRow2, error) { return slices.Clone(l.rows), nil }
	createForwardRowFn = func(row *windows.MibIpForwardRow2) error {
		if slices.ContainsFunc(l.rows, func(r windows.MibIpForwardRow2) bool { return same(&r, row) }) {
			return windows.ERROR_OBJECT_ALREADY_EXISTS
		}
		l.rows = append(l.rows, *row)
		return nil
	}
	deleteForwardRowFn = func(row *windows.MibIpForwardRow2) error {
		n := len(l.rows)
		l.rows = slices.DeleteFunc(l.rows, func(r windows.MibIpForwardRow2) bool { return same(&r, row) })
		if len(l.rows) == n {
			return windows.ERROR_NOT_FOUND
		}
		return nil
	}
	origNetsh := runNetshFn
	t.Cleanup(func() { runNetshFn = origNetsh })
	runNetshFn = func(args ...string) error {
		l.netsh = append(l.netsh, strings.Join(args[2:6], " "))
		return nil
	}
	return l
}

func routeRowString(row *windows.MibIpForwardRow2) string {
	dst, gw, _ := staticRoutePrefix(row)
	return dst.String() + " via " + gw.String()
}

// on — отсортированные маршруты на интерфейсе, кроме маршрута по умолчанию и
// подключённой подсети.
func (l *liveRoutes) on(luid uint64) (out []string) {
	for i := range l.rows {
		if s := routeRowString(&l.rows[i]); l.rows[i].InterfaceLuid == luid && !strings.HasPrefix(s, "0.0.0.0/0") && !strings.HasPrefix(s, "invalid") {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func (l *liveRoutes) want(t *testing.T, step string, luid uint64, want ...string) {
	t.Helper()
	if got := l.on(luid); !slices.Equal(got, want) {
		t.Errorf("%s: маршруты %v, want %v", step, got, want)
	}
}

// newOwnershipTest публикует туннель поверх подставной таблицы.
func newOwnershipTest(t *testing.T, extra ...windows.MibIpForwardRow2) (*wgRuntime, *liveRoutes) {
	t.Helper()
	add, addBatch, del := routeAddFn, routeAddBatchFn, routeDeleteBatchFn
	rt, _, _ := newTurnRouteTest(t)
	// Нужны настоящие функции: подменена сама таблица.
	routeAddFn, routeAddBatchFn, routeDeleteBatchFn, addHostRouteFn = add, addBatch, del, addHostRoute
	l := newLiveRoutes(t, append(testAddTable(), extra...)...)
	activateWGRuntime(rt)
	return rt, l
}

// Маршруты на подсеть VK, стоявшие до туннеля на двух интерфейсах, переживают
// подъём и снятие; остальные исключения ставятся и убираются.
func TestForeignExcludeRoutesSurviveTunnel(t *testing.T) {
	const cidr = "87.240.128.0/18"
	for name, otherGateway := range map[string]string{"другой шлюз": "203.0.113.1", "тот же адрес шлюза": "192.0.2.1"} {
		for step, onOurs := range map[string]bool{"на обоих интерфейсах": true, "только на чужом": false} {
			t.Run(name+", "+step, func(t *testing.T) {
				rows := append(testAddTable(), testRouteRowOn(testLUID+2, cidr, otherGateway))
				var ours []string
				if onOurs {
					rows = append(rows, testRouteRowOn(testLUID, cidr, "192.0.2.1"))
					ours = []string{cidr + " via 192.0.2.1"}
				}
				l := newLiveRoutes(t, rows...)
				applyExcludeRoutes("192.0.2.1", "test")
				if n := len(l.on(testLUID)); n != len(vkExcludeCIDRs) {
					t.Errorf("исключений %d, want %d", n, len(vkExcludeCIDRs))
				}
				removeExcludeRoutes()
				l.want(t, "наш интерфейс", testLUID, ours...)
				l.want(t, "чужой интерфейс", testLUID+2, cidr+" via "+otherGateway)
			})
		}
	}
}

// Исключённый домен указывает на адрес TURN. Когда домен переезжает, маршрут к
// TURN остаётся, кто бы ни поставил его первым, а снятие убирает всё.
func TestExcludedDomainKeepsTurnRoute(t *testing.T) {
	const moved = "198.51.100.7"
	for _, turnFirst := range []bool{true, false} {
		name := map[bool]string{true: "первым TURN", false: "первым домен"}[turnFirst]
		t.Run(name, func(t *testing.T) {
			rt, l := newOwnershipTest(t)
			answer := net.ParseIP(turnTestIP1)
			stubResolve(t, func(string) []net.IP { return []net.IP{answer} })
			de := newDomainExcluder([]string{"a.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
			close(de.doneCh) // проходы запускаем сами
			if turnFirst {
				AddTurnExcludeIP(turnTestIP1)
			}
			if ips, err := de.resolveAndRoute("a.example.com", "a.example.com"); err != nil || len(ips) != 1 {
				t.Fatal(ips, err)
			}
			AddTurnExcludeIP(turnTestIP1)
			l.want(t, "общий адрес", testLUID, turnTestIP1+"/32 via 192.0.2.1")

			answer = net.ParseIP(moved)
			de.refreshExact()
			l.want(t, "домен переехал", testLUID, turnTestIP1+"/32 via 192.0.2.1", moved+"/32 via 192.0.2.1")

			stopRouteGuard()
			de.Stop()
			l.want(t, "остановка исключений", testLUID, turnTestIP1+"/32 via 192.0.2.1")
			rt.closeTurnRoutes()
			l.want(t, "снятие", testLUID)
		})
	}
}

// /32 к TURN и к домену, стоявшие до туннеля, не трогают ни сверка, ни снятие.
func TestForeignHostRoutesSurviveTunnel(t *testing.T) {
	const domainIP = "198.51.100.7"
	rt, l := newOwnershipTest(t,
		testRouteRowOn(testLUID, turnTestIP1+"/32", "192.0.2.1"), testRouteRowOn(testLUID, domainIP+"/32", "192.0.2.1"))
	foreign := l.on(testLUID)
	answer := net.ParseIP(domainIP)
	stubResolve(t, func(string) []net.IP { return []net.IP{answer} })
	de := newDomainExcluder([]string{"a.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
	close(de.doneCh)
	AddTurnExcludeIP(turnTestIP1)
	if _, ok := rt.turnRoutes[turnTestIP1]; !ok {
		t.Error("стоящий маршрут не учтён: сверка добавляла бы его каждый раз")
	}
	de.refreshExact()
	if len(de.routeToPattern) != 0 {
		t.Errorf("чужой маршрут в учёте: %v", de.routeToPattern)
	}
	answer = net.ParseIP(turnTestIP2)
	de.refreshExact()
	stopRouteGuard()
	de.Stop()
	rt.closeTurnRoutes()
	l.want(t, "снятие", testLUID, foreign...)
}

// Смена шлюза: наши маршруты переезжают целиком, прежних не остаётся. Если шлюз
// вернулся тем же, пережившие смену маршруты остаются нашими.
func TestOwnedRoutesFollowGateway(t *testing.T) {
	const newGateway = "192.0.2.254"
	for _, c := range []struct {
		name, iface, gateway string
		luid                 uint64
	}{
		{"другой шлюз", "test", newGateway, testLUID},
		{"тот же шлюз вернулся", "test", "192.0.2.1", testLUID},
		{"другой интерфейс", "test2", newGateway, testLUID + 2},
		{"другой интерфейс, тот же адрес шлюза", "test2", "192.0.2.1", testLUID + 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt, l := newOwnershipTest(t)
			stubResolve(t, func(string) []net.IP { return []net.IP{net.ParseIP(turnTestIP1), net.ParseIP(turnTestIP2)} })
			de := newDomainExcluder([]string{"*.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
			close(de.doneCh)
			AddTurnExcludeIP(turnTestIP1)
			de.HandleExcludedDNS("a.example.com")

			// Маршруты прежней сети ещё стоят, маршрут по умолчанию уже новый.
			for i := range l.rows {
				if row := &l.rows[i]; row.InterfaceLuid == testLUID && row.DestinationPrefix.PrefixLength == 0 {
					*row = testRouteRowOn(c.luid, "0.0.0.0/0", c.gateway)
				}
			}
			dnsProxyMu.Lock()
			activeDomainExcluder = de
			dnsProxyMu.Unlock()
			t.Cleanup(func() {
				dnsProxyMu.Lock()
				activeDomainExcluder = nil
				dnsProxyMu.Unlock()
			})
			rt.switchGateway(c.gateway, c.iface)
			for _, ip := range []string{turnTestIP1, turnTestIP2} {
				if got := l.on(c.luid); !slices.Contains(got, ip+"/32 via "+c.gateway) {
					t.Errorf("нет маршрута к %s: %v", ip, got)
				}
			}
			if len(l.netsh) != 0 {
				t.Errorf("netsh %v", l.netsh)
			}

			stopRouteGuard()
			de.Stop()
			removeExcludeRoutes()
			rt.closeTurnRoutes()
			l.want(t, "прежний интерфейс", testLUID)
			l.want(t, "новый интерфейс", c.luid)
		})
	}
}

// Шлюз найден только на другом интерфейсе (сеть меняется) или имя интерфейса
// неизвестно: маршрут ставит netsh без удаления чужих, а чужой интерфейс не затронут.
func TestHostRouteHonoursInterface(t *testing.T) {
	const host = turnTestIP1 + "/32"
	for _, iface := range []string{"test2", "unknown"} {
		t.Run(iface, func(t *testing.T) {
			l := newLiveRoutes(t, append(testAddTable(), testRouteRowOn(testLUID, host, "192.0.2.254"))...)
			created, err := addHostRoute(iface, "192.0.2.1", turnTestIP1)
			if err != nil || !created {
				t.Errorf("created %v, %v", created, err)
			}
			want := []string{"add route " + host + " " + iface}
			if !slices.Equal(l.netsh, want) {
				t.Errorf("netsh %q, want %q", l.netsh, want)
			}
			l.want(t, "другой интерфейс", testLUID, host+" via 192.0.2.254")
		})
	}
}

// Чужой /32 к TURN на том же интерфейсе переживает смену шлюза (192.0.2.1 ->
// 192.0.2.254) и teardown; а при двух интерфейсах с одинаковым шлюзом уже
// стоящий чужой маршрут не удаляется и не переустанавливается через netsh.
func TestForeignTurnRouteSurvivesGatewaySwitchAndDualIface(t *testing.T) {
	t.Run("смена шлюза на том же интерфейсе", func(t *testing.T) {
		const newGateway = "192.0.2.254"
		rt, l := newOwnershipTest(t, testRouteRowOn(testLUID, turnTestIP1+"/32", "192.0.2.1"))
		AddTurnExcludeIP(turnTestIP1)
		if r := rt.turnRoutes[turnTestIP1]; r.owned {
			t.Fatalf("чужой маршрут помечен как свой: %+v", r)
		}
		for i := range l.rows {
			if row := &l.rows[i]; row.InterfaceLuid == testLUID && row.DestinationPrefix.PrefixLength == 0 {
				*row = testRouteRowOn(testLUID, "0.0.0.0/0", newGateway)
			}
		}
		rt.switchGateway(newGateway, "test")
		got := l.on(testLUID)
		for _, want := range []string{turnTestIP1 + "/32 via 192.0.2.1", turnTestIP1 + "/32 via " + newGateway} {
			if !slices.Contains(got, want) {
				t.Errorf("после смены шлюза: нет %q в %v", want, got)
			}
		}
		stopRouteGuard()
		removeExcludeRoutes()
		rt.closeTurnRoutes()
		l.want(t, "после teardown", testLUID, turnTestIP1+"/32 via 192.0.2.1")
	})

	t.Run("два интерфейса с одинаковым шлюзом и чужой /32", func(t *testing.T) {
		const host = turnTestIP1 + "/32"
		rows := append(testAddTable(),
			testRouteRowOn(testLUID+2, "0.0.0.0/0", "192.0.2.1"),
			testRouteRowOn(testLUID, host, "192.0.2.1"),
		)
		l := newLiveRoutes(t, rows...)
		created, err := addHostRoute("test", "192.0.2.1", turnTestIP1)
		if err != nil || created {
			t.Fatalf("created=%v, err=%v; want false, nil", created, err)
		}
		if len(l.netsh) != 0 {
			t.Errorf("netsh не должен вызываться для уже стоящего маршрута: %v", l.netsh)
		}
		l.want(t, "чужой маршрут не тронут", testLUID, host+" via 192.0.2.1")
	})

	t.Run("смена шлюза с нашим и чужим /32 через старый шлюз на разных интерфейсах", func(t *testing.T) {
		const newGateway = "192.0.2.254"
		rt, l := newOwnershipTest(t, testRouteRowOn(testLUID+2, turnTestIP1+"/32", "192.0.2.1"))
		AddTurnExcludeIP(turnTestIP1)
		l.want(t, "наш на test", testLUID, turnTestIP1+"/32 via 192.0.2.1")
		l.want(t, "чужой на test2", testLUID+2, turnTestIP1+"/32 via 192.0.2.1")
		for i := range l.rows {
			if row := &l.rows[i]; row.InterfaceLuid == testLUID && row.DestinationPrefix.PrefixLength == 0 {
				*row = testRouteRowOn(testLUID, "0.0.0.0/0", newGateway)
			}
		}
		rt.switchGateway(newGateway, "test")
		got := l.on(testLUID)
		if !slices.Contains(got, turnTestIP1+"/32 via "+newGateway) || slices.Contains(got, turnTestIP1+"/32 via 192.0.2.1") {
			t.Errorf("наш не переехал чисто: %v", got)
		}
		l.want(t, "чужой на test2 цел", testLUID+2, turnTestIP1+"/32 via 192.0.2.1")
		stopRouteGuard()
		removeExcludeRoutes()
		rt.closeTurnRoutes()
		l.want(t, "наш удалён", testLUID)
		l.want(t, "чужой на test2 цел после teardown", testLUID+2, turnTestIP1+"/32 via 192.0.2.1")
	})

	t.Run("отказ netsh delete сохраняет владение для teardown", func(t *testing.T) {
		const host = turnTestIP1 + "/32"
		const newGateway = "192.0.2.254"
		rt, l := newOwnershipTest(t)
		AddTurnExcludeIP(turnTestIP1)
		l.want(t, "наш старый", testLUID, host+" via 192.0.2.1")

		// Два интерфейса с новым шлюзом -> native fallback в netsh, где delete падает.
		for i := range l.rows {
			if row := &l.rows[i]; row.InterfaceLuid == testLUID && row.DestinationPrefix.PrefixLength == 0 {
				*row = testRouteRowOn(testLUID, "0.0.0.0/0", newGateway)
			}
		}
		l.rows = append(l.rows, testRouteRowOn(testLUID+2, "0.0.0.0/0", newGateway))
		runNetshFn = func(args ...string) error {
			l.netsh = append(l.netsh, strings.Join(args[2:6], " "))
			if args[2] == "delete" {
				return windows.ERROR_ACCESS_DENIED
			}
			l.rows = append(l.rows, testRouteRowOn(testLUID, host, newGateway))
			return nil
		}
		rt.switchGateway(newGateway, "test")
		// rt.addTurnRoute после addHostRoute дочищает prev.gateway через deleteRoutesNative,
		// и владение должно было сохраниться после неудачного netsh delete.
		stopRouteGuard()
		removeExcludeRoutes()
		rt.closeTurnRoutes()
		l.want(t, "старый маршрут удалён при очистке", testLUID)
	})
}
