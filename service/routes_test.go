package service

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func hostRoute(dest, gw string) HostRoute {
	return HostRoute{Dest: netip.MustParseAddr(dest), Gateway: netip.MustParseAddr(gw)}
}

func TestRouteJournalRecover(t *testing.T) {
	l := testLayout(t)
	a, b, c := hostRoute("192.0.2.1", "198.51.100.1"), hostRoute("192.0.2.2", "198.51.100.1"), hostRoute("192.0.2.3", "198.51.100.1")
	j := l.Routes()
	if err := j.Add(a, b, a); err != nil {
		t.Fatal(err)
	}
	if err := j.Add(c); err != nil {
		t.Fatal(err)
	}
	if err := j.Remove(b); err != nil { // снят штатно
		t.Fatal(err)
	}

	// Новый процесс: a удаляется, c — с ошибкой, она остаётся на потом.
	var asked []HostRoute
	busy := errors.New("занято")
	n, err := l.Routes().Recover(func(r HostRoute) (bool, error) {
		asked = append(asked, r)
		if r == c {
			return false, busy
		}
		return true, nil
	})
	if n != 1 || !errors.Is(err, busy) || len(asked) != 2 || asked[0] != a || asked[1] != c {
		t.Fatalf("удалено %d, %v, запрошено %v", n, err, asked)
	}
	// Маршрута уже нет в системе — запись всё равно закрыта.
	if n, err := l.Routes().Recover(func(r HostRoute) (bool, error) {
		if r != c {
			t.Errorf("повторное удаление %v", r)
		}
		return false, nil
	}); n != 0 || err != nil {
		t.Fatalf("удалено %d, %v", n, err)
	}
	if _, err := os.Stat(l.RoutesFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("пустой журнал остался: %v", err)
	}
	if _, err := l.Routes().Recover(func(HostRoute) (bool, error) { t.Error("удалять нечего"); return false, nil }); err != nil {
		t.Fatal(err)
	}
}

func TestRouteJournalRejectsBadEntries(t *testing.T) {
	l := testLayout(t)
	for _, r := range []HostRoute{{}, hostRoute("0.0.0.0", "198.51.100.1"), hostRoute("127.0.0.1", "198.51.100.1"),
		hostRoute("2001:db8::1", "198.51.100.1"), hostRoute("192.0.2.1", "0.0.0.0")} {
		if err := l.Routes().Add(r); err == nil {
			t.Errorf("принят %v", r)
		}
	}
	del := func(HostRoute) (bool, error) {
		t.Error("удаление по испорченной записи")
		return true, nil
	}
	write(t, l.RoutesFile(), `{"routes":[{"dest":"0.0.0.0","gateway":"198.51.100.1"}]}`)
	if n, err := l.Routes().Recover(del); n != 0 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	write(t, l.RoutesFile(), "{")
	if _, err := l.Routes().Recover(del); err == nil {
		t.Fatal("испорченный журнал не замечен")
	}
	if got := read(t, l.RoutesFile()+".corrupt"); !strings.HasPrefix(got, "{") {
		t.Fatalf("испорченный журнал не сохранён: %q", got)
	}
	if err := l.Routes().Add(hostRoute("192.0.2.1", "198.51.100.1")); err != nil {
		t.Fatalf("после испорченного журнала: %v", err)
	}
}
