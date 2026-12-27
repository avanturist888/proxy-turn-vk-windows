package core

import (
	"log"
	"slices"
	"strings"
	"sync"
)

// Маршруты /32 мимо туннеля переживают процесс, который их добавил. Чтобы
// после аварии их было кому убрать, каждый проходит через журнал владельца
// процесса: запись — до добавления в систему, вычёркивание — после
// подтверждённого удаления. Маршрут, стоявший до нас, в журнал не попадает.

var routeJournal struct {
	mu       sync.Mutex
	onAdd    func(ip, gateway string) error
	onRemove func(ip, gateway string)
	routes   map[string][]journaledRoute // адрес → добавленные маршруты
}

type journaledRoute struct {
	gateway string
	written bool // false — запись не удалась, повторить при следующей установке
}

// SetRouteJournalHook подключает журнал host-маршрутов (nil — отключает).
// Функции вызываются синхронно и по одной. onAdd возвращает ошибку, если
// запись не сохранена.
func SetRouteJournalHook(onAdd func(ip, gateway string) error, onRemove func(ip, gateway string)) {
	j := &routeJournal
	j.mu.Lock()
	defer j.mu.Unlock()
	j.onAdd, j.onRemove, j.routes = onAdd, onRemove, map[string][]journaledRoute{}
}

// journalRouteAdd вызывается до добавления маршрута. Возвращённую функцию
// вызывают, если добавить не удалось или маршрут оказался чужим. present — он
// уже стоит в системе: незнакомый журналу — чужой и не записывается.
func journalRouteAdd(ip, gateway string, present bool) (undo func()) {
	j := &routeJournal
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.onAdd == nil {
		return func() {}
	}
	i := slices.IndexFunc(j.routes[ip], func(r journaledRoute) bool { return r.gateway == gateway })
	known := i >= 0
	if !known {
		if present {
			return func() {}
		}
		i = len(j.routes[ip])
		j.routes[ip] = append(j.routes[ip], journaledRoute{gateway: gateway})
	}
	if r := &j.routes[ip][i]; !r.written {
		if err := j.onAdd(ip, gateway); err != nil {
			// Без маршрута связи не будет, а журнал нужен только после аварии.
			log.Printf("[ROUTE] Маршрут %s через %s не записан в журнал: %v", ip, gateway, err)
		} else {
			r.written = true
		}
	}
	if known { // прежний маршрут мог остаться, даже если повторить не удалось
		return func() {}
	}
	return func() { journalRouteRemoved(ip, gateway, nil) }
}

// journalRouteRemoved вызывается после удаления маршрутов к ip через gateway
// (пусто — через любой). keep — шлюзы, удаление через которые не подтверждено.
func journalRouteRemoved(ip, gateway string, keep func(gateway string) bool) {
	j := &routeJournal
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.onRemove == nil {
		return
	}
	left := slices.DeleteFunc(j.routes[ip], func(r journaledRoute) bool {
		if (gateway != "" && r.gateway != gateway) || (keep != nil && keep(r.gateway)) {
			return false
		}
		j.onRemove(ip, r.gateway)
		return true
	})
	if len(left) == 0 {
		delete(j.routes, ip)
	} else {
		j.routes[ip] = left
	}
}

// hostRouteIP — адрес из CIDR /32; остальные маршруты в журнал не идут.
func hostRouteIP(cidr string) (string, bool) { return strings.CutSuffix(cidr, "/32") }
