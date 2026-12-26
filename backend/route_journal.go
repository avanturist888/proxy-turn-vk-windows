package backend

import (
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"wdtt-desktop/service"
)

// routeJournalDelay — удалённые маршруты вычёркиваются пачкой: их бывают
// десятки, а лишняя запись в журнале безвредна.
const routeJournalDelay = 300 * time.Millisecond

// routeJournalWriter ведёт журнал host-маршрутов ядра. Добавление попадает на
// диск сразу — до того, как маршрут появится в системе.
type routeJournalWriter struct {
	journal *service.RouteJournal

	mu      sync.Mutex
	removed map[service.HostRoute]bool
	timer   *time.Timer
}

func newRouteJournalWriter(j *service.RouteJournal) *routeJournalWriter {
	return &routeJournalWriter{journal: j, removed: map[service.HostRoute]bool{}}
}

func hostRoute(ip, gateway string) (service.HostRoute, bool) {
	dest, err := netip.ParseAddr(ip)
	if err != nil {
		return service.HostRoute{}, false
	}
	gw, err := netip.ParseAddr(gateway)
	return service.HostRoute{Dest: dest.Unmap(), Gateway: gw.Unmap()}, err == nil
}

// add возвращает ошибку, если маршрут не записан: тогда ядро повторит запись
// при следующей установке этого маршрута.
func (w *routeJournalWriter) add(ip, gateway string) error {
	r, ok := hostRoute(ip, gateway)
	if !ok {
		return fmt.Errorf("недопустимый маршрут %s через %s", ip, gateway)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.removed, r) // иначе отложенное вычёркивание стёрло бы новый маршрут
	return w.journal.Add(r)
}

func (w *routeJournalWriter) remove(ip, gateway string) {
	r, ok := hostRoute(ip, gateway)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.removed[r] = true
	if w.timer == nil {
		w.timer = time.AfterFunc(routeJournalDelay, w.flush)
	}
}

// flush вычёркивает удалённые маршруты; nil — журнал не ведётся.
func (w *routeJournalWriter) flush() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if len(w.removed) == 0 {
		return
	}
	routes := make([]service.HostRoute, 0, len(w.removed))
	for r := range w.removed {
		routes = append(routes, r)
	}
	if err := w.journal.Remove(routes...); err != nil {
		log.Printf("[ROUTE] Журнал маршрутов не обновлён: %v", err)
		return
	}
	clear(w.removed)
}
