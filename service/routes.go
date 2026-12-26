package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"

	"wdtt-desktop/control"
)

// Журнал маршрутов — страховка от аварийного завершения. Маршруты мимо туннеля
// живут в таблице Windows и переживают процесс, который их добавил: после его
// падения адрес продолжал бы идти через старый шлюз. Поэтому рабочий процесс
// записывает маршрут в журнал до добавления и вычёркивает после удаления, а
// супервизор убирает всё, что осталось.

// HostRoute — маршрут к одному адресу IPv4 через шлюз.
type HostRoute struct {
	Dest    netip.Addr `json:"dest"` // адрес, маршрут — /32
	Gateway netip.Addr `json:"gateway"`
}

// valid отсеивает испорченные записи: служба удаляет маршруты от SYSTEM.
func (r HostRoute) valid() bool {
	for _, a := range []netip.Addr{r.Dest, r.Gateway} {
		if !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			return false
		}
	}
	return true
}

// RouteJournal — файл routes_backup.json. Пишет его только рабочий процесс,
// супервизор — лишь когда рабочего процесса нет.
type RouteJournal struct {
	path string
	mu   sync.Mutex
}

// Routes — журнал маршрутов этой службы.
func (l Layout) Routes() *RouteJournal { return &RouteJournal{path: l.RoutesFile()} }

func (j *RouteJournal) load() ([]HostRoute, error) {
	b, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Routes []HostRoute `json:"routes"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", j.path, err)
	}
	return slices.DeleteFunc(f.Routes, func(r HostRoute) bool { return !r.valid() }), nil
}

func (j *RouteJournal) save(routes []HostRoute) error {
	if len(routes) == 0 {
		if err := os.Remove(j.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.MarshalIndent(map[string][]HostRoute{"routes": routes}, "", "  ")
	if err != nil {
		return err
	}
	return control.WriteFileAtomic(j.path, b)
}

// Add записывает маршруты; вызывать до их добавления в систему.
func (j *RouteJournal) Add(routes ...HostRoute) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	cur, err := j.load()
	if err != nil {
		return err
	}
	n := len(cur)
	for _, r := range routes {
		if !r.valid() {
			return fmt.Errorf("недопустимый маршрут %s через %s", r.Dest, r.Gateway)
		}
		if !slices.Contains(cur, r) {
			cur = append(cur, r)
		}
	}
	if len(cur) == n {
		return nil
	}
	return j.save(cur)
}

// Remove вычёркивает маршруты; вызывать после их удаления из системы.
func (j *RouteJournal) Remove(routes ...HostRoute) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	cur, err := j.load()
	if err != nil || len(cur) == 0 {
		return err
	}
	return j.save(slices.DeleteFunc(cur, func(r HostRoute) bool { return slices.Contains(routes, r) }))
}

// Recover удаляет из системы всё, что осталось в журнале, и возвращает число
// удалённых маршрутов. del сообщает, был ли маршрут; что удалить не удалось,
// остаётся в журнале до следующей попытки. Нечитаемый журнал откладывается в
// сторону, чтобы не мешать новым записям.
func (j *RouteJournal) Recover(del func(HostRoute) (bool, error)) (removed int, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, err := os.Stat(j.path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	cur, err := j.load()
	if err != nil {
		return 0, errors.Join(err, os.Rename(j.path, j.path+".corrupt"))
	}
	var left []HostRoute
	var errs []error
	for _, r := range cur {
		found, err := del(r)
		if err != nil {
			left = append(left, r)
			errs = append(errs, fmt.Errorf("%s через %s: %w", r.Dest, r.Gateway, err))
		} else if found {
			removed++
		}
	}
	return removed, errors.Join(append(errs, j.save(left))...)
}
