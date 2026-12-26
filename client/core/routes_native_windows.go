//go:build windows

package core

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Удаление IPv4-маршрутов внутри процесса через iphlpapi.dll. Запуск route.exe
// занимает заметную долю секунды на каждый маршрут, и при десятках
// /32-исключений снятие туннеля растягивалось на много секунд. Здесь таблица
// читается один раз на пакет, а route.exe остаётся запасным путём.

var (
	modRouteIphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable2    = modRouteIphlpapi.NewProc("GetIpForwardTable2")
	procDeleteIpForwardEntry2 = modRouteIphlpapi.NewProc("DeleteIpForwardEntry2")
	procFreeMibTable          = modRouteIphlpapi.NewProc("FreeMibTable")

	// Подменяются в тестах, чтобы не трогать живую таблицу маршрутов.
	findRouteProcsFn       = findRouteProcs
	readIPv4ForwardTableFn = readIPv4ForwardTable
	deleteForwardRowFn     = deleteForwardRow
	routeExeDeleteFn       = routeExeDelete
)

// findRouteProcs проверяет, что все нужные функции есть в системе: обёртки
// x/sys/windows при отсутствии функции паникуют, а не возвращают ошибку.
func findRouteProcs() error {
	for _, p := range []*windows.LazyProc{procGetIpForwardTable2, procDeleteIpForwardEntry2, procFreeMibTable} {
		if err := p.Find(); err != nil {
			return err
		}
	}
	return nil
}

// readIPv4ForwardTable возвращает копию таблицы IPv4-маршрутов.
func readIPv4ForwardTable() ([]windows.MibIpForwardRow2, error) {
	if err := findRouteProcsFn(); err != nil {
		return nil, err
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return append([]windows.MibIpForwardRow2(nil), table.Rows()...), nil
}

func deleteForwardRow(row *windows.MibIpForwardRow2) error {
	r1, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	runtime.KeepAlive(row)
	if r1 != 0 {
		return windows.Errno(r1)
	}
	return nil
}

// routeExeDelete — запасной путь. Ошибки игнорируются: маршрут мог быть
// удалён вручную или не существовать.
func routeExeDelete(cidr, gateway string) {
	args := []string{"delete", cidr}
	if gateway != "" {
		args = append(args, gateway)
	}
	_ = hiddenCmd("route", args...).Run()
}

// sockaddrIPv4 извлекает IPv4-адрес из SOCKADDR_INET (нулевой netip.Addr,
// если это не IPv4).
func sockaddrIPv4(sa *windows.RawSockaddrInet) netip.Addr {
	if sa.Family != windows.AF_INET {
		return netip.Addr{}
	}
	return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr)
}

// staticRoutePrefix возвращает назначение и шлюз маршрута, если это
// статический маршрут через шлюз. Локальные, on-link, loopback и системные
// маршруты (ok=false) удалять нельзя.
func staticRoutePrefix(row *windows.MibIpForwardRow2) (dst netip.Prefix, nextHop netip.Addr, ok bool) {
	if row.Protocol != windows.MIB_IPPROTO_NETMGMT || row.Loopback != 0 {
		return netip.Prefix{}, netip.Addr{}, false
	}
	nextHop = sockaddrIPv4(&row.NextHop)
	addr := sockaddrIPv4(&row.DestinationPrefix.Prefix)
	if !nextHop.IsValid() || nextHop.IsUnspecified() || nextHop.IsLoopback() || !addr.IsValid() || addr.IsLoopback() {
		return netip.Prefix{}, netip.Addr{}, false
	}
	dst = netip.PrefixFrom(addr, int(row.DestinationPrefix.PrefixLength))
	return dst, nextHop, dst.IsValid()
}

// routeDeleteTarget — маршрут, который осталось удалить через route.exe
// (пустой gateway — через любой шлюз).
type routeDeleteTarget struct{ cidr, gateway string }

// deleteRoutesNative удаляет статические маршруты на cidrs (при непустом
// gateway — только через него) и возвращает то, что удалить не удалось: при
// отказе на отдельной строке — именно её шлюз, чтобы запасной путь не задел
// остальные маршруты на тот же префикс. Маршрут, которого уже нет, — успех.
func deleteRoutesNative(cidrs []string, gateway string) (failed []routeDeleteTarget) {
	all := func() (targets []routeDeleteTarget) {
		for _, cidr := range cidrs {
			targets = append(targets, routeDeleteTarget{cidr, gateway})
		}
		return targets
	}
	var gw netip.Addr
	if gateway != "" {
		var err error
		if gw, err = netip.ParseAddr(gateway); err != nil {
			return all()
		}
	}
	rows, err := readIPv4ForwardTableFn()
	if err != nil {
		log.Printf("[ROUTE] Таблица маршрутов недоступна, удаляю через route.exe: %v", err)
		return all()
	}
	byPrefix := make(map[netip.Prefix][]*windows.MibIpForwardRow2)
	for i := range rows {
		dst, nextHop, ok := staticRoutePrefix(&rows[i])
		if ok && (gateway == "" || nextHop == gw) {
			byPrefix[dst] = append(byPrefix[dst], &rows[i])
		}
	}
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			failed = append(failed, routeDeleteTarget{cidr, gateway})
			continue
		}
		for _, row := range byPrefix[prefix.Masked()] {
			err := deleteForwardRowFn(row)
			if err == nil || errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				continue
			}
			nextHop := sockaddrIPv4(&row.NextHop).String()
			log.Printf("[ROUTE] Не удалось удалить маршрут %s через %s, повторяю через route.exe: %v", cidr, nextHop, err)
			failed = append(failed, routeDeleteTarget{cidr, nextHop})
		}
	}
	return failed
}

// runRouteDeleteBatchVia удаляет ранее добавленные маршруты через конкретный
// шлюз (если gateway пуст — по префиксу, через любой шлюз).
func runRouteDeleteBatchVia(cidrs []string, gateway string) {
	if len(cidrs) == 0 {
		return
	}
	failed := deleteRoutesNative(cidrs, gateway)
	for _, t := range failed {
		routeExeDeleteFn(t.cidr, t.gateway)
	}
	for _, cidr := range cidrs {
		if ip, ok := hostRouteIP(cidr); ok {
			// route.exe об отказе не сообщает: такие маршруты остаются в журнале.
			journalRouteRemoved(ip, gateway, func(gw string) bool {
				return slices.ContainsFunc(failed, func(t routeDeleteTarget) bool {
					return t.cidr == cidr && (t.gateway == "" || t.gateway == gw)
				})
			})
		}
	}
}

func runRouteDeleteBatch(cidrs []string) { runRouteDeleteBatchVia(cidrs, "") }

func runRouteDelete(cidr string) { runRouteDeleteBatchVia([]string{cidr}, "") }

func runRouteDeleteVia(cidr, gateway string) { runRouteDeleteBatchVia([]string{cidr}, gateway) }
