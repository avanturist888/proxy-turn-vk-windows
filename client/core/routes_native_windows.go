//go:build windows

package core

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Добавление и удаление IPv4-маршрутов внутри процесса через iphlpapi.dll.
// Запуск route.exe занимает заметную долю секунды на каждый маршрут, и при
// десятках исключений подъём и снятие туннеля растягивались на много секунд.
// Здесь таблица читается один раз на пакет, а route.exe (для /32 к TURN —
// netsh) остаётся запасным путём.

var (
	modRouteIphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable2    = modRouteIphlpapi.NewProc("GetIpForwardTable2")
	procDeleteIpForwardEntry2 = modRouteIphlpapi.NewProc("DeleteIpForwardEntry2")
	procInitIpForwardEntry    = modRouteIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2 = modRouteIphlpapi.NewProc("CreateIpForwardEntry2")
	procFreeMibTable          = modRouteIphlpapi.NewProc("FreeMibTable")

	// Подменяются в тестах, чтобы не трогать живую таблицу маршрутов.
	findRouteProcsFn       = findRouteProcs
	readIPv4ForwardTableFn = readIPv4ForwardTable
	createForwardRowFn     = createForwardRow
	deleteForwardRowFn     = deleteForwardRow
	routeExeDeleteFn       = routeExeDelete
)

// findRouteProcs проверяет, что все нужные функции есть в системе: обёртки
// x/sys/windows при отсутствии функции паникуют, а не возвращают ошибку.
func findRouteProcs() error {
	for _, p := range []*windows.LazyProc{
		procGetIpForwardTable2, procInitIpForwardEntry, procCreateIpForwardEntry2, procDeleteIpForwardEntry2, procFreeMibTable,
	} {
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

func createForwardRow(row *windows.MibIpForwardRow2) error {
	r1, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	runtime.KeepAlive(row)
	if r1 != 0 {
		return windows.Errno(r1)
	}
	return nil
}

// newStaticRoute заполняет статический маршрут на dst через gw. Систему не
// меняет.
func newStaticRoute(dst netip.Prefix, gw netip.Addr, luid uint64, metric uint32) *windows.MibIpForwardRow2 {
	row := new(windows.MibIpForwardRow2)
	procInitIpForwardEntry.Call(uintptr(unsafe.Pointer(row)))
	row.InterfaceLuid = luid
	setSockaddrIPv4(&row.DestinationPrefix.Prefix, dst.Addr())
	row.DestinationPrefix.PrefixLength = uint8(dst.Bits())
	setSockaddrIPv4(&row.NextHop, gw)
	row.Metric = metric
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	row.SitePrefixLength = 0 // InitializeIpForwardEntry ставит недопустимое значение
	row.Loopback = 0         // с признаком loopback staticRoutePrefix не дал бы его удалить
	return row
}

// createStaticRoute добавляет маршрут. created=false без ошибки — такой же уже
// стоит: он не наш, и удалять его нельзя.
func createStaticRoute(dst netip.Prefix, gw netip.Addr, luid uint64, metric uint32) (created bool, err error) {
	err = createForwardRowFn(newStaticRoute(dst, gw, luid, metric))
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	noteOwnRoute(dst, gw, luid)
	return true, nil
}

// ownRoutes — на каких интерфейсах маршрут создан этим процессом (LUID 0 —
// запасным путём, интерфейс неизвестен). Такой же чужой маршрут через тот же
// шлюз на другом интерфейсе удалять нельзя.
var ownRoutes = struct {
	sync.Mutex
	luids map[routeKey]map[uint64]bool
}{luids: map[routeKey]map[uint64]bool{}}

type routeKey struct {
	dst netip.Prefix
	gw  netip.Addr
}

func noteOwnRoute(dst netip.Prefix, gw netip.Addr, luid uint64) {
	ownRoutes.Lock()
	defer ownRoutes.Unlock()
	key := routeKey{dst, gw}
	if ownRoutes.luids[key] == nil {
		ownRoutes.luids[key] = map[uint64]bool{}
	}
	ownRoutes.luids[key][luid] = true
}

func isOwnRoute(dst netip.Prefix, gw netip.Addr, luid uint64) bool {
	ownRoutes.Lock()
	defer ownRoutes.Unlock()
	luids := ownRoutes.luids[routeKey{dst, gw}]
	return luids[luid] || luids[0]
}

// dropOwnRoute снимает отметку владения на luid. Если запись об этом ключе
// стала пустой, оставляет непустой маркер (non-nil empty map), чтобы
// последующий deleteRoutesNative по тому же (dst, gw) не принял его за
// «неотслеживаемый» и не удалил одноимённый чужой маршрут на другом интерфейсе.
func dropOwnRoute(dst netip.Prefix, gw netip.Addr, luid uint64) {
	ownRoutes.Lock()
	defer ownRoutes.Unlock()
	key := routeKey{dst, gw}
	luids := ownRoutes.luids[key]
	if luids == nil {
		return
	}
	delete(luids, luid)
	delete(luids, 0)
}

// ownRouteGateways возвращает шлюзы (кроме excludeGW), через которые этот
// процесс создавал маршрут dst на luid (или на любом интерфейсе при luid == 0).
func ownRouteGateways(dst netip.Prefix, luid uint64, excludeGW netip.Addr) (out []netip.Addr) {
	ownRoutes.Lock()
	defer ownRoutes.Unlock()
	for key, luids := range ownRoutes.luids {
		if key.dst != dst || key.gw == excludeGW || len(luids) == 0 {
			continue
		}
		if luid == 0 || luids[luid] || luids[0] {
			out = append(out, key.gw)
		}
	}
	return out
}

// takeOwnRoute забывает маршрут и возвращает, на каких интерфейсах он создан
// (nil — ограничений нет; пустая non-nil карта — уже удалён, чужих не трогать).
func takeOwnRoute(dst netip.Prefix, gw netip.Addr) map[uint64]bool {
	ownRoutes.Lock()
	defer ownRoutes.Unlock()
	key := routeKey{dst, gw}
	luids := ownRoutes.luids[key]
	delete(ownRoutes.luids, key)
	if luids[0] {
		return nil
	}
	return luids
}

// gatewayLUID находит интерфейс шлюза gw: по маршруту по умолчанию через него,
// иначе — по самой узкой подключённой подсети с ним. Если подходят несколько
// (Wi-Fi и кабель в одной сети), это ошибка: выбор остаётся за системой.
func gatewayLUID(rows []windows.MibIpForwardRow2, gw netip.Addr) (uint64, error) {
	found, onLink, onLinkBits := map[uint64]bool{}, map[uint64]bool{}, 0
	for i := range rows {
		row := &rows[i]
		dst := netip.PrefixFrom(sockaddrIPv4(&row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength))
		nextHop := sockaddrIPv4(&row.NextHop)
		switch {
		case !dst.IsValid() || row.Loopback != 0:
		case dst.Bits() == 0: // маршрут туннеля по умолчанию — без шлюза, он не подходит
			if nextHop == gw {
				found[row.InterfaceLuid] = true
			}
		case nextHop.IsUnspecified() && dst.Contains(gw) && dst.Bits() >= onLinkBits:
			if dst.Bits() > onLinkBits {
				clear(onLink)
				onLinkBits = dst.Bits()
			}
			onLink[row.InterfaceLuid] = true
		}
	}
	if len(found) == 0 {
		found = onLink
	}
	if len(found) == 1 {
		for luid := range found {
			return luid, nil
		}
	}
	return 0, fmt.Errorf("интерфейс шлюза %s не определён: подходят %d", gw, len(found))
}

// routeVia — куда ставятся маршруты: шлюз, его интерфейс (0 — не определён) и
// таблица, прочитанная перед добавлением.
type routeVia struct {
	rows []windows.MibIpForwardRow2
	gw   netip.Addr
	luid uint64
}

// has — стоял ли маршрут на dst через этот шлюз до добавления (если интерфейс
// не определён — на любом).
func (v routeVia) has(dst netip.Prefix) bool {
	return slices.ContainsFunc(v.rows, func(row windows.MibIpForwardRow2) bool {
		addr := sockaddrIPv4(&row.DestinationPrefix.Prefix)
		return row.Loopback == 0 && (v.luid == 0 || row.InterfaceLuid == v.luid) && sockaddrIPv4(&row.NextHop) == v.gw &&
			addr.IsValid() && netip.PrefixFrom(addr, int(row.DestinationPrefix.PrefixLength)) == dst
	})
}

// routesVia читает таблицу маршрутов и находит в ней интерфейс шлюза. При
// ошибке заполнено то, что удалось узнать.
func routesVia(gateway string) (via routeVia, err error) {
	gw, err := netip.ParseAddr(gateway)
	if err != nil {
		return via, err
	}
	if !gw.Is4() || gw.IsUnspecified() || gw.IsLoopback() {
		return via, fmt.Errorf("шлюз %s не подходит", gateway)
	}
	via.gw = gw
	if via.rows, err = readIPv4ForwardTableFn(); err != nil {
		return via, err
	}
	via.luid, err = gatewayLUID(via.rows, gw)
	return via, err
}

// routesViaIface — routesVia, но шлюз обязан быть на интерфейсе iface: при смене
// сети маршрут по умолчанию через тот же адрес может ещё стоять на прежнем.
func routesViaIface(iface, gateway string) (routeVia, error) {
	via, err := routesVia(gateway)
	if iface == "" {
		return via, err
	}
	luid, _, aliasErr := interfaceLUIDAndGUIDByAliasFn(iface)
	if aliasErr != nil {
		via.luid = 0
		return via, errors.Join(err, aliasErr)
	}
	if err == nil && via.luid != luid {
		err = fmt.Errorf("шлюз %s найден не на интерфейсе %s", gateway, iface)
	}
	via.luid = luid
	return via, err
}

// parseRouteDst разбирает назначение маршрута IPv4.
func parseRouteDst(cidr string) (netip.Prefix, error) {
	dst, err := netip.ParsePrefix(cidr)
	if err == nil && !dst.Addr().Is4() {
		err = fmt.Errorf("%s: не IPv4", cidr)
	}
	return dst.Masked(), err
}

// addHostRouteNative ставит /32 и снимает прежние созданные нами /32 на том же
// интерфейсе через другие шлюзы. Чужие маршруты не удаляются.
func addHostRouteNative(via routeVia, host netip.Prefix) (created bool, err error) {
	for i := range via.rows {
		dst, nextHop, ok := staticRoutePrefix(&via.rows[i])
		if !ok || dst != host || nextHop == via.gw || via.rows[i].InterfaceLuid != via.luid {
			continue
		}
		if !isOwnRoute(host, nextHop, via.luid) {
			continue
		}
		if err := deleteForwardRowFn(&via.rows[i]); err != nil && !routeAlreadyGone(err) {
			return false, fmt.Errorf("прежний маршрут через %s: %w", nextHop, err)
		}
		dropOwnRoute(host, nextHop, via.luid)
	}
	return createStaticRoute(host, via.gw, via.luid, 0)
}

// routeAlreadyGone — удалять нечего: маршрута уже нет.
func routeAlreadyGone(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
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

func setSockaddrIPv4(sa *windows.RawSockaddrInet, addr netip.Addr) {
	*(*windows.RawSockaddrInet4)(unsafe.Pointer(sa)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: addr.As4()}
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
		var createdOn map[uint64]bool
		if gateway != "" {
			createdOn = takeOwnRoute(prefix.Masked(), gw)
		}
		for _, row := range byPrefix[prefix.Masked()] {
			if createdOn != nil && !createdOn[row.InterfaceLuid] {
				continue // такой же, но чужой
			}
			err := deleteForwardRowFn(row)
			if err == nil || routeAlreadyGone(err) {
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

func runRouteDeleteVia(cidr, gateway string) { releaseRoutes([]string{cidr}, gateway) }
