//go:build windows
// +build windows

package core

import (
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Route guard — страховка маршрутов-исключений при смене сети.
//
// Проблема: SetupWindowsWireGuard один раз определяет «физический» шлюз и
// вешает на него /32-маршруты к TURN-серверам, VK CIDR и подмену DNS.
// Если пользователь переключился с Wi-Fi на Ethernet, сменил точку доступа,
// вернулся из сна с другим DHCP-шлюзом или интерфейс просто моргнул (Windows
// при down/up сносит маршруты этого интерфейса) — исключения указывают в
// пустоту, трафик к TURN уходит в WG default route (0.0.0.0/0), а WG шлёт его
// обратно в диспетчер → воркеры никогда не переподключатся.
//
// Решение: пока туннель поднят, каждые routeGuardInterval опрашиваем таблицу
// адаптеров (GetAdaptersAddresses — без запуска процессов) и, если шлюз/
// интерфейс сменился или снова появился после пропажи, переставляем все
// исключения на актуальный шлюз.

const routeGuardInterval = 3 * time.Second

// wgRuntime — состояние поднятого туннеля, нужное route guard'у.
type wgRuntime struct {
	mu          sync.Mutex
	ifaceName   string // имя WG-адаптера (исключается из поиска шлюза)
	gateway     string // текущий физический шлюз ("" = не найден)
	iface       string // интерфейс физического шлюза
	turnIface   string // интерфейс, на котором стоят turnRoutes
	dnsOverride bool   // подменяем ли системный DNS на 127.0.0.1
	// stop создаёт activateWGRuntime, done — startRouteGuard (nil — loop не запускался).
	stop chan struct{}
	done chan struct{}

	// turnMu держится на всё добавление или удаление TURN-маршрутов, чтобы
	// учёт не расходился с таблицей. Порядок блокировок: turnMu → mu.
	// activeWGMu и turnExcludeMu берутся лишь на время чтения или правки своих
	// данных и отпускаются до turnMu.
	turnMu     sync.Mutex
	turnRoutes map[string]turnRoute // TURN IP → стоящий /32
	turnClosed bool                 // туннель снимается: маршруты больше не добавляются
}

type turnRoute struct {
	gateway string
	owned   bool // создан нами, а не стоял до нас: удалить при снятии
	stale   bool // сеть сменилась: поставить заново
}

// addHostRouteFn подменяется в тестах, чтобы не трогать живую таблицу маршрутов.
var addHostRouteFn = addHostRoute

var (
	activeWGMu sync.Mutex
	activeWG   *wgRuntime
)

// detectPhysicalGateway возвращает IPv4-шлюз по умолчанию и имя интерфейса,
// пропуская наш WG-адаптер, loopback и адаптеры без реального next-hop.
// При нескольких кандидатах берётся интерфейс с наименьшей метрикой.
func detectPhysicalGateway(excludeIface string) (gateway, ifaceName string) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS |
		windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_DNS_SERVER

	size := uint32(16 * 1024)
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return "", ""
		}
	}
	if len(buf) == 0 {
		return "", ""
	}

	bestMetric := ^uint32(0)
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		if name == "" || name == excludeIface {
			continue
		}
		if a.FirstUnicastAddress == nil {
			continue
		}
		var gw string
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip := g.Address.IP()
			if ip == nil || ip.IsUnspecified() || ip.To4() == nil {
				continue
			}
			gw = ip.String()
			break
		}
		if gw == "" {
			continue
		}
		if a.Ipv4Metric < bestMetric {
			bestMetric = a.Ipv4Metric
			gateway, ifaceName = gw, name
		}
	}
	return gateway, ifaceName
}

// activateWGRuntime публикует rt в начале подъёма: TURN IP, добавленные, пока
// он идёт, сразу получают маршрут. IP, добавленные до публикации, ставит
// следующий за ней applyTurnRoutes.
func activateWGRuntime(rt *wgRuntime) {
	rt.stop = make(chan struct{}) // до публикации: её читает stopping()
	activeWGMu.Lock()
	activeWG = rt
	activeWGMu.Unlock()
}

// startRouteGuard запускает мониторинг после успешного поднятия WG.
func startRouteGuard(rt *wgRuntime) {
	rt.applyTurnRoutes() // повтор для маршрутов, не вставших при подъёме
	rt.done = make(chan struct{})
	go rt.loop()
}

// stopRouteGuard снимает rt с публикации и останавливает мониторинг, если он
// запущен (вызывается из teardown и при неудачном подъёме).
func stopRouteGuard() {
	activeWGMu.Lock()
	rt := activeWG
	activeWG = nil
	activeWGMu.Unlock()
	if rt == nil {
		return
	}
	close(rt.stop)
	if rt.done != nil {
		<-rt.done
	}
}

func (rt *wgRuntime) loop() {
	defer close(rt.done)
	t := time.NewTicker(routeGuardInterval)
	defer t.Stop()
	warnedAbsent := false
	for {
		select {
		case <-rt.stop:
			return
		case <-t.C:
		}

		gw, iface := detectPhysicalGateway(rt.ifaceName)

		rt.mu.Lock()
		curGw, curIface := rt.gateway, rt.iface
		rt.mu.Unlock()

		if gw == "" {
			if curGw != "" {
				log.Printf("[ROUTE-GUARD] Физический шлюз пропал (%s via %s) — ждём сеть", curGw, curIface)
				rt.mu.Lock()
				rt.gateway, rt.iface = "", ""
				rt.mu.Unlock()
				warnedAbsent = true
			}
			continue
		}
		if gw == curGw && iface == curIface {
			// Повторяем TURN-маршруты, которые не удалось добавить раньше.
			// Когда все на месте, это только сверка в памяти.
			rt.applyTurnRoutes()
			continue
		}

		if curGw == "" && !warnedAbsent {
			log.Printf("[ROUTE-GUARD] Найден физический шлюз: %s via %s", gw, iface)
		} else {
			log.Printf("[ROUTE-GUARD] Смена сети: %s via %q → %s via %q, переставляем исключения",
				curGw, curIface, gw, iface)
		}
		warnedAbsent = false
		rt.switchGateway(gw, iface)
	}
}

// stopping — остановлен ли guard (teardown ждёт выхода из switchGateway).
// До activateWGRuntime rt.stop == nil, и чтение из nil-канала просто не готово.
func (rt *wgRuntime) stopping() bool {
	select {
	case <-rt.stop:
		return true
	default:
		return false
	}
}

// switchGateway переставляет исключения на новый шлюз.
//
// Каждая операция — отдельный запуск netsh/route, и сразу после выхода
// системы из сна каждый может занимать ~1с; всего их набегает около 60.
// Раньше сначала удалялось всё старое, потом добавлялось новое, и
// TURN-маршруты могли появиться только через минуту — всё это время воркеры
// не могли переподключиться, а teardown ждал окончания перестановки.
// Теперь TURN-маршруты идут первыми, а между шагами проверяется остановка
// guard'а.
func (rt *wgRuntime) switchGateway(gw, iface string) {
	rt.mu.Lock()
	routesIface := rt.turnIface
	rt.gateway, rt.iface, rt.turnIface = gw, iface, iface
	rt.mu.Unlock()

	if routesIface != iface {
		rt.removeTurnRoutes()
	} else {
		// Тот же интерфейс: addHostRoute сам удаляет старый /32 перед
		// добавлением. До замены маршрут остаётся в учёте, чтобы прерванную
		// перестановку убрал teardown.
		rt.turnMu.Lock()
		for ip, r := range rt.turnRoutes {
			r.stale = true
			rt.turnRoutes[ip] = r
		}
		rt.turnMu.Unlock()
	}
	rt.applyTurnRoutes()

	if rt.stopping() {
		return
	}
	removeExcludeRoutes()
	if rt.stopping() {
		return
	}
	applyExcludeRoutes(gw, iface)
	if rt.stopping() {
		return
	}

	if rt.dnsOverride {
		// Новая сеть — принудительно перечитываем её DNS (DHCP, при пустом —
		// шлюз): смена шлюза/интерфейса здесь уже состоялась, и активный
		// override прежней сети не повод пропускать recapture. Резолв остаётся
		// сетевым, пока проба или живой туннель не подтвердят новую сеть
		// (applyDNSOverride).
		recaptureInterfaceDNSForCaptive(iface, gw)
	}

	// После перестановки маршрутов и перечитывания DNS invalidate'им любую
	// пробу старой эпохи и разрешаем процессному вотчеру проверить новую сеть.
	captiveNetworkChanged(gw, iface)

	dnsProxyMu.Lock()
	de := activeDomainExcluder
	dnsProxyMu.Unlock()
	if de != nil {
		de.SetGateway(gw, iface)
	}
	networkChanged()
	emitEvent(Event{Type: EventEvent, Name: "route_guard_switch", Data: fmt.Sprintf("gw=%s iface=%s", gw, iface)})
}

// applyTurnRoutes добавляет недостающие /32 на все известные TURN IP через
// текущий шлюз. Уже установленные пропускает без обращений к системе.
func (rt *wgRuntime) applyTurnRoutes() {
	rt.mu.Lock()
	gw, iface := rt.gateway, rt.iface
	rt.mu.Unlock()
	if gw == "" || iface == "" {
		return
	}
	added := 0
	for _, ip := range getTurnExcludeIPs() {
		if rt.stopping() {
			return
		}
		if rt.addTurnRoute(ip) {
			added++
		}
	}
	if added > 0 {
		log.Printf("[ROUTE-GUARD] TURN-исключений через %s (%s): %d", gw, iface, added)
	}
}

// addTurnRoute добавляет /32 через текущий шлюз. turnMu держится до записи в
// turnRoutes: снятие либо увидит этот маршрут и удалит его, либо уже
// выставило turnClosed, и маршрут не добавится.
func (rt *wgRuntime) addTurnRoute(ip net.IP) bool {
	key := ip.String()
	rt.turnMu.Lock()
	defer rt.turnMu.Unlock()
	prev, known := rt.turnRoutes[key]
	if rt.turnClosed || rt.stopping() || (known && !prev.stale) {
		return false
	}
	// Шлюз читаем под turnMu: взятый раньше мог смениться, пока ждали.
	rt.mu.Lock()
	gw, iface := rt.gateway, rt.iface
	rt.mu.Unlock()
	if gw == "" || iface == "" {
		return false
	}
	created, err := addHostRouteFn(iface, gw, key)
	if err != nil {
		log.Printf("[WG] Не удалось добавить TURN-исключение %s: %v", key, err)
		return false
	}
	if prev.owned && prev.gateway != gw {
		routeDeleteBatchFn([]string{key + "/32"}, prev.gateway)
	}
	// Наш маршрут мог пережить смену сети: тогда он «уже стоял», но всё ещё наш.
	rt.turnRoutes[key] = turnRoute{gateway: gw, owned: created || (prev.owned && prev.gateway == gw)}
	return true
}

// removeTurnRoutes удаляет созданные нами /32 TURN-маршруты.
func (rt *wgRuntime) removeTurnRoutes() {
	rt.turnMu.Lock()
	defer rt.turnMu.Unlock()
	rt.removeTurnRoutesLocked()
}

// closeTurnRoutes при снятии туннеля удаляет TURN-маршруты и запрещает новые:
// запоздавший applyTurnHostRoute не оставит маршрут, который некому убрать.
func (rt *wgRuntime) closeTurnRoutes() {
	rt.turnMu.Lock()
	defer rt.turnMu.Unlock()
	rt.turnClosed = true
	rt.removeTurnRoutesLocked()
}

func (rt *wgRuntime) removeTurnRoutesLocked() {
	byGateway := make(map[string][]string)
	for ip, r := range rt.turnRoutes {
		if r.owned {
			byGateway[r.gateway] = append(byGateway[r.gateway], ip+"/32")
		}
	}
	rt.turnRoutes = make(map[string]turnRoute)
	for gateway, cidrs := range byGateway {
		routeDeleteBatchFn(cidrs, gateway)
	}
}

// releaseRoutes удаляет созданные нами маршруты, которые больше не нужны
// исключениям доменов или порталу. Маршрут, на который полагается и TURN,
// остаётся и переходит в его учёт. turnMu держится до конца удаления, чтобы
// TURN не принял за стоящий маршрут, который сейчас исчезнет.
func releaseRoutes(cidrs []string, gateway string) {
	activeWGMu.Lock()
	rt := activeWG
	activeWGMu.Unlock()
	if rt != nil {
		rt.turnMu.Lock()
		defer rt.turnMu.Unlock()
		cidrs = slices.DeleteFunc(slices.Clone(cidrs), func(cidr string) bool {
			ip, _ := hostRouteIP(cidr)
			r, ok := rt.turnRoutes[ip]
			if !ok || r.gateway != gateway {
				return false
			}
			r.owned = true
			rt.turnRoutes[ip] = r
			return true
		})
	}
	if len(cidrs) > 0 {
		routeDeleteBatchFn(cidrs, gateway)
	}
}

// applyTurnHostRoute вызывается из AddTurnExcludeIP: если туннель поднят или
// поднимается, TURN IP (например, после обновления кредов) выводится из-под WG
// до возврата.
func applyTurnHostRoute(ip net.IP) {
	activeWGMu.Lock()
	rt := activeWG
	activeWGMu.Unlock()
	if rt == nil {
		return
	}
	if rt.addTurnRoute(ip) {
		log.Printf("[ROUTE-GUARD] Новый TURN IP %s → /32 через физический шлюз", ip)
	}
}

// overrideInterfaceDNS подменяет DNS интерфейса на 127.0.0.1 и сообщает об
// успехе. Флаг активности выставляется только после успешного netsh, чтобы
// следующий тик мог повторить неудачную попытку.
func overrideInterfaceDNS(iface string) bool {
	if iface == "" {
		return false
	}
	dnsConfigMu.Lock()
	defer dnsConfigMu.Unlock()
	if dnsShuttingDown {
		return false // сеанс ОС завершается: DNS уже возвращён
	}
	dnsProxyMu.Lock()
	_, captured := originalDNSByIf[iface]
	dnsProxyMu.Unlock()
	if !captured {
		cfg, err := getInterfaceDNSConfigFn(iface)
		if err != nil {
			log.Printf("[DNS] Не удалось снять оригинальный DNS %s: %v", iface, err)
			return false
		}
		cfg = pendingBackupOriginal(iface, cfg)
		// Loopback-only — след собственного устаревшего override (снимали
		// процесс принудительно), пустой static восстановить нечем: как
		// «оригинал» такой capture не годится.
		badCapture := loopbackOnlyDNS(cfg) || (cfg.source == "static" && len(cfg.servers) == 0)
		dnsProxyMu.Lock()
		if _, done := originalDNSByIf[iface]; !done && !badCapture {
			originalDNSByIf[iface] = cfg
		}
		dnsProxyMu.Unlock()
	}
	dnsProxyMu.Lock()
	orig, haveOrig := originalDNSByIf[iface]
	dnsProxyMu.Unlock()
	// Оригинал — на диск до подмены: netsh пишет 127.0.0.1 в постоянную
	// конфигурацию адаптера, и процесс может умереть раньше отката. Без
	// резервной копии постоянную подмену не делаем.
	if !haveOrig {
		log.Printf("[DNS] Исходный DNS %s не определён — постоянная подмена на 127.0.0.1 отменена", iface)
		return false
	}
	if err := saveDNSBackupEntry(iface, orig, []string{"127.0.0.1"}); err != nil {
		log.Printf("[DNS] Не удалось сохранить резервную копию DNS %s — подмена отменена: %v", iface, err)
		return false
	}
	if err := setInterfaceDNSFn(iface, []string{"127.0.0.1"}); err != nil {
		dnsProxyMu.Lock()
		dnsOverrideActiveByIf[iface] = false
		dnsProxyMu.Unlock()
		log.Printf("[DNS] Не удалось подменить системный DNS на %s: %v", iface, err)
		return false
	}
	confirmDNSBackupApplied(iface, []string{"127.0.0.1"})
	dnsProxyMu.Lock()
	dnsOverrideActiveByIf[iface] = true
	dnsProxyMu.Unlock()
	log.Printf("[DNS] Системный DNS %s: %v → 127.0.0.1 (через локальный прокси)", iface, orig.servers)
	return true
}
