package core

import (
	"log"
	"net"
	"sync"
)

var (
	turnExcludeIPs []net.IP
	turnExcludeMu  sync.Mutex
)

// AddTurnExcludeIP запоминает TURN IP и, если туннель поднят или поднимается,
// синхронно пытается поставить /32 маршрут до возврата (сокет, открытый раньше
// маршрута, ушёл бы в сам туннель; при ошибке установки маршрут повторит
// route guard). Маршруты IPv4, поэтому IPv6 пропускается.
func AddTurnExcludeIP(ipStr string) {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() || !ip.IsGlobalUnicast() {
		return
	}
	rememberTurnExcludeIP(ip)
	// И для уже известного IP: его маршрута может ещё не быть. Установленный
	// маршрут повторно не добавляется.
	applyTurnHostRoute(ip)
}

// rememberTurnExcludeIP держит turnExcludeMu только на время правки списка:
// под ним нельзя брать блокировки туннеля и запускать netsh.
func rememberTurnExcludeIP(ip net.IP) {
	turnExcludeMu.Lock()
	defer turnExcludeMu.Unlock()
	for _, existing := range turnExcludeIPs {
		if existing.Equal(ip) {
			return
		}
	}
	turnExcludeIPs = append(turnExcludeIPs, ip)
	log.Printf("[WG] TURN IP для исключения из WG: %s", ip)
}

func getTurnExcludeIPs() []net.IP {
	turnExcludeMu.Lock()
	defer turnExcludeMu.Unlock()
	result := make([]net.IP, len(turnExcludeIPs))
	copy(result, turnExcludeIPs)
	return result
}

