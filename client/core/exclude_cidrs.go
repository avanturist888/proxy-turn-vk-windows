package core

import (
	"log"
	"sync"
)

// vkExcludeCIDRs — подсети, которые должны идти напрямую, а не через туннель.
// Взято из PWDTT (backend/wg_common.go). Без этого списка VK API
// (id.vk.ru, login.vk.com, m.vk.com и т.д.) оказывается недоступен
// после поднятия туннеля, и приложение VK не может авторизоваться.
var vkExcludeCIDRs = []string{
	"87.240.128.0/18",  // VK
	"87.240.192.0/19",  // VK
	"90.156.0.0/16",    // VK TURN (90.156.234.x, 90.156.236.x и др.)
	"91.231.132.0/22",  // VK TURN
	"93.186.224.0/21",  // VK
	"95.142.192.0/21",  // VK
	"95.163.0.0/16",    // VK TURN (95.163.34.x и др.)
	"95.213.0.0/18",    // VK (id.vk.ru, login.vk.com)
	"155.212.192.0/20", // OK/VK (calls.okcdn.ru)
	"178.237.16.0/20",  // VK Teams (u.myteam.vmailru.net)
	"185.16.28.0/22",   // VK
	"193.203.40.0/22",  // VK TURN
	"194.67.64.0/18",   // VK
	"195.82.146.0/23",  // VK
}

// dnsExcludeIPs — публичные DNS-резолверы. Их маршрутизация через туннель
// создаёт лишний latency и точку отказа; резолвим напрямую.
var dnsExcludeIPs = []string{
	"8.8.8.8",
	"8.8.4.4",
	"1.1.1.1",
	"1.0.0.1",
	"77.88.8.8",       // Яндекс DNS
	"77.88.8.1",       // Яндекс DNS (вторичный)
	"9.9.9.9",         // Quad9
	"149.112.112.112", // Quad9 (вторичный)
}

// Добавление сообщает только о созданных маршрутах: стоявший до нас доступен,
// но удалять его нельзя. Удаление — через тот шлюз, через который создавали.
// Подменяются в тестах, чтобы не трогать живую таблицу маршрутов.
var (
	routeAddFn         = runRouteAdd
	routeAddBatchFn    = runRouteAddBatch
	routeDeleteBatchFn = runRouteDeleteBatchVia
)

// excludedRoutesMu защищает список уже добавленных маршрутов, чтобы teardown
// удалил ровно то, что добавили, и не трогал ничего лишнего.
var (
	excludedRoutesMu sync.Mutex
	excludedRoutes   = map[string][]string{} // шлюз → CIDR-ы, маршруты к которым создали мы
)

// applyExcludeRoutes добавляет route-ы для VK CIDR через оригинальный шлюз,
// чтобы трафик к ним не уходил в туннель.
//
// Зачем это нужно: после поднятия туннеля весь трафик уходит в WG (0.0.0.0/0),
// в том числе к id.vk.ru/login.vk.com/TURN-серверам VK. Без exclude-маршрутов
// VK API и TURN-авторизация попадают в туннель → зацикливаются или ломаются.
//
// DNS через туннель (по умолчанию): системный DNS пользователя работает
// через туннель — это нужно в РФ, где провайдер может не уметь YouTube/Google.
//
// Важно: SetupWindowsWireGuard вызывает её ДО добавления WG-маршрута
// 0.0.0.0/0, чтобы этот трафик не попал в туннель даже на время подъёма.
func applyExcludeRoutes(gateway, ifaceName string) {
	if gateway == "" {
		log.Printf("[EXCL] Шлюз пустой — exclude-маршруты НЕ добавлены (TURN/VK могут быть недоступны)")
		return
	}

	excludedRoutesMu.Lock()
	defer excludedRoutesMu.Unlock()

	created := routeAddBatchFn(vkExcludeCIDRs, gateway)
	excludedRoutes[gateway] = append(excludedRoutes[gateway], created...)

	log.Printf("[EXCL] Добавлено %d exclude-маршрутов из %d через %s (DNS — через туннель)", len(created), len(vkExcludeCIDRs), gateway)
}

// removeExcludeRoutes удаляет все ранее добавленные exclude-маршруты.
// Вызывается при teardown WG.
func removeExcludeRoutes() {
	excludedRoutesMu.Lock()
	routes := excludedRoutes
	excludedRoutes = map[string][]string{}
	excludedRoutesMu.Unlock()

	for gateway, cidrs := range routes {
		if len(cidrs) > 0 {
			routeDeleteBatchFn(cidrs, gateway)
			log.Printf("[EXCL] Удалено %d exclude-маршрутов через %s", len(cidrs), gateway)
		}
	}
}

