package backend

// Константы WG-имён, исключающих маршрутов и парсинг конфига.

const wgIface = "WDTT"

// vkExcludeCIDRs — подсети которые должны идти напрямую, а не через туннель.
// Используется applyExcludeRoutes (в client/core/exclude_cidrs.go).
// Содержит только подсети VK/OK TURN и API (без DNS-подсетей).
var vkExcludeCIDRs = []string{
	"87.240.128.0/18",  // VK
	"87.240.192.0/19",  // VK
	"90.156.0.0/16",    // VK TURN (90.156.234.x, 90.156.236.x и др.)
	"93.186.224.0/21",  // VK
	"95.142.192.0/21",  // VK
	"95.163.0.0/16",    // VK TURN (95.163.34.x и др.)
	"95.213.0.0/18",    // VK (id.vk.ru, login.vk.com)
	"155.212.192.0/20", // OK/VK (calls.okcdn.ru)
	"178.237.16.0/20",  // VK Teams (u.myteam.vmailru.net)
	"185.16.28.0/22",   // VK
	"194.67.64.0/18",   // VK
	"195.82.146.0/23",  // VK
}

// wgQuickOnlyFields — поля которые wg setconf не понимает (только wg-quick).
var wgQuickOnlyFields = map[string]bool{
	"address": true, "dns": true, "mtu": true,
	"preup": true, "postup": true, "predown": true, "postdown": true,
	"saveconfig": true,
}

