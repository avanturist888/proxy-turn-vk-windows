package backend

import (
	"net/url"
	"strings"
)

// Разбор адресов VK для окна входа (vk_webview.go): по ним окно решает,
// когда показаться пользователю и когда вход завершён.

// vkURLParts — хост и путь адреса VK (vk.com / vk.ru и их поддомены).
func vkURLParts(uri string) (host, path string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(uri))
	if err != nil {
		return "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if host != "vk.com" && host != "vk.ru" &&
		!strings.HasSuffix(host, ".vk.com") && !strings.HasSuffix(host, ".vk.ru") {
		return "", "", false
	}
	return host, strings.ToLower(u.Path), true
}

// isVkAuthHost — сервисы входа VK.
func isVkAuthHost(host string) bool {
	switch host {
	case "id.vk.com", "id.vk.ru", "login.vk.com", "login.vk.ru", "oauth.vk.com", "oauth.vk.ru":
		return true
	}
	return false
}

// isVkLoggedIn — лента (/feed) на vk.com / vk.ru, мобильной или полной
// версии: так VK заканчивает вход. Промежуточные шаги (SMS, 2FA) идут по
// другим путям, поэтому проверяем именно /feed.
func isVkLoggedIn(uri string) bool {
	host, path, ok := vkURLParts(uri)
	if !ok || isVkAuthHost(host) {
		return false
	}
	return strings.Trim(path, "/") == "feed"
}

// isVkCallJoinURL — страница входа в звонок (/call/join/...) на vk.com / vk.ru.
func isVkCallJoinURL(uri string) bool {
	host, path, ok := vkURLParts(uri)
	if !ok || isVkAuthHost(host) {
		return false
	}
	return strings.HasPrefix(path, "/call/join/")
}

// isVkLoginURL — страница входа, подтверждения или капчи: VK просит
// пользователя, окно нужно показать.
func isVkLoginURL(uri string) bool {
	host, path, ok := vkURLParts(uri)
	if !ok {
		return false
	}
	if isVkAuthHost(host) {
		return true
	}
	p := strings.TrimRight(path, "/")
	for _, prefix := range []string{"/login", "/auth", "/captcha"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

// vkURLForLog — адрес без query и fragment (там бывают токены входа) и без
// хеша приглашения в /call/join/<hash>.
func vkURLForLog(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return "(unparsable URL)"
	}
	path := u.Path
	const joinPrefix = "/call/join/"
	if i := strings.Index(strings.ToLower(path), joinPrefix); i >= 0 && len(path) > i+len(joinPrefix) {
		path = path[:i+len(joinPrefix)] + "<redacted>"
	}
	return u.Scheme + "://" + u.Host + path
}
