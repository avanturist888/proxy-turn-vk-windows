package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const accountCredsLifetime = 9 * time.Minute

// vkAccountAuthTimeout — сколько ждём TURN-кредов аккаунта: может понадобиться
// вход пользователя в окне VK (логин, 2FA, капча).
const vkAccountAuthTimeout = 5 * time.Minute

// ErrVkAccountAuthCancelled — пользователь закрыл окно входа VK, не дождавшись кредов.
var ErrVkAccountAuthCancelled = errors.New("VK account auth cancelled")

// VkAccountCredsHandler получает TURN-креды звонка link через аккаунт VK
// (в Windows-приложении — окно WebView2). Должен уважать ctx.
type VkAccountCredsHandler func(ctx context.Context, link string) (user, pass string, urls []string, err error)

var (
	vkAccountCredsHandlerMu sync.RWMutex
	vkAccountCredsHandler   VkAccountCredsHandler
)

// SetVkAccountCredsHandler регистрирует (nil — снимает) получатель кредов
// аккаунта. Без него ядро печатает VK_AUTH_REQUIRED и ждёт TurnCredsResultChan.
func SetVkAccountCredsHandler(fn VkAccountCredsHandler) {
	vkAccountCredsHandlerMu.Lock()
	vkAccountCredsHandler = fn
	vkAccountCredsHandlerMu.Unlock()
}

// GetVkAccountCredsHandler — текущий получатель кредов аккаунта (может быть nil).
func GetVkAccountCredsHandler() VkAccountCredsHandler {
	vkAccountCredsHandlerMu.RLock()
	defer vkAccountCredsHandlerMu.RUnlock()
	return vkAccountCredsHandler
}

// normalizeTurnAddr приводит TURN URL ("turn:host:port?transport=udp",
// "turns:host:port") к виду host:port, который ждёт RunSession. Адрес без
// порта или с неверным портом отбрасывается (""): иначе он попал бы в кэш
// кредов и падал бы только в RunSession.
func normalizeTurnAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"turns://", "turn://", "turns:", "turn:"} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	s = strings.TrimSpace(s)
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || strings.TrimSpace(host) == "" {
		return ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ""
	}
	return s
}

// NormalizeTurnAddrs — TURN-адреса вида host:port из ответа VK (turn:/turns:,
// без query); адреса без хоста или с неверным портом отбрасываются.
func NormalizeTurnAddrs(urls []string) []string { return normalizeTurnAddrs(urls) }

func normalizeTurnAddrs(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if addr := normalizeTurnAddr(u); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

type injectedTurnCreds struct {
	Username  string
	Password  string
	URLs      []string
	ExpiresAt time.Time
}

type TurnCredsPayload struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
}

var (
	vkAuthModeValue     atomic.Value
	injectedCredsMu     sync.RWMutex
	injectedCredsByLink map[string]injectedTurnCreds
)

func init() {
	vkAuthModeValue.Store("anonymous")
	injectedCredsByLink = make(map[string]injectedTurnCreds)
}

var TurnCredsResultChan = make(chan TurnCredsPayload, 1)

func normalizeVkAuthMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case vkAuthModeTeams, "account", "anonymous", "legacy":
		return mode
	default:
		return "anonymous"
	}
}

func SetVkAuthMode(mode string) string {
	mode = normalizeVkAuthMode(mode)
	vkAuthModeValue.Store(mode)
	return mode
}

func GetVkAuthMode() string {
	mode, _ := vkAuthModeValue.Load().(string)
	return normalizeVkAuthMode(mode)
}

func drainTurnCredsResult() {
	select {
	case <-TurnCredsResultChan:
	default:
	}
}

func InjectTurnCreds(link, user, pass string, urls []string) {
	link = strings.TrimSpace(link)
	urls = normalizeTurnAddrs(urls)
	if link == "" || user == "" || pass == "" || len(urls) == 0 {
		return
	}
	injectedCredsMu.Lock()
	defer injectedCredsMu.Unlock()
	injectedCredsByLink[link] = injectedTurnCreds{
		Username:  user,
		Password:  pass,
		URLs:      cloneStringSlice(urls),
		ExpiresAt: time.Now().Add(accountCredsLifetime),
	}
}

func GetInjectedTurnCreds(link string) (user, pass string, urls []string, ok bool) {
	link = strings.TrimSpace(link)
	injectedCredsMu.RLock()
	creds, exists := injectedCredsByLink[link]
	injectedCredsMu.RUnlock()
	if !exists {
		return "", "", nil, false
	}
	if time.Now().After(creds.ExpiresAt) {
		injectedCredsMu.Lock()
		delete(injectedCredsByLink, link)
		injectedCredsMu.Unlock()
		return "", "", nil, false
	}
	return creds.Username, creds.Password, cloneStringSlice(creds.URLs), true
}

func InvalidateInjectedTurnCreds(link string) {
	link = strings.TrimSpace(link)
	injectedCredsMu.Lock()
	delete(injectedCredsByLink, link)
	injectedCredsMu.Unlock()
}

func HandleTurnCredsPayload(line string) {
	line = strings.TrimPrefix(line, "TURN_CREDS|")
	if strings.HasPrefix(line, "error:") {
		drainTurnCredsResult()
		TurnCredsResultChan <- TurnCredsPayload{}
		return
	}

	parts := strings.SplitN(line, "|", 2)
	if len(parts) != 2 {
		return
	}
	link := strings.TrimSpace(parts[0])
	payloadRaw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		log.Printf("[VK Auth] TURN_CREDS decode error: %v", err)
		return
	}
	var payload TurnCredsPayload
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		log.Printf("[VK Auth] TURN_CREDS JSON error: %v", err)
		return
	}
	payload.URLs = normalizeTurnAddrs(payload.URLs)
	if payload.User == "" || payload.Pass == "" || len(payload.URLs) == 0 {
		log.Printf("[VK Auth] TURN_CREDS rejected: empty fields or no valid TURN host:port for link %s", shortLink(link))
		return
	}
	InjectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
	drainTurnCredsResult()
	TurnCredsResultChan <- payload
	log.Printf("[VK Auth] Account TURN creds received for link %s (urls=%d)", shortLink(link), len(payload.URLs))
}

func requestAccountTurnCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	link = strings.TrimSpace(link)
	if u, p, urls, ok := GetInjectedTurnCreds(link); ok {
		return u, p, urls, nil
	}

	waitCtx, cancel := context.WithTimeout(ctx, vkAccountAuthTimeout)
	defer cancel()

	if handler := GetVkAccountCredsHandler(); handler != nil {
		log.Printf("[STREAM %d] [VK Auth] Requesting account TURN creds (link=%s)", streamID, shortLink(link))
		u, p, urls, err := handler(waitCtx, link)
		if err != nil {
			if ctx.Err() == nil && waitCtx.Err() != nil && !errors.Is(err, ErrVkAccountAuthCancelled) {
				return "", "", nil, fmt.Errorf("VK account auth timeout: %w", err)
			}
			return "", "", nil, err
		}
		urls = normalizeTurnAddrs(urls)
		if u == "" || p == "" || len(urls) == 0 {
			return "", "", nil, fmt.Errorf("VK account auth returned incomplete TURN creds (urls=%d)", len(urls))
		}
		InjectTurnCreds(link, u, p, urls)
		log.Printf("[STREAM %d] [VK Auth] Account TURN creds received (urls=%d)", streamID, len(urls))
		return u, p, urls, nil
	}

	// Без зарегистрированного получателя (консоль, внешний клиент) — внешний
	// решатель по строке VK_AUTH_REQUIRED присылает TURN_CREDS.
	drainTurnCredsResult()
	log.Printf("[STREAM %d] [VK Auth] VK_AUTH_REQUIRED|%s", streamID, link)
	log.Printf("[STREAM %d] [VK Auth] Waiting for account TURN creds (link=%s)", streamID, shortLink(link))

	select {
	case payload := <-TurnCredsResultChan:
		if payload.User == "" {
			return "", "", nil, ErrVkAccountAuthCancelled
		}
		InjectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
		if u, p, urls, ok := GetInjectedTurnCreds(link); ok {
			return u, p, urls, nil
		}
		return "", "", nil, fmt.Errorf("VK account auth returned incomplete TURN creds")
	case <-waitCtx.Done():
		return "", "", nil, fmt.Errorf("VK account auth timeout: %w", waitCtx.Err())
	}
}

func shortLink(link string) string {
	return hashLogTag(link)
}

func fetchAccountVkCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if u, p, urls, ok := GetInjectedTurnCreds(link); ok {
		log.Printf("[STREAM %d] [VK Auth] Using injected account creds (urls=%d)", streamID, len(urls))
		return u, p, urls, nil
	}
	return requestAccountTurnCreds(ctx, link, streamID)
}

func CountInjectedCreds() map[string]time.Time {
	injectedCredsMu.RLock()
	defer injectedCredsMu.RUnlock()
	result := make(map[string]time.Time, len(injectedCredsByLink))
	for k, v := range injectedCredsByLink {
		result[k] = v.ExpiresAt
	}
	return result
}
