package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bogdanfinn/tls-client/profiles"

	"wg-turn-client/wdttcore/transport"
)

// Общее ядро, видимое остальному приложению под прежними именами.
type (
	// CallUnavailableError — VK ответил, что звонка больше нет.
	CallUnavailableError = transport.CallUnavailableError
	// TurnCredentials — креды из кэша VK Teams.
	TurnCredentials = transport.TurnCredentials
)

// ErrVkAccountAuthCancelled — пользователь закрыл окно входа VK.
var ErrVkAccountAuthCancelled = transport.ErrVkAccountAuthCancelled

// TeamsInitialCredsTimeout — предел получения кредов VK Teams (до пяти
// запросов подряд); по нему же ждёт этап VK в схеме подключения.
const TeamsInitialCredsTimeout = 2 * time.Minute

var (
	// SetVkAuthMode задаёт режим VK-авторизации: teams, account, anonymous.
	SetVkAuthMode = transport.SetVkAuthMode
	// GetVkAuthMode — текущий режим VK-авторизации.
	GetVkAuthMode = transport.GetVkAuthMode
	// ParseHashes разбирает список ссылок VK.
	ParseHashes = transport.ParseHashes
	// NormalizeObfsMode возвращает "unified", "video" или "audio".
	NormalizeObfsMode = transport.NormalizeObfsMode
)

const (
	accountDefaultWorkersPerHash = 8
	accountMaxWorkersPerHash     = 10
)

var (
	accountWorkersPerHash atomic.Int32
	obfsMode              atomic.Pointer[string]
	activeFingerprint     atomic.Pointer[string]
)

// SetAccountWorkersPerHash задаёт число потоков на ссылку VK в режиме аккаунта
// (1..10; <=0 сбрасывает к значению по умолчанию 8) и возвращает итоговое.
func SetAccountWorkersPerHash(n int) int {
	if n <= 0 {
		n = accountDefaultWorkersPerHash
	}
	n = min(n, accountMaxWorkersPerHash)
	accountWorkersPerHash.Store(int32(n))
	return n
}

// GetAccountWorkersPerHash — текущее число потоков на ссылку VK в режиме аккаунта.
func GetAccountWorkersPerHash() int {
	if n := accountWorkersPerHash.Load(); n > 0 {
		return int(n)
	}
	return accountDefaultWorkersPerHash
}

// SetObfsMode задаёт маскировку RTP для следующих подключений.
func SetObfsMode(mode string) string {
	mode = NormalizeObfsMode(mode)
	obfsMode.Store(&mode)
	return mode
}

// GetObfsMode — текущая маскировка RTP.
func GetObfsMode() string {
	if p := obfsMode.Load(); p != nil {
		return *p
	}
	return NormalizeObfsMode("")
}

// SetActiveFingerprint выбирает семейство браузера для запросов к VK.
func SetActiveFingerprint(fp string) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	activeFingerprint.Store(&fp)
	transport.SetActiveFingerprint(fp)
}

func getActiveFingerprint() string {
	if p := activeFingerprint.Load(); p != nil {
		return *p
	}
	return "chrome"
}

// GetTLSProfile — профиль TLS выбранного семейства для собственных запросов
// приложения к VK.
func GetTLSProfile() profiles.ClientProfile {
	switch getActiveFingerprint() {
	case "firefox":
		return profiles.Firefox_147
	case "safari":
		return profiles.Safari_16_0
	case "ios":
		return profiles.Safari_IOS_18_5
	case "android":
		return profiles.Chrome_131
	default:
		return profiles.Chrome_146
	}
}

// ─── Вход через аккаунт VK ───

// VkAccountCredsHandler получает TURN-креды звонка link через аккаунт VK
// (окно WebView2). Должен уважать ctx и InteractionAllowed.
type VkAccountCredsHandler func(ctx context.Context, link string) (user, pass string, urls []string, err error)

var vkAccountCredsHandler atomic.Pointer[VkAccountCredsHandler]

// SetVkAccountCredsHandler регистрирует (nil — снимает) получатель кредов аккаунта.
func SetVkAccountCredsHandler(fn VkAccountCredsHandler) {
	if fn == nil {
		vkAccountCredsHandler.Store(nil)
		return
	}
	vkAccountCredsHandler.Store(&fn)
}

// GetVkAccountCredsHandler — текущий получатель кредов аккаунта (может быть nil).
func GetVkAccountCredsHandler() VkAccountCredsHandler {
	if p := vkAccountCredsHandler.Load(); p != nil {
		return *p
	}
	return nil
}

// accountCredsLifetime — сколько ядро пользуется кредами аккаунта.
const accountCredsLifetime = 9 * time.Minute

type accountCreds struct {
	user, pass string
	urls       []string
	expires    time.Time
}

// accountCredsByLink — креды последних удачных входов. Ядро держит свой кэш, а
// этот видит окно VK: пока одна группа ждала его, креды той же ссылки могла
// получить другая.
var (
	accountCredsMu     sync.Mutex
	accountCredsByLink = map[string]accountCreds{}
)

func requestAccountCreds(ctx context.Context, link string) (string, string, []string, error) {
	handler := GetVkAccountCredsHandler()
	if handler == nil {
		return "", "", nil, errors.New("VK account auth is not configured")
	}
	// Раз ядро спрашивает снова, прежние креды ему не подошли.
	accountCredsMu.Lock()
	delete(accountCredsByLink, link)
	accountCredsMu.Unlock()
	user, pass, urls, err := handler(ctx, link)
	if err != nil {
		return "", "", nil, err
	}
	rememberAccountCreds(link, user, pass, urls)
	return user, pass, urls, nil
}

func rememberAccountCreds(link, user, pass string, urls []string) {
	urls = NormalizeTurnAddrs(urls)
	if user == "" || pass == "" || len(urls) == 0 {
		return
	}
	accountCredsMu.Lock()
	defer accountCredsMu.Unlock()
	accountCredsByLink[link] = accountCreds{user, pass, urls, time.Now().Add(accountCredsLifetime)}
}

// GetInjectedTurnCreds — действующие креды ссылки, полученные другим запросом.
func GetInjectedTurnCreds(link string) (user, pass string, urls []string, ok bool) {
	accountCredsMu.Lock()
	defer accountCredsMu.Unlock()
	c, ok := accountCredsByLink[strings.TrimSpace(link)]
	if !ok || time.Now().After(c.expires) {
		return "", "", nil, false
	}
	return c.user, c.pass, append([]string(nil), c.urls...), true
}

// CountInjectedCreds — сколько ссылок имеют действующие креды аккаунта.
func CountInjectedCreds() int {
	accountCredsMu.Lock()
	defer accountCredsMu.Unlock()
	n := 0
	for _, c := range accountCredsByLink {
		if time.Now().Before(c.expires) {
			n++
		}
	}
	return n
}

// HandleTurnCredsPayload принимает креды от окна: «ссылка|base64(JSON)».
func HandleTurnCredsPayload(line string) {
	link, encoded, ok := strings.Cut(strings.TrimPrefix(line, "TURN_CREDS|"), "|")
	if !ok {
		return
	}
	var payload struct {
		User string   `json:"u"`
		Pass string   `json:"p"`
		URLs []string `json:"urls"`
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		log.Printf("[VK Auth] TURN_CREDS не разобраны")
		return
	}
	link = strings.TrimSpace(link)
	transport.InjectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
	rememberAccountCreds(link, payload.User, payload.Pass, payload.URLs)
}

// NormalizeTurnAddrs приводит TURN URL ("turn:host:port?transport=udp") к виду
// host:port и отбрасывает адреса без порта или с неверным портом.
func NormalizeTurnAddrs(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, s := range urls {
		s = strings.TrimSpace(s)
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		for _, prefix := range []string{"turns://", "turn://", "turns:", "turn:"} {
			if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
				s = s[len(prefix):]
				break
			}
		}
		s = strings.TrimSpace(s[strings.LastIndexByte(s, '@')+1:])
		host, port, err := net.SplitHostPort(s)
		if err != nil || strings.TrimSpace(host) == "" {
			continue
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			continue
		}
		out = append(out, s)
	}
	return out
}
