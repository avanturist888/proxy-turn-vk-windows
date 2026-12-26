package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wg-turn-client/core"
)

// Проверка данных от клиента без прав. Служба работает от SYSTEM и передаёт
// их дальше — в имена файлов, адаптер, DNS, адреса прослушивания, — поэтому
// принимает только то, что имеет смысл для туннеля.

var (
	wgInterfaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	plainTokenRe  = regexp.MustCompile(`^[A-Za-z0-9_.,:; -]{0,256}$`)
	hostRe        = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)
	// Хеш бывает и целой ссылкой на звонок.
	hashRe = regexp.MustCompile(`^[!-~]{1,512}$`)
)

// maxWorkersPerHash — предел потоков аккаунта VK на одну ссылку.
const maxWorkersPerHash = 64

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n <= 65535
}

func validHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return hostRe.MatchString(s)
}

func validEndpoint(field, s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil || !validHost(host) || !validPort(port) {
		return fmt.Errorf("%s: нужен адрес вида сервер:порт", field)
	}
	return nil
}

// validateProfile проверяет профиль перед сохранением и подключением.
func validateProfile(p *ProfileData) error {
	if err := validEndpoint("адрес сервера", p.PeerAddr); err != nil {
		return err
	}
	if p.Listen != "" {
		ap, err := netip.ParseAddrPort(p.Listen)
		if err != nil || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" {
			return errors.New("локальный адрес: нужен 127.0.0.1:порт")
		}
	}
	if p.TurnHost != "" && !validHost(p.TurnHost) {
		return errors.New("неверный адрес TURN")
	}
	if p.TurnPort != "" && !validPort(p.TurnPort) {
		return errors.New("неверный порт TURN")
	}
	if len(p.Password) > 1024 || strings.ContainsAny(p.Password, "\r\n\x00") {
		return errors.New("недопустимый пароль")
	}
	return validateCommon(p.Hashes, map[string]string{
		"device_id": p.DeviceID, "fingerprint": p.Fingerprint, "client_ids": p.ClientIDs, "obfsMode": p.ObfsMode,
	})
}

func validateCommon(hashes []string, tokens map[string]string) error {
	if len(hashes) > 32 {
		return errors.New("слишком много хешей VK")
	}
	for _, h := range hashes {
		if h != "" && !hashRe.MatchString(h) {
			return errors.New("недопустимый хеш VK")
		}
	}
	for name, v := range tokens {
		if !plainTokenRe.MatchString(v) {
			return fmt.Errorf("недопустимое значение %s", name)
		}
	}
	return nil
}

// validateParams проверяет параметры подключения от окна.
func validateParams(p *ConnectParams) error {
	if err := service.ValidProfileName(p.Profile); err != nil {
		return err
	}
	if p.PeerAddr != "" { // разовые данные профиля подписки
		prof := ProfileData{PeerAddr: p.PeerAddr, Password: p.Password, Hashes: p.PHashes, Listen: p.Listen,
			TurnHost: p.TurnHost, TurnPort: p.TurnPort, DeviceID: p.DeviceID}
		if err := validateProfile(&prof); err != nil {
			return err
		}
	}
	if err := validateCommon(p.Hashes, map[string]string{
		"captchaMode": p.CaptchaMode, "vkAuthMode": p.VkAuthMode, "fingerprint": p.Fingerprint, "obfsMode": p.ObfsMode,
	}); err != nil {
		return err
	}
	if p.WGInterface != "" && !wgInterfaceRe.MatchString(p.WGInterface) {
		return errors.New("недопустимое имя интерфейса")
	}
	if p.Workers < 0 || p.Workers > 256 || p.AccountWorkersPerHash < 0 || p.AccountWorkersPerHash > maxWorkersPerHash {
		return errors.New("недопустимое число потоков")
	}
	if p.MTU != 0 && (p.MTU < 576 || p.MTU > 1500) {
		return errors.New("недопустимый MTU")
	}
	if len(p.DNSUpstream) > 16 {
		return errors.New("слишком много DNS-серверов")
	}
	for _, d := range p.DNSUpstream {
		addr, err := netip.ParseAddr(d)
		if err != nil {
			var ap netip.AddrPort
			ap, err = netip.ParseAddrPort(d)
			addr = ap.Addr()
		}
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("недопустимый DNS-сервер %q", d)
		}
	}
	// Старый список исключений может содержать записи, которые теперь не
	// проходят проверку: они не должны мешать подключению.
	valid := p.ExcludeDomains[:0:0]
	for _, d := range p.ExcludeDomains {
		if core.ValidateExcludeDomain(d) == nil {
			valid = append(valid, d)
		}
	}
	p.ExcludeDomains = valid
	return validateDomains(valid)
}

func validateDomains(domains []string) error {
	if len(domains) > 4096 {
		return errors.New("слишком много доменов-исключений")
	}
	for _, d := range domains {
		if err := core.ValidateExcludeDomain(d); err != nil {
			return fmt.Errorf("%q: %w", d, err)
		}
	}
	return nil
}

// Пределы ответа окна на запрос авторизации. Токен капчи VK — до нескольких
// килобайт, остальное короче.
const (
	maxAuthURLs  = 32
	maxAuthField = 1024
	maxAuthError = 4096
	maxAuthToken = 16 << 10
)

// validateAuth проверяет ответ окна: он уходит в ядро и в лог.
func validateAuth(r *control.AuthResult) error {
	if len(r.URLs) > maxAuthURLs {
		return errors.New("ответ авторизации: слишком много адресов TURN")
	}
	check := func(name, v string, limit int) error {
		if len(v) > limit || strings.ContainsFunc(v, unicode.IsControl) {
			return fmt.Errorf("ответ авторизации: недопустимое поле %s", name)
		}
		return nil
	}
	err := errors.Join(check("id", r.ID, maxAuthField), check("token", r.Token, maxAuthToken),
		check("user", r.User, maxAuthField), check("pass", r.Pass, maxAuthField), check("error", r.Error, maxAuthError))
	for _, u := range r.URLs {
		err = errors.Join(err, check("urls", u, maxAuthField))
	}
	return err
}

// authErrorText приводит текст ошибки окна к виду, который примет validateAuth.
func authErrorText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxAuthError {
		s = strings.ToValidUTF8(s[:maxAuthError], "")
	}
	return s
}

func decodeStrict(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return errors.New("нет данных запроса")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("неверные данные запроса: %w", err)
	}
	return nil
}
