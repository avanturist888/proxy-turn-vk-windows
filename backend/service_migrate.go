package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"wdtt-desktop/service"
	"wg-turn-client/core"
)

// MigrateUserData переносит настройки пользователя из src в каталог службы.
func MigrateUserData(l service.Layout, src string) (service.MigrationResult, error) {
	return l.Migrate(src, cleanMigrated)
}

// cleanMigrated проверяет файл из папки пользователя по тем же правилам, что и
// запросы к службе, и собирает его заново только из известных полей.
// Недопустимый профиль, настройки или список исключений отменяют перенос:
// молча потерять их нельзя. ID, прошлое подключение и кэш служба создаст заново.
func cleanMigrated(rel string, data []byte) ([]byte, error) {
	skip := func(err error) error { return fmt.Errorf("%w: %v", service.ErrSkipMigrated, err) }
	switch rel {
	case "device_id":
		id := strings.TrimSpace(string(data))
		if id == "" || !plainTokenRe.MatchString(id) {
			return nil, skip(errors.New("недопустимый ID устройства"))
		}
		return []byte(id), nil

	case "config.json":
		return cleanJSON(data, func(s *AppSettings) error {
			if s.AccountWorkersPerHash < 0 || s.AccountWorkersPerHash > maxWorkersPerHash {
				return errors.New("недопустимое число потоков")
			}
			return validateCommon(nil, map[string]string{"obfsMode": s.ObfsMode, "captchaMode": s.CaptchaMode,
				"vkAuthMode": s.VkAuthMode, "closeAction": s.CloseAction, "updateChannel": s.UpdateChannel})
		})

	case "exclude_domains.json":
		return cleanJSON(data, func(domains *[]string) error {
			// Записи, которые теперь не проходят проверку, ядро пропускает и само.
			valid := make([]string, 0, len(*domains))
			for _, d := range *domains {
				if d = normalizeDomain(d); validateDomain(d) == nil {
					valid = append(valid, d)
				}
			}
			*domains = valid
			return validateDomains(valid)
		})

	case "last_connect.json":
		out, err := cleanJSON(data, validateParams)
		if err != nil {
			return nil, skip(err)
		}
		return out, nil

	case "teams_creds.json":
		out, err := cleanJSON(data, validateTeamsCreds)
		if err != nil {
			return nil, skip(err)
		}
		return out, nil
	}
	if strings.HasPrefix(rel, "profiles/") {
		return cleanJSON(data, validateProfile)
	}
	return nil, errors.New("неизвестный файл настроек")
}

func cleanJSON[T any](data []byte, check func(*T) error) ([]byte, error) {
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("испорченный JSON: %w", err)
	}
	if err := check(&v); err != nil {
		return nil, err
	}
	return json.MarshalIndent(v, "", "  ")
}

// teamsCreds — запись кэша кредов VK Teams (формат ядра).
type teamsCreds struct {
	Creds   core.TurnCredentials
	Pending bool `json:",omitempty"`
}

func validateTeamsCreds(m *map[string]teamsCreds) error {
	if len(*m) > 256 {
		return errors.New("слишком много записей")
	}
	for key, e := range *m {
		if _, err := strconv.Atoi(key); err != nil {
			return errors.New("недопустимый номер записи")
		}
		c := e.Creds
		if len(c.ServerAddrs) > maxAuthURLs {
			return errors.New("слишком много адресов TURN")
		}
		for _, addr := range c.ServerAddrs {
			if err := validEndpoint("адрес TURN", addr); err != nil {
				return err
			}
		}
		for _, s := range []string{c.Username, c.Password, c.Link} {
			if len(s) > maxAuthField || strings.ContainsAny(s, "\r\n\x00") {
				return errors.New("недопустимые креды")
			}
		}
		if !plainTokenRe.MatchString(c.Mode) {
			return errors.New("недопустимый режим")
		}
	}
	return nil
}
