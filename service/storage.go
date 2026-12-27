// Package service — хранилище и жизненный цикл службы Windows wdtt-svc:
// защищённый каталог данных, обезличивание профилей для окна без прав,
// миграция настроек пользователя и обработчик диспетчера служб.
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"wdtt-desktop/control"
)

// DataDirEnv переопределяет каталог данных службы (тесты, опытный запуск).
const DataDirEnv = "WDTT_DATA_DIR"

// ErrNotPrivileged — системный каталог службы готовит только администратор
// или SYSTEM.
var ErrNotPrivileged = errors.New("для системного каталога службы нужны права администратора")

// Layout — размещение данных службы.
//
//	<Root>\config            профили, пароли, настройки, логи сессий
//	<Root>\versions\<ver>\   установленные версии (A/B)
//	<Root>\staging           загрузка обновлений
//	<Root>\backup            копии перед миграцией
//	<Root>\update_state.json состояние обновления
//	<Root>\service.json      параметры, которые задаёт администратор
//	<Root>\routes_backup.json маршруты, которые надо убрать после сбоя
type Layout struct {
	Root string
	// Isolated — каталог задан вручную: прогон не относится к установленной
	// службе и не трогает систему без явной команды.
	Isolated bool
}

// ResolveLayout выбирает каталог: ключ --data-dir, WDTT_DATA_DIR или
// %ProgramData%\WDTT.
func ResolveLayout(flagDir string) (Layout, error) {
	dir, isolated := flagDir, true
	if dir == "" {
		dir = os.Getenv(DataDirEnv)
	}
	if dir == "" {
		base := os.Getenv("ProgramData")
		if base == "" {
			return Layout{}, errors.New("переменная ProgramData не задана")
		}
		dir, isolated = filepath.Join(base, "WDTT"), false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Layout{}, err
	}
	return Layout{Root: abs, Isolated: isolated}, nil
}

func (l Layout) ConfigDir() string       { return filepath.Join(l.Root, "config") }
func (l Layout) VersionsDir() string     { return filepath.Join(l.Root, "versions") }
func (l Layout) StagingDir() string      { return filepath.Join(l.Root, "staging") }
func (l Layout) BackupDir() string       { return filepath.Join(l.Root, "backup") }
func (l Layout) UpdateStateFile() string { return filepath.Join(l.Root, "update_state.json") }
func (l Layout) OptionsFile() string     { return filepath.Join(l.Root, "service.json") }
func (l Layout) RoutesFile() string      { return filepath.Join(l.Root, "routes_backup.json") }
func (l Layout) LogFile() string         { return filepath.Join(l.Root, "supervisor.log") }

// Secure создаёт каталоги с доступом только для SYSTEM и администраторов
// (наследование отключено) и убирает в сторону всё, что под нашими именами
// успел положить посторонний: %ProgramData% открыт на запись всем.
func (l Layout) Secure() error {
	if err := checkPrivileges(l.Isolated); err != nil {
		return err
	}
	if err := secureDir(l.Root); err != nil {
		return fmt.Errorf("каталог службы %s: %w", l.Root, err)
	}
	for _, dir := range []string{l.ConfigDir(), l.VersionsDir(), l.StagingDir(), l.BackupDir()} {
		if err := secureDir(dir); err != nil {
			return fmt.Errorf("каталог службы %s: %w", dir, err)
		}
	}
	for _, file := range []string{l.UpdateStateFile(), l.OptionsFile(), l.RoutesFile(), l.LogFile()} {
		if err := rejectForeign(file); err != nil {
			return fmt.Errorf("файл службы %s: %w", file, err)
		}
	}
	return nil
}

// moveAside переименовывает чужой объект, не удаляя его.
func moveAside(path string) error {
	return os.Rename(path, fmt.Sprintf("%s.untrusted-%s", path, time.Now().Format("20060102-150405.000000")))
}

// Options — параметры службы из service.json (правит только администратор).
type Options struct {
	// AllowUnsignedUpdates разрешает обновления без подписи: ни релиза
	// (SHA256SUMS.txt.sig), ни Authenticode (проверка SHA-256 остаётся).
	// Испорченная подпись отвергается всегда.
	AllowUnsignedUpdates bool `json:"allow_unsigned_updates,omitempty"`
	// RemoteConfigKeys — дополнительные к встроенным публичные ключи Ed25519
	// (base64), подписи которых служба доверяет удалённый конфиг.
	RemoteConfigKeys []string `json:"remote_config_keys,omitempty"`
}

// LoadOptions читает service.json; нет файла — значения по умолчанию.
func (l Layout) LoadOptions() (Options, error) {
	var o Options
	b, err := os.ReadFile(l.OptionsFile())
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return Options{}, fmt.Errorf("%s: %w", l.OptionsFile(), err)
	}
	return o, nil
}

// Desired — что пользователь просил последним: по нему служба восстанавливает
// туннель после перезагрузки, сбоя и обновления.
type Desired struct {
	Connected bool   `json:"connected"`
	Profile   string `json:"profile,omitempty"`
	// UserStopped — пользователь сам отключил туннель (в отличие от «ещё не
	// подключали»): смена версии и откат не должны поднять его снова.
	UserStopped bool `json:"user_stopped,omitempty"`
}

func (l Layout) desiredFile() string { return filepath.Join(l.ConfigDir(), "desired.json") }

// LoadDesired — последняя просьба; нет файла или он испорчен — «отключено».
func (l Layout) LoadDesired() Desired {
	var d Desired
	b, err := os.ReadFile(l.desiredFile())
	if err != nil || json.Unmarshal(b, &d) != nil {
		return Desired{}
	}
	return d
}

// SaveDesired запоминает просьбу пользователя.
func (l Layout) SaveDesired(d Desired) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return control.WriteFileAtomic(l.desiredFile(), b)
}
