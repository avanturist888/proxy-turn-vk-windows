package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wdtt-desktop/control"
)

// Миграция настроек пользователя (%APPDATA%\wdtt) в каталог службы. Источник
// только читается: прежний режим без службы продолжает работать с ним.

const maxMigratedFile = 1 << 20

// migratedFiles — что нужно службе. Подписки, вход VK (DPAPI пользователя) и
// профили WebView2 остаются у окна.
var migratedFiles = []string{
	"config.json", "last_connect.json", "device_id", "exclude_domains.json", "teams_creds.json",
}

// ErrSkipMigrated — файл не прошёл проверку, но службе он не обязателен: она
// создаст его заново. Остальные файлы переносятся.
var ErrSkipMigrated = errors.New("не перенесён")

// MigrationResult — итог миграции; он же записывается в migrated.json.
type MigrationResult struct {
	Source  string   `json:"source"`
	At      string   `json:"at"`
	Files   []string `json:"files"`
	Skipped []string `json:"skipped,omitempty"` // файл и причина
	Backup  string   `json:"backup,omitempty"`
	Already bool     `json:"-"` // миграция уже была, ничего не менялось
}

func (l Layout) migrationMarker() string { return filepath.Join(l.ConfigDir(), "migrated.json") }

// Migrate переносит настройки из src. Повторный вызов ничего не делает: в
// каталоге службы уже могут быть более новые правки. Файлы службы, которые
// миграция заменяет, сначала копируются в backup.
//
// Папку src пишет пользователь без прав, а службе её содержимое достаётся от
// имени SYSTEM. Поэтому ссылки в ней отвергаются, а на место попадает только
// то, что вернула clean: она проверяет содержимое файла rel (путь через «/»)
// и отдаёт его очищенным. Ошибка clean отменяет миграцию целиком, кроме
// ErrSkipMigrated.
func (l Layout) Migrate(src string, clean func(rel string, data []byte) ([]byte, error)) (MigrationResult, error) {
	if b, err := os.ReadFile(l.migrationMarker()); err == nil {
		var r MigrationResult
		if json.Unmarshal(b, &r) == nil {
			r.Already = true
			return r, nil
		}
	}
	res := MigrationResult{Source: src, At: time.Now().UTC().Format(time.RFC3339), Files: []string{}}

	// Сначала читаем и проверяем всё: ошибка не оставит половину настроек.
	type item struct {
		rel  string
		data []byte
	}
	var items []item
	names, root, err := openMigrationSource(src)
	if err != nil {
		return res, err
	}
	if root != nil {
		defer root.Close()
	}
	for _, rel := range names {
		data, err := readMigrated(root, rel)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			data, err = clean(rel, data)
		}
		if errors.Is(err, ErrSkipMigrated) {
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		if err != nil {
			return res, fmt.Errorf("%s: %w", rel, err)
		}
		items = append(items, item{rel, data})
	}

	backup := filepath.Join(l.BackupDir(), "pre-migration-"+time.Now().Format("20060102-150405.000000"))
	for _, it := range items {
		old, err := os.ReadFile(filepath.Join(l.ConfigDir(), it.rel))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return res, err
		}
		if err := writeUnder(backup, it.rel, old); err != nil {
			return res, fmt.Errorf("резервная копия %s: %w", it.rel, err)
		}
		res.Backup = backup
	}
	for _, it := range items {
		if err := writeUnder(l.ConfigDir(), it.rel, it.data); err != nil {
			return res, fmt.Errorf("запись %s: %w", it.rel, err)
		}
		res.Files = append(res.Files, it.rel)
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return res, err
	}
	return res, control.WriteFileAtomic(l.migrationMarker(), b)
}

func writeUnder(root, rel string, data []byte) error {
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return control.WriteFileAtomic(path, data)
}

// openMigrationSource открывает папку пользователя и перечисляет файлы,
// которые из неё нужны. Папки нет — root == nil. Дальше чтение идёт
// относительно открытой папки, поэтому подмена пути на ссылку уже не поможет.
func openMigrationSource(src string) (names []string, root *os.Root, err error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return nil, nil, err
	}
	if err := rejectLinkedPath(abs); err != nil {
		return nil, nil, err
	}
	root, err = os.OpenRoot(abs)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
			root = nil
		}
	}()
	dir, err := root.Open(".")
	if err != nil {
		return nil, root, err
	}
	defer dir.Close()
	if err := verifyOpenedPath(dir, abs); err != nil {
		return nil, root, err
	}

	names = append(names, migratedFiles...)
	fi, err := root.Lstat("profiles")
	if errors.Is(err, os.ErrNotExist) {
		return names, root, nil
	}
	if err != nil {
		return nil, root, err
	}
	if isReparse(fi) || !fi.IsDir() {
		return nil, root, errors.New("profiles: ссылка вместо папки")
	}
	profiles, err := root.Open("profiles")
	if err != nil {
		return nil, root, err
	}
	defer profiles.Close()
	entries, err := profiles.ReadDir(-1)
	if err != nil {
		return nil, root, err
	}
	for _, e := range entries {
		name, isJSON := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !isJSON {
			continue
		}
		if err := ValidProfileName(name); err != nil {
			return nil, root, err
		}
		names = append(names, "profiles/"+e.Name())
	}
	return names, root, nil
}

func readMigrated(root *os.Root, rel string) ([]byte, error) {
	f, err := openRegular(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMigratedFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxMigratedFile {
		return nil, fmt.Errorf("файл больше %d байт", maxMigratedFile)
	}
	return data, nil
}

// ValidProfileName — имя профиля пригодно как имя файла. Имена приходят от
// клиента без прав, а файлы пишет SYSTEM.
func ValidProfileName(name string) error {
	bad := func() error { return fmt.Errorf("недопустимое имя профиля %q", name) }
	if name == "" || len(name) > 128 || strings.TrimSpace(name) != name || strings.HasSuffix(name, ".") {
		return bad()
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`<>:"/\|?*`, r) {
			return bad()
		}
	}
	base, _, _ := strings.Cut(name, ".")
	switch up := strings.ToUpper(strings.TrimSpace(base)); up {
	case "", "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return bad()
	default:
		if rest, ok := strings.CutPrefix(up, "COM"); ok && isDeviceDigit(rest) {
			return bad()
		}
		if rest, ok := strings.CutPrefix(up, "LPT"); ok && isDeviceDigit(rest) {
			return bad()
		}
	}
	return nil
}

func isDeviceDigit(s string) bool {
	return len([]rune(s)) == 1 && strings.Contains("0123456789¹²³", s)
}
