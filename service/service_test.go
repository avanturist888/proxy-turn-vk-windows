package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testLayout(t *testing.T) Layout {
	t.Helper()
	l, err := ResolveLayout(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Secure(); err != nil {
		t.Fatal(err)
	}
	return l
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResolveLayout(t *testing.T) {
	base := t.TempDir()
	t.Setenv("ProgramData", base)
	t.Setenv(DataDirEnv, "")
	if l, err := ResolveLayout(""); err != nil || l.Isolated || l.Root != filepath.Join(base, "WDTT") {
		t.Fatalf("по умолчанию: %+v, %v", l, err)
	}
	env, flagDir := t.TempDir(), t.TempDir()
	t.Setenv(DataDirEnv, env)
	if l, _ := ResolveLayout(""); !l.Isolated || l.Root != env {
		t.Fatalf("переменная: %+v", l)
	}
	if l, _ := ResolveLayout(flagDir); !l.Isolated || l.Root != flagDir {
		t.Fatalf("ключ важнее переменной: %+v", l)
	}
}

func TestRedactProfileHidesSecrets(t *testing.T) {
	const raw = `{"peer":"192.0.2.1:3478","password":"s3cret-pass","hashes":["hashAAAA","hashBBBB"],
		"device_id":"win-device-1","client_ids":"42","obfsMode":"video","future_token":"tok-123"}`
	got, err := RedactProfile([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3cret-pass", "hashAAAA", "hashBBBB", "win-device-1", "tok-123"} {
		if strings.Contains(string(got), secret) {
			t.Errorf("%q утёк: %s", secret, got)
		}
	}
	var p struct {
		Peer, Password, ObfsMode string
		Hashes                   []string
	}
	if err := json.Unmarshal(got, &p); err != nil {
		t.Fatal(err)
	}
	if p.Peer != "192.0.2.1:3478" || p.ObfsMode != "video" || p.Password != MaskedPassword || len(p.Hashes) != 2 || p.Hashes[0] == p.Hashes[1] {
		t.Fatalf("профиль для окна: %+v", p)
	}
	// Метки переживают разбор ссылок в окне.
	for _, h := range append(p.Hashes, p.Password) {
		if strings.ContainsAny(h, "#? \t") {
			t.Errorf("метка %q не переживёт окно", h)
		}
	}
	empty, _ := RedactProfile([]byte(`{"peer":"192.0.2.1:1"}`))
	if strings.Contains(string(empty), maskPrefix) {
		t.Errorf("метка вместо отсутствующего секрета: %s", empty)
	}
}

func TestMergeProfileRestoresSecrets(t *testing.T) {
	stored := []byte(`{"peer":"192.0.2.1:1","password":"old","hashes":["h1","h2"],"device_id":"dev","port":"99"}`)
	merge := func(next string) map[string]any {
		t.Helper()
		b, err := MergeProfile(stored, []byte(next))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := merge(`{"peer":"192.0.2.2:2","password":"` + MaskedPassword + `","hashes":["` + maskHash("h2") + `","new"]}`)
	if m["peer"] != "192.0.2.2:2" || m["password"] != "old" || m["device_id"] != "dev" {
		t.Fatalf("слияние: %v", m)
	}
	if h := m["hashes"].([]any); len(h) != 2 || h[0] != "h2" || h[1] != "new" {
		t.Fatalf("хеши: %v", h)
	}
	if _, ok := m["port"]; ok {
		t.Fatal("поле, которое окно видит и убрало, осталось")
	}
	if m := merge(`{"peer":"192.0.2.2:2","password":"new"}`); m["password"] != "new" {
		t.Fatalf("новый пароль: %v", m)
	}

	if _, err := MergeProfile(nil, []byte(`{"peer":"x:1","password":"`+MaskedPassword+`"}`)); err == nil {
		t.Fatal("метка без сохранённого пароля принята")
	}
	if _, err := MergeProfile(stored, []byte(`{"hashes":["hidden:000000000000"]}`)); err == nil {
		t.Fatal("метка неизвестного хеша принята")
	}
	if _, err := MergeProfile(stored, []byte(`null`)); err == nil {
		t.Fatal("пустой профиль принят")
	}
}

func TestRedactor(t *testing.T) {
	r := NewRedactor([]string{"abcd", "abcdefgh", "x", ""})
	if got := r("pass=abcdefgh short=abcd x=1"); got != "pass=*** short=*** x=1" {
		t.Fatalf("got %q", got)
	}
}

// validJSON — проверка содержимого для тестов самого переноса.
func validJSON(rel string, data []byte) ([]byte, error) {
	if strings.HasSuffix(rel, ".json") && !json.Valid(data) {
		return nil, errors.New("испорченный JSON")
	}
	return data, nil
}

func migrationSource(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	write(t, filepath.Join(src, "config.json"), `{"vkAuthMode":"teams"}`)
	write(t, filepath.Join(src, "device_id"), "win-pc-1")
	write(t, filepath.Join(src, "profiles", "alpha.json"), `{"peer":"192.0.2.1:1","password":"p"}`)
	write(t, filepath.Join(src, "profiles", "дом.json"), `{"peer":"192.0.2.2:1"}`)
	write(t, filepath.Join(src, "profiles", "notes.txt"), "не профиль")
	write(t, filepath.Join(src, "vk_cookies.dat"), "привязано к пользователю")
	return src
}

func TestMigrate(t *testing.T) {
	l, src := testLayout(t), migrationSource(t)
	write(t, filepath.Join(l.ConfigDir(), "config.json"), `{"vkAuthMode":"anonymous"}`)

	res, err := l.Migrate(src, validJSON)
	if err != nil {
		t.Fatal(err)
	}
	if res.Already || len(res.Files) != 4 {
		t.Fatalf("перенесено: %+v", res)
	}
	if got := read(t, filepath.Join(l.ConfigDir(), "config.json")); !strings.Contains(got, "teams") {
		t.Fatalf("config.json: %s", got)
	}
	if got := read(t, filepath.Join(res.Backup, "config.json")); !strings.Contains(got, "anonymous") {
		t.Fatalf("в резервной копии: %s", got)
	}
	if _, err := os.Stat(filepath.Join(l.ConfigDir(), "vk_cookies.dat")); err == nil {
		t.Fatal("вход VK пользователя перенесён в службу")
	}

	// Повтор не затирает более новые правки службы, источник цел.
	write(t, filepath.Join(l.ConfigDir(), "profiles", "alpha.json"), `{"peer":"192.0.2.9:1"}`)
	if res, err := l.Migrate(src, validJSON); err != nil || !res.Already {
		t.Fatalf("повтор: %+v, %v", res, err)
	}
	if got := read(t, filepath.Join(l.ConfigDir(), "profiles", "alpha.json")); !strings.Contains(got, "192.0.2.9") {
		t.Fatalf("повтор затёр правку: %s", got)
	}
	if got := read(t, filepath.Join(src, "profiles", "alpha.json")); !strings.Contains(got, `"password":"p"`) {
		t.Fatalf("источник изменён: %s", got)
	}
}

func TestMigrateRejectsBadSourceUntouched(t *testing.T) {
	l, src := testLayout(t), migrationSource(t)
	write(t, filepath.Join(src, "profiles", "broken.json"), `{`)
	if _, err := l.Migrate(src, validJSON); err == nil {
		t.Fatal("испорченный профиль принят")
	}
	if _, err := os.Stat(filepath.Join(l.ConfigDir(), "device_id")); err == nil {
		t.Fatal("миграция прошла наполовину")
	}
	if err := os.Remove(filepath.Join(src, "profiles", "broken.json")); err != nil {
		t.Fatal(err)
	}
	if res, err := l.Migrate(src, validJSON); err != nil || res.Already {
		t.Fatalf("после исправления: %+v, %v", res, err)
	}
}

// Записывается то, что вернула проверка; необязательный файл она может
// пропустить.
func TestMigrateWritesOnlyChecked(t *testing.T) {
	l, src := testLayout(t), migrationSource(t)
	res, err := l.Migrate(src, func(rel string, data []byte) ([]byte, error) {
		if rel == "device_id" {
			return nil, fmt.Errorf("%w: плохой ID", ErrSkipMigrated)
		}
		return []byte(`{"clean":true}`), nil
	})
	if err != nil || len(res.Files) != 3 || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "плохой ID") {
		t.Fatalf("%+v, %v", res, err)
	}
	if got := read(t, filepath.Join(l.ConfigDir(), "profiles", "alpha.json")); got != `{"clean":true}` {
		t.Fatalf("записано непроверенное: %s", got)
	}
	if _, err := os.Stat(filepath.Join(l.ConfigDir(), "device_id")); err == nil {
		t.Fatal("отвергнутый файл перенесён")
	}
}

func TestOpenInside(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	write(t, filepath.Join(dir, "a.log"), "лог")
	write(t, filepath.Join(dir, "..", "outside.log"), "секрет")
	f, err := OpenInside(dir, "a.log")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	for _, name := range []string{"../outside.log", `..\outside.log`, ".", "missing.log", filepath.Join(dir, "a.log")} {
		if f, err := OpenInside(dir, name); err == nil {
			f.Close()
			t.Errorf("%q открыт", name)
		}
	}
}

func TestMigrateEmptySource(t *testing.T) {
	l := testLayout(t)
	if res, err := l.Migrate(filepath.Join(t.TempDir(), "missing"), validJSON); err != nil || len(res.Files) != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestValidProfileName(t *testing.T) {
	for _, ok := range []string{"alpha", "Мой сервер", "a.b", "com10", "console"} {
		if err := ValidProfileName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " a", "a ", "a.", "..", `..\x`, "a/b", "c:x", "a\x00b", "nul", "NUL.txt", "com1", "LPT9.json", strings.Repeat("a", 129)} {
		if ValidProfileName(bad) == nil {
			t.Errorf("%q принято", bad)
		}
	}
}

func TestDesiredAndOptions(t *testing.T) {
	l := testLayout(t)
	if d := l.LoadDesired(); d.Connected {
		t.Fatal("новая служба не должна подключаться сама")
	}
	if err := l.SaveDesired(Desired{Connected: true, Profile: "alpha"}); err != nil {
		t.Fatal(err)
	}
	if d := l.LoadDesired(); !d.Connected || d.Profile != "alpha" {
		t.Fatalf("%+v", d)
	}
	if o, err := l.LoadOptions(); err != nil || o.AllowUnsignedUpdates {
		t.Fatalf("по умолчанию: %+v, %v", o, err)
	}
	write(t, l.OptionsFile(), `{"allow_unsigned_updates":tru`)
	if o, err := l.LoadOptions(); err == nil || o.AllowUnsignedUpdates {
		t.Fatalf("испорченный файл: %+v, %v", o, err)
	}
}
