//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// selectTestEnv — временный %APPDATA% и канал, который никто не слушает
// (приложение «не запущено»). Живой конфиг и приложение не затрагиваются.
func selectTestEnv(t *testing.T) string {
	t.Helper()
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-ctl-select-test-%d`, time.Now().UnixNano()))
	dir := control.ConfigDir()
	if base, _ := os.UserConfigDir(); base != os.Getenv("APPDATA") {
		t.Fatalf("конфиг не изолирован: %s", base)
	}
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "profiles", "alpha.json"), `{"peer":"192.0.2.1:3478","password":"x"}`)
	return dir
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func readLast(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile(lastConnectPath())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Ручной alpha после подключения к одноимённому профилю подписки.
func TestOfflineSelectDropsSameNameSubscription(t *testing.T) {
	selectTestEnv(t)
	writeFile(t, lastConnectPath(), `{"profile":"alpha","peer":"192.0.2.77:3478","password":"sub","device_id":"d","profileHashes":["ph"],"workers":12}`)
	if code := cmdSelect("ALPHA"); code != 0 {
		t.Fatalf("код %d", code)
	}
	m := readLast(t)
	for _, k := range subscriptionFields {
		if _, has := m[k]; has {
			t.Errorf("осталось поле подписки %q: %v", k, m)
		}
	}
	if m["profile"] != "alpha" || m["workers"] != float64(12) {
		t.Fatalf("last_connect.json: %v", m)
	}
	if left, _ := filepath.Glob(filepath.Join(control.ConfigDir(), "*.tmp")); len(left) != 0 {
		t.Fatalf("остались временные файлы: %v", left)
	}
}

func TestOfflineSelectNullFile(t *testing.T) {
	selectTestEnv(t)
	writeFile(t, lastConnectPath(), `null`)
	if code := cmdSelect("alpha"); code != 0 {
		t.Fatalf("код %d", code)
	}
	if m := readLast(t); m["profile"] != "alpha" {
		t.Fatalf("last_connect.json: %v", m)
	}
}

func TestOfflineSelectBadProfile(t *testing.T) {
	dir := selectTestEnv(t)
	writeFile(t, filepath.Join(dir, "profiles", "broken.json"), `{"peer":`)
	writeFile(t, filepath.Join(dir, "profiles", "nopeer.json"), `{"password":"x"}`)
	writeFile(t, filepath.Join(dir, "profiles", "badhashes.json"), `{"peer":"192.0.2.1:3478","hashes":"h"}`)
	for _, name := range []string{"broken", "nopeer", "badhashes", "nosuch"} {
		if code := cmdSelect(name); code == 0 {
			t.Errorf("select %s принят", name)
		}
	}
	if _, err := os.Stat(lastConnectPath()); !os.IsNotExist(err) {
		t.Fatal("last_connect.json создан при ошибке")
	}
}

// Приложение запущено, но ответило не по протоколу: это ошибка, а не
// «приложение закрыто» — файл не пишем.
func TestSelectLiveAppErrorNotOffline(t *testing.T) {
	selectTestEnv(t)
	l, err := control.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(c).ReadBytes('\n') // запрос
			_, _ = c.Write([]byte("not json\n"))
			c.Close()
		}
	}()
	if code := cmdSelect("alpha"); code == 0 {
		t.Fatal("ошибка живого приложения принята как успех")
	}
	if _, err := os.Stat(lastConnectPath()); !os.IsNotExist(err) {
		t.Fatal("last_connect.json записан при ошибке живого приложения")
	}
}
