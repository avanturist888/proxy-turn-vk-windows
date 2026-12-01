//go:build windows

package backend

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// selectTestApp — приложение на временном %APPDATA%: профили alpha и beta,
// туннель не запущен. Живой конфиг не затрагивается.
func selectTestApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("APPDATA", t.TempDir())
	if dir, _ := os.UserConfigDir(); dir != os.Getenv("APPDATA") {
		t.Fatalf("конфиг не изолирован: %s", dir)
	}
	a := &App{store: NewStore(), orch: NewOrchestrator(nil, nil)}
	for name, peer := range map[string]string{"alpha": "192.0.2.1:3478", "beta": "192.0.2.2:3478"} {
		if err := a.store.SaveProfile(name, ProfileData{PeerAddr: peer, Password: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func readLastConnect(t *testing.T) ConnectParams {
	t.Helper()
	b, err := os.ReadFile(lastParamsPath())
	if err != nil {
		t.Fatal(err)
	}
	var p ConnectParams
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSelectWhenDisconnected(t *testing.T) {
	a := selectTestApp(t)
	// Прошлое подключение — профиль подписки с разовыми данными.
	a.orch.rememberParams(ConnectParams{Profile: "sub-1", PeerAddr: "192.0.2.9:3478", Password: "p",
		CaptchaMode: "auto", Hashes: []string{"h"}, Workers: 18, AutoWG: true})

	resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: "BETA"})
	if !resp.OK {
		t.Fatalf("select: %+v", resp)
	}
	if resp.Status == nil || resp.Status.State != control.StateDisconnected || a.orch.IsRunning() {
		t.Fatalf("select поднял туннель: %+v", resp.Status)
	}
	mem, ok := a.orch.LastParams()
	if !ok || mem.Profile != "beta" || mem.PeerAddr != "" || mem.Password != "" || mem.Workers != 18 || !mem.AutoWG {
		t.Fatalf("lastParams: %+v", mem)
	}
	if disk := readLastConnect(t); disk.Profile != "beta" || disk.PeerAddr != "" || disk.Workers != 18 || len(disk.Hashes) != 1 {
		t.Fatalf("last_connect.json: %+v", disk)
	}
	if left, _ := filepath.Glob(filepath.Join(configDir(), "*.tmp")); len(left) != 0 {
		t.Fatalf("остались временные файлы: %v", left)
	}
	if got := a.GetLastSelectedProfile(); got != "beta" {
		t.Fatalf("GetLastSelectedProfile = %q", got)
	}
	// Выбор по адресу сервера.
	if resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: "192.0.2.1"}); !resp.OK || a.GetLastSelectedProfile() != "alpha" {
		t.Fatalf("select по адресу: %+v", resp)
	}
}

// Без прошлого подключения сохраняется только профиль, а подключение
// по-прежнему делает окно (SwitchTo не стартует с пустыми настройками).
func TestSelectWithoutLastParams(t *testing.T) {
	a := selectTestApp(t)
	if a.GetLastSelectedProfile() != "" {
		t.Fatal("выбор до select")
	}
	if resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: "alpha"}); !resp.OK {
		t.Fatalf("select: %+v", resp)
	}
	if disk := readLastConnect(t); disk.Profile != "alpha" || disk.CaptchaMode != "" || len(disk.Hashes) != 0 {
		t.Fatalf("last_connect.json: %+v", disk)
	}
	// Новый оркестратор (перезапуск приложения) читает выбор с диска.
	a.orch = NewOrchestrator(nil, nil)
	if got := a.GetLastSelectedProfile(); got != "alpha" {
		t.Fatalf("GetLastSelectedProfile после перезапуска = %q", got)
	}
	if err := a.orch.SwitchTo(""); err != errNoLastParams {
		t.Fatalf("SwitchTo с одним выбором профиля: %v", err)
	}
}

func TestSelectWhileRunningRejected(t *testing.T) {
	a := selectTestApp(t)
	base := ConnectParams{Profile: "alpha", CaptchaMode: "auto", Hashes: []string{"h"}}
	a.orch.rememberParams(base)
	// Активный туннель для оркестратора — ожидающее автопереподключение.
	a.orch.mu.Lock()
	a.orch.reconnectPending = true
	a.orch.reconnectProfile = "alpha"
	a.orch.mu.Unlock()

	resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: "beta"})
	if resp.OK || resp.Error == "" {
		t.Fatalf("select при активном туннеле принят: %+v", resp)
	}
	if !a.orch.IsRunning() || resp.Status.State != control.StateReconnecting {
		t.Fatalf("туннель затронут: %+v", resp.Status)
	}
	if p, _ := a.orch.LastParams(); p.Profile != "alpha" {
		t.Fatalf("lastParams изменён: %+v", p)
	}
	if disk := readLastConnect(t); disk.Profile != "alpha" {
		t.Fatalf("last_connect.json изменён: %+v", disk)
	}
}

func TestSelectUnknownOrEmptyProfile(t *testing.T) {
	a := selectTestApp(t)
	for _, name := range []string{"", "  ", "nosuch", "192.0.2"} {
		if resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: name}); resp.OK {
			t.Errorf("select %q принят: %+v", name, resp)
		}
	}
	if err := a.orch.SelectProfile("nosuch"); err == nil {
		t.Error("SelectProfile несуществующего профиля без ошибки")
	}
	if _, err := os.Stat(filepath.Join(configDir(), "last_connect.json")); !os.IsNotExist(err) {
		t.Error("last_connect.json создан при ошибке")
	}
	if a.GetLastSelectedProfile() != "" {
		t.Error("выбор появился при ошибке")
	}
}

// Ручной профиль alpha после подключения к одноимённому профилю подписки:
// select берёт адрес и пароль из profiles/alpha.json, а не подписки.
func TestSelectManualDropsSameNameSubscription(t *testing.T) {
	a := selectTestApp(t)
	a.orch.rememberParams(ConnectParams{Profile: "alpha", PeerAddr: "192.0.2.77:3478", Password: "sub",
		Listen: "127.0.0.1:9000", TurnHost: "turn.example.test", TurnPort: "3478", DeviceID: "d",
		PHashes: []string{"ph"}, CaptchaMode: "auto", Hashes: []string{"h"}, Workers: 12})
	if resp := a.handleControl(control.Request{Cmd: control.CmdSelect, Profile: "alpha"}); !resp.OK {
		t.Fatalf("select: %+v", resp)
	}
	for _, p := range []ConnectParams{readLastConnect(t), func() ConnectParams { p, _ := a.orch.LastParams(); return p }()} {
		if p.Profile != "alpha" || p.PeerAddr != "" || p.Password != "" || p.Listen != "" || p.TurnHost != "" ||
			p.TurnPort != "" || p.DeviceID != "" || len(p.PHashes) != 0 || p.Workers != 12 || len(p.Hashes) != 1 {
			t.Fatalf("остались данные подписки: %+v", p)
		}
	}
}

// Выбор не меняет память, если записать его на диск не удалось.
func TestSelectWriteFailureKeepsMemory(t *testing.T) {
	a := selectTestApp(t)
	a.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", Hashes: []string{"h"}})
	// Каталог на месте файла — rename не пройдёт.
	if err := os.Remove(lastParamsPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lastParamsPath(), 0755); err != nil {
		t.Fatal(err)
	}
	if err := a.orch.SelectProfile("beta"); err == nil {
		t.Fatal("SelectProfile без ошибки записи")
	}
	if p, _ := a.orch.LastParams(); p.Profile != "alpha" {
		t.Fatalf("память изменена при ошибке: %+v", p)
	}
	if left, _ := filepath.Glob(filepath.Join(configDir(), "*.tmp")); len(left) != 0 {
		t.Fatalf("остались временные файлы: %v", left)
	}
}

// `wdtt start beta`, когда приложение было закрыто и параметров ещё нет:
// окно должно подключить beta, а не прежний выбор.
func TestPendingConnectSelectsTarget(t *testing.T) {
	stubDNSLock(t, nil)
	a := selectTestApp(t)
	if err := a.orch.SelectProfile("alpha"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(control.PendingConnectPath(), []byte("BETA"), 0600); err != nil {
		t.Fatal(err)
	}
	a.connectIfRequested()
	deadline := time.Now().Add(5 * time.Second)
	for !a.uiConnectRequested.Load() {
		if time.Now().After(deadline) {
			t.Fatal("просьба подключиться не передана окну")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := a.GetLastSelectedProfile(); got != "beta" {
		t.Fatalf("выбран %q, нужен beta", got)
	}
	if !a.TakeConnectRequest() || a.TakeConnectRequest() {
		t.Fatal("флаг просьбы не одноразовый")
	}
}
