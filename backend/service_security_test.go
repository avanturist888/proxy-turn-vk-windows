//go:build windows

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wg-turn-client/core"
)

// hostileProfile уводит имя лога и профиля из каталога службы.
const hostileProfile = `x\..\..\..\..\system_only\secret_system`

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func migrateTestLayout(t *testing.T) service.Layout {
	t.Helper()
	l, err := service.ResolveLayout(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Secure(); err != nil {
		t.Fatal(err)
	}
	return l
}

func hostileLastConnect(t *testing.T) string {
	return string(params(t, ConnectParams{Profile: hostileProfile, CaptchaMode: "auto",
		PeerAddr: "192.0.2.1:3478", Listen: "0.0.0.0:0", AutoReconnect: true}))
}

// Подложенные настройки: лишнее не переносится, полезное — переносится.
func TestMigrateDropsHostileContent(t *testing.T) {
	l, src := migrateTestLayout(t), t.TempDir()
	putFile(t, filepath.Join(src, "last_connect.json"), hostileLastConnect(t))
	putFile(t, filepath.Join(src, "device_id"), "чужой\r\nфайл")
	putFile(t, filepath.Join(src, "exclude_domains.json"), `["Example.com","c:\\x","8.8.8.8","*.bank.example"]`)
	putFile(t, filepath.Join(src, "teams_creds.json"), `{"0":{"Creds":{"ServerAddrs":["нет порта"]}}}`)
	putFile(t, filepath.Join(src, "profiles", "alpha.json"), `{"peer":"192.0.2.1:3478","password":"p","extra":"лишнее"}`)
	res, err := MigrateUserData(l, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 3 || len(res.Files) != 2 {
		t.Fatalf("%+v", res)
	}
	for _, name := range []string{"last_connect.json", "device_id", "teams_creds.json"} {
		if _, err := os.Stat(filepath.Join(l.ConfigDir(), name)); err == nil {
			t.Errorf("%s перенесён", name)
		}
	}
	domains, err := core.LoadExcludeDomains(l.ConfigDir())
	if err != nil || strings.Join(domains, " ") != "example.com *.bank.example" {
		t.Errorf("исключения: %v, %v", domains, err)
	}
	b, err := os.ReadFile(filepath.Join(l.ConfigDir(), "profiles", "alpha.json"))
	if err != nil || strings.Contains(string(b), "extra") || !strings.Contains(string(b), "192.0.2.1:3478") {
		t.Errorf("профиль: %s, %v", b, err)
	}
}

// Адрес с зоной IPv6 указывает на конкретный адаптер машины: клиенту без прав
// такое не разрешено.
func TestAddressZonesAreRejected(t *testing.T) {
	for what, p := range map[string]ProfileData{
		"сервер":   {PeerAddr: "[fe80::1%eth0]:3478"},
		"TURN":     {PeerAddr: "192.0.2.1:3478", TurnHost: "fe80::1%eth0"},
		"локально": {PeerAddr: "192.0.2.1:3478", Listen: "[::1%eth0]:9000"},
	} {
		if err := validateProfile(&p); err == nil {
			t.Errorf("%s: принят адрес с зоной", what)
		}
	}
	for dns, ok := range map[string]bool{
		"fe80::1%eth0": false, "[fe80::1%eth0]:53": false, "dns": false,
		"2001:db8::53": true, "[2001:db8::53]:53": true, "192.0.2.53": true, "192.0.2.53:53": true,
	} {
		if err := validateParams(&ConnectParams{Profile: "alpha", DNSUpstream: []string{dns}}); (err == nil) != ok {
			t.Errorf("DNS %s: %v", dns, err)
		}
	}
}

func TestMigrateRejectsHostileProfile(t *testing.T) {
	for what, content := range map[string]string{
		"слушать наружу": `{"peer":"192.0.2.1:3478","listen":"0.0.0.0:0"}`,
		"адрес":          `{"peer":"нет порта"}`,
		"поле":           `{"peer":"192.0.2.1:3478","device_id":"a\nb"}`,
		"тип":            `{"peer":["192.0.2.1:3478"]}`,
	} {
		l, src := migrateTestLayout(t), t.TempDir()
		putFile(t, filepath.Join(src, "device_id"), "win-pc-1")
		putFile(t, filepath.Join(src, "profiles", "alpha.json"), content)
		if _, err := MigrateUserData(l, src); err == nil || !strings.Contains(err.Error(), "profiles/alpha.json") {
			t.Errorf("%s: err = %v", what, err)
		}
		if entries, _ := os.ReadDir(l.ConfigDir()); len(entries) != 0 {
			t.Errorf("%s: перенос прошёл наполовину: %v", what, entries)
		}
	}
}

// Настройки обычного пользователя проходят проверку без потерь.
func TestMigrateKeepsOrdinarySettings(t *testing.T) {
	l, src := migrateTestLayout(t), t.TempDir()
	last := ConnectParams{Profile: "Мой сервер", CaptchaMode: "auto", VkAuthMode: "teams", Hashes: []string{"https://vk.com/call/join/" + testVKHash},
		MTU: 1280, DNSUpstream: []string{"8.8.8.8"}, ExcludeDomains: []string{"example.com"}, AutoReconnect: true}
	prof := ProfileData{PeerAddr: "192.0.2.1:3478", Password: `п"ароль`, Hashes: []string{testVKHash}, Listen: "127.0.0.1:9000", ObfsMode: "video"}
	putFile(t, filepath.Join(src, "last_connect.json"), string(params(t, last)))
	putFile(t, filepath.Join(src, "device_id"), "win-pc-1\r\n")
	putFile(t, filepath.Join(src, "config.json"), `{"vkAuthMode":"teams","accountWorkersPerHash":4}`)
	putFile(t, filepath.Join(src, "exclude_domains.json"), `["example.com"]`)
	putFile(t, filepath.Join(src, "teams_creds.json"), string(params(t, map[string]teamsCreds{"0": {Creds: core.TurnCredentials{
		Username: "u", Password: "p", ServerAddrs: []string{"192.0.2.5:3478"}, ExpiresAt: time.Now(), Link: "https://example.com/meet", Mode: "teams"}}})))
	putFile(t, filepath.Join(src, "profiles", "Мой сервер.json"), string(params(t, prof)))
	res, err := MigrateUserData(l, src)
	if err != nil || len(res.Skipped) != 0 || len(res.Files) != 6 {
		t.Fatalf("%+v, %v", res, err)
	}
	same := func(rel string, want any, got any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(l.ConfigDir(), rel))
		if err == nil {
			err = json.Unmarshal(b, got)
		}
		if err != nil || string(params(t, got)) != string(params(t, want)) {
			t.Errorf("%s: %s, %v", rel, b, err)
		}
	}
	same("last_connect.json", last, &ConnectParams{})
	same("profiles/Мой сервер.json", prof, &ProfileData{})
	if b, _ := os.ReadFile(filepath.Join(l.ConfigDir(), "device_id")); string(b) != "win-pc-1" {
		t.Errorf("device_id = %q", b)
	}
}

// Подложенные last_connect.json и профиль уже лежат в каталоге службы: ни одна
// команда по ним не подключается и не пишет вне каталога.
func TestServiceRejectsHostileFilesOnDisk(t *testing.T) {
	h := testHost(t)
	root := filepath.Dir(h.cfg.Layout.Root)
	if err := os.Mkdir(filepath.Join(root, "system_only"), 0o700); err != nil {
		t.Fatal(err)
	}
	putFile(t, lastParamsPath(), hostileLastConnect(t))
	putFile(t, profilePath("bad"), `{"peer":"192.0.2.1:3478","listen":"0.0.0.0:0"}`)
	if p, ok := h.app.orch.LastParams(); ok {
		t.Fatalf("параметры приняты: %+v", p)
	}
	for _, req := range []control.Request{{Cmd: control.CmdStart}, {Cmd: control.CmdReconnect}, {Cmd: control.CmdSwitch, Profile: "bad"},
		{Cmd: control.CmdStart, Profile: "bad"}, {Cmd: control.CmdStart, Params: params(t, ConnectParams{Profile: "bad"})}} {
		if r := h.Handle(req); r.OK {
			t.Errorf("%s %q принята", req.Cmd, req.Profile)
		}
	}
	if err := h.app.orch.ConnectPersistent("bad"); err == nil {
		t.Error("ConnectPersistent принял недопустимый профиль")
	}
	if err := h.app.orch.ConnectPersistent(hostileProfile); err == nil {
		t.Error("ConnectPersistent принял недопустимое имя")
	}

	// Те же параметры в обход чтения с диска: последняя проверка — в запуске.
	var hostile ConnectParams
	if err := json.Unmarshal([]byte(hostileLastConnect(t)), &hostile); err != nil {
		t.Fatal(err)
	}
	if err := h.app.orch.start(hostile, true); err == nil {
		t.Error("запуск принял недопустимые параметры")
	}
	if h.app.orch.IsRunning() || h.cfg.Layout.LoadDesired().Connected {
		t.Error("отклонённые данные изменили состояние туннеля")
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "system_only")); len(entries) != 0 {
		t.Errorf("запись вне каталога службы: %v", entries)
	}
}

// Негодный профиль не обрывает работающий туннель.
func TestSwitchToBadProfileKeepsTunnel(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	putFile(t, profilePath("bad"), `{"peer":"192.0.2.1:3478","listen":"0.0.0.0:0"}`)
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto"})
	done := make(chan struct{})
	close(done)
	sess := &coreSession{c: &core.Core{}, done: done, params: ConnectParams{Profile: "alpha"}}
	h.app.orch.sess = sess
	if r := h.Handle(control.Request{Cmd: control.CmdSwitch, Profile: "bad"}); r.OK {
		t.Fatal("переключение на недопустимый профиль принято")
	}
	if h.app.orch.sess != sess || sess.userStop.Load() {
		t.Fatal("работающий туннель остановлен")
	}
}

func TestLocalDeviceIDReplacesBadValue(t *testing.T) {
	testHost(t)
	path := filepath.Join(configDir(), "device_id")
	putFile(t, path, "win-pc-1\n")
	if id := localDeviceID(); id != "win-pc-1" {
		t.Fatalf("исправный ID заменён: %q", id)
	}
	for _, bad := range []string{"a\r\nb", "a\x00b", strings.Repeat("a", 257), "[секрет]"} {
		putFile(t, path, bad)
		id := localDeviceID()
		if id == strings.TrimSpace(bad) || !plainTokenRe.MatchString(id) || localDeviceID() != id {
			t.Errorf("%q: получен %q", bad, id)
		}
	}
}

func TestSessionLogStaysInLogDir(t *testing.T) {
	testHost(t)
	dir := filepath.Join(configDir(), "logs")
	for _, name := range []string{hostileProfile, "../../x", `C:\x`, "a\x00b\r\n", "..", "", strings.Repeat("я", 300), "Мой сервер"} {
		f := newSessionLogFile(name)
		if f == nil {
			t.Errorf("%q: лог не создан", name)
			continue
		}
		f.Close()
		base := filepath.Base(f.Name())
		if filepath.Dir(f.Name()) != dir || strings.Contains(base, "..") || !strings.HasSuffix(base, ".log") {
			t.Errorf("%q: %s", name, f.Name())
		}
	}
	if !strings.HasSuffix(logNamePart("Мой сервер"), "Мой сервер") {
		t.Error("обычное имя изменено")
	}
}

// CmdLogs читает только обычные файлы своего каталога.
func TestLogsRefuseForeignFiles(t *testing.T) {
	h := testHost(t)
	outside := t.TempDir()
	putFile(t, filepath.Join(outside, "secret.log"), "чужой секрет")
	logs := filepath.Join(configDir(), "logs")
	refused := func(what string) {
		t.Helper()
		r := h.Handle(control.Request{Cmd: control.CmdLogs, Lines: 10})
		if r.OK || strings.Contains(string(params(t, r)), "чужой секрет") {
			t.Errorf("%s: %+v", what, r)
		}
	}

	f, err := os.Open(filepath.Join(outside, "secret.log"))
	if err != nil {
		t.Fatal(err)
	}
	h.app.orch.mu.Lock()
	h.app.orch.sess = &coreSession{c: &core.Core{}, lw: &wailsLogWriter{file: f}}
	h.app.orch.mu.Unlock()
	refused("лог сессии вне каталога")
	f.Close()
	h.app.orch.mu.Lock()
	h.app.orch.sess = nil
	h.app.orch.mu.Unlock()

	if err := os.Symlink(filepath.Join(outside, "secret.log"), filepath.Join(logs, "link.log")); err == nil {
		refused("symlink")
		if _, err := openSessionLog(logs, filepath.Join(logs, "link.log")); err == nil {
			t.Error("symlink открыт")
		}
	}

	// Лог идущей сессии, открытый на запись, читается.
	own := newSessionLogFile("alpha")
	defer own.Close()
	if _, err := own.WriteString("строка лога\n"); err != nil {
		t.Fatal(err)
	}
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdLogs, Lines: 10}))
	own.Close()

	if err := os.RemoveAll(logs); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", logs, outside).CombinedOutput(); err != nil {
		t.Skipf("junction не создан: %v %s", err, out)
	}
	refused("junction вместо каталога логов")
}

// Профиль хранит ссылку целиком, а в лог и события попадает один хеш.
func TestBareHashOfSavedLinkIsHidden(t *testing.T) {
	h := testHost(t)
	const global = "GlobalInvite_ABCDEF"
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdSaveProfile, Profile: "alpha", Params: params(t, ProfileData{
		PeerAddr: "192.0.2.1:3478", Hashes: []string{"https://vk.com/call/join/" + testVKHash + "?foo=bar"}})}))
	h.refreshSecrets(ConnectParams{Hashes: []string{"https://vk.com/call/join/" + global + "#x"}})
	putFile(t, filepath.Join(configDir(), "logs", "s.log"),
		"VK_AUTH_REQUIRED|"+testVKHash+"\nhttps://vk.com/call/join/"+testVKHash+"\nhttps://vk.com/call/join/"+testVKHash+"?foo=bar\n"+global+"\n")
	ui.EventsEmit(context.Background(), "vk_auth_required", testVKHash)
	for _, cmd := range []string{control.CmdLogs, control.CmdEvents} {
		b := string(params(t, mustOK(t, h.Handle(control.Request{Cmd: cmd, Lines: 10}))))
		if strings.Contains(b, testVKHash) || strings.Contains(b, global) || !strings.Contains(b, "***") {
			t.Errorf("%s: %s", cmd, b)
		}
	}
}

func TestSubmitAuthLimits(t *testing.T) {
	h := testHost(t)
	h.Handle(control.Request{Cmd: control.CmdEvents}) // окно открыто
	type creds struct {
		user string
		err  error
	}
	got := make(chan creds, 1)
	go func() {
		u, _, _, err := h.events.FetchTurnCreds(context.Background(), nil, "link", nil)
		got <- creds{u, err}
	}()
	var id string
	for deadline := time.Now().Add(5 * time.Second); id == ""; time.Sleep(time.Millisecond) {
		if b := h.events.poll(-1, 0); len(b.Auth) == 1 {
			id = b.Auth[0].ID
		} else if time.Now().After(deadline) {
			t.Fatal("запрос авторизации не появился")
		}
	}
	urls := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "turn:192.0.2.1:3478"
		}
		return out
	}
	for what, a := range map[string]control.AuthResult{
		"40 адресов":    {URLs: urls(40)},
		"длинный адрес": {URLs: []string{strings.Repeat("a", maxAuthField+1)}},
		"адрес с \\n":   {URLs: []string{"a\nb"}},
		"имя с \\r":     {User: "a\rb"},
		"пароль с \\0":  {Pass: "a\x00b"},
		"токен":         {Token: strings.Repeat("a", maxAuthToken+1)},
		"ошибка":        {Error: "a\nb"},
	} {
		a.ID = id
		if r := h.Handle(control.Request{Cmd: control.CmdSubmitAuth, Auth: &a}); r.OK || !strings.Contains(r.Error, "ответ авторизации") {
			t.Errorf("%s: %+v", what, r)
		}
	}
	// Отказ запрос не закрывает: исправный ответ ещё принимается.
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdSubmitAuth, Auth: &control.AuthResult{ID: id, User: "user", Pass: "pass", URLs: urls(32)}}))
	if c := <-got; c.err != nil || c.user != "user" {
		t.Fatalf("%+v", c)
	}
}

// Многострочная ошибка окна доходит до службы, а не отвергается.
func TestWindowErrorPassesLimits(t *testing.T) {
	_, h, _ := thinPair(t, fakeAuth{creds: func(context.Context, string) (string, string, []string, error) {
		return "", "", nil, errors.New("сбой\r\nокна " + strings.Repeat("я", maxAuthError))
	}})
	if _, _, _, err := h.events.FetchTurnCreds(t.Context(), nil, "link", nil); err == nil || !strings.HasPrefix(err.Error(), "сбой  окна") {
		t.Fatalf("err = %v", err)
	}
}
