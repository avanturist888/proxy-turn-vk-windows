//go:build windows

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

const (
	testPassword = "tunnel-password-1"
	testVKHash   = "InviteHash_0123456789"
)

// testHost — служба на временном каталоге. Ядро не запускается, DNS и адаптер
// не затрагиваются.
func testHost(t *testing.T) *ServiceHost {
	t.Helper()
	stubDNSLock(t, nil)
	stubTeardown(t, time.Second, func() {})
	t.Setenv("APPDATA", t.TempDir())
	mode, obfs, per := core.GetVkAuthMode(), core.GetObfsMode(), core.GetAccountWorkersPerHash()
	t.Cleanup(func() {
		SetUI(nil)
		SetAuthUI(nil)
		control.SetConfigDir("")
		core.SetVkAuthMode(mode)
		core.SetObfsMode(obfs)
		core.SetAccountWorkersPerHash(per)
		core.SetTeamsCacheFile("")
	})
	l, err := service.ResolveLayout(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Secure(); err != nil {
		t.Fatal(err)
	}
	h := NewServiceHost(ServiceHostConfig{
		Layout: l, Slot: updater.BuiltinVersion,
		Tx: &updater.Transaction{VersionsDir: l.VersionsDir(), StateFile: l.UpdateStateFile(), Verify: func(string) error { return nil }},
	})
	h.Start(false, "")
	return h
}

func mustOK(t *testing.T, r control.Response) control.Response {
	t.Helper()
	if !r.OK {
		t.Fatalf("команда отклонена: %s", r.Error)
	}
	return r
}

func params(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func saveTestProfile(t *testing.T, h *ServiceHost, name string) {
	t.Helper()
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdSaveProfile, Profile: name, Params: params(t,
		ProfileData{PeerAddr: "192.0.2.1:3478", Password: testPassword, Hashes: []string{testVKHash}})}))
}

func TestServiceKeepsDataInItsDirectory(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	if _, err := os.Stat(filepath.Join(h.cfg.Layout.ConfigDir(), "profiles", "alpha.json")); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(os.Getenv("APPDATA")); len(entries) != 0 {
		t.Fatalf("служба пишет в папку пользователя: %v", entries)
	}
}

// Ни один ответ службы не содержит пароля или хеша приглашения.
func TestServiceResponsesCarryNoSecrets(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", Hashes: []string{"GlobalHash_987654"}})
	h.refreshSecrets()
	logDir := filepath.Join(configDir(), "logs")
	if err := os.WriteFile(filepath.Join(logDir, "session.log"),
		[]byte("первая\nпароль "+testPassword+" хеш "+testVKHash+" и GlobalHash_987654\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui.EventsEmit(context.Background(), "log", "ERROR", "отказ для "+testPassword)
	ui.EventsEmit(context.Background(), "vk_auth_required", testVKHash)
	ui.EventsEmit(context.Background(), "pipeline_state", pipelineState{Reason: "ссылка " + testVKHash})

	for _, req := range []control.Request{
		{Cmd: control.CmdPingService}, {Cmd: control.CmdStatus}, {Cmd: control.CmdProfiles}, {Cmd: control.CmdEvents},
		{Cmd: control.CmdLogs, Lines: 10}, {Cmd: control.CmdSettings}, {Cmd: control.CmdExclusions}, {Cmd: control.CmdUpdateStatus},
		{Cmd: control.CmdSaveProfile, Profile: "x", Params: json.RawMessage(`{"peer":"` + testPassword + `"}`)},
		{Cmd: control.CmdSelect, Profile: testPassword},
	} {
		b := string(params(t, h.Handle(req)))
		for _, secret := range []string{testPassword, testVKHash, "GlobalHash_987654"} {
			if strings.Contains(b, secret) && req.Cmd != control.CmdSelect {
				t.Errorf("%s раскрывает секрет: %s", req.Cmd, b)
			}
		}
	}
	var tail control.LogTail
	if err := json.Unmarshal(mustOK(t, h.Handle(control.Request{Cmd: control.CmdLogs, Lines: 1})).Data, &tail); err != nil {
		t.Fatal(err)
	}
	if len(tail.Lines) != 1 || !strings.Contains(tail.Lines[0], "пароль ***") {
		t.Fatalf("лог: %+v", tail)
	}
}

// Окно сохраняет профиль с метками вместо секретов — секреты остаются.
func TestServiceSaveMaskedProfileKeepsSecrets(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	var all map[string]ProfileData
	if err := json.Unmarshal(mustOK(t, h.Handle(control.Request{Cmd: control.CmdProfiles})).Data, &all); err != nil {
		t.Fatal(err)
	}
	p := all["alpha"]
	p.PeerAddr = "192.0.2.77:3478"
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdSaveProfile, Profile: "alpha", Params: params(t, p)}))
	got, err := loadProfile("alpha")
	if err != nil || got.PeerAddr != "192.0.2.77:3478" || got.Password != testPassword || len(got.Hashes) != 1 || got.Hashes[0] != testVKHash {
		t.Fatalf("после правки: %+v, %v", got, err)
	}

	cp := ConnectParams{Profile: "alpha", Hashes: p.Hashes}
	if err := h.unmaskParams(&cp); err != nil || cp.Hashes[0] != testVKHash {
		t.Fatalf("параметры подключения: %+v, %v", cp, err)
	}
}

func TestServiceRejectsHostileInput(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	good := ProfileData{PeerAddr: "192.0.2.1:3478", Password: "p"}
	for _, name := range []string{"", `..\..\evil`, "a/b", "NUL"} {
		if r := h.Handle(control.Request{Cmd: control.CmdSaveProfile, Profile: name, Params: params(t, good)}); r.OK {
			t.Errorf("имя %q принято", name)
		}
		if r := h.Handle(control.Request{Cmd: control.CmdDeleteProfile, Profile: name}); r.OK {
			t.Errorf("удаление %q принято", name)
		}
	}
	for what, p := range map[string]ProfileData{
		"адрес":     {PeerAddr: "нет порта"},
		"слушать":   {PeerAddr: "192.0.2.1:1", Listen: "0.0.0.0:9000"},
		"turn":      {PeerAddr: "192.0.2.1:1", TurnHost: `x" & calc`},
		"отпечаток": {PeerAddr: "192.0.2.1:1", Fingerprint: "a\nb"},
		"хеш":       {PeerAddr: "192.0.2.1:1", Hashes: []string{"a b"}},
	} {
		if r := h.Handle(control.Request{Cmd: control.CmdSaveProfile, Profile: "x", Params: params(t, p)}); r.OK {
			t.Errorf("профиль с плохим полем «%s» принят", what)
		}
	}
	for what, p := range map[string]ConnectParams{
		"профиль":   {Profile: `..\x`},
		"интерфейс": {Profile: "alpha", WGInterface: `W" name="x`},
		"dns":       {Profile: "alpha", DNSUpstream: []string{"8.8.8.8 & calc"}},
		"mtu":       {Profile: "alpha", MTU: 99999},
		"потоки":    {Profile: "alpha", Workers: 100000},
		"подписка":  {Profile: "sub", PeerAddr: "192.0.2.1:1", Listen: "0.0.0.0:1"},
		"метка":     {Profile: "нет такого", Hashes: []string{"hidden:000000000000"}},
	} {
		if r := h.Handle(control.Request{Cmd: control.CmdStart, Params: params(t, p)}); r.OK {
			t.Errorf("параметры с плохим полем «%s» приняты", what)
		}
	}
	if h.app.orch.IsRunning() || h.cfg.Layout.LoadDesired().Connected {
		t.Fatal("отклонённый запрос изменил состояние туннеля")
	}
	if r := h.Handle(control.Request{Cmd: control.CmdExclusions, Params: json.RawMessage(`["c:\\x"]`)}); r.OK {
		t.Error("недопустимое исключение принято")
	}
}

func TestServiceRemembersDesiredState(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto"})
	done := make(chan struct{})
	close(done)
	h.app.orch.sess = &coreSession{c: &core.Core{}, done: done, params: ConnectParams{Profile: "alpha"}}
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStart, Profile: "alpha"}))
	if d := h.cfg.Layout.LoadDesired(); !d.Connected || d.UserStopped || d.Profile != "alpha" {
		t.Fatalf("после start: %+v", d)
	}
	r := mustOK(t, h.Handle(control.Request{Cmd: control.CmdQuit}))
	if d := h.cfg.Layout.LoadDesired(); d.Connected || !d.UserStopped || !strings.Contains(r.Message, "служба продолжает") {
		t.Fatalf("после quit: %+v, %q", d, r.Message)
	}

	// Остановка самой службы просьбу не отменяет.
	if err := h.cfg.Layout.SaveDesired(service.Desired{Connected: true, Profile: "alpha"}); err != nil {
		t.Fatal(err)
	}
	if !h.Shutdown(false) || !h.cfg.Layout.LoadDesired().Connected {
		t.Fatal("остановка службы отменила подключение пользователя")
	}
	if r := h.Handle(control.Request{Cmd: control.CmdStart}); r.OK {
		t.Fatal("команда подключения принята во время остановки")
	}
}

// Служба без окна подключается с настройками по умолчанию к сохранённому
// серверу.
func TestServiceDefaultParams(t *testing.T) {
	h := testHost(t)
	if err := h.ensureParams(""); err == nil {
		t.Fatal("без серверов подключаться не к чему")
	}
	saveTestProfile(t, h, "alpha")
	if err := h.ensureParams(""); err != nil {
		t.Fatal(err)
	}
	p, ok := h.app.orch.LastParams()
	if !ok || p.Profile != "alpha" || !p.AutoReconnect || selectionOnly(p) {
		t.Fatalf("%+v", p)
	}
}

func TestConnectPersistentRefusesSecondStart(t *testing.T) {
	h := testHost(t)
	if err := h.app.orch.ConnectPersistent("alpha"); err != errNoLastParams {
		t.Fatalf("без параметров: %v", err)
	}
	h.app.orch.rememberParams(ConnectParams{Profile: "missing", CaptchaMode: "auto"})
	h.app.orch.sess = &coreSession{}
	if err := h.app.orch.ConnectPersistent(""); err == nil {
		t.Fatal("второе подключение поверх идущего")
	}
	h.app.orch.sess = nil
	// Профиля нет — первая попытка не удалась, но повтор запланирован.
	if err := h.app.orch.ConnectPersistent(""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.app.orch.mu.Lock()
		scheduled := h.app.orch.reconnectTimer != nil
		h.app.orch.mu.Unlock()
		if scheduled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("повтор не запланирован")
		}
		time.Sleep(time.Millisecond)
	}
	h.app.orch.Stop()
	if h.app.orch.IsRunning() {
		t.Fatal("Stop не отменил повторы")
	}
}

func TestEventHubLongPoll(t *testing.T) {
	h := newEventHub(func(s string) string { return s })
	start := h.poll(-1, time.Minute) // сразу, без ожидания
	if len(start.Events) != 0 {
		t.Fatalf("%+v", start)
	}
	got := make(chan *control.EventBatch, 1)
	go func() { got <- h.poll(start.Next, 10*time.Second) }()
	h.EventsEmit(nil, "state_changed", "running", "")
	b := <-got
	if len(b.Events) != 1 || b.Events[0].Name != "state_changed" || string(b.Events[0].Args[0]) != `"running"` {
		t.Fatalf("%+v", b)
	}
	if b := h.poll(b.Next, time.Millisecond); len(b.Events) != 0 {
		t.Fatalf("событие повторено: %+v", b)
	}
	for i := 0; i < eventRingSize+50; i++ {
		h.EventsEmit(nil, "log", "INFO", "x")
	}
	n, since := 0, int64(0)
	for {
		b := h.poll(since, 0)
		if len(b.Events) == 0 {
			break
		}
		n, since = n+len(b.Events), b.Next
	}
	if n != eventRingSize {
		t.Fatalf("прочитано %d событий, нужно %d", n, eventRingSize)
	}
}

func TestAuthWithoutWindowFailsAtOnce(t *testing.T) {
	h := newEventHub(func(s string) string { return s })
	start := time.Now()
	if _, err := h.SolveCaptcha("auto", "https://example.com", "t"); !errors.Is(err, errNoWindow) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("ожидание окна, которого нет")
	}
}

// recorder — окно Wails: что в него пришло.
type recorder struct {
	headlessUI
	mu     sync.Mutex
	events []string
	seen   chan struct{}
}

func (r *recorder) EventsEmit(_ context.Context, name string, data ...interface{}) {
	b, _ := json.Marshal(data)
	r.mu.Lock()
	r.events = append(r.events, name+string(b))
	r.mu.Unlock()
	select {
	case r.seen <- struct{}{}:
	default:
	}
}

func (r *recorder) wait(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		r.mu.Lock()
		text := strings.Join(r.events, "\n")
		r.mu.Unlock()
		if strings.Contains(text, want) {
			return
		}
		select {
		case <-r.seen:
		case <-timeout:
			t.Fatalf("нет события %q среди:\n%s", want, text)
		}
	}
}

type fakeAuth struct {
	noAuthUI
	captcha func(mode, uri, token string) (string, error)
	creds   func(ctx context.Context, link string) (string, string, []string, error)
}

func (f fakeAuth) SolveCaptcha(m, u, s string) (string, error) { return f.captcha(m, u, s) }
func (f fakeAuth) FetchTurnCreds(ctx, _ context.Context, link string, _ func()) (string, string, []string, error) {
	return f.creds(ctx, link)
}

// thinPair — окно без прав и служба, соединённые настоящим каналом.
func thinPair(t *testing.T, auth AuthUI) (*App, *ServiceHost, *recorder) {
	t.Helper()
	h := testHost(t)
	l, err := control.ListenWithOptions(control.ListenOptions{ServiceMode: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go control.Serve(l, h.Handle)

	rec := &recorder{seen: make(chan struct{}, 1)}
	SetUI(rec)
	SetAuthUI(auth)
	a := NewThinApp(nil)
	a.ctx = context.Background()
	a.svc.retryDelay, a.svc.pollWait = 5*time.Millisecond, 100*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	a.svc.stop = cancel
	a.svc.wg.Add(1)
	go func() { defer a.svc.wg.Done(); a.pumpServiceEvents(ctx) }()
	t.Cleanup(func() { cancel(); a.svc.wg.Wait() })
	rec.wait(t, `state_changed["disconnected",""]`)
	return a, h, rec
}

func TestThinWindowWorksThroughService(t *testing.T) {
	if ServiceAvailable() {
		t.Fatal("службы нет, а окно перешло в тонкий режим")
	}
	a, h, rec := thinPair(t, noAuthUI{})
	if !ServiceAvailable() {
		t.Fatal("окно не видит службу")
	}
	if a.orch != nil {
		t.Fatal("у тонкого окна есть свой туннель")
	}

	if err := a.SaveProfile("alpha", ProfileData{PeerAddr: "192.0.2.1:3478", Password: testPassword, Hashes: []string{testVKHash}}); err != nil {
		t.Fatal(err)
	}
	p, err := a.GetProfile("alpha")
	if err != nil || p.PeerAddr != "192.0.2.1:3478" || p.Password == testPassword || !service.IsMasked(p.Password) {
		t.Fatalf("профиль в окне: %+v, %v", p, err)
	}
	if names := a.ListProfiles(); len(names) != 1 || names[0] != "alpha" {
		t.Fatalf("профили: %v", names)
	}
	if got := a.SetVkAuthMode("teams"); got != "teams" || a.GetVkAuthMode() != "teams" {
		t.Fatalf("режим VK: %q", got)
	}
	if got, err := a.SetObfsMode("video"); err != nil || got != "video" {
		t.Fatalf("маскировка: %q, %v", got, err)
	}
	if err := a.AddExcludeDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if d := a.GetExcludeDomains(); len(d) != 1 || d[0] != "example.com" {
		t.Fatalf("исключения: %v", d)
	}
	if err := a.RemoveExcludeDomain("example.com"); err != nil || len(a.GetExcludeDomains()) != 0 {
		t.Fatalf("последнее исключение не удалено: %v", err)
	}
	if a.IsRunning() {
		t.Fatal("туннель не запускали")
	}
	if err := a.Connect(ConnectParams{Profile: `..\x`}); err == nil {
		t.Fatal("ошибка службы не дошла до окна")
	}

	h.events.EventsEmit(nil, "pipeline_state", pipelineState{Visible: true, Current: stepVK})
	rec.wait(t, `"current":"vk"`)

	// Закрытие окна туннель не трогает.
	h.app.orch.mu.Lock()
	h.app.orch.reconnectPending = true
	h.app.orch.mu.Unlock()
	a.Shutdown(context.Background())
	if !h.app.orch.IsRunning() {
		t.Fatal("закрытие окна остановило туннель службы")
	}
	h.app.orch.Stop()
	if err := a.DeleteProfile("alpha"); err != nil {
		t.Fatal(err)
	}
}

func TestThinWindowSolvesAuthForService(t *testing.T) {
	_, h, _ := thinPair(t, fakeAuth{
		captcha: func(mode, uri, token string) (string, error) {
			if mode != "manual" || uri != "https://example.com/captcha" || token != "session" {
				return "", errors.New("запрос капчи искажён")
			}
			return "success-token", nil
		},
		creds: func(_ context.Context, link string) (string, string, []string, error) {
			switch link {
			case "dead":
				return "", "", nil, &core.CallUnavailableError{Code: 951}
			case "closed":
				return "", "", nil, core.ErrVkAccountAuthCancelled
			}
			return "user", "pass", []string{"192.0.2.1:3478"}, nil
		},
	})
	if tok, err := h.events.SolveCaptcha("manual", "https://example.com/captcha", "session"); err != nil || tok != "success-token" {
		t.Fatalf("капча: %q, %v", tok, err)
	}
	ctx := context.Background()
	u, p, urls, err := h.events.FetchTurnCreds(ctx, nil, "alive", nil)
	if err != nil || u != "user" || p != "pass" || len(urls) != 1 {
		t.Fatalf("креды: %q %q %v %v", u, p, urls, err)
	}
	var dead *core.CallUnavailableError
	if _, _, _, err := h.events.FetchTurnCreds(ctx, nil, "dead", nil); !errors.As(err, &dead) || dead.Code != 951 {
		t.Fatalf("мёртвая ссылка: %v", err)
	}
	if _, _, _, err := h.events.FetchTurnCreds(ctx, nil, "closed", nil); !errors.Is(err, core.ErrVkAccountAuthCancelled) {
		t.Fatalf("закрытое окно: %v", err)
	}
	if r := h.Handle(control.Request{Cmd: control.CmdSubmitAuth, Auth: &control.AuthResult{ID: "чужой", Token: "x"}}); r.OK {
		t.Fatal("ответ на несуществующий запрос принят")
	}
}

// Служба отозвала запрос (туннель остановлен) — окно входа закрывается.
func TestThinWindowDropsWithdrawnAuth(t *testing.T) {
	opened, closed := make(chan struct{}), make(chan struct{})
	_, h, _ := thinPair(t, fakeAuth{creds: func(ctx context.Context, _ string) (string, string, []string, error) {
		close(opened)
		<-ctx.Done()
		close(closed)
		return "", "", nil, ctx.Err()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	go func() { _, _, _, err := h.events.FetchTurnCreds(ctx, nil, "link", nil); res <- err }()
	<-opened
	cancel()
	if err := <-res; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("окно входа осталось открытым")
	}
}

// Окно, открытое при уже поднятом туннеле, событий о подключении не увидит:
// состояние ему даёт снимок.
func TestLateWindowGetsCurrentState(t *testing.T) {
	a, h, rec := thinPair(t, noAuthUI{})
	if st := a.GetCurrentState(); st.State != "disconnected" || !st.Service || st.Profile != "" || st.Update.State != "idle" {
		t.Fatalf("туннель не поднят: %+v", st)
	}
	saveTestProfile(t, h, "alpha")
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto"})
	sess := &coreSession{c: &core.Core{}, params: ConnectParams{Profile: "alpha"}}
	sess.wasUp.Store(true)
	setSession := func(s *coreSession) {
		h.app.orch.mu.Lock()
		h.app.orch.sess = s
		h.app.orch.mu.Unlock()
	}
	setSession(sess)
	defer setSession(nil)
	if st := a.GetCurrentState(); st.State != "running" || st.Profile != "alpha" {
		t.Fatalf("туннель поднят: %+v", st)
	}

	// Обновление, начатое до открытия окна.
	h.updateMu.Lock()
	if st := a.GetCurrentState(); st.Update.State != "applying" {
		t.Fatalf("обновление идёт: %+v", st.Update)
	}
	h.updateMu.Unlock()

	// Потерянное событие восполняет опрос.
	a.svc.statusPoll = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.pollServiceStatus(ctx) }()
	defer func() { cancel(); <-done }()
	rec.wait(t, `state_changed["running",""]`)
	setSession(nil)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if s, _ := a.svc.shownState(); s == "disconnected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("окно не узнало об отключении")
		}
	}
}

// Служба открыла канал, но ещё загружается: start ждёт её готовности.
func TestThinWindowWaitsForReadyService(t *testing.T) {
	var ready atomic.Bool
	var early atomic.Int32
	started := make(chan string, 1)
	a := NewThinApp(nil)
	a.ctx = context.Background()
	a.svc.retryDelay = time.Millisecond
	a.svc.callFn = func(r control.Request, _ time.Duration) (control.Response, error) {
		switch {
		case r.Cmd == control.CmdPingService:
			return control.Response{OK: true, Service: &control.ServiceInfo{Ready: ready.Load()}}, nil
		case !ready.Load():
			early.Add(1)
			return control.Response{Error: "служба запускается"}, nil
		}
		started <- r.Cmd + ":" + r.Profile
		return control.Response{OK: true}, nil
	}
	time.AfterFunc(50*time.Millisecond, func() { ready.Store(true) })
	a.startThroughService(context.Background(), "alpha")
	select {
	case got := <-started:
		if got != "start:alpha" || early.Load() != 0 {
			t.Fatalf("%s, команд до готовности: %d", got, early.Load())
		}
	default:
		t.Fatal("start не отправлен")
	}
}

// Кнопка «Обновить» не снимает карантин и показывает его причину.
func TestWindowUpdateRespectsQuarantine(t *testing.T) {
	a, h, _ := thinPair(t, noAuthUI{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v99.0.0.1","assets":[]}`))
	}))
	defer srv.Close()
	h.app.updateCfg.APIBase = srv.URL
	h.cfg.RequestRestart = func() { t.Error("служба перезапускается") }
	const state = `{"active":"builtin","quarantined_versions":{"99.0.0.1":"process exited with code 3"}}`
	if err := os.WriteFile(h.cfg.Tx.StateFile, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined := func() bool {
		st, err := h.cfg.Tx.State()
		if err != nil {
			t.Fatal(err)
		}
		return st.QuarantinedVersions["99.0.0.1"] != ""
	}
	if err := a.InstallUpdate(false); err == nil || !strings.Contains(err.Error(), "code 3") || !quarantined() {
		t.Fatalf("err = %v, в карантине: %v", err, quarantined())
	}
	// Явный повтор (wdtt update apply --force) карантин снимает.
	if r := h.Handle(control.Request{Cmd: control.CmdApplyUpdate, Force: true}); r.OK || quarantined() {
		t.Fatalf("повтор: %+v, в карантине: %v", r, quarantined())
	}
}

// Явное «Отключить» во время проверки новой версии сильнее указания
// супервизора восстановить туннель.
func TestRestoreHonoursUserStop(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	restoring := func() bool {
		h.restoreMu.Lock()
		defer h.restoreMu.Unlock()
		return h.stopRetry != nil
	}
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStop}))
	h.Start(true, "alpha")
	if restoring() {
		t.Fatal("туннель поднимается вопреки отключению")
	}
	h.connectMu.Lock() // сама попытка подключения не нужна
	if err := h.cfg.Layout.SaveDesired(service.Desired{}); err != nil {
		t.Fatal(err)
	}
	h.Start(true, "alpha")
	if !restoring() {
		t.Fatal("указание супервизора не выполнено")
	}
	for locked := false; !locked; time.Sleep(time.Millisecond) { // горутина дошла до connectMu
		h.app.dnsLockMu.Lock()
		locked = h.app.unlockDNS != nil
		h.app.dnsLockMu.Unlock()
	}
	h.cancelRestore()
	h.connectMu.Unlock()
}
