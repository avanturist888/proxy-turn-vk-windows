//go:build windows

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
	"wg-turn-client/wdttcore/failover"
)

// stubSessions подменяет запуск ядра: сессия поднимается сразу, если up(p), и
// завершается, когда её останавливают.
func stubSessions(o *Orchestrator, up func(p ConnectParams) bool) *atomic.Int32 {
	launches := &atomic.Int32{}
	o.launchFn = func(p ConnectParams, isReconnect bool) (*coreSession, error) {
		launches.Add(1)
		s := &coreSession{c: &core.Core{}, params: p, done: make(chan struct{}), lw: &wailsLogWriter{}, isReconnect: isReconnect}
		if up(p) {
			s.wasUp.Store(true)
			s.upAt.Store(time.Now().Unix())
		}
		go func() {
			for !s.userStop.Load() {
				time.Sleep(time.Millisecond)
			}
			close(s.done)
		}()
		return s, nil
	}
	return launches
}

func TestActivateReplacesSessionAndHonoursDeadline(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	var teardowns atomic.Int32
	stubTeardown(t, time.Second, func() { teardowns.Add(1) })
	o := NewOrchestrator(context.Background(), nil)
	launches := stubSessions(o, func(p ConnectParams) bool { return p.Profile != "dead" })

	for _, name := range []string{"a", "b"} {
		if err := o.activate(context.Background(), ConnectParams{Profile: name, AutoReconnect: true}, true); err != nil {
			t.Fatal(err)
		}
		if o.sess == nil || o.sess.params.Profile != name || o.sess.params.AutoReconnect {
			t.Fatalf("сессия: %+v", o.sess)
		}
	}
	if launches.Load() != 2 || teardowns.Load() < 2 {
		t.Fatalf("запусков %d, снятий %d", launches.Load(), teardowns.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := o.activate(ctx, ConnectParams{Profile: "dead"}, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("молчащий сервер: %v", err)
	}
	if o.IsRunning() {
		t.Fatal("после отказа осталась сессия")
	}
}

func failoverOf(t *testing.T, h *ServiceHost, params string) (control.FailoverStatus, control.Response) {
	t.Helper()
	r := h.Handle(control.Request{Cmd: control.CmdFailover, Params: json.RawMessage(params)})
	var st control.FailoverStatus
	if r.OK {
		if err := json.Unmarshal(r.Data, &st); err != nil {
			t.Fatal(err)
		}
	}
	return st, r
}

func TestFailoverSettingsAreValidated(t *testing.T) {
	h := testHost(t)
	h.failover.olcrtc.deps.Home = t.TempDir() // программы здесь нет
	saveTestProfile(t, h, "alpha")
	saveTestProfile(t, h, "beta")

	st, r := failoverOf(t, h, "")
	mustOK(t, r)
	if len(st.Entries) != 0 || st.Fallback || st.Running || st.FallbackError == "" {
		t.Fatalf("по умолчанию: %+v", st)
	}
	st, r = failoverOf(t, h, `{"entries":["beta"],"home":"C:\\evil","binary":"evil.exe"}`)
	mustOK(t, r)
	if !slices.Equal(st.Entries, []string{"beta"}) {
		t.Fatalf("после настройки: %+v", st)
	}
	if b, _ := os.ReadFile(failoverSettingsPath()); strings.Contains(string(b), "evil") {
		t.Fatalf("путь от клиента сохранён: %s", b)
	}
	for _, bad := range []string{
		`{"entries":["..\\x"]}`, `{"entries":["нет такого"]}`, `{"entries":["beta","BETA"]}`, `{"entries":["beta","beta"]}`,
		`{"fallback":true}`, // программа не установлена
		`[]`,
	} {
		if _, r := failoverOf(t, h, bad); r.OK {
			t.Errorf("принято %s", bad)
		}
	}
	if st, _ = failoverOf(t, h, ""); !slices.Equal(st.Entries, []string{"beta"}) || st.Fallback {
		t.Fatalf("отклонённый запрос изменил настройки: %+v", st)
	}
	if st, r = failoverOf(t, h, `{"entries":[]}`); !r.OK || len(st.Entries) != 0 {
		t.Fatalf("очистка: %+v %s", st, r.Error)
	}
}

// Команды службы ведут подключение через переключатель, если он настроен.
func TestServiceConnectsThroughFailover(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	saveTestProfile(t, h, "beta")
	stubSessions(h.app.orch, func(p ConnectParams) bool { return p.Profile == "beta" })
	h.failover.network = func() string { return "net" }
	h.failover.newExitProbe = func(string) func(context.Context) error { return func(context.Context) error { return nil } }
	h.app.orch.rememberParams(ConnectParams{Profile: "beta", CaptchaMode: "auto", AutoWG: true})
	_, r := failoverOf(t, h, `{"entries":["alpha"]}`)
	mustOK(t, r)

	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStart, Profile: "beta"}))
	var st control.FailoverStatus
	for deadline := time.Now().Add(5 * time.Second); st.Entry != "beta" || st.Carrier != control.CarrierVK; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("не подключилось: %+v", st)
		}
		st, _ = failoverOf(t, h, "")
	}
	if !st.Running || !st.Healthy || st.LastSwitch == nil || st.LastSwitch.To != "beta" {
		t.Fatalf("состояние: %+v", st)
	}
	if s := h.status(); s.Carrier != control.CarrierVK || s.Profile != "beta" {
		t.Fatalf("status: %+v", s)
	}
	if r := h.Handle(control.Request{Cmd: control.CmdSelect, Profile: "alpha"}); r.OK {
		t.Error("выбор сервера при работающем подключении")
	}
	if _, r := failoverOf(t, h, `{"entries":["alpha"]}`); !strings.Contains(r.Message, "reconnect") {
		t.Errorf("нет подсказки о применении: %q", r.Message)
	}

	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStop}))
	if h.failover.IsRunning() || h.status().State != control.StateDisconnected || h.app.orch.managed.Load() {
		t.Fatalf("после отключения: %+v", h.status())
	}
	if d := h.cfg.Layout.LoadDesired(); !d.UserStopped {
		t.Fatalf("просьба пользователя: %+v", d)
	}
}

// leaveReserve оставляет следы резервного носителя от упавшей службы: откат не
// удаётся, пока не вызвана release. Возвращает и счётчик попыток.
func leaveReserve(t *testing.T, h *ServiceHost) (release func(), tries *atomic.Int32) {
	t.Helper()
	c := h.failover.olcrtc
	if err := os.MkdirAll(c.deps.Data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.journal(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var released atomic.Bool
	tries = &atomic.Int32{}
	c.deps.Verify = func(string, ...string) error { return nil }
	c.deps.AdapterPresent = func() bool { return !released.Load() }
	c.deps.Run = func(context.Context, string, []string) error {
		defer tries.Add(1)
		if !released.Load() {
			return errors.New("адаптер ещё занят")
		}
		return os.Remove(c.journal())
	}
	return func() { released.Store(true) }, tries
}

// Пока резервный носитель от прошлого запуска не снят, туннель VK не
// поднимается ни одной командой — с переключателем и без него.
func TestLeftoverReserveBlocksVK(t *testing.T) {
	for name, entries := range map[string]string{"без переключателя": `{"entries":[]}`, "с запасным сервером": `{"entries":["beta"]}`} {
		t.Run(name, func(t *testing.T) {
			h := testHost(t)
			saveTestProfile(t, h, "alpha")
			saveTestProfile(t, h, "beta")
			launches := stubSessions(h.app.orch, func(ConnectParams) bool { return true })
			h.failover.network = func() string { return "net" }
			h.failover.newExitProbe = func(string) func(context.Context) error { return func(context.Context) error { return nil } }
			h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", AutoWG: true})
			_, r := failoverOf(t, h, entries)
			mustOK(t, r)
			release, _ := leaveReserve(t, h)

			if err := h.failover.Cleanup(); !errors.Is(err, errReserveLeft) {
				t.Fatalf("Cleanup = %v", err)
			}
			for _, cmd := range []string{control.CmdStart, control.CmdSwitch, control.CmdReconnect} {
				if r := h.Handle(control.Request{Cmd: cmd, Profile: "alpha"}); r.OK || !strings.Contains(r.Error, errReserveLeft.Error()) {
					t.Errorf("%s: %+v", cmd, r)
				}
			}
			if err := h.failover.ConnectPersistent("alpha"); !errors.Is(err, errReserveLeft) {
				t.Errorf("ConnectPersistent = %v", err)
			}
			if h.failover.Stop() {
				t.Error("отключение подтверждено при живом резервном носителе")
			}
			if n := launches.Load(); n != 0 || h.failover.IsRunning() {
				t.Fatalf("запусков VK: %d", n)
			}

			release()
			mustOK(t, h.Handle(control.Request{Cmd: control.CmdStart, Profile: "alpha"}))
			for deadline := time.Now().Add(5 * time.Second); launches.Load() == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("после снятия резервного носителя VK не запущен")
				}
			}
			mustOK(t, h.Handle(control.Request{Cmd: control.CmdStop}))
		})
	}
}

// Восстановление туннеля при запуске службы ждёт снятия и подключается само.
func TestRestoreWaitsForLeftoverReserve(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	launches := stubSessions(h.app.orch, func(ConnectParams) bool { return true })
	release, tries := leaveReserve(t, h)
	h.restoreTunnel("alpha")
	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	wait("снятие не повторяется", func() bool { return tries.Load() >= 2 })
	if n := launches.Load(); n != 0 {
		t.Fatalf("запусков VK: %d", n)
	}
	release()
	wait("туннель не восстановлен", func() bool { return launches.Load() > 0 })
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStop}))
}

// Настоящий канал, к которому службе отказано в доступе: снятие носителя его
// не ждёт.
func TestOlcRTCStopWithDeniedPipe(t *testing.T) {
	deps := defaultOlcRTCDeps(t.TempDir(), func() {})
	deps.AdapterPresent = func() bool { return false }
	c := newOlcRTCCarrier(deps)
	pipe := newOlcRTCPipe()
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;GA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	name, _ := windows.UTF16PtrFromString(pipe)
	h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	putFile(t, c.pipeFile(), pipe)
	started := time.Now()
	if err := c.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("снятие ждало чужой канал %s", took)
	}
}

// Имя сервера сохраняется так, как называется профиль.
func TestFailoverEntriesUseProfileNames(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "Alpha")
	st, r := failoverOf(t, h, `{"entries":["aLPHA"]}`)
	mustOK(t, r)
	if !slices.Equal(st.Entries, []string{"Alpha"}) {
		t.Fatalf("серверы: %v", st.Entries)
	}
}

// Секрет, попавший в текст ошибки, клиенту не показывается.
func TestFailoverStatusHidesSecrets(t *testing.T) {
	h := testHost(t)
	saveTestProfile(t, h, "alpha")
	saveTestProfile(t, h, "beta")
	leak := errors.New("отказ для " + testPassword)
	h.failover.olcrtc.deps.Verify = func(string, ...string) error { return leak }
	stubSessions(h.app.orch, func(ConnectParams) bool { return true })
	h.failover.network = func() string { return "net" }
	var broken atomic.Bool
	h.failover.newExitProbe = func(string) func(context.Context) error {
		return func(context.Context) error {
			if broken.Load() {
				return leak
			}
			return nil
		}
	}
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", AutoWG: true})
	_, r := failoverOf(t, h, `{"entries":["beta"]}`)
	mustOK(t, r)
	mustOK(t, h.Handle(control.Request{Cmd: control.CmdStart, Profile: "alpha"}))
	defer h.failover.Stop()

	wait := func(what string, ok func(control.FailoverStatus) bool) (st control.FailoverStatus) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if st, _ = failoverOf(t, h, ""); ok(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v", what, st)
			}
		}
	}
	wait("не подключилось", func(st control.FailoverStatus) bool { return st.Entry == "alpha" })
	broken.Store(true)
	run := h.failover.current()
	run.onEvent(failover.Event{Kind: failover.EventFailed, From: control.CarrierVK, Err: leak})
	run.onEvent(failover.Event{Kind: failover.EventSwitched, From: control.CarrierVK, To: control.CarrierOlcRTC})
	st := wait("ошибка не показана", func(st control.FailoverStatus) bool { return st.Problem != "" })
	if st.FallbackError == "" || st.LastSwitch == nil || st.LastSwitch.Reason == "" {
		t.Fatalf("состояние: %+v", st)
	}
	if b := string(params(t, st)); strings.Contains(b, testPassword) || strings.Count(b, "***") != 3 {
		t.Fatalf("ответ: %s", b)
	}
	// Ошибка команды, которую выполняет само приложение.
	if r := h.Handle(control.Request{Cmd: control.CmdSwitch, Profile: testPassword}); r.OK || strings.Contains(r.Error, testPassword) {
		t.Fatalf("switch: %+v", r)
	}
}

// Набор вручную и набор из подписанного конфига не смешиваются.
func TestFailoverConfigureKeepsManaged(t *testing.T) {
	h := testHost(t)
	h.failover.olcrtc.deps.Verify = func(string, ...string) error { return nil }
	if err := os.MkdirAll(h.failover.olcrtc.deps.Data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.failover.olcrtc.clientConfig(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alpha", "beta", "manual"} {
		saveTestProfile(t, h, name)
	}
	s := failoverSettings{}
	s.setManaged([]string{"alpha", "beta"}, true)
	if err := saveFailoverSettings(s); err != nil {
		t.Fatal(err)
	}
	_, r := failoverOf(t, h, `{"entries":["manual","alpha"],"fallback":true}`)
	mustOK(t, r)
	s = loadFailoverSettings()
	if !slices.Equal(s.ManagedEntries, []string{"alpha"}) || !s.Fallback || s.ManagedFallback {
		t.Fatalf("после ручной настройки: %+v", s)
	}
	s.setManaged([]string{"beta"}, false)
	if !slices.Equal(s.Entries, []string{"beta", "manual"}) || !s.Fallback {
		t.Fatalf("после нового конфига: %+v", s)
	}
}

// Диск временно отказал: маршрут записывается при следующей установке.
func TestRouteJournalWriterReportsFailure(t *testing.T) {
	l := service.Layout{Root: t.TempDir(), Isolated: true}
	w := newRouteJournalWriter(l.Routes())
	if err := os.Mkdir(l.RoutesFile(), 0o700); err != nil { // на месте файла — папка
		t.Fatal(err)
	}
	if err := w.add("198.51.100.1", "192.0.2.1"); err == nil {
		t.Fatal("отказ записи не замечен")
	}
	if err := os.Remove(l.RoutesFile()); err != nil {
		t.Fatal(err)
	}
	if err := w.add("198.51.100.1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(l.RoutesFile()); !strings.Contains(string(b), "198.51.100.1") {
		t.Fatalf("журнал: %s", b)
	}
}

// Маршрут на диске раньше, чем в системе; вычёркивается после удаления, а
// оставшееся после сбоя убирает супервизор.
func TestRouteJournalWriter(t *testing.T) {
	stubDNSLock(t, nil)
	stubTeardown(t, time.Second, func() {})
	t.Setenv("APPDATA", t.TempDir())
	t.Cleanup(func() {
		core.SetRouteJournalHook(nil, nil)
		core.SetTokenDir("")
		control.SetConfigDir("")
		SetUI(nil)
		SetAuthUI(nil)
	})
	// Каталог временный, но служба считает его установленным. Start не
	// вызывается, поэтому DNS и маршруты машины не затрагиваются.
	l := service.Layout{Root: t.TempDir(), Isolated: true}
	if err := l.Secure(); err != nil {
		t.Fatal(err)
	}
	if h := NewServiceHost(ServiceHostConfig{Layout: l, Slot: updater.BuiltinVersion}); h.routes != nil {
		t.Fatal("изолированный прогон ведёт журнал маршрутов")
	}
	l.Isolated = false
	h := NewServiceHost(ServiceHostConfig{Layout: l, Slot: updater.BuiltinVersion})
	if h.routes == nil {
		t.Fatal("служба не ведёт журнал маршрутов")
	}

	journal := func() string { b, _ := os.ReadFile(l.RoutesFile()); return string(b) }
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if err := h.routes.add(ip, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.routes.add("не адрес", "192.0.2.1"); err == nil {
		t.Error("принят недопустимый адрес")
	}
	if j := journal(); !strings.Contains(j, "198.51.100.1") || !strings.Contains(j, "198.51.100.2") {
		t.Fatalf("журнал после добавления: %s", j)
	}
	h.routes.remove("198.51.100.1", "192.0.2.1")
	h.routes.remove("198.51.100.2", "192.0.2.1")
	if err := h.routes.add("198.51.100.2", "192.0.2.1"); err != nil { // поставлен снова до вычёркивания
		t.Fatal(err)
	}
	h.routes.flush()
	if j := journal(); strings.Contains(j, "198.51.100.1") || !strings.Contains(j, "198.51.100.2") {
		t.Fatalf("журнал после удаления: %s", j)
	}
	var left []netip.Addr
	if _, err := l.Routes().Recover(func(r service.HostRoute) (bool, error) { left = append(left, r.Dest); return true, nil }); err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0] != netip.MustParseAddr("198.51.100.2") {
		t.Fatalf("после сбоя убрано %v", left)
	}
}
