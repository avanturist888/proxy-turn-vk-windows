//go:build windows

package backend

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"wg-turn-client/core"
)

func TestPipelineVKAuthWaitPausesTimeout(t *testing.T) {
	o, pc, stopped := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wrap_ready"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_auth_wait"})

	timerOff := func() bool {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		return pc.timer == nil
	}
	st := pipelineSnapshot(pc)
	if st.Current != stepVK || !hasStep(st, stepDNS) || !timerOff() {
		t.Fatalf("vk_auth_wait must hold vk without timeout: current=%s completed=%v timerOff=%v", st.Current, st.Completed, timerOff())
	}
	// Повтор попытки (vk_start, captcha → vk) не взводит таймер снова.
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "captcha_wait"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})
	if !timerOff() {
		t.Fatal("stage timer must stay off while waiting for VK login")
	}

	for _, name := range []string{"vk_creds_ok", "turn_allocated", "dtls_ok", "worker_ready", "wg_up"} {
		o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: name})
	}
	st = pipelineSnapshot(pc)
	if st.Failed != nil || st.Current != stepDone || !hasStep(st, stepVK) || !hasStep(st, stepWG) {
		t.Fatalf("expected pipeline done after login, got current=%s failed=%v completed=%v", st.Current, st.Failed, st.Completed)
	}
	select {
	case <-stopped:
		t.Fatal("session must not be stopped")
	default:
	}
}

func TestPipelineVKAuthWaitIgnoredAfterCreds(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	before := pipelineSnapshot(pc)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_auth_wait"})
	if after := pipelineSnapshot(pc); after.Current != before.Current {
		t.Fatalf("login of a later group must not roll the pipeline back: %s -> %s", before.Current, after.Current)
	}
}

func TestSwitchParamsUsesCurrentVkAuthMode(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	if dir, _ := os.UserConfigDir(); dir != os.Getenv("APPDATA") {
		t.Fatalf("конфиг не изолирован: %s", dir)
	}
	prev := core.GetVkAuthMode()
	t.Cleanup(func() { core.SetVkAuthMode(prev) })

	base := ConnectParams{Profile: "alpha", CaptchaMode: "auto", VkAuthMode: "anonymous", Hashes: []string{"h"}}
	core.SetVkAuthMode("account")
	if p := switchParams(base, "beta"); p.VkAuthMode != "account" || p.Profile != "beta" {
		t.Fatalf("expected current mode account on beta, got mode=%q profile=%q", p.VkAuthMode, p.Profile)
	}
	core.SetVkAuthMode("anonymous")
	base.VkAuthMode = "account"
	if p := switchParams(base, "alpha"); p.VkAuthMode != "anonymous" {
		t.Fatalf("stale last_connect mode must not win, got %q", p.VkAuthMode)
	}
}

func TestReconnectParamsUseCurrentVkAuthMode(t *testing.T) {
	prev := core.GetVkAuthMode()
	prevPerHash := core.GetAccountWorkersPerHash()
	t.Cleanup(func() {
		core.SetVkAuthMode(prev)
		core.SetAccountWorkersPerHash(prevPerHash)
	})
	// Сессия упала в режиме «аноним», пользователь уже включил «Аккаунт» и выбрал 10/ссылку.
	saved := ConnectParams{Profile: "alpha", VkAuthMode: "anonymous", AccountWorkersPerHash: 8, AutoReconnect: true}
	core.SetVkAuthMode("account")
	core.SetAccountWorkersPerHash(10)
	if p := withCurrentVkAuthMode(saved); p.VkAuthMode != "account" || p.AccountWorkersPerHash != 10 || p.Profile != "alpha" || !p.AutoReconnect {
		t.Fatalf("reconnect must use the current mode and per-hash limit, got %+v", p)
	}
}

func TestAccountWorkersPerHashPersistedInStore(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	prevMode := core.GetVkAuthMode()
	prevPerHash := core.GetAccountWorkersPerHash()
	t.Cleanup(func() {
		core.SetVkAuthMode(prevMode)
		core.SetAccountWorkersPerHash(prevPerHash)
	})

	app := &App{store: NewStore()}
	if got := app.SetAccountWorkersPerHash(10); got != 10 {
		t.Fatalf("SetAccountWorkersPerHash(10) = %d, want 10", got)
	}
	if got := app.GetAccountWorkersPerHash(); got != 10 {
		t.Fatalf("GetAccountWorkersPerHash() = %d, want 10", got)
	}
	// Повторная загрузка настроек с диска восстанавливает выбранный лимит.
	core.SetAccountWorkersPerHash(8)
	app2 := &App{store: NewStore()}
	app2.restoreSettings()
	if got := core.GetAccountWorkersPerHash(); got != 10 {
		t.Fatalf("restoreSettings did not restore AccountWorkersPerHash=10, got %d", got)
	}
}

func TestTeamsAndObfsModePersistedAndPropagated(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	prevMode := core.GetVkAuthMode()
	prevObfs := core.GetObfsMode()
	t.Cleanup(func() {
		core.SetVkAuthMode(prevMode)
		core.SetObfsMode(prevObfs)
		core.SetTeamsCacheFile("")
	})

	app := &App{store: NewStore()}
	if got := app.GetObfsMode(); got != "unified" {
		t.Fatalf("default ObfsMode = %q, want unified", got)
	}
	if got := app.SetVkAuthMode("teams"); got != "teams" {
		t.Fatalf("SetVkAuthMode(teams) = %q", got)
	}
	if got, err := app.SetObfsMode("video"); err != nil || got != "video" {
		t.Fatalf("SetObfsMode(video) = (%q, %v), want (video, nil)", got, err)
	}

	core.SetVkAuthMode("anonymous")
	core.SetObfsMode("audio")
	app2 := &App{store: NewStore()}
	app2.restoreSettings()
	if got := core.GetVkAuthMode(); got != "teams" {
		t.Fatalf("restoreSettings VkAuthMode = %q, want teams", got)
	}
	if got := core.GetObfsMode(); got != "video" {
		t.Fatalf("restoreSettings ObfsMode = %q, want video", got)
	}

	// Teams connect params with empty Hashes must NOT be treated as selectionOnly.
	teamsParams := ConnectParams{Profile: "alpha", CaptchaMode: "auto", VkAuthMode: "teams", ObfsMode: "audio"}
	if selectionOnly(teamsParams) {
		t.Fatal("teams ConnectParams with empty Hashes must not be selectionOnly")
	}
	updated := withCurrentVkAuthMode(teamsParams)
	if updated.VkAuthMode != "teams" || updated.ObfsMode != "video" {
		t.Fatalf("withCurrentVkAuthMode = %+v, want teams + video", updated)
	}
}

func TestSetObfsModeWriteFailurePreservesProcessValue(t *testing.T) {
	// Place a regular file where APPDATA/wdtt directory should be created so
	// Store.UpdateSettings fails deterministically.
	blockerDir := t.TempDir()
	blockerFile := blockerDir + string(os.PathSeparator) + "wdtt"
	if err := os.WriteFile(blockerFile, []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPDATA", blockerDir)

	prevObfs := core.GetObfsMode()
	t.Cleanup(func() { core.SetObfsMode(prevObfs) })
	core.SetObfsMode("unified")

	app := &App{store: NewStore()}
	if got, err := app.SetObfsMode("video"); err == nil {
		t.Fatalf("expected write failure, got (%q, nil)", got)
	}
	if got := core.GetObfsMode(); got != "unified" {
		t.Fatalf("process ObfsMode mutated on write failure: got %q, want unified", got)
	}
	if got := app.GetObfsMode(); got != "unified" {
		t.Fatalf("stored ObfsMode mutated on write failure: got %q, want unified", got)
	}
}

func TestPipelineTeamsColdStartupExceeding30sSucceedsAndRemainsBounded(t *testing.T) {
	if got := defaultStepTimeout(stepVK, "teams"); got != core.TeamsInitialCredsTimeout {
		t.Fatalf("defaultStepTimeout(stepVK, teams) = %v, want %v", got, core.TeamsInitialCredsTimeout)
	}
	if got := defaultStepTimeout(stepDNS, "teams"); got != core.TeamsInitialCredsTimeout {
		t.Fatalf("defaultStepTimeout(stepDNS, teams) = %v, want %v", got, core.TeamsInitialCredsTimeout)
	}
	if got := defaultStepTimeout(stepVK, "anonymous"); got != 30*time.Second {
		t.Fatalf("defaultStepTimeout(stepVK, anonymous) = %v, want 30s", got)
	}

	// Scale 1s -> 2ms so 30s = 60ms, 5 x 7s = 35s = 70ms (>30s), 120s = 240ms.
	const scale = 2 * time.Millisecond
	scaledTimeout := func(step connectionStep, mode string) time.Duration {
		return time.Duration(defaultStepTimeout(step, mode)/time.Second) * scale
	}

	// Case 1: 5 sequential Teams requests totaling 35s-scaled (>30s non-Teams timer) succeed.
	stopped := make(chan struct{}, 1)
	pc := newPipelineControllerForMode(func() { stopped <- struct{}{} }, "teams")
	pc.emit = func(context.Context, string, ...interface{}) {}
	pc.stepTimeout = scaledTimeout
	t.Cleanup(pc.close)
	o := &Orchestrator{appCtx: context.Background(), pipeline: pc}

	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wrap_ready"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})

	if st := pipelineSnapshot(pc); st.Current != stepVK || !hasStep(st, stepDNS) {
		t.Fatalf("Teams fetch must enter stepVK, got current=%s completed=%v", st.Current, st.Completed)
	}
	for req := 0; req < 5; req++ {
		time.Sleep(7 * scale) // 5 x 7s-scaled = 35s-scaled > 30s-scaled
	}
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	st := pipelineSnapshot(pc)
	if st.Failed != nil || !hasStep(st, stepVK) || st.Current != stepTurn {
		t.Fatalf("slow Teams fetch (>30s-scaled) failed prematurely: current=%s failed=%v completed=%v", st.Current, st.Failed, st.Completed)
	}
	select {
	case <-stopped:
		t.Fatal("Teams session must not stop when total fetch exceeds 30s but stays within 120s")
	default:
	}

	// Case 2: Teams stage still has a bounded deadline (times out past 120s-scaled).
	stopped2 := make(chan struct{}, 1)
	pc2 := newPipelineControllerForMode(func() { stopped2 <- struct{}{} }, "teams")
	pc2.emit = func(context.Context, string, ...interface{}) {}
	pc2.stepTimeout = scaledTimeout
	t.Cleanup(pc2.close)
	o2 := &Orchestrator{appCtx: context.Background(), pipeline: pc2}

	o2.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o2.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})

	select {
	case <-stopped2:
	case <-time.After(2 * time.Second):
		t.Fatal("Teams pipeline stepVK must remain bounded and time out when fetch stalls")
	}
	st2 := pipelineSnapshot(pc2)
	if st2.Failed == nil || *st2.Failed != string(stepVK) || !st2.TimedOut {
		t.Fatalf("expected bounded stepVK timeout, got failed=%v timedOut=%v", st2.Failed, st2.TimedOut)
	}
}

func pipelineTimerOff(pc *pipelineController) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.timer == nil
}

// waitingAuthUI — окно VK занято: получение кредов ждёт отмены.
type waitingAuthUI struct{ noAuthUI }

func (waitingAuthUI) FetchTurnCreds(ctx, _ context.Context, _ string, _ func()) (string, string, []string, error) {
	<-ctx.Done()
	return "", "", nil, ctx.Err()
}

// Сценарий A: окно VK занято (пользователь уже входит через «Войти в VK»),
// ядро ждёт его на начальном подключении — 30-секундный таймер этапа не
// должен оборвать сессию, пока идёт ожидание.
func TestVkAccountFetchWaitingForWindowHoldsPipeline(t *testing.T) {
	SetAuthUI(waitingAuthUI{})
	t.Cleanup(func() { SetAuthUI(nil) })
	o, pc, stopped := testPipeline(t)
	o.appCtx = nil

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := o.fetchVkAccountCreds(ctx, "testhash")
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for o.vkAuthInFlight.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("fetch did not start")
		}
		time.Sleep(time.Millisecond)
	}
	// События ядра могут прийти позже начала ожидания — таймер не взводится.
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})
	st := pipelineSnapshot(pc)
	if st.Current != stepVK || !pipelineTimerOff(pc) || st.Failed != nil {
		t.Fatalf("waiting for the VK window must hold VK without timeout: current=%s timerOff=%v failed=%v", st.Current, pipelineTimerOff(pc), st.Failed)
	}

	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if n := o.vkAuthInFlight.Load(); n != 0 {
		t.Fatalf("in-flight counter must drop to 0, got %d", n)
	}
	// Креды не пришли — этап VK снова под обычным таймером.
	if pipelineTimerOff(pc) {
		t.Fatal("stage timer must be re-armed after the VK auth attempt ends without creds")
	}
	select {
	case <-stopped:
		t.Fatal("session must not be stopped")
	default:
	}
}

func TestVkAuthInFlightCountsOverlappingFetches(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.beginVKAuth()
	o.beginVKAuth()
	o.endVKAuth()
	if !pipelineTimerOff(pc) || o.vkAuthInFlight.Load() != 1 {
		t.Fatalf("one fetch still waits: timer must stay off (inFlight=%d)", o.vkAuthInFlight.Load())
	}
	o.endVKAuth()
	if pipelineTimerOff(pc) || o.vkAuthInFlight.Load() != 0 {
		t.Fatalf("all fetches ended: timer must be re-armed (inFlight=%d)", o.vkAuthInFlight.Load())
	}
	// Успех: vk_creds_ok двигает схему дальше, этап VK пройден.
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	if st := pipelineSnapshot(pc); !hasStep(st, stepVK) || st.Current == stepVK {
		t.Fatalf("vk_creds_ok must complete VK: current=%s completed=%v", st.Current, st.Completed)
	}
	// После завершения этапа ожидание кредов (обновление) схему не откатывает.
	o.beginVKAuth()
	if st := pipelineSnapshot(pc); st.Current == stepVK {
		t.Fatal("refresh after VK step must not roll the pipeline back")
	}
	o.endVKAuth()
}

// Сценарий B: фоновое обновление кредов аккаунта при упавших воркерах —
// watchdog не перезапускает сессию, пока идёт вход, и перезапускает после.
func TestTunnelWatchdogPausesDuringVkAuth(t *testing.T) {
	var wd tunnelWatchdog
	now := time.Unix(1_700_000_000, 0)
	tick := func(active int32, auth bool) bool {
		now = now.Add(watchdogInterval)
		restart, _ := wd.check(now, true, active, auth)
		return restart
	}
	for i := 0; i < int(5*time.Minute/watchdogInterval); i++ {
		if tick(0, true) {
			t.Fatalf("watchdog must not restart while VK auth is in flight (tick %d)", i)
		}
	}
	// Вход закончился, воркеров всё ещё нет — отсчёт с нуля.
	restarted := -1
	for i := 0; i < int(2*tunnelDownRestartAfter/watchdogInterval); i++ {
		if tick(0, false) {
			restarted = i
			break
		}
	}
	if restarted < 0 {
		t.Fatal("watchdog must restart once VK auth ended and workers stay down")
	}
	if elapsed := time.Duration(restarted) * watchdogInterval; elapsed < tunnelDownRestartAfter {
		t.Fatalf("restart after %v, must count from the end of VK auth (%v)", elapsed, tunnelDownRestartAfter)
	}

	// Живые воркеры и ещё не поднятый туннель отсчёт тоже сбрасывают.
	wd = tunnelWatchdog{}
	for i := 0; i < 100; i++ {
		if tick(1, false) {
			t.Fatal("live workers: no restart")
		}
		if restart, _ := wd.check(now, false, 0, false); restart {
			t.Fatal("tunnel never up: no restart")
		}
	}
}

// Регрессия порядка запуска: группа успела вызвать beginVKAuth до установки
// o.pipeline в launch, затем пришёл pipeline_start. Таймер DNS не должен
// взвестись и оборвать вход через 30 с.
func TestBeginVKAuthBeforePipelineInstallHoldsPipelineStart(t *testing.T) {
	var stopped atomic.Bool
	o := &Orchestrator{}
	o.beginVKAuth()

	pc := newPipelineController(func() { stopped.Store(true) })
	pc.emit = func(context.Context, string, ...interface{}) {}
	t.Cleanup(pc.close)
	o.installPipeline(pc)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})

	pc.mu.Lock()
	step, armed := pc.state.Current, pc.timer != nil
	pc.mu.Unlock()
	if step != stepVK || armed {
		t.Fatalf("expected stepVK with disarmed timer, got step=%s armed=%v", step, armed)
	}
	if stopped.Load() {
		t.Fatal("pipeline must not stop while VK auth is in flight")
	}

	o.endVKAuth()
	pc.mu.Lock()
	rearmed := pc.timer != nil
	pc.mu.Unlock()
	if !rearmed {
		t.Fatal("timer must re-arm when VK auth finishes without creds")
	}
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	if !pc.isCompleted(stepVK) {
		t.Fatal("stepVK should complete on vk_creds_ok")
	}
}
