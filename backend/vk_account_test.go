//go:build windows

package backend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"github.com/wailsapp/go-webview2/pkg/edge"

	"wg-turn-client/core"
)

func TestIsVkLoggedIn(t *testing.T) {
	cases := map[string]bool{
		"https://m.vk.com/feed":                 true,
		"https://m.vk.com/feed?section=updates": true,
		"https://vk.com/feed/":                  true,
		"https://m.vk.ru/feed#top":              true,
		"https://vk.ru/feed":                    true,
		"https://m.vk.com/":                     false,
		"https://m.vk.com/feedback":             false,
		"https://m.vk.com/call/join/abc":        false,
		"https://id.vk.com/feed":                false,
		"https://example.com/m.vk.com/feed":     false,
		"https://m.vk.com.example.com/feed":     false,
		"not a url":                             false,
	}
	for uri, want := range cases {
		if got := isVkLoggedIn(uri); got != want {
			t.Errorf("isVkLoggedIn(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestIsVkLoginURL(t *testing.T) {
	cases := map[string]bool{
		"https://id.vk.com/auth?app_id=1":     true,
		"https://id.vk.ru/":                   true,
		"https://login.vk.com/?act=login":     true,
		"https://login.vk.ru/":                true,
		"https://oauth.vk.com/authorize":      true,
		"https://oauth.vk.ru/authorize":       true,
		"https://m.vk.com/login?to=feed":      true,
		"https://m.vk.ru/login/":              true,
		"https://vk.com/auth/confirm":         true,
		"https://m.vk.com/captcha":            true,
		"https://m.vk.com/call/join/abc":      false,
		"https://m.vk.com/feed":               false,
		"https://m.vk.com/loginhelp":          false,
		"https://example.com/login":           false,
		"https://id.vk.com.example.com/login": false,
	}
	for uri, want := range cases {
		if got := isVkLoginURL(uri); got != want {
			t.Errorf("isVkLoginURL(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestVkURLForLogDropsQueryAndFragment(t *testing.T) {
	got := vkURLForLog("https://oauth.vk.com/blank.html?code=secret#access_token=secret")
	if got != "https://oauth.vk.com/blank.html" {
		t.Fatalf("got %q", got)
	}
}

func TestVkURLForLogRedactsInviteHash(t *testing.T) {
	const hash = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	for _, uri := range []string{
		"https://m.vk.com/call/join/" + hash,
		"https://vk.com/call/join/" + hash + "/?x=1#y",
		"https://m.vk.ru/Call/Join/" + hash,
	} {
		got := vkURLForLog(uri)
		if strings.Contains(got, hash) || strings.Contains(got, hash[:8]) {
			t.Fatalf("invite hash leaked into log: %q", got)
		}
		if !strings.HasSuffix(got, "<redacted>") || strings.ContainsAny(got, "?#") {
			t.Fatalf("unexpected log form: %q", got)
		}
	}
	if got := vkURLForLog("https://m.vk.com/call/join/"); got != "https://m.vk.com/call/join/" {
		t.Fatalf("empty hash: got %q", got)
	}
}

func TestParseTurnMessage(t *testing.T) {
	// {"u":"user","p":"pass","urls":["turn:192.0.2.1:3478?transport=udp"]}
	msg := `{"turndata":"eyJ1IjoidXNlciIsInAiOiJwYXNzIiwidXJscyI6WyJ0dXJuOjE5Mi4wLjIuMTozNDc4P3RyYW5zcG9ydD11ZHAiXX0="}`
	creds, ok := parseTurnMessage(msg)
	if !ok || creds.User != "user" || creds.Pass != "pass" || len(creds.URLs) != 1 {
		t.Fatalf("unexpected parse: %+v ok=%v", creds, ok)
	}
	for _, bad := range []string{`{}`, `{"turndata":"!!"}`, `{"turndata":"e30="}`, `not json`} {
		if _, ok := parseTurnMessage(bad); ok {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestFetchVkAccountTurnCredsCancelledWhileWaiting(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	// Окно занято другим запросом — ожидание уважает ctx и не открывает WebView2.
	if err := acquireVkWebView(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer releaseVkWebView()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := FetchVkAccountTurnCreds(ctx, nil, "testhash", nil); err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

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

// Сценарий A: окно VK занято (пользователь уже входит через «Войти в VK»),
// ядро ждёт его на начальном подключении — 30-секундный таймер этапа не
// должен оборвать сессию, пока идёт ожидание.
func TestVkAccountFetchWaitingForWindowHoldsPipeline(t *testing.T) {
	// Путь через API читает куки из configDir(): только временный APPDATA,
	// без сохранённой сессии — сразу к окну VK.
	t.Setenv("APPDATA", t.TempDir())
	o, pc, stopped := testPipeline(t)
	o.appCtx = nil // события UI заглушены; глобальный контекст окна VK не трогаем
	if err := acquireVkWebView(context.Background()); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			releaseVkWebView()
		}
	}()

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
	releaseVkWebView()
	locked = false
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

func TestParseCallErrorMessage(t *testing.T) {
	for _, code := range []int{951, 954, 9000, 9001, 9999} {
		msg := fmt.Sprintf(`{"callerror":{"code":%d,"msg":"Call not found"}}`, code)
		callErr, ok := parseCallErrorMessage(msg)
		if !ok || callErr.Code != code || callErr.Message != "Call not found" {
			t.Fatalf("code %d: got %+v ok=%v", code, callErr, ok)
		}
		var err error = callErr
		var dead *core.CallUnavailableError
		if !errors.As(err, &dead) {
			t.Fatalf("code %d: must be core.CallUnavailableError", code)
		}
	}
	for _, bad := range []string{
		`{"callerror":{"code":9005,"msg":"Anonymous calls are disabled"}}`,
		`{"callerror":{"code":960}}`,
		`{"callerror":{"code":5}}`,
		`{"callerror":null}`,
		`{"turndata":"e30="}`,
		`not json`,
	} {
		if _, ok := parseCallErrorMessage(bad); ok {
			t.Fatalf("%q must be ignored", bad)
		}
	}
	// Креды не принимаются за ошибку звонка, и наоборот.
	if _, ok := parseTurnMessage(`{"callerror":{"code":951}}`); ok {
		t.Fatal("callerror is not a creds message")
	}
}

// Мёртвая первая ссылка в режиме аккаунта: окно VK сообщает callerror, ядро
// получает CallUnavailableError и сразу берёт вторую ссылку.
func TestVkAccountDeadFirstLinkFailsOverToSecond(t *testing.T) {
	prevMode := core.GetVkAuthMode()
	prevHandler := core.GetVkAccountCredsHandler()
	t.Cleanup(func() {
		core.SetVkAuthMode(prevMode)
		core.SetVkAccountCredsHandler(prevHandler)
		core.InvalidateInjectedTurnCreds("deadlinkhash")
		core.InvalidateInjectedTurnCreds("alivelinkhash")
	})
	core.SetVkAuthMode("account")
	core.InvalidateInjectedTurnCreds("deadlinkhash")
	core.InvalidateInjectedTurnCreds("alivelinkhash")

	// Сообщения страницы, как их шлёт interceptorScript.
	pageMessage := map[string]string{
		"deadlinkhash": `{"callerror":{"code":951,"msg":"Call not found"}}`,
		// {"u":"user","p":"pass","urls":["turn:192.0.2.1:3478?transport=udp"]}
		"alivelinkhash": `{"turndata":"eyJ1IjoidXNlciIsInAiOiJwYXNzIiwidXJscyI6WyJ0dXJuOjE5Mi4wLjIuMTozNDc4P3RyYW5zcG9ydD11ZHAiXX0="}`,
	}
	var asked []string
	core.SetVkAccountCredsHandler(func(_ context.Context, link string) (string, string, []string, error) {
		asked = append(asked, link)
		msg := pageMessage[link]
		if creds, ok := parseTurnMessage(msg); ok {
			return creds.User, creds.Pass, creds.URLs, nil
		}
		if callErr, ok := parseCallErrorMessage(msg); ok {
			return "", "", nil, callErr
		}
		return "", "", nil, fmt.Errorf("unexpected link")
	})

	// Путь ядра, которым идёт перебор хешей (acquireInitialCreds →
	// fetchCredsWithHashFailover → GetCreds): мёртвая ссылка должна дать
	// core.CallUnavailableError — именно по нему ядро переходит к следующему
	// хешу (сам перебор проверяет core TestAcquireInitialCredsAccountDeadFirstLinkFailsOver).
	const streamID = 9_921
	_, _, _, err := core.GetCreds(context.Background(), "deadlinkhash", streamID)
	var dead *core.CallUnavailableError
	if !errors.As(err, &dead) || dead.Code != 951 {
		t.Fatalf("dead link must surface as CallUnavailableError 951, got %T %v", err, err)
	}
	u, p, urls, err := core.GetCreds(context.Background(), "alivelinkhash", streamID)
	if err != nil || u != "user" || p != "pass" || len(urls) != 1 || urls[0] != "192.0.2.1:3478" {
		t.Fatalf("second link: u=%q urls=%v err=%v", u, urls, err)
	}
	if len(asked) != 2 || asked[0] != "deadlinkhash" || asked[1] != "alivelinkhash" {
		t.Fatalf("expected one attempt per link, got %v", asked)
	}
}

func TestRawWebViewVtblOffsets(t *testing.T) {
	ptr := unsafe.Sizeof(uintptr(0))
	if off := unsafe.Offsetof(rawWv2Vtbl{}.AddNavStarting); off != 7*ptr {
		t.Fatalf("add_NavigationStarting at %d", off/ptr)
	}
	if off := unsafe.Offsetof(rawWv2Vtbl{}.AddScriptToExecuteOnDocumentCreated); off != 27*ptr {
		t.Fatalf("AddScriptToExecuteOnDocumentCreated at %d", off/ptr)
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

// Живой прогон окна WebView2 (регистрация перехватчика до Navigate, Close и
// отпускание ссылок COM, повторный запуск на том же профиле). Открывает
// скрытое окно и процессы WebView2, поэтому только по явному запросу:
// WDTT_WEBVIEW_SMOKE=1, на машине для опытов. Профиль — во временном APPDATA.
func TestVkWebViewLifecycleSmoke(t *testing.T) {
	if os.Getenv("WDTT_WEBVIEW_SMOKE") != "1" {
		t.Skip("set WDTT_WEBVIEW_SMOKE=1 to run a real hidden WebView2 window")
	}
	t.Setenv("APPDATA", t.TempDir())
	if dir, _ := os.UserConfigDir(); dir != os.Getenv("APPDATA") {
		t.Fatalf("конфиг не изолирован: %s", dir)
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		s := &vkWebSession{mode: vkModeTurn, startURL: "about:blank"}
		_, err := runVkWebViewSession(ctx, s)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("run %d: expected deadline after clean wait, got %v", i, err)
		}
	}
}

func TestClampScaledWindowSize(t *testing.T) {
	for _, tc := range []struct {
		name                string
		lw, lh, dpi, ww, wh int32
		wantW, wantH        int32
	}{
		{"100% 1080p", 800, 700, 96, 1920, 1040, 800, 700},
		{"200% 4K", 800, 700, 192, 3840, 2100, 1600, 1400},
		{"250% 4K", 800, 700, 240, 3840, 2100, 2000, 1750},
		{"150% small laptop clamped", 800, 700, 144, 1366, 728, 1200, 655},
		{"zero dpi fallback", 800, 700, 0, 1920, 1040, 800, 700},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotW, gotH := clampScaledWindowSize(tc.lw, tc.lh, tc.dpi, tc.ww, tc.wh)
			if gotW != tc.wantW || gotH != tc.wantH {
				t.Fatalf("got (%d,%d), want (%d,%d)", gotW, gotH, tc.wantW, tc.wantH)
			}
		})
	}
}

func TestClampRectToWorkArea(t *testing.T) {
	work := win.RECT{Left: 0, Top: 0, Right: 1920, Bottom: 1040}
	// User-resized window fitting inside target monitor keeps its exact size & position.
	r := win.RECT{Left: 100, Top: 80, Right: 1300, Bottom: 980}
	if got := clampRectToWorkArea(r, work); got != r {
		t.Fatalf("fitting rect mutated: got %+v, want %+v", got, r)
	}
	// Oversized suggested rect is clamped to work area bounds.
	big := win.RECT{Left: 500, Top: 200, Right: 2800, Bottom: 1600}
	got := clampRectToWorkArea(big, work)
	if got.Left < work.Left || got.Top < work.Top || got.Right > work.Right || got.Bottom > work.Bottom {
		t.Fatalf("clamped rect escaped work area: %+v", got)
	}
	if got.Right-got.Left != 1920 || got.Bottom-got.Top != 1040 {
		t.Fatalf("clamped size = %dx%d, want 1920x1040", got.Right-got.Left, got.Bottom-got.Top)
	}
}

func TestCaptchaCtrlRegistryIsolatedPerHWND(t *testing.T) {
	h1, h2 := win.HWND(0x1001), win.HWND(0x1002)
	c1, c2 := new(edge.ICoreWebView2Controller), new(edge.ICoreWebView2Controller)
	registerCaptchaCtrl(h1, c1)
	registerCaptchaCtrl(h2, c2)
	defer unregisterCaptchaCtrl(h1)
	defer unregisterCaptchaCtrl(h2)

	unregisterCaptchaCtrl(h1)
	if lookupCaptchaCtrl(h1) != nil {
		t.Fatal("h1 still registered after unregister")
	}
	if lookupCaptchaCtrl(h2) != c2 {
		t.Fatal("unregistering h1 broke h2 registration")
	}
}

func TestIsVkCallJoinURL(t *testing.T) {
	cases := map[string]bool{
		"https://m.vk.com/call/join/abc123":      true,
		"https://m.vk.ru/call/join/abc123/?x=1":  true,
		"https://vk.ru/Call/Join/abc123":         true,
		"https://login.vk.ru/call/join/abc123":   false,
		"https://id.vk.com/call/join/abc123":     false,
		"https://m.vk.ru/call/join":              false,
		"https://m.vk.ru/login":                  false,
		"https://m.vk.ru/feed":                   false,
		"https://example.com/call/join/abc123":   false,
		"https://m.vk.ru.evil.com/call/join/abc": false,
	}
	for uri, want := range cases {
		if got := isVkCallJoinURL(uri); got != want {
			t.Errorf("isVkCallJoinURL(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestVkTurnWindowStateDebouncesSSOBounce(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	st := newVkTurnWindowState(t0)

	// Короткий SSO-редирект залогиненного профиля обратно на страницу звонка.
	navs := []struct {
		at  time.Duration
		uri string
	}{
		{0, "https://m.vk.com/call/join/abc"},
		{200 * time.Millisecond, "https://m.vk.ru/call/join/abc"},
		{400 * time.Millisecond, "https://login.vk.ru/"},
		{600 * time.Millisecond, "https://m.vk.ru/login"},
		{800 * time.Millisecond, "https://m.vk.ru/call/join/abc"},
	}
	for _, n := range navs {
		now := t0.Add(n.at)
		if act := st.onNav(n.uri, now); act != vkTurnNavNone {
			t.Fatalf("unexpected action %v on %s", act, n.uri)
		}
		if why, show := st.dueShowReason(now); show {
			t.Fatalf("SSO bounce flashed window at %v (%s): %s", n.at, n.uri, why)
		}
	}
	// После возврата на /call/join/... таймер показа по странице входа снят.
	if why, show := st.dueShowReason(t0.Add(vkLoginBounceGrace + time.Second)); show {
		t.Fatalf("cleared bounce still showed window: %s", why)
	}
	// Если страница звонка ждёт нажатия дольше vkSilentGrace — окно всё равно покажется.
	if why, show := st.dueShowReason(t0.Add(vkSilentGrace + time.Millisecond)); !show || why != "креды не пришли" {
		t.Fatalf("after vkSilentGrace got (%q, %v), want (креды не пришли, true)", why, show)
	}
}

func TestVkTurnWindowStateShowsRealLoginAfterBounceGrace(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	st := newVkTurnWindowState(t0)

	st.onNav("https://m.vk.com/call/join/abc", t0)
	st.onNav("https://id.vk.ru/auth?app_id=1", t0.Add(200*time.Millisecond))
	// Повторный адрес входа не сбрасывает таймер, и посторонний URL не снимает его.
	st.onNav("https://m.vk.ru/login", t0.Add(1500*time.Millisecond))
	st.onNav("about:blank", t0.Add(2000*time.Millisecond))

	if _, show := st.dueShowReason(t0.Add(200*time.Millisecond + vkLoginBounceGrace - time.Millisecond)); show {
		t.Fatal("window shown before vkLoginBounceGrace elapsed")
	}
	why, show := st.dueShowReason(t0.Add(200*time.Millisecond + vkLoginBounceGrace))
	if !show || why != "страница входа" {
		t.Fatalf("real login got (%q, %v), want (страница входа, true)", why, show)
	}
	// После входа и перехода на /feed окно прячется и возвращается к звонку.
	loggedInAt := t0.Add(30 * time.Second)
	if act := st.onNav("https://m.vk.ru/feed", loggedInAt); act != vkTurnNavHideAndRejoin {
		t.Fatalf("after login /feed action = %v, want vkTurnNavHideAndRejoin", act)
	}
	if st.shown {
		t.Fatal("window must be marked hidden after /feed")
	}
	// Новый vkSilentGrace начинается с момента входа.
	if _, show := st.dueShowReason(loggedInAt.Add(vkSilentGrace - time.Millisecond)); show {
		t.Fatal("graceUntil was not reset after /feed")
	}
}

func TestVkTurnWindowStateFastLoginToFeedDuringBounceGrace(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	st := newVkTurnWindowState(t0)

	st.onNav("https://m.vk.com/call/join/abc", t0)
	st.onNav("https://login.vk.ru/", t0.Add(200*time.Millisecond))
	// Быстрый автовход завершается на /feed внутри 3-секундного grace, пока окно скрыто.
	feedAt := t0.Add(1 * time.Second)
	if act := st.onNav("https://m.vk.ru/feed", feedAt); act != vkTurnNavHideAndRejoin {
		t.Fatalf("fast login /feed during bounce grace = %v, want vkTurnNavHideAndRejoin", act)
	}
	if st.shown {
		t.Fatal("window must stay hidden on fast login to /feed")
	}
	// Таймер loginPendingAt снят — через 3 с окно не вспыхнет на ленте.
	if why, show := st.dueShowReason(feedAt.Add(vkLoginBounceGrace + time.Second)); show {
		t.Fatalf("stale login timer fired after /feed rejoin: %s", why)
	}
	// Повторный цикл login -> /feed в том же скрытом режиме не зацикливается:
	// второй раз /feed не сбрасывает таймер и окно показывается через vkLoginBounceGrace.
	reloginAt := feedAt.Add(2 * time.Second)
	st.onNav("https://login.vk.ru/", reloginAt)
	if act := st.onNav("https://m.vk.ru/feed", reloginAt.Add(500*time.Millisecond)); act != vkTurnNavNone {
		t.Fatalf("repeated hidden /feed loop must be capped, got %v", act)
	}
	if why, show := st.dueShowReason(reloginAt.Add(vkLoginBounceGrace)); !show || why != "страница входа" {
		t.Fatalf("repeated hidden /feed must fall back to showing window, got (%q, %v)", why, show)
	}
}
