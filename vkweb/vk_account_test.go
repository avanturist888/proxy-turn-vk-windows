//go:build windows

package vkweb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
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
