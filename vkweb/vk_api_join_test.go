//go:build windows

package vkweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"wdtt-desktop/backend"
	"wg-turn-client/core"
)

const testHash = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-xyz"

// fakeVK — login.vk.*/?act=web_token, api.vk.ru getCallToken и OK fb.do
// на одном TLS-сервере.
type fakeVK struct {
	mu             sync.Mutex
	webTokenCalls  int
	callTokenCalls int
	nextToken      int
	rejectTokens   map[string]bool // getCallToken отвечает ошибкой 5
	webTokenFail   map[string]bool // домен -> web_token без токена
	apiBaseURL       string
	joinResp         string
	webTokenFailBody string
	block            chan struct{} // если не nil — getCallToken ждёт отмены запроса
	webTokenEntered  chan struct{} // сигнализирует, что web_token запрос в работе
	webTokenRelease  chan struct{} // если не nil — web_token ждёт закрытия канала
	cookies          map[string]string
	origins        map[string]string
	deviceIDs      []string
	joinLinks      []string
	totalRequests  int
	anonymCalls    int
	joinCalls      int
	anonymFailLeft int
	anonymFailMode string // "timeout" | "503" | "400"
	joinFailLeft   int
	joinFailMode   string // "timeout" | "503" | "400"
	anonymEntered  chan struct{}
}

func newFakeVK() *fakeVK {
	return &fakeVK{
		rejectTokens: map[string]bool{},
		webTokenFail: map[string]bool{},
		cookies:      map[string]string{},
		origins:      map[string]string{},
		apiBaseURL:   "https://calls.okcdn.ru.evil.invalid/",
		joinResp:     `{"turn_server":{"username":"tu","credential":"tp","urls":["turn:192.0.2.1:3478?transport=udp","turn:relay.example"]}}`,
	}
}

func (f *fakeVK) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	f.totalRequests++
	f.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/login/") && r.URL.Query().Get("act") == "web_token":
		domain := strings.Trim(strings.TrimPrefix(r.URL.Path, "/login/"), "/")
		if f.webTokenEntered != nil {
			select {
			case f.webTokenEntered <- struct{}{}:
			default:
			}
		}
		if f.webTokenRelease != nil {
			select {
			case <-f.webTokenRelease:
			case <-r.Context().Done():
				return
			}
		}
		f.mu.Lock()
		f.webTokenCalls++
		f.cookies[domain] = r.Header.Get("Cookie")
		f.origins[domain] = r.Header.Get("Origin")
		fail := f.webTokenFail[domain] || r.Header.Get("Cookie") == "" || r.FormValue("app_id") != vkWebAppID
		failBody := f.webTokenFailBody
		f.nextToken++
		tok := fmt.Sprintf("webtoken-%02d-%s", f.nextToken, strings.Repeat("x", 40))
		f.mu.Unlock()
		if fail {
			if failBody != "" {
				fmt.Fprint(w, failBody)
			} else {
				fmt.Fprint(w, `{"type":"error","error_info":"not logged in"}`)
			}
			return
		}
		fmt.Fprintf(w, `{"type":"okay","data":{"access_token":%q}}`, tok)
	case r.URL.Path == "/method/messages.getCallToken":
		if f.block != nil {
			<-r.Context().Done()
			return
		}
		tok := r.FormValue("access_token")
		f.mu.Lock()
		f.callTokenCalls++
		reject := f.rejectTokens[tok]
		base := f.apiBaseURL
		f.mu.Unlock()
		if reject || tok == "" {
			fmt.Fprint(w, `{"error":{"error_code":5,"error_msg":"User authorization failed: invalid access_token (4)."}}`)
			return
		}
		fmt.Fprintf(w, `{"response":{"token":"calltoken-%s","api_base_url":%q}}`, strings.Repeat("c", 40), base)
	case r.URL.Path == "/ok/fb.do":
		switch r.FormValue("method") {
		case "auth.anonymLogin":
			f.mu.Lock()
			f.anonymCalls++
			failMode := ""
			if f.anonymFailLeft > 0 {
				f.anonymFailLeft--
				failMode = f.anonymFailMode
			}
			entered := f.anonymEntered
			f.mu.Unlock()
			if entered != nil {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
			switch failMode {
			case "timeout":
				<-r.Context().Done()
				return
			case "503":
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			case "400":
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			var sd struct {
				Version   int    `json:"version"`
				DeviceID  string `json:"device_id"`
				AuthToken string `json:"auth_token"`
			}
			if err := json.Unmarshal([]byte(r.FormValue("session_data")), &sd); err != nil || sd.Version != 3 || sd.AuthToken == "" {
				fmt.Fprint(w, `{"error_code":100,"error_msg":"bad session_data"}`)
				return
			}
			f.mu.Lock()
			f.deviceIDs = append(f.deviceIDs, sd.DeviceID)
			f.mu.Unlock()
			fmt.Fprint(w, `{"session_key":"sk-1"}`)
		case "vchat.joinConversationByLink":
			f.mu.Lock()
			f.joinCalls++
			failMode := ""
			if f.joinFailLeft > 0 {
				f.joinFailLeft--
				failMode = f.joinFailMode
			}
			f.mu.Unlock()
			switch failMode {
			case "timeout":
				<-r.Context().Done()
				return
			case "503":
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			case "400":
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if r.FormValue("session_key") != "sk-1" {
				fmt.Fprint(w, `{"error_code":102,"error_msg":"session expired"}`)
				return
			}
			f.mu.Lock()
			f.joinLinks = append(f.joinLinks, r.FormValue("joinLink"))
			resp := f.joinResp
			f.mu.Unlock()
			fmt.Fprint(w, resp)
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVK) counts() (webToken, callToken, total int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.webTokenCalls, f.callTokenCalls, f.totalRequests
}

// newTestJoiner — joiner на fakeVK; ни одного обращения к настоящему VK,
// файлу кук или ID установки.
func newTestJoiner(t *testing.T, f *fakeVK, cookies map[string]string) *vkAPIJoiner {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	j := newVkAPIJoiner(
		func() (map[string]string, error) { return cookies, nil },
		func(hash string) string { return vkStableDeviceID("test-install", hash) },
	)
	client := srv.Client()
	client.Timeout = vkAPIRequestTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	j.client = client
	j.loginURL = func(domain string) string { return srv.URL + "/login/" + domain + "/" }
	j.apiURL = srv.URL + "/"
	j.defaultOKBase = srv.URL + "/ok/"
	return j
}

func TestVkAPIJoinHappyPath(t *testing.T) {
	f := newFakeVK()
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1; p=1"})

	creds, err := j.join(context.Background(), "https://vk.com/call/join/"+testHash+"?x=1")
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if creds.User != "tu" || creds.Pass != "tp" || len(creds.URLs) != 1 || creds.URLs[0] != "192.0.2.1:3478" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	if f.cookies["vk.ru"] != "remixsid=s1; p=1" || f.origins["vk.ru"] != "https://vk.ru" {
		t.Fatalf("web_token must carry session cookies and origin: %+v %+v", f.cookies, f.origins)
	}
	if len(f.joinLinks) != 1 || f.joinLinks[0] != testHash {
		t.Fatalf("joinLink must be the clean hash, got %v", f.joinLinks)
	}
	// Посторонний api_base_url отвергнут — запросы ушли на адрес по умолчанию
	// (иначе join не дошёл бы до fakeVK).

	// Тот же звонок — тот же device_id; другой звонок — другой.
	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatal(err)
	}
	if _, err := j.join(context.Background(), "otherhash123"); err != nil {
		t.Fatal(err)
	}
	if f.deviceIDs[0] != f.deviceIDs[1] || f.deviceIDs[0] == f.deviceIDs[2] || f.deviceIDs[0] == "" {
		t.Fatalf("device_id must be stable per call: %v", f.deviceIDs)
	}
}

func TestVkAPIJoinTokenCache(t *testing.T) {
	f := newFakeVK()
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	now := time.Now()
	j.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if _, err := j.join(context.Background(), testHash); err != nil {
			t.Fatal(err)
		}
	}
	if wt, ct, _ := f.counts(); wt != 1 || ct != 3 {
		t.Fatalf("token must be cached: web_token=%d getCallToken=%d", wt, ct)
	}
	now = now.Add(vkTokenTTL + time.Second)
	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatal(err)
	}
	if wt, _, _ := f.counts(); wt != 2 {
		t.Fatalf("token must be refreshed after TTL: web_token=%d", wt)
	}
	j.resetToken()
	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatal(err)
	}
	if wt, _, _ := f.counts(); wt != 3 {
		t.Fatalf("resetToken must drop the cache: web_token=%d", wt)
	}
}

func TestVkAPIJoinExpiredTokenRetriesOnce(t *testing.T) {
	f := newFakeVK()
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	f.rejectTokens["webtoken-01-"+strings.Repeat("x", 40)] = true

	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatalf("expired token must be replaced once: %v", err)
	}
	if wt, ct, _ := f.counts(); wt != 2 || ct != 2 {
		t.Fatalf("expected one retry: web_token=%d getCallToken=%d", wt, ct)
	}

	// Новый токен тоже отвергнут — второй попытки нет, ошибка наверх.
	f2 := newFakeVK()
	j2 := newTestJoiner(t, f2, map[string]string{"vk.ru": "remixsid=s1"})
	for i := 1; i <= 5; i++ {
		f2.rejectTokens[fmt.Sprintf("webtoken-%02d-%s", i, strings.Repeat("x", 40))] = true
	}
	_, err := j2.join(context.Background(), testHash)
	if !isTokenError(err) {
		t.Fatalf("expected token error, got %v", err)
	}
	if wt, ct, _ := f2.counts(); wt != 2 || ct != 2 {
		t.Fatalf("retry must happen only once: web_token=%d getCallToken=%d", wt, ct)
	}
	if strings.Contains(err.Error(), "webtoken-") {
		t.Fatalf("token leaked into error: %v", err)
	}
}

func TestVkAPIJoinFallsBackToVkCom(t *testing.T) {
	f := newFakeVK()
	f.webTokenFail["vk.ru"] = true
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "a=1", "vk.com": "remixsid=old"})
	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatalf("vk.com session must be used: %v", err)
	}
	if f.cookies["vk.com"] != "remixsid=old" || f.origins["vk.com"] != "https://vk.com" {
		t.Fatalf("vk.com request: cookie=%q origin=%q", f.cookies["vk.com"], f.origins["vk.com"])
	}
}

func TestVkAPIJoinNoCookies(t *testing.T) {
	for _, cookies := range []map[string]string{nil, {}} {
		f := newFakeVK()
		j := newTestJoiner(t, f, cookies)
		if _, err := j.join(context.Background(), testHash); !errors.Is(err, errNoVkCookies) {
			t.Fatalf("expected errNoVkCookies, got %v", err)
		}
		if _, _, total := f.counts(); total != 0 {
			t.Fatalf("no requests without a session, got %d", total)
		}
	}
	// Куки есть, но VK не дал токен ни по одному домену — обычная ошибка.
	f := newFakeVK()
	f.webTokenFail["vk.ru"] = true
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=expired"})
	_, err := j.join(context.Background(), testHash)
	if err == nil || errors.Is(err, errNoVkCookies) || strings.Contains(err.Error(), "remixsid") {
		t.Fatalf("expired session: unexpected error %v", err)
	}
}

func TestVkAPIJoinDeadCall(t *testing.T) {
	cases := []struct {
		resp string
		dead bool
		code int
	}{
		{`{"error_code":951,"error_msg":"Call not found"}`, true, 951},
		{`{"error":{"error_code":954,"error_msg":"call is finished"}}`, true, 954},
		{`{"error_code":9001,"error_msg":"x"}`, true, 9001},
		{`{"error_code":300,"error_msg":"NOT_FOUND : conversation"}`, true, 300},
		{`{"error_code":0,"error_msg":"call finished"}`, true, 0},
		{`{"error_code":9005,"error_msg":"anonymous calls are disabled"}`, false, 9005},
		{`{"error_code":102,"error_msg":"PARAM : something"}`, false, 102},
		{`{"error_code":102,"error_msg":"session not found"}`, false, 102},
		{`{"error_code":0,"error_msg":"session not found"}`, false, 0},
		{`{"error_code":5,"error_msg":"token not found"}`, false, 5},
		{`{"error_code":0,"error_msg":"user not found"}`, false, 0},
		{`{"turn_server":{"username":"u","credential":"p","urls":["turn:relay.example"]}}`, false, 0},
	}
	for _, c := range cases {
		f := newFakeVK()
		f.joinResp = c.resp
		j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
		_, err := j.join(context.Background(), testHash)
		var dead *core.CallUnavailableError
		if got := errors.As(err, &dead); got != c.dead {
			t.Fatalf("%s: dead=%v, err=%T %v", c.resp, got, err, err)
		}
		if c.dead && dead.Code != c.code {
			t.Fatalf("%s: code %d", c.resp, dead.Code)
		}
		if err == nil {
			t.Fatalf("%s: expected an error", c.resp)
		}
	}
}

func TestVkAPIJoinRedactsSecrets(t *testing.T) {
	secret := strings.Repeat("Z", 48)
	shortSecret := "sk-9x8y"
	f := newFakeVK()
	f.joinResp = fmt.Sprintf(`{"error_code":102,"error_msg":"bad session_key=%s auth_token=%s link https://vk.com/call/join/%s"}`, shortSecret, secret, testHash)
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	_, err := j.join(context.Background(), testHash)
	if err == nil {
		t.Fatal("expected error")
	}
	for _, leak := range []string{secret, shortSecret, testHash, testHash[:8], "session_key", "bad"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("server text or secret leaked into error: %v (found %q)", err, leak)
		}
	}

	// web_token свободный type/error_info тоже не попадают в ошибку.
	fWT := newFakeVK()
	fWT.webTokenFail["vk.ru"] = true
	fWT.webTokenFailBody = `{"type":"custom_secret_type","error_info":"short_tok=ab12cd"}`
	jWT := newTestJoiner(t, fWT, map[string]string{"vk.ru": "remixsid=s1"})
	_, err = jWT.join(context.Background(), testHash)
	if err == nil {
		t.Fatal("expected web_token error")
	}
	for _, leak := range []string{"custom_secret_type", "short_tok", "ab12cd"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("web_token response text leaked into error: %v", err)
		}
	}

	// Мёртвый звонок не несёт свободный текст ответа сервера.
	fDead := newFakeVK()
	fDead.joinResp = `{"error_code":951,"error_msg":"call not found sk=tiny123"}`
	jDead := newTestJoiner(t, fDead, map[string]string{"vk.ru": "remixsid=s1"})
	_, err = jDead.join(context.Background(), testHash)
	if err == nil || strings.Contains(err.Error(), "tiny123") {
		t.Fatalf("dead-call error leaked server text: %v", err)
	}

	// shortHash не раскрывает байты ни длинного, ни короткого приглашения.
	for _, h := range []string{testHash, "abcd", "ab"} {
		tag := backend.ShortHash(h)
		if !strings.HasPrefix(tag, "#") || len(tag) != 7 {
			t.Fatalf("backend.ShortHash(%q) = %q, want 6-hex #tag", h, tag)
		}
		if strings.Contains(tag, h) || (len(h) >= 4 && strings.Contains(tag, h[:4])) {
			t.Fatalf("backend.ShortHash(%q) leaked invite bytes: %q", h, tag)
		}
	}

	got := scrubVkText("token "+secret+" at /call/join/short1 and abc", "")
	if strings.Contains(got, secret) || strings.Contains(got, "short1") || !strings.Contains(got, "abc") {
		t.Fatalf("scrubVkText: %q", got)
	}
	wrapped := fmt.Errorf("call %s: %w", secret, &core.CallUnavailableError{Code: 951})
	if got := scrubVkError(wrapped, ""); strings.Contains(got.Error(), secret) {
		t.Fatalf("dead-call message must be scrubbed: %v", got)
	} else if _, ok := got.(*core.CallUnavailableError); !ok {
		t.Fatalf("dead-call type must survive scrubbing: %T", got)
	}
}

func TestVkAPIJoinResetTokenInvalidatesInFlightWebToken(t *testing.T) {
	f := newFakeVK()
	f.webTokenEntered = make(chan struct{}, 1)
	f.webTokenRelease = make(chan struct{})
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=old"})

	done := make(chan error, 1)
	go func() {
		_, err := j.join(context.Background(), testHash)
		done <- err
	}()

	select {
	case <-f.webTokenEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("web_token request did not start")
	}

	// Пока первый web_token в полёте, сохранена новая сессия и вызван resetToken().
	j.resetToken()
	close(f.webTokenRelease)

	if err := <-done; err != nil {
		t.Fatalf("first join: %v", err)
	}
	// Старый токен не должен попасть в кэш: следующий join обязан запросить новый.
	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatalf("second join: %v", err)
	}
	if wt, _, _ := f.counts(); wt != 2 {
		t.Fatalf("expected fresh web_token after in-flight resetToken, got %d calls", wt)
	}
}

func TestPersistSessionCookiesPropagatesCancellation(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := persistSessionCookies(
		canceledCtx,
		func() bool { return false },
		func(context.Context) (map[string]string, error) { return nil, context.Canceled },
		func(map[string]string) error { return nil },
		nil,
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx cancel during harvest: got %v, want context.Canceled", err)
	}

	if err := persistSessionCookies(
		context.Background(),
		func() bool { return true },
		func(context.Context) (map[string]string, error) { return nil, core.ErrVkAccountAuthCancelled },
		func(map[string]string) error { return nil },
		nil,
	); !errors.Is(err, core.ErrVkAccountAuthCancelled) {
		t.Fatalf("window close during harvest: got %v, want ErrVkAccountAuthCancelled", err)
	}

	if err := persistSessionCookies(
		context.Background(),
		func() bool { return true },
		func(context.Context) (map[string]string, error) { return map[string]string{"vk.ru": "a=1"}, nil },
		func(map[string]string) error { t.Fatal("must not save after window close"); return nil },
		nil,
	); !errors.Is(err, core.ErrVkAccountAuthCancelled) {
		t.Fatalf("window close right after harvest: got %v, want ErrVkAccountAuthCancelled", err)
	}

	// Отмена контекста прямо во время записи на диск также передаётся наверх
	// (reset при успешной записи всё равно выполняется, чтобы кэш не разошёлся с диском).
	saveCtx, saveCancel := context.WithCancel(context.Background())
	resetCalled := false
	if err := persistSessionCookies(
		saveCtx,
		func() bool { return false },
		func(context.Context) (map[string]string, error) { return map[string]string{"vk.ru": "a=1"}, nil },
		func(map[string]string) error { saveCancel(); return nil },
		func() { resetCalled = true },
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx cancel during save: got %v, want context.Canceled", err)
	} else if !resetCalled {
		t.Fatal("resetToken must run when new cookies were saved before returning cancel")
	}

	// Обычные ошибки снятия/записи cookies остаются некритичными.
	if err := persistSessionCookies(
		context.Background(),
		func() bool { return false },
		func(context.Context) (map[string]string, error) { return nil, errors.New("timeout") },
		func(map[string]string) error { return nil },
		nil,
	); err != nil {
		t.Fatalf("non-cancel harvest error must stay non-fatal, got %v", err)
	}
	if err := persistSessionCookies(
		context.Background(),
		func() bool { return false },
		func(context.Context) (map[string]string, error) { return map[string]string{"vk.ru": "a=1"}, nil },
		func(map[string]string) error { return errors.New("disk full") },
		nil,
	); err != nil {
		t.Fatalf("save error must stay non-fatal, got %v", err)
	}
}

func TestCOMHandlersQueryInterface(t *testing.T) {
	unknownIID := windows.GUID{Data1: 0xDEADBEEF, Data2: 0x1234, Data3: 0x5678}
	handlers := []struct {
		name string
		qi   func(this uintptr, refiid *windows.GUID, object *uintptr) uintptr
		own  windows.GUID
		peer windows.GUID
	}{
		{"getCookies", getCookiesHandlerQI, iidGetCookiesCompletedHandler, iidNavStartingEventHandler},
		{"navStarting", navStartingHandlerQI, iidNavStartingEventHandler, iidGetCookiesCompletedHandler},
		{"scriptAdded", scriptAddedHandlerQI, iidAddScriptCompletedHandler, iidGetCookiesCompletedHandler},
	}
	const dummyThis uintptr = 0x12345678
	for _, h := range handlers {
		t.Run(h.name, func(t *testing.T) {
			var obj uintptr
			for _, okIID := range []windows.GUID{iidIUnknown, h.own} {
				iid := okIID
				obj = 0
				if hr := h.qi(dummyThis, &iid, &obj); hr != comSOK || obj != dummyThis {
					t.Fatalf("supported IID %v: hr=0x%x obj=0x%x", iid, hr, obj)
				}
			}
			for _, badIID := range []windows.GUID{h.peer, unknownIID} {
				iid := badIID
				obj = 0x9999
				if hr := h.qi(dummyThis, &iid, &obj); hr != comENoInterface || obj != 0 {
					t.Fatalf("unsupported IID %v: hr=0x%x obj=0x%x, want E_NOINTERFACE + 0", iid, hr, obj)
				}
			}
			obj = 0x9999
			if hr := h.qi(dummyThis, nil, &obj); hr != comENoInterface || obj != 0 {
				t.Fatalf("nil refiid: hr=0x%x obj=0x%x, want E_NOINTERFACE + 0", hr, obj)
			}
			if hr := h.qi(dummyThis, &h.own, nil); hr != comEPointer {
				t.Fatalf("nil out pointer: hr=0x%x, want E_POINTER", hr)
			}
		})
	}
}

func TestVkAPIJoinContextCancel(t *testing.T) {
	f := newFakeVK()
	f.block = make(chan struct{})
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := j.join(ctx, testHash)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("cancellation took %v", d)
	}

	// Уже отменённый ctx — ни одного запроса.
	f2 := newFakeVK()
	j2 := newTestJoiner(t, f2, map[string]string{"vk.ru": "remixsid=s1"})
	if _, err := j2.join(ctx, testHash); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, _, total := f2.counts(); total != 0 {
		t.Fatalf("cancelled ctx must not send requests, got %d", total)
	}
}

func TestVkAPIJoinConcurrentSingleTokenRefresh(t *testing.T) {
	f := newFakeVK()
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := j.join(context.Background(), fmt.Sprintf("hash%d", i))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if wt, _, _ := f.counts(); wt != 1 {
		t.Fatalf("parallel joins must share one web_token refresh, got %d", wt)
	}
}

func TestOkEndpoint(t *testing.T) {
	const def = "https://calls.okcdn.ru/"
	cases := map[string]string{
		"https://calls.okcdn.ru/":           "https://calls.okcdn.ru/fb.do",
		"https://api.ok.ru":                 "https://api.ok.ru/fb.do",
		"https://ok.ru/":                    "https://ok.ru/fb.do",
		"https://videowebrtc.okcdn.ru/api/": "https://videowebrtc.okcdn.ru/api/fb.do",
		"https://ok.ru:443/":                "https://ok.ru:443/fb.do",
		"http://calls.okcdn.ru/":            def + "fb.do",
		"https://evil.com/":                 def + "fb.do",
		"https://okcdn.ru.evil.com/":        def + "fb.do",
		"https://evilok.ru/":                def + "fb.do",
		"https://user@calls.okcdn.ru/":      def + "fb.do",
		"https://calls.okcdn.ru:8443/":      def + "fb.do",
		"https://calls.okcdn.ru/?next=x":    def + "fb.do",
		"":                                  def + "fb.do",
		"javascript:alert(1)":               def + "fb.do",
	}
	for in, want := range cases {
		if got := okEndpoint(in, def); got != want {
			t.Errorf("okEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseVkTurnServer(t *testing.T) {
	ok := []map[string]interface{}{
		{"username": "u", "credential": "p", "urls": []interface{}{"turn:192.0.2.1:3478"}},
		{"username": "u", "password": "p", "url": "turns:relay.example:443?transport=tcp"},
		{"username": "u", "credential": "p", "urls": "turn:192.0.2.1:3478"},
	}
	for _, ts := range ok {
		if c, good := parseVkTurnServer(ts); !good || c.User != "u" || c.Pass != "p" || len(c.URLs) != 1 {
			t.Errorf("parseVkTurnServer(%v) = %+v, %v", ts, c, good)
		}
	}
	bad := []interface{}{
		nil,
		"x",
		map[string]interface{}{"username": "u", "credential": "p", "urls": []interface{}{"turn:relay.example"}},
		map[string]interface{}{"username": "", "credential": "p", "urls": []interface{}{"turn:192.0.2.1:3478"}},
		map[string]interface{}{"username": "u", "urls": []interface{}{"turn:192.0.2.1:3478"}},
		map[string]interface{}{"username": "u", "credential": "p", "urls": []interface{}{"turn:192.0.2.1:99999"}},
	}
	for _, ts := range bad {
		if c, good := parseVkTurnServer(ts); good {
			t.Errorf("parseVkTurnServer(%v) must be rejected, got %+v", ts, c)
		}
	}
}

func TestCleanVkHash(t *testing.T) {
	cases := map[string]string{
		"abc":                                "abc",
		"  abc  ":                            "abc",
		"https://vk.com/call/join/abc":       "abc",
		"https://m.vk.ru/Call/Join/abc/?x#y": "abc",
		"vk.com/call/join/abc#frag":          "abc",
	}
	for in, want := range cases {
		if got := cleanVkHash(in); got != want {
			t.Errorf("cleanVkHash(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDPAPIRoundTrip(t *testing.T) {
	plain := []byte("remixsid=secret-value; other=1")
	sealed, err := dpapiProtect(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret-value")) {
		t.Fatal("DPAPI output contains plaintext")
	}
	got, err := dpapiUnprotect(sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %q, %v", got, err)
	}
	sealed[len(sealed)-1] ^= 0xff
	if _, err := dpapiUnprotect(sealed); err == nil {
		t.Fatal("tampered blob must not decrypt")
	}
	if _, err := dpapiProtect(nil); err == nil {
		t.Fatal("empty input must fail")
	}
}

func TestVkCookiesStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, vkCookiesFile)
	if _, err := loadVkCookies(path); !errors.Is(err, errNoVkCookies) {
		t.Fatalf("missing file: expected errNoVkCookies, got %v", err)
	}
	want := map[string]string{"vk.ru": "remixsid=secret-ru", "vk.com": "remixsid=secret-com"}
	if err := saveVkCookies(path, want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret-ru")) || bytes.Contains(raw, []byte("remixsid")) {
		t.Fatal("cookies must not be stored in plaintext")
	}
	got, err := loadVkCookies(path)
	if err != nil || len(got) != 2 || got["vk.ru"] != want["vk.ru"] || got["vk.com"] != want["vk.com"] {
		t.Fatalf("load: %v, %v", got, err)
	}
	// Перезапись — атомарно, без временных файлов рядом.
	if err := saveVkCookies(path, map[string]string{"vk.ru": "remixsid=new"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadVkCookies(path); got["vk.ru"] != "remixsid=new" || len(got) != 1 {
		t.Fatalf("overwrite: %v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadVkCookies(path); err == nil || errors.Is(err, errNoVkCookies) {
		t.Fatalf("corrupt file must be an error, got %v", err)
	}
}

func TestVkStableDeviceID(t *testing.T) {
	a := vkStableDeviceID("inst", "h1")
	if a != vkStableDeviceID("inst", "h1") || a == vkStableDeviceID("inst", "h2") || a == vkStableDeviceID("inst2", "h1") {
		t.Fatal("device_id must be deterministic per install and call")
	}
	if len(a) != 36 || strings.Count(a, "-") != 4 {
		t.Fatalf("device_id must be a UUID: %q", a)
	}
}

// withTestVkAPI подменяет общий получатель кредов через API.
func withTestVkAPI(t *testing.T, j *vkAPIJoiner) {
	t.Helper()
	prev := vkAPI
	vkAPI = j
	t.Cleanup(func() { vkAPI = prev })
}

// Мёртвый звонок по ответу API — сразу CallUnavailableError, окно VK не
// открывается (оно занято — попытка его взять повисла бы до таймаута).
func TestFetchVkAccountTurnCredsDeadCallSkipsWebView(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	f := newFakeVK()
	f.joinResp = `{"error_code":951,"error_msg":"Call not found"}`
	withTestVkAPI(t, newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"}))
	if err := acquireVkWebView(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer releaseVkWebView()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _, err := FetchVkAccountTurnCreds(ctx, nil, testHash, nil)
	var dead *core.CallUnavailableError
	if !errors.As(err, &dead) || dead.Code != 951 {
		t.Fatalf("expected CallUnavailableError 951, got %T %v", err, err)
	}
	if ctx.Err() != nil {
		t.Fatal("dead call must not wait for the VK window")
	}
}

func TestFetchVkAccountTurnCredsAPISuccess(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	f := newFakeVK()
	withTestVkAPI(t, newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"}))
	if err := acquireVkWebView(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer releaseVkWebView()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	u, p, urls, err := FetchVkAccountTurnCreds(ctx, nil, testHash, nil)
	if err != nil || u != "tu" || p != "tp" || len(urls) != 1 {
		t.Fatalf("API path: u=%q p=%q urls=%v err=%v", u, p, urls, err)
	}
}

// Сессия не подошла — переход к окну VK: запрос встаёт в очередь за окном
// (здесь оно занято) и уважает ctx.
func TestFetchVkAccountTurnCredsAuthFailureFallsBackToWebView(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	for name, setup := range map[string]func(f *fakeVK) map[string]string{
		"no cookies": func(*fakeVK) map[string]string { return nil },
		"expired session": func(f *fakeVK) map[string]string {
			f.webTokenFail["vk.ru"] = true
			return map[string]string{"vk.ru": "x=1"}
		},
		"bad turn_server": func(f *fakeVK) map[string]string {
			f.joinResp = `{"turn_server":{"username":"u"}}`
			return map[string]string{"vk.ru": "x=1"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeVK()
			cookies := setup(f)
			withTestVkAPI(t, newTestJoiner(t, f, cookies))
			if err := acquireVkWebView(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer releaseVkWebView()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, _, _, err := FetchVkAccountTurnCreds(ctx, nil, testHash, nil)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected fallback to wait for the VK window, got %T %v", err, err)
			}
		})
	}
}

// Очередь держит окно VK. Пользователя ждём, только если оно видимо: он как раз
// входит в аккаунт.
func TestFetchVkAccountTurnCredsReportsVisibleWindow(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	withTestVkAPI(t, newTestJoiner(t, newFakeVK(), nil))
	if err := acquireVkWebView(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer releaseVkWebView()
	s := &vkWebSession{}
	vkActiveSession.Store(s)
	defer vkActiveSession.CompareAndSwap(s, nil)
	for _, visible := range []bool{false, true} {
		s.visible.Store(visible)
		calls := 0
		ctx, cancel := context.WithTimeout(context.Background(), 4*vkWindowPoll)
		_, _, _, err := FetchVkAccountTurnCreds(ctx, nil, testHash, func() { calls++ })
		cancel()
		want := 0
		if visible {
			want = 1
		}
		if !errors.Is(err, context.DeadlineExceeded) || calls != want {
			t.Errorf("окно видимо %t: сообщений %d, %v", visible, calls, err)
		}
	}
}

func TestVkAPIJoinRetriesTransientAnonymLoginTimeoutOnce(t *testing.T) {
	f := newFakeVK()
	f.anonymFailLeft = 1
	f.anonymFailMode = "timeout"
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	j.client.Timeout = 80 * time.Millisecond
	j.retryDelay = 5 * time.Millisecond

	creds, err := j.join(context.Background(), testHash)
	if err != nil {
		t.Fatalf("transient anonymLogin timeout must recover on retry: %v", err)
	}
	if creds.User != "tu" || creds.Pass != "tp" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wt, ct, _ := f.counts()
	f.mu.Lock()
	ac, jc := f.anonymCalls, f.joinCalls
	f.mu.Unlock()
	if wt != 1 || ct != 1 || ac != 2 || jc != 1 {
		t.Fatalf("expected callToken reuse and 1 anonymLogin retry, got wt=%d ct=%d anonym=%d join=%d", wt, ct, ac, jc)
	}
}

func TestVkAPIJoinRetriesTransientJoin503Once(t *testing.T) {
	f := newFakeVK()
	f.joinFailLeft = 1
	f.joinFailMode = "503"
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	j.retryDelay = 5 * time.Millisecond

	if _, err := j.join(context.Background(), testHash); err != nil {
		t.Fatalf("transient HTTP 503 on join must recover on retry: %v", err)
	}
	f.mu.Lock()
	ac, jc := f.anonymCalls, f.joinCalls
	f.mu.Unlock()
	if ac != 1 || jc != 2 {
		t.Fatalf("expected session_key reuse and 1 join retry, got anonym=%d join=%d", ac, jc)
	}
}

func TestVkAPIJoinDoesNotRetryHTTP400(t *testing.T) {
	f := newFakeVK()
	f.anonymFailLeft = 2
	f.anonymFailMode = "400"
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	j.retryDelay = 5 * time.Millisecond

	_, err := j.join(context.Background(), testHash)
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("expected HTTP 400 error, got %v", err)
	}
	f.mu.Lock()
	ac := f.anonymCalls
	f.mu.Unlock()
	if ac != 1 {
		t.Fatalf("HTTP 400 must not be retried, got %d anonymLogin calls", ac)
	}
}

func TestVkAPIJoinDoubleTimeoutFailsAfterOneRetry(t *testing.T) {
	f := newFakeVK()
	f.anonymFailLeft = 5
	f.anonymFailMode = "timeout"
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	j.client.Timeout = 60 * time.Millisecond
	j.retryDelay = 5 * time.Millisecond

	_, err := j.join(context.Background(), testHash)
	if err == nil || err.Error() != "anonymLogin: request timeout" {
		t.Fatalf("expected 'anonymLogin: request timeout', got %v", err)
	}
	f.mu.Lock()
	ac := f.anonymCalls
	f.mu.Unlock()
	if ac != 2 {
		t.Fatalf("expected exactly 2 anonymLogin attempts (1 retry), got %d", ac)
	}
}

func TestVkAPIJoinRetryRespectsContextCancelDuringBackoff(t *testing.T) {
	f := newFakeVK()
	f.anonymFailLeft = 1
	f.anonymFailMode = "503"
	f.anonymEntered = make(chan struct{}, 2)
	j := newTestJoiner(t, f, map[string]string{"vk.ru": "remixsid=s1"})
	j.retryDelay = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := j.join(ctx, testHash)
		done <- err
	}()

	select {
	case <-f.anonymEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("anonymLogin did not start")
	}
	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("backoff ignored context cancellation")
	}
	f.mu.Lock()
	ac := f.anonymCalls
	f.mu.Unlock()
	if ac != 1 {
		t.Fatalf("cancelled backoff must not send second attempt, got %d", ac)
	}
}
