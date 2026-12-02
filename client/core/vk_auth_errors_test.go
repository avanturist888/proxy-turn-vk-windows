package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tlsclient "github.com/bogdanfinn/tls-client"
)

// withVkAuthMode переключает режим VK на время теста.
func withVkAuthMode(t *testing.T, mode string) {
	t.Helper()
	prev := GetVkAuthMode()
	SetVkAuthMode(mode)
	t.Cleanup(func() { SetVkAuthMode(prev) })
}

func vkErrResp(code interface{}, msg string) map[string]interface{} {
	return map[string]interface{}{"error": map[string]interface{}{"error_code": code, "error_msg": msg}}
}

func TestVkCallsCheckAPIErrorAnonCallsDisabled(t *testing.T) {
	cases := []struct {
		name string
		resp map[string]interface{}
	}{
		{"code 960", vkErrResp(float64(960), "Anonymous calls are disabled")},
		{"code 9005", vkErrResp(float64(9005), "")},
		{"message only", vkErrResp(float64(15), "Access denied: ANONYMOUS CALLS ARE DISABLED")},
		{"call requires auth", vkErrResp(float64(15), "Call requires auth")},
	}
	for _, tc := range cases {
		err := vkCallsCheckAPIError(tc.resp)
		if _, ok := asAnonCallsDisabledError(err); !ok {
			t.Fatalf("%s: expected AnonCallsDisabledError, got %T %v", tc.name, err, err)
		}
		if _, dead := asCallUnavailableError(err); dead {
			t.Fatalf("%s: anonymous-calls restriction must not look like a dead hash", tc.name)
		}
	}
	// Мёртвые хеши остаются CallUnavailableError.
	for _, code := range []float64{951, 954, 9001} {
		err := vkCallsCheckAPIError(vkErrResp(code, "call not found"))
		if _, dead := asCallUnavailableError(err); !dead {
			t.Fatalf("code %v: expected CallUnavailableError, got %T", code, err)
		}
	}
}

func TestFatalCallErrorLegacyAnonCallsDisabled(t *testing.T) {
	for _, code := range []interface{}{"9005", float64(9005), float64(960)} {
		err := fatalCallError(vkErrResp(code, "Anonymous calls are disabled"))
		if anon, ok := asAnonCallsDisabledError(err); !ok || anon.Code == 0 {
			t.Fatalf("code %v: expected AnonCallsDisabledError, got %T %v", code, err, err)
		}
	}
	if err := fatalCallError(vkErrResp(float64(954), "call not found")); err == nil {
		t.Fatal("954 must stay a fatal call error")
	} else if _, dead := asCallUnavailableError(err); !dead {
		t.Fatalf("954: expected CallUnavailableError, got %T", err)
	}
	if err := fatalCallError(vkErrResp(float64(100), "bad param")); err != nil {
		t.Fatalf("ordinary VK error must not be fatal, got %T %v", err, err)
	}
	if err := fatalCallError(map[string]interface{}{"response": 1}); err != nil {
		t.Fatalf("no error object must give nil, got %T %v", err, err)
	}
}

func TestFetchVkCredsAnonDisabledSkipsLegacyFallback(t *testing.T) {
	withVkAuthMode(t, "anonymous")
	prevCalls, prevLegacy := vkCallsCredsFetch, legacyTokenChain
	t.Cleanup(func() { vkCallsCredsFetch, legacyTokenChain = prevCalls, prevLegacy })

	var legacyCalls atomic.Int32
	vkCallsCredsFetch = func(context.Context, string, int) (string, string, []string, error) {
		return "", "", nil, newVKCallsFailure("step2 messages.getCallPreview", vkCallsFailureVKAPI,
			&AnonCallsDisabledError{Code: 960, Message: "Anonymous calls are disabled"})
	}
	legacyTokenChain = func(context.Context, string, int, VKCredentials, tlsclient.CookieJar) (string, string, []string, error) {
		legacyCalls.Add(1)
		return "", "", nil, fmt.Errorf("legacy must not run")
	}

	_, _, _, err := fetchVkCreds(context.Background(), "testhash", 1)
	if _, ok := asAnonCallsDisabledError(err); !ok {
		t.Fatalf("expected AnonCallsDisabledError, got %T %v", err, err)
	}
	if n := legacyCalls.Load(); n != 0 {
		t.Fatalf("legacy path must not run after 960, ran %d times", n)
	}
}

func TestFetchVkCredsLegacyAnonDisabledStopsRotation(t *testing.T) {
	withVkAuthMode(t, "legacy")
	prevLegacy := legacyTokenChain
	t.Cleanup(func() { legacyTokenChain = prevLegacy })

	var calls atomic.Int32
	legacyTokenChain = func(context.Context, string, int, VKCredentials, tlsclient.CookieJar) (string, string, []string, error) {
		calls.Add(1)
		return "", "", nil, &AnonCallsDisabledError{Code: 9005, Message: "Anonymous calls are disabled"}
	}
	_, _, _, err := fetchVkCreds(context.Background(), "testhash", 1)
	if _, ok := asAnonCallsDisabledError(err); !ok {
		t.Fatalf("expected AnonCallsDisabledError, got %T %v", err, err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("client_id rotation must stop on 9005, got %d attempts", n)
	}
}

func TestFetchCredsWithHashFailoverStopsOnAnonDisabled(t *testing.T) {
	var tried []string
	_, idx, err := fetchCredsWithHashFailover(context.Background(), []string{"hashaaaa1", "hashbbbb2", "hashcccc3"}, 0, 100, "test", nil,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			tried = append(tried, hash)
			return "", "", nil, &AnonCallsDisabledError{Code: 960}
		})
	if _, ok := asAnonCallsDisabledError(err); !ok {
		t.Fatalf("expected AnonCallsDisabledError, got %T %v", err, err)
	}
	if !reflect.DeepEqual(tried, []string{"hashaaaa1"}) || idx != 0 {
		t.Fatalf("anonymous-calls restriction must not iterate hashes, tried=%v idx=%d", tried, idx)
	}
}

func TestAcquireInitialCredsAnonDisabledEmitsAccountHint(t *testing.T) {
	events := captureEvents(t)
	calls := 0
	start := time.Now()
	creds, _, ok := acquireInitialCreds(context.Background(), 1, []string{"hashaaaa1", "hashbbbb2"}, 0, 100,
		5*time.Second, 5*time.Second,
		func(context.Context, string, int) (string, string, []string, error) {
			calls++
			return "", "", nil, fmt.Errorf("wrapped: %w", &AnonCallsDisabledError{Code: 960, Message: "Anonymous calls are disabled"})
		})
	if ok || creds != nil {
		t.Fatalf("expected failure, got ok=%v creds=%+v", ok, creds)
	}
	if calls != 1 {
		t.Fatalf("expected exactly 1 fetch, got %d", calls)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("must not wait retryWait: %v", elapsed)
	}
	fatal := eventsNamed(events(), "vk_fatal")
	if len(fatal) != 1 || fatal[0].Data != anonCallsDisabledMessage || !strings.Contains(fatal[0].Data, "«Аккаунт»") {
		t.Fatalf("expected one vk_fatal with the account-mode hint, got %+v", events())
	}
}

func TestAcquireInitialCredsAccountAuthCancelledStops(t *testing.T) {
	events := captureEvents(t)
	calls := 0
	_, _, ok := acquireInitialCreds(context.Background(), 1, []string{"hashaaaa1"}, 0, 100,
		5*time.Second, 5*time.Second,
		func(context.Context, string, int) (string, string, []string, error) {
			calls++
			return "", "", nil, fmt.Errorf("account: %w", ErrVkAccountAuthCancelled)
		})
	if ok || calls != 1 {
		t.Fatalf("cancelled login must stop at once: ok=%v calls=%d", ok, calls)
	}
	fatal := eventsNamed(events(), "vk_fatal")
	if len(fatal) != 1 || fatal[0].Data != vkAccountAuthCancelledMessage {
		t.Fatalf("expected vk_fatal %q, got %+v", vkAccountAuthCancelledMessage, events())
	}
}

// withAccountHandler регистрирует получатель кредов аккаунта на время теста
// и чистит кэш кредов хеша.
func withAccountHandler(t *testing.T, link string, fn VkAccountCredsHandler) {
	t.Helper()
	prev := GetVkAccountCredsHandler()
	SetVkAccountCredsHandler(fn)
	InvalidateInjectedTurnCreds(link)
	t.Cleanup(func() {
		SetVkAccountCredsHandler(prev)
		InvalidateInjectedTurnCreds(link)
	})
}

func TestRequestAccountTurnCredsCacheHitSkipsHandler(t *testing.T) {
	const link = "test-cache-hit"
	var calls atomic.Int32
	withAccountHandler(t, link, func(context.Context, string) (string, string, []string, error) {
		calls.Add(1)
		return "", "", nil, errors.New("handler must not run")
	})
	InjectTurnCreds(link, "u1", "p1", []string{"turn:192.0.2.1:3478?transport=udp"})

	u, p, urls, err := requestAccountTurnCreds(context.Background(), link, 1)
	if err != nil || u != "u1" || p != "p1" || !reflect.DeepEqual(urls, []string{"192.0.2.1:3478"}) {
		t.Fatalf("unexpected cached creds: %q %q %v %v", u, p, urls, err)
	}
	if calls.Load() != 0 {
		t.Fatal("cache hit must not call the handler")
	}
}

func TestRequestAccountTurnCredsHandlerFillsCache(t *testing.T) {
	const link = "test-cache-miss"
	var calls atomic.Int32
	withAccountHandler(t, link, func(ctx context.Context, got string) (string, string, []string, error) {
		calls.Add(1)
		if got != link {
			return "", "", nil, fmt.Errorf("unexpected link %q", got)
		}
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > vkAccountAuthTimeout {
			return "", "", nil, fmt.Errorf("handler ctx must carry the account auth timeout")
		}
		return "user", "pass", []string{"turn:192.0.2.1:3478?transport=udp", "turns:192.0.2.2:443", " "}, nil
	})

	want := []string{"192.0.2.1:3478", "192.0.2.2:443"}
	for i := 0; i < 2; i++ {
		u, p, urls, err := requestAccountTurnCreds(context.Background(), " "+link+" ", 1)
		if err != nil || u != "user" || p != "pass" || !reflect.DeepEqual(urls, want) {
			t.Fatalf("call %d: unexpected creds %q %q %v %v", i, u, p, urls, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("second request must come from cache, handler calls=%d", n)
	}
	if _, _, urls, ok := GetInjectedTurnCreds(link); !ok || !reflect.DeepEqual(urls, want) {
		t.Fatalf("creds must be cached normalized, got %v ok=%v", urls, ok)
	}
}

func TestRequestAccountTurnCredsHandlerErrors(t *testing.T) {
	const link = "test-handler-errors"
	var result struct {
		u, p string
		urls []string
		err  error
	}
	withAccountHandler(t, link, func(context.Context, string) (string, string, []string, error) {
		return result.u, result.p, result.urls, result.err
	})

	result.err = ErrVkAccountAuthCancelled
	if _, _, _, err := requestAccountTurnCreds(context.Background(), link, 1); !errors.Is(err, ErrVkAccountAuthCancelled) {
		t.Fatalf("expected ErrVkAccountAuthCancelled, got %v", err)
	}

	result.err = nil
	result.u, result.p, result.urls = "user", "", []string{"192.0.2.1:3478"}
	if _, _, _, err := requestAccountTurnCreds(context.Background(), link, 1); err == nil {
		t.Fatal("incomplete creds must be rejected")
	}
	if _, _, _, ok := GetInjectedTurnCreds(link); ok {
		t.Fatal("incomplete creds must not be cached")
	}
}

func TestRequestAccountTurnCredsLegacyChannelCancel(t *testing.T) {
	const link = "test-legacy-cancel"
	withAccountHandler(t, link, nil)

	done := make(chan error, 1)
	go func() {
		_, _, _, err := requestAccountTurnCreds(context.Background(), link, 1)
		done <- err
	}()
	// Внешний решатель отвечает отменой; шлём, пока запрос не завершится
	// (запрос сам сбрасывает старый ответ перед ожиданием).
	deadline := time.After(5 * time.Second)
	for {
		HandleTurnCredsPayload("TURN_CREDS|error:cancelled")
		select {
		case err := <-done:
			if !errors.Is(err, ErrVkAccountAuthCancelled) {
				t.Fatalf("expected ErrVkAccountAuthCancelled, got %v", err)
			}
			drainTurnCredsResult()
			return
		case <-deadline:
			t.Fatal("legacy path did not finish")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestTurnErrorNeedsCredRefresh(t *testing.T) {
	quota := "allocate error response (error 486: allocation quota reached)"
	cases := []struct {
		err     string
		account bool
		want    bool
	}{
		{quota, false, true},
		{quota, true, false},
		{"turn квота исчерпана", true, false},
		{"allocate error response (error 508: insufficient capacity)", true, false},
		{"allocate error response (error 508: insufficient capacity)", false, true},
		{"allocate error response (error 401: unauthorized)", true, true},
		{"stale nonce", true, true},
		{"read: connection refused", false, false},
	}
	for _, tc := range cases {
		if got := turnErrorNeedsCredRefresh(tc.err, tc.account); got != tc.want {
			t.Fatalf("turnErrorNeedsCredRefresh(%q, account=%v) = %v, want %v", tc.err, tc.account, got, tc.want)
		}
	}
}

func TestCredsFetchTimeoutAccountMode(t *testing.T) {
	withVkAuthMode(t, "anonymous")
	if got := credsFetchTimeout(35 * time.Second); got != 35*time.Second {
		t.Fatalf("anonymous: got %v", got)
	}
	SetVkAuthMode("account")
	if got := credsFetchTimeout(35 * time.Second); got != vkAccountAuthTimeout {
		t.Fatalf("account: got %v", got)
	}
}

func TestNormalizeTurnAddrRequiresHostPort(t *testing.T) {
	cases := map[string]string{
		"turn:192.0.2.1:3478?transport=udp": "192.0.2.1:3478",
		"turns:relay.example:443":           "relay.example:443",
		"TURN://relay.example:19302#x":      "relay.example:19302",
		"192.0.2.9:3478":                    "192.0.2.9:3478",
		"turn:[2001:db8::1]:3478":           "[2001:db8::1]:3478",
		"turn:relay.example":                "",
		"turn:relay.example:":               "",
		"turn::3478":                        "",
		"turn:relay.example:0":              "",
		"turn:relay.example:65536":          "",
		"turn:relay.example:abc":            "",
		"turn:2001:db8::1:3478":             "",
		"":                                  "",
	}
	for in, want := range cases {
		if got := normalizeTurnAddr(in); got != want {
			t.Errorf("normalizeTurnAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPortlessTurnURLsAreNotCached(t *testing.T) {
	const link = "test-portless"
	withAccountHandler(t, link, func(context.Context, string) (string, string, []string, error) {
		return "user", "pass", []string{"turn:relay.example", "turns:relay.example:99999"}, nil
	})
	if _, _, _, err := requestAccountTurnCreds(context.Background(), link, 1); err == nil {
		t.Fatal("creds without a valid host:port must be rejected")
	}
	if _, _, _, ok := GetInjectedTurnCreds(link); ok {
		t.Fatal("rejected creds must not be cached")
	}

	InjectTurnCreds(link, "user", "pass", []string{"turn:relay.example"})
	if _, _, _, ok := GetInjectedTurnCreds(link); ok {
		t.Fatal("InjectTurnCreds must ignore portless URLs")
	}

	drainTurnCredsResult()
	t.Cleanup(drainTurnCredsResult)
	payload := base64.StdEncoding.EncodeToString([]byte(`{"u":"user","p":"pass","urls":["turn:relay.example"]}`))
	HandleTurnCredsPayload("TURN_CREDS|" + link + "|" + payload)
	if _, _, _, ok := GetInjectedTurnCreds(link); ok {
		t.Fatal("TURN_CREDS with portless URL must be rejected")
	}
	select {
	case p := <-TurnCredsResultChan:
		t.Fatalf("rejected TURN_CREDS must not reach the waiter: %+v", p)
	default:
	}

	resp := map[string]interface{}{"turn_server": map[string]interface{}{
		"urls": []interface{}{"turn:relay.example", "turn:192.0.2.1:3478?transport=udp"},
	}}
	if got := parseVKCallsTURNAddresses(resp); !reflect.DeepEqual(got, []string{"192.0.2.1:3478"}) {
		t.Fatalf("VKCalls parser must drop portless URLs, got %v", got)
	}
}

func TestVkCallsCheckAPIErrorStringCodes(t *testing.T) {
	for _, code := range []interface{}{"9005", "960"} {
		err := vkCallsCheckAPIError(vkErrResp(code, ""))
		if _, ok := asAnonCallsDisabledError(err); !ok {
			t.Fatalf("code %q with empty message: expected AnonCallsDisabledError, got %T %v", code, err, err)
		}
	}
	for _, code := range []interface{}{"951", "954", "9001"} {
		err := vkCallsCheckAPIError(vkErrResp(code, ""))
		if _, dead := asCallUnavailableError(err); !dead {
			t.Fatalf("code %q: expected CallUnavailableError, got %T %v", code, err, err)
		}
	}
	var other *vkCallsVKAPIError
	if err := vkCallsCheckAPIError(vkErrResp("5", "User authorization failed")); !errors.As(err, &other) || other.Code != 5 {
		t.Fatalf("other VK errors stay vkCallsVKAPIError, got %T %v", err, err)
	}
	if err := vkCallsCheckAPIError(map[string]interface{}{"response": map[string]interface{}{"token": "t"}}); err != nil {
		t.Fatalf("success response must not be an error: %v", err)
	}
}

func TestStep1CallErrorsAreClassified(t *testing.T) {
	// VKCalls step 1 (auth.getAnonymToken): ответ проверяется
	// vkCallsCheckAPIError до разбора токена.
	if _, ok := asAnonCallsDisabledError(vkCallsCheckAPIError(vkErrResp(float64(960), "Anonymous calls are disabled"))); !ok {
		t.Fatal("VKCalls step 1: 960 must be AnonCallsDisabledError")
	}
	// Legacy step 1 (get_anonym_token).
	for _, code := range []interface{}{float64(960), "9005"} {
		_, err := parseLegacyAnonToken(vkErrResp(code, ""))
		if _, ok := asAnonCallsDisabledError(err); !ok {
			t.Fatalf("legacy step 1 code %v: expected AnonCallsDisabledError, got %T %v", code, err, err)
		}
	}
	if _, err := parseLegacyAnonToken(vkErrResp(float64(954), "call not found")); err == nil {
		t.Fatal("legacy step 1: 954 must fail")
	} else if _, dead := asCallUnavailableError(err); !dead {
		t.Fatalf("legacy step 1: 954 must be CallUnavailableError, got %T", err)
	}
	if tok, err := parseLegacyAnonToken(map[string]interface{}{"data": map[string]interface{}{"access_token": "tok"}}); err != nil || tok != "tok" {
		t.Fatalf("legacy step 1 success: tok=%q err=%v", tok, err)
	}
	_, err := parseLegacyAnonToken(map[string]interface{}{"data": map[string]interface{}{}})
	if err == nil {
		t.Fatal("missing token must fail")
	}
	if _, ok := asAnonCallsDisabledError(err); ok {
		t.Fatal("missing token is not an anonymous-calls restriction")
	}
	if _, dead := asCallUnavailableError(err); dead {
		t.Fatal("missing token is not a dead call")
	}
}

func TestGetVkCredsCachedBypassesOtherModeCache(t *testing.T) {
	const link = "test-mode-switch"
	const streamID = 9_901 // отдельный кэш, не пересекается с другими тестами
	t.Cleanup(func() { getStreamCache(streamID).invalidate(streamID) })
	getStreamCache(streamID).invalidate(streamID)

	withVkAuthMode(t, "anonymous")
	prevFetch := vkCallsCredsFetch
	t.Cleanup(func() { vkCallsCredsFetch = prevFetch })
	var anonCalls atomic.Int32
	vkCallsCredsFetch = func(context.Context, string, int) (string, string, []string, error) {
		anonCalls.Add(1)
		return "anon", "anonpass", []string{"192.0.2.1:3478"}, nil
	}
	if u, _, _, err := GetCreds(context.Background(), link, streamID); err != nil || u != "anon" {
		t.Fatalf("anonymous fetch: u=%q err=%v", u, err)
	}

	withAccountHandler(t, link, func(context.Context, string) (string, string, []string, error) {
		return "acct", "acctpass", []string{"turn:192.0.2.2:3478"}, nil
	})
	SetVkAuthMode("account")
	u, _, urls, err := GetCreds(context.Background(), link, streamID)
	if err != nil || u != "acct" || !reflect.DeepEqual(urls, []string{"192.0.2.2:3478"}) {
		t.Fatalf("account mode must not reuse anonymous cache: u=%q urls=%v err=%v", u, urls, err)
	}
	if n := anonCalls.Load(); n != 1 {
		t.Fatalf("anonymous path must not run in account mode, calls=%d", n)
	}
}

// Смена режима во время уже идущего запроса не должна помечать креды чужим режимом.
func TestGetVkCredsCachedDoesNotMixModeWhenChangedDuringFetch(t *testing.T) {
	const link = "test-mid-fetch-mode-switch"
	const streamID = 9_902
	t.Cleanup(func() { getStreamCache(streamID).invalidate(streamID) })
	getStreamCache(streamID).invalidate(streamID)

	withVkAuthMode(t, "anonymous")
	prevFetch := vkCallsCredsFetch
	t.Cleanup(func() { vkCallsCredsFetch = prevFetch })
	vkCallsCredsFetch = func(context.Context, string, int) (string, string, []string, error) {
		// Режим меняется до завершения анонимного запроса.
		SetVkAuthMode("account")
		return "anon", "anonpass", []string{"192.0.2.1:3478"}, nil
	}
	var acctCalls atomic.Int32
	withAccountHandler(t, link, func(context.Context, string) (string, string, []string, error) {
		acctCalls.Add(1)
		return "acct", "acctpass", []string{"turn:192.0.2.2:3478"}, nil
	})

	// Первый вызов стартовал как anonymous → получил anon и сохранил под меткой anonymous.
	if u, _, _, err := GetCreds(context.Background(), link, streamID); err != nil || u != "anon" {
		t.Fatalf("initial anonymous fetch: u=%q err=%v", u, err)
	}
	// Теперь режим уже account → следующий вызов обязан пойти в account-обработчик, а не взять anon из кэша.
	if u, _, _, err := GetCreds(context.Background(), link, streamID); err != nil || u != "acct" {
		t.Fatalf("subsequent account fetch must bypass anonymous cache: u=%q err=%v", u, err)
	}
	if acctCalls.Load() != 1 {
		t.Fatalf("expected 1 account handler call, got %d", acctCalls.Load())
	}
}

func TestAcquireInitialCredsAccountDeadFirstLinkFailsOver(t *testing.T) {
	const dead, alive = "test-dead-first", "test-alive-second"
	withVkAuthMode(t, "account")
	events := captureEvents(t)
	var asked []string
	var mu sync.Mutex
	handler := func(_ context.Context, link string) (string, string, []string, error) {
		mu.Lock()
		asked = append(asked, link)
		mu.Unlock()
		if link == dead {
			// Так окно VK сообщает о мёртвой ссылке (callerror со страницы).
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "call not found"}
		}
		return "user", "pass", []string{"turn:192.0.2.1:3478?transport=udp"}, nil
	}
	withAccountHandler(t, dead, handler)
	InvalidateInjectedTurnCreds(alive)
	t.Cleanup(func() { InvalidateInjectedTurnCreds(alive) })
	const streamID = 9_911
	t.Cleanup(func() { getStreamCache(streamID).invalidate(streamID) })
	getStreamCache(streamID).invalidate(streamID)

	creds, idx, ok := acquireInitialCreds(context.Background(), 1, []string{dead, alive}, 0, streamID,
		time.Minute, time.Minute, GetCreds)
	if !ok || creds == nil || idx != 1 || creds.User != "user" {
		t.Fatalf("expected failover to the second link: ok=%v idx=%d creds=%+v", ok, idx, creds)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(asked, []string{dead, alive}) {
		t.Fatalf("expected one attempt per link, got %v", asked)
	}
	if fatal := eventsNamed(events(), "vk_fatal"); len(fatal) != 0 {
		t.Fatalf("a working second link must not fail the pipeline: %+v", fatal)
	}
}
