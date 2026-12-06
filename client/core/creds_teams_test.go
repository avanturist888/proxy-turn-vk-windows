package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	neturl "net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTeams отвечает как живой сервис и проверяет, что токен каждого шага
// доходит до следующего.
func fakeTeams(t *testing.T, serverNow time.Time, lastReply string) teamsPost {
	return func(_ context.Context, url, _, body string, headers map[string]string) (map[string]interface{}, string, error) {
		form, _ := neturl.ParseQuery(body)
		want := func(got, expected string) {
			t.Helper()
			if got != expected {
				t.Errorf("%s: got %q, want %q", url, got, expected)
			}
		}
		var reply string
		switch {
		case strings.HasSuffix(url, "/auth/guest"):
			reply = `{"status":{"code":20000},"results":{"sn":"x@guest","token":"G"}}`
		case strings.HasSuffix(url, "/startSession"):
			want(form.Get("a"), "G")
			want(form.Get("userSn"), "x@guest")
			reply = `{"response":{"statusCode":200,"data":{"aimsid":"AIM"}}}`
		case strings.HasSuffix(url, "/getAuthToken"):
			want(headers["X-Teams-Aimsid"], "AIM")
			reply = `{"results":{"token":"AUTH"}}`
		case form.Get("method") == "auth.anonymLogin":
			var data map[string]interface{}
			_ = json.Unmarshal([]byte(form.Get("session_data")), &data)
			if data["auth_token"] != "AUTH" {
				t.Errorf("auth_token = %v", data["auth_token"])
			}
			reply = `{"session_key":"SK"}`
		case form.Get("method") == "vchat.startConversation":
			want(form.Get("session_key"), "SK")
			want(form.Get("anonymToken"), "AUTH")
			reply = lastReply
		default:
			t.Fatalf("unexpected request %s", url)
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(reply), &out); err != nil {
			t.Fatal(err)
		}
		return out, serverNow.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), nil
	}
}

func TestMintTeamsCredentials(t *testing.T) {
	serverNow := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	// Часы устройства отстают на сутки: остаток жизни не должен измениться.
	deviceNow := serverNow.Add(-24 * time.Hour)
	reply := `{"turn_server":{"urls":["turn:192.0.2.1:19302","turn:192.0.2.2:19302?transport=udp"],` +
		`"username":"` + "1893528000" + `:u","credential":"p"}}` // serverNow + 8h

	creds, err := mintTeamsCredentials(context.Background(), fakeTeams(t, serverNow, reply), func() time.Time { return deviceNow })
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(creds.ServerAddrs, " "); got != "192.0.2.1:19302 192.0.2.2:19302" {
		t.Errorf("addresses = %q", got)
	}
	if got := creds.ExpiresAt.Sub(deviceNow); got != 8*time.Hour-teamsExpiryMargin {
		t.Errorf("lifetime = %v", got)
	}
	if creds.Mode != vkAuthModeTeams || creds.Link != teamsLinkPlaceholder {
		t.Errorf("mode=%q link=%q", creds.Mode, creds.Link)
	}
}

func TestMintTeamsErrorHidesTokens(t *testing.T) {
	post := fakeTeams(t, time.Now(), `{"error_code":4,"error_msg":"Rate limit for token=SUPER_SECRET_123","statusText":"rejected secret=LEAK_STATUS","reason":"bad cred LEAK_REASON","secret_token":"LEAK_FIELD"}`)
	_, err := mintTeamsCredentials(context.Background(), post, time.Now)
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, errTeamsRateLimit) {
		t.Fatalf("err = %v, want errTeamsRateLimit", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "error_code=4") || !strings.Contains(msg, "category=rate_limit") {
		t.Fatalf("err = %q, want error_code=4 and category=rate_limit", msg)
	}
	for _, secret := range []string{"SUPER_SECRET_123", "LEAK_STATUS", "LEAK_REASON", "LEAK_FIELD"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("secret %q leaked into error: %q", secret, msg)
		}
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestTeamsHTTP429TriggersLockout(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.Reader
	}{
		{"empty body", strings.NewReader("")},
		{"plain text", strings.NewReader("Too Many Requests")},
		{"json body", strings.NewReader(`{"error_msg":"Too Many Requests secret=HIDDEN429"}`)},
		{"body read error", errReader{io.ErrUnexpectedEOF}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mints := withFakeTeamsSource(t, func(_ context.Context, _, _, _ string, _ map[string]string) (map[string]interface{}, string, error) {
				return readTeamsHTTPResponse(429, tc.body, "")
			})
			_, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0)
			if err == nil {
				t.Fatal("expected HTTP 429 error")
			}
			if !errors.Is(err, errTeamsRateLimit) {
				t.Fatalf("err = %v, want errTeamsRateLimit", err)
			}
			if strings.Contains(err.Error(), "HIDDEN429") {
				t.Fatalf("body leaked on HTTP 429: %q", err.Error())
			}
			if *mints != 1 {
				t.Fatalf("first call mints = %d, want 1 (no retries on 429)", *mints)
			}
			// Subsequent call during lockout must fail immediately without calling network.
			if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err == nil {
				t.Fatal("expected lockout error")
			}
			if *mints != 1 {
				t.Fatalf("mints during 429 lockout = %d, want 1", *mints)
			}
		})
	}

	t.Run("429 arms lockout even when ctx cancels concurrently", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		mints := withFakeTeamsSource(t, func(_ context.Context, _, _, _ string, _ map[string]string) (map[string]interface{}, string, error) {
			cancel()
			return readTeamsHTTPResponse(429, errReader{io.ErrUnexpectedEOF}, "")
		})
		if _, err := fetchTeamsCredentials(ctx, teamsLinkPlaceholder, 0); !errors.Is(err, errTeamsRateLimit) {
			t.Fatalf("err = %v, want errTeamsRateLimit", err)
		}
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err == nil {
			t.Fatal("expected lockout after cancelled 429")
		}
		if *mints != 1 {
			t.Fatalf("mints after cancelled 429 = %d, want 1", *mints)
		}
	})
}

func TestTeamsAuthModeSurvivesNormalization(t *testing.T) {
	previous := GetVkAuthMode()
	defer SetVkAuthMode(previous)
	for in, want := range map[string]string{"Teams": "teams", "anonymous": "anonymous", "account": "account", "legacy": "legacy", "": "anonymous"} {
		if got := SetVkAuthMode(in); got != want {
			t.Errorf("SetVkAuthMode(%q) = %q, want %q", in, got, want)
		}
	}
}

// withFakeTeamsSource подменяет сеть и сбрасывает ограничения между тестами.
func withFakeTeamsSource(t *testing.T, post teamsPost) *int {
	t.Helper()
	mints := 0
	previousPost, previousDelay := teamsNewPost, teamsRetryDelay
	reset := func() {
		teamsMu.Lock()
		teamsLastFetch, teamsLockedUntil, teamsRecent = time.Time{}, time.Time{}, nil
		teamsMu.Unlock()
		SetTeamsCacheFile("")
		teamsStoreMu.Lock()
		teamsTrackUse, teamsOwnPending = false, map[string]teamsCredIdentity{}
		teamsStoreMu.Unlock()
		clearInMemoryTeamsCaches()
	}
	reset()
	teamsRetryDelay = time.Millisecond
	teamsNewPost = func() (teamsPost, error) { mints++; return post, nil }
	t.Cleanup(func() {
		teamsNewPost, teamsRetryDelay = previousPost, previousDelay
		reset()
	})
	return &mints
}

func goodTurnReply() string {
	return `{"turn_server":{"urls":["turn:192.0.2.1:19302"],"username":"` +
		strconv.FormatInt(time.Now().Add(8*time.Hour).Unix(), 10) + `:u","credential":"p"}}`
}

func TestTeamsDiskCacheSurvivesRestartAndDrop(t *testing.T) {
	mints := withFakeTeamsSource(t, fakeTeams(t, time.Now(), goodTurnReply()))
	cachePath := filepath.Join(t.TempDir(), "creds.json")
	SetTeamsCacheFile(cachePath)
	fetch := func(streamID int) {
		t.Helper()
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, streamID); err != nil {
			t.Fatal(err)
		}
	}
	fetch(100)
	fetch(100) // из файла
	if *mints != 1 {
		t.Fatalf("mints = %d, want 1", *mints)
	}
	fetch(200) // другая группа — свои креды
	dropTeamsStored(getCacheID(100))
	fetch(100)
	if *mints != 3 {
		t.Fatalf("mints = %d, want 3", *mints)
	}
	if _, ok := loadTeamsStored(getCacheID(100), time.Now().Add(7*time.Hour)); !ok {
		t.Error("entry with 50 min left not reused")
	}
	if _, ok := loadTeamsStored(getCacheID(100), time.Now().Add(8*time.Hour-teamsExpiryMargin-teamsReuseMinLeft)); ok {
		t.Error("entry about to expire reused")
	}
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("cache file stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("cache file mode: %v", info.Mode().Perm())
	}
}

// Креды, на которых за запуск не поднялся ни один поток, следующий запуск
// выбрасывает; подтверждённые — берёт снова (включая повторный запуск внутри
// одного долгоживущего процесса Windows через GetCredsForMode + EnableTeamsUseTracking).
func TestTeamsPendingCredsDroppedNextRunInProcess(t *testing.T) {
	mints := withFakeTeamsSource(t, fakeTeams(t, time.Now(), goodTurnReply()))
	SetTeamsCacheFile(filepath.Join(t.TempDir(), "creds.json"))
	const streamID = 8100
	t.Cleanup(func() { getStreamCache(streamID).invalidate(streamID) })

	fetchViaCache := func() {
		t.Helper()
		if _, _, _, err := GetCredsForMode(context.Background(), teamsLinkPlaceholder, streamID, vkAuthModeTeams); err != nil {
			t.Fatal(err)
		}
	}

	// Запуск 1: минтим креды, кэш в памяти переиспользует их внутри запуска.
	EnableTeamsUseTracking()
	fetchViaCache()
	fetchViaCache()
	if *mints != 1 {
		t.Fatalf("run 1 mints = %d, want 1", *mints)
	}
	// Проверяем, что ~8ч TTL сохранился в in-memory кэше (а не перезаписан на 9 мин).
	c := getStreamCache(streamID)
	c.mutex.RLock()
	left := time.Until(c.creds.ExpiresAt)
	c.mutex.RUnlock()
	if left < 7*time.Hour {
		t.Fatalf("teams in-memory TTL truncated: %v", left)
	}

	// Запуск 2 (без confirm в запуске 1): EnableTeamsUseTracking сбрасывает память и
	// teamsOwnPending → неподтверждённые креды сбрасываются и минтятся новые.
	teamsLastFetch = time.Time{}
	EnableTeamsUseTracking()
	u2, p2, _, err := GetCredsForMode(context.Background(), teamsLinkPlaceholder, streamID, vkAuthModeTeams)
	if err != nil {
		t.Fatal(err)
	}
	if *mints != 2 {
		t.Fatalf("run 2 after unconfirmed run: mints = %d, want 2", *mints)
	}
	// В запуске 2 поток дошёл до READY → подтверждаем креды именно того снимка.
	confirmTeamsStored(getCacheID(streamID), u2, p2)

	// Запуск 3: подтверждённые креды переиспользуются без новой регистрации гостя.
	teamsLastFetch = time.Time{}
	EnableTeamsUseTracking()
	fetchViaCache()
	if *mints != 2 {
		t.Fatalf("run 3 after confirmed run: mints = %d, want 2", *mints)
	}

	// Инвалидация кэша (например, при TURN 401) удаляет и дисковую запись.
	getStreamCache(streamID).invalidate(streamID)
	teamsLastFetch = time.Time{}
	fetchViaCache()
	if *mints != 3 {
		t.Fatalf("after invalidate: mints = %d, want 3", *mints)
	}
}

func TestTeamsRetriesTransientErrors(t *testing.T) {
	good := fakeTeams(t, time.Now(), goodTurnReply())
	failures := 2
	withFakeTeamsSource(t, func(ctx context.Context, url, ct, body string, h map[string]string) (map[string]interface{}, string, error) {
		if failures > 0 {
			failures--
			return nil, "", errors.New("connection reset")
		}
		return good(ctx, url, ct, body, h)
	})
	if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err != nil {
		t.Fatal(err)
	}
}

func TestTeamsStopsOnRateLimitAndBudget(t *testing.T) {
	mints := withFakeTeamsSource(t, fakeTeams(t, time.Now(), `{"error_code":4,"error_msg":"Rate limit"}`))
	for i := 0; i < 3; i++ {
		if _, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0); err == nil {
			t.Fatal("want error")
		}
	}
	if *mints != 1 {
		t.Fatalf("mints during lockout = %d, want 1", *mints)
	}

	teamsLockedUntil, teamsRecent = time.Time{}, nil
	for i := 0; i < teamsBudget; i++ {
		teamsRecent = append(teamsRecent, time.Now())
	}
	if err := teamsWait(context.Background(), 1); err == nil {
		t.Fatal("budget not enforced")
	}
}

func TestTeamsStaleSnapshotCannotConfirmOrInvalidateReplacement(t *testing.T) {
	var seq atomic.Int32
	mints := withFakeTeamsSource(t, func(ctx context.Context, url, ct, body string, headers map[string]string) (map[string]interface{}, string, error) {
		n := seq.Load()
		reply := `{"turn_server":{"urls":["turn:192.0.2.1:19302"],"username":"` +
			strconv.FormatInt(time.Now().Add(8*time.Hour).Unix(), 10) + `:u` + strconv.Itoa(int(n)) +
			`","credential":"p` + strconv.Itoa(int(n)) + `"}}`
		return fakeTeams(t, time.Now(), reply)(ctx, url, ct, body, headers)
	})
	cachePath := filepath.Join(t.TempDir(), "creds.json")
	SetTeamsCacheFile(cachePath)
	const streamID = 8200
	t.Cleanup(func() { getStreamCache(streamID).invalidate(streamID) })

	EnableTeamsUseTracking()
	seq.Store(1)
	u1, p1, _, err := GetCredsForMode(context.Background(), teamsLinkPlaceholder, streamID, vkAuthModeTeams)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Worker B refreshing credentials to generation 2 (still Pending).
	getStreamCache(streamID).invalidateIfMatch(streamID, u1, p1)
	teamsLastFetch = time.Time{}
	seq.Store(2)
	u2, p2, _, err := GetCredsForMode(context.Background(), teamsLinkPlaceholder, streamID, vkAuthModeTeams)
	if err != nil {
		t.Fatal(err)
	}
	if u1 == u2 || *mints != 2 {
		t.Fatalf("expected distinct replacement creds, u1=%q u2=%q mints=%d", u1, u2, *mints)
	}

	// Stale Worker A finishing handshake on snapshot 1 must NOT confirm replacement 2.
	confirmTeamsStored(getCacheID(streamID), u1, p1)
	teamsStoreMu.Lock()
	entries := readTeamsStoreLocked()
	e2 := entries[strconv.Itoa(getCacheID(streamID))]
	teamsStoreMu.Unlock()
	if !e2.Pending || e2.Creds.Username != u2 {
		t.Fatalf("stale confirm cleared Pending on replacement: %+v", e2)
	}

	// Stale Worker A hitting auth errors on snapshot 1 must NOT invalidate replacement 2.
	for i := 0; i < maxCacheErrors+2; i++ {
		if handleAuthError(streamID, u1, p1) {
			t.Fatalf("stale auth error invalidated replacement at attempt %d", i+1)
		}
	}
	c := getStreamCache(streamID)
	c.mutex.RLock()
	curUser, curPass := c.creds.Username, c.creds.Password
	c.mutex.RUnlock()
	if curUser != u2 || curPass != p2 {
		t.Fatalf("replacement in-memory creds mutated: got (%q,%q), want (%q,%q)", curUser, curPass, u2, p2)
	}
	teamsStoreMu.Lock()
	entries = readTeamsStoreLocked()
	e2After := entries[strconv.Itoa(getCacheID(streamID))]
	teamsStoreMu.Unlock()
	if e2After.Creds.Username != u2 || !e2After.Pending {
		t.Fatalf("replacement disk creds mutated: %+v", e2After)
	}

	// Confirming with the matching snapshot 2 clears Pending as expected.
	confirmTeamsStored(getCacheID(streamID), u2, p2)
	teamsStoreMu.Lock()
	entries = readTeamsStoreLocked()
	e2Confirmed := entries[strconv.Itoa(getCacheID(streamID))]
	teamsStoreMu.Unlock()
	if e2Confirmed.Pending {
		t.Fatal("matching snapshot confirm did not clear Pending")
	}
}

func TestTeamsWorkerGroupEmitsVKStartAndUsesBoundedTimeout(t *testing.T) {
	if got := credsFetchTimeoutForMode(35*time.Second, vkAuthModeTeams); got != TeamsInitialCredsTimeout {
		t.Fatalf("credsFetchTimeoutForMode(35s, teams) = %v, want %v", got, TeamsInitialCredsTimeout)
	}

	var mu sync.Mutex
	var events []string
	SetEmitEvent(func(ev Event) {
		if ev.Type == EventEvent {
			mu.Lock()
			events = append(events, ev.Name)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { SetEmitEvent(nil) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var fetchDeadline time.Duration
	var sawVKStartBeforeFetch bool
	fetch := func(callCtx context.Context, _ string, _ int) (string, string, []string, error) {
		if dl, ok := callCtx.Deadline(); ok {
			fetchDeadline = time.Until(dl)
		}
		mu.Lock()
		for _, name := range events {
			if name == "vk_start" {
				sawVKStartBeforeFetch = true
			}
		}
		mu.Unlock()
		cancel()
		return "", "", nil, context.Canceled
	}

	var pause int32
	tp := &TurnParams{Hashes: []string{teamsLinkPlaceholder}, VkAuthMode: vkAuthModeTeams}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	workerGroupWithHooks(ctx, 0, 0, tp, peer, nil, "9000", false, nil, []int{1}, &pause, "dev", "pwd", NewStats(), nil, nil, vkAuthModeTeams, fetch, nil, 0)

	if !sawVKStartBeforeFetch {
		t.Fatalf("vk_start was not emitted before Teams initial fetch; events=%v", events)
	}
	if fetchDeadline < 100*time.Second || fetchDeadline > TeamsInitialCredsTimeout+time.Second {
		t.Fatalf("Teams fetch deadline = %v, want ~%v", fetchDeadline, TeamsInitialCredsTimeout)
	}
}

// Живая проверка: TEAMS_LIVE=1 go test -run TestTeamsLive -v
func TestTeamsLive(t *testing.T) {
	if os.Getenv("TEAMS_LIVE") != "1" {
		t.Skip("нужен TEAMS_LIVE=1")
	}
	creds, err := fetchTeamsCredentials(context.Background(), teamsLinkPlaceholder, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("TURN %v, expires in %v", creds.ServerAddrs, time.Until(creds.ExpiresAt))
}
