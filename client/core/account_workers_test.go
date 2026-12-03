package core

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAccountWorkerPlan(t *testing.T) {
	cases := []struct {
		name                       string
		requested, perHash, hashes int
		wantTotal, wantGroupSize   int
	}{
		{"default 8 per link, 5 links", 40, 8, 5, 40, 8},
		{"requested above quota", 162, 8, 5, 40, 8},
		{"max 10 per link", 60, 10, 6, 60, 10},
		{"per link above 10 is clamped", 100, 15, 3, 30, 10},
		{"per link unset uses default", 4, 0, 2, 4, 8},
		{"single link", 50, 8, 1, 8, 8},
		{"two links", 24, 0, 2, 16, 8},
		{"two links partial", 9, 0, 2, 9, 8},
		{"requested below group size", 3, 3, 1, 3, 3},
		{"zero requested", 0, 8, 3, 1, 8},
		{"negative requested", -5, 8, 3, 1, 8},
		{"zero links", 20, 8, 0, 8, 8},
		{"negative per link", 9, -1, 2, 9, 8},
	}
	for _, c := range cases {
		total, size := accountWorkerPlan(c.requested, c.perHash, c.hashes)
		if total != c.wantTotal || size != c.wantGroupSize {
			t.Errorf("%s: accountWorkerPlan(%d, %d, %d) = (%d, %d), want (%d, %d)",
				c.name, c.requested, c.perHash, c.hashes, total, size, c.wantTotal, c.wantGroupSize)
		}
		assertQuota(t, c.name, total, size, c.hashes)
	}
}

// assertQuota: groups never outnumber links and no group exceeds the per-link quota.
func assertQuota(t *testing.T, name string, total, size, hashes int) {
	t.Helper()
	groups := (total + size - 1) / size
	if hashes < 1 {
		hashes = 1
	}
	if groups > hashes || size > accountMaxWorkersPerHash || size < 1 {
		t.Errorf("%s: %d groups of %d for %d links exceeds quota", name, groups, size, hashes)
	}
}

func TestWorkerPlanAccountMode(t *testing.T) {
	cases := []struct {
		name                       string
		requested, perHash, hashes int
		wantTotal, wantSize        int
	}{
		{"legacy default 24, one link", 24, 0, 1, 8, 8},
		{"one link requested 10 with default perHash stays 8", 10, 0, 1, 8, 8},
		{"one link requested 10 with explicit 9", 10, 9, 1, 9, 9},
		{"one link requested 10 with explicit max 10", 10, 10, 1, 10, 10},
		{"one link requested 24 with explicit max 10", 24, 10, 1, 10, 10},
		{"one link perHash above 10 clamped to 10", 24, 15, 1, 10, 10},
		{"24 workers, two links default", 24, 0, 2, 16, 8},
		{"24 workers, two links max 10", 24, 10, 2, 20, 10},
		{"24 workers, three links", 24, 0, 3, 24, 8},
		{"24 workers, five links", 24, 0, 5, 24, 8},
		{"108 workers, five links", 108, 0, 5, 40, 8},
		{"above global max", 500, 0, 20, 108, 8},
		{"one worker", 1, 0, 3, 1, 8},
		{"no links", 24, 0, 0, 8, 8},
	}
	for _, c := range cases {
		total, size := workerPlan(c.requested, 108, c.perHash, c.hashes, true)
		if total != c.wantTotal || size != c.wantSize {
			t.Errorf("%s: workerPlan(%d, 108, %d, %d, account) = (%d, %d), want (%d, %d)",
				c.name, c.requested, c.perHash, c.hashes, total, size, c.wantTotal, c.wantSize)
		}
		if c.hashes <= 108/size {
			assertQuota(t, c.name, total, size, c.hashes)
		}
		assertGroupSizes(t, c.name, total, size)
	}
}

func TestWorkerPlanAnonymousUnchanged(t *testing.T) {
	cases := []struct {
		requested, hashes int
		wantTotal         int
	}{
		{1, 1, 9},
		{9, 1, 9},
		{10, 1, 18},
		{24, 3, 27},
		{27, 1, 27},
		{108, 5, 108},
		{500, 5, 108},
		{0, 2, 9},
	}
	for _, c := range cases {
		total, size := workerPlan(c.requested, 108, 10, c.hashes, false)
		if total != c.wantTotal || size != workersPerGroup {
			t.Errorf("workerPlan(%d, 108, 10, %d, anonymous) = (%d, %d), want (%d, %d)",
				c.requested, c.hashes, total, size, c.wantTotal, workersPerGroup)
		}
		assertGroupSizes(t, "anonymous", total, size)
	}
}

func TestAccountWorkersPerHashSettingAndDedupe(t *testing.T) {
	prev := GetAccountWorkersPerHash()
	t.Cleanup(func() { SetAccountWorkersPerHash(prev) })

	if got := SetAccountWorkersPerHash(0); got != accountDefaultWorkersPerHash {
		t.Fatalf("SetAccountWorkersPerHash(0) = %d, want %d", got, accountDefaultWorkersPerHash)
	}
	if got := SetAccountWorkersPerHash(10); got != 10 || GetAccountWorkersPerHash() != 10 {
		t.Fatalf("SetAccountWorkersPerHash(10) = %d (get=%d)", got, GetAccountWorkersPerHash())
	}
	if got := SetAccountWorkersPerHash(99); got != 10 {
		t.Fatalf("SetAccountWorkersPerHash(99) = %d, want 10", got)
	}

	deduped := dedupeHashes([]string{
		"https://vk.ru/call/join/sameHash?foo=1",
		"sameHash",
		"vk.com/call/join/sameHash#frag",
		"secondHash",
	})
	if len(deduped) != 2 || deduped[0] != "sameHash" || deduped[1] != "secondHash" {
		t.Fatalf("dedupeHashes = %v, want [sameHash secondHash]", deduped)
	}
	// Duplicate single link collapses to 1 -> never more than perHash workers.
	single := dedupeHashes([]string{"https://vk.ru/call/join/onlyOne", "onlyOne"})
	total, size := workerPlan(16, 108, 0, len(single), true)
	if len(single) != 1 || total != 8 || size != 8 {
		t.Fatalf("duplicate single link: deduped=%v plan=(%d,%d)", single, total, size)
	}
}

func TestAccountHashQuotaStartupAndRotation(t *testing.T) {
	const (
		hashA = "hashAAAA1111"
		hashB = "hashBBBB2222"
		hashC = "hashCCCC3333"
	)

	t.Run("startup failover does not double-assign live link B", func(t *testing.T) {
		quota := newAccountHashQuota(8)
		hashes := []string{hashA, hashB}
		var fatalEvents []string
		SetEmitEvent(func(ev Event) {
			if ev.Type == EventEvent && ev.Name == "vk_fatal" {
				fatalEvents = append(fatalEvents, ev.Data)
			}
		})
		t.Cleanup(func() { SetEmitEvent(nil) })

		fetch := func(_ context.Context, h string, _ int) (string, string, []string, error) {
			if canonicalAccountHash(h) == hashA {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call unavailable"}
			}
			return "u", "p", []string{"192.0.2.1:3478"}, nil
		}

		// Group 1 starts on dead A -> rotates to B (8 workers on B).
		creds1, idx1, ok1 := acquireInitialCredsWithQuota(context.Background(), 1, hashes, 0, 100, time.Millisecond, time.Millisecond, quota, 8, fetch)
		if !ok1 || creds1 == nil || idx1 != 1 {
			t.Fatalf("group 1: ok=%v idx=%d", ok1, idx1)
		}
		if got := quota.usedFor(hashB); got != 8 {
			t.Fatalf("after group 1, usedFor(B) = %d, want 8", got)
		}

		// Group 2 starts on B (already full with 8/8), tries A (dead) -> must stop without taking B or emitting vk_fatal.
		_, _, ok2 := acquireInitialCredsWithQuota(context.Background(), 2, hashes, 1, 200, time.Millisecond, time.Millisecond, quota, 8, fetch)
		if ok2 {
			t.Fatal("group 2 must not start on already-full link B")
		}
		if got := quota.usedFor(hashB); got != 8 {
			t.Fatalf("total assigned on B = %d, want 8 (must not exceed per-link quota)", got)
		}
		if len(fatalEvents) != 0 {
			t.Fatalf("group 2 stopping due to full quota must not emit vk_fatal, got %v", fatalEvents)
		}
	})

	t.Run("runtime refresh refuses rotation onto full link B", func(t *testing.T) {
		quota := newAccountHashQuota(8)
		hashes := []string{hashA, hashB}
		if !quota.tryAcquire(1, hashA, 8) || !quota.tryAcquire(2, hashB, 8) {
			t.Fatal("initial claims failed")
		}
		var fetchedForG1 []string
		fetch := func(_ context.Context, h string, _ int) (string, string, []string, error) {
			fetchedForG1 = append(fetchedForG1, h)
			if canonicalAccountHash(h) == hashA {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call unavailable"}
			}
			return "u", "p", []string{"192.0.2.1:3478"}, nil
		}
		idx := 0
		published := false
		_, err := refreshGroupCredsWithQuota(context.Background(), hashes, &idx, 100, "refresh", quota, 1, 8, nil, fetch, func(*Credentials) {
			published = true
		})
		if !errors.Is(err, errAccountHashQuotaFull) {
			t.Fatalf("expected errAccountHashQuotaFull, got %v", err)
		}
		if published {
			t.Fatal("must not publish credentials for full link B")
		}
		for _, h := range fetchedForG1 {
			if canonicalAccountHash(h) == hashB {
				t.Fatalf("group 1 must not even fetch full link B: fetched=%v", fetchedForG1)
			}
		}
		if got := quota.usedFor(hashB); got != 8 {
			t.Fatalf("usedFor(B) = %d, want 8", got)
		}
		if got := quota.usedFor(hashA); got != 0 {
			t.Fatalf("dead link A claim must be released, got %d", got)
		}
	})

	t.Run("runtime refresh rotates past full link B to spare link C", func(t *testing.T) {
		quota := newAccountHashQuota(8)
		hashes := []string{hashA, hashB, hashC}
		if !quota.tryAcquire(1, hashA, 8) || !quota.tryAcquire(2, hashB, 8) {
			t.Fatal("initial claims failed")
		}
		fetch := func(_ context.Context, h string, _ int) (string, string, []string, error) {
			if canonicalAccountHash(h) == hashA {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call unavailable"}
			}
			return "u-" + h, "p", []string{"192.0.2.1:3478"}, nil
		}
		idx := 0
		creds, err := refreshGroupCredsWithQuota(context.Background(), hashes, &idx, 100, "refresh", quota, 1, 8, nil, fetch, nil)
		if err != nil || creds == nil || idx != 2 || creds.User != "u-"+hashC {
			t.Fatalf("expected failover to C: creds=%+v idx=%d err=%v", creds, idx, err)
		}
		if quota.usedFor(hashA) != 0 || quota.usedFor(hashB) != 8 || quota.usedFor(hashC) != 8 {
			t.Fatalf("unexpected quota distribution: A=%d B=%d C=%d",
				quota.usedFor(hashA), quota.usedFor(hashB), quota.usedFor(hashC))
		}
	})

	t.Run("normalized URL and raw hash share one quota bucket", func(t *testing.T) {
		quota := newAccountHashQuota(8)
		if !quota.tryAcquire(1, "https://vk.ru/call/join/"+hashB+"?x=1", 8) {
			t.Fatal("group 1 claim failed")
		}
		if quota.tryAcquire(2, hashB, 8) {
			t.Fatal("group 2 must not claim same normalized link")
		}
		if quota.usedFor(hashB) != 8 {
			t.Fatalf("usedFor(B) = %d, want 8", quota.usedFor(hashB))
		}
	})
}

func TestWorkerGroupStopsOnQuotaExhaustedDuringRefresh(t *testing.T) {
	const (
		hashA = "hashAAAA1111"
		hashB = "hashBBBB2222"
	)
	quota := newAccountHashQuota(2)
	cfgCoord := &configCoordinator{}
	configCh := make(chan string, 1)
	tp := &TurnParams{
		Hashes:       []string{hashA, hashB},
		VkAuthMode:   "account",
		accountQuota: quota,
		cfgCoord:     cfgCoord,
	}

	var aDead atomic.Bool
	fetchCreds := func(_ context.Context, h string, _ int) (string, string, []string, error) {
		key := canonicalAccountHash(h)
		if key == hashA && aDead.Load() {
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "call unavailable"}
		}
		return "user-" + key, "pass", []string{"192.0.2.1:3478"}, nil
	}

	g1Started := make(chan struct{}, 4)
	g2Started := make(chan struct{}, 4)
	triggerG1Fail := make(chan struct{})
	triggerG2Reconnect := make(chan struct{})
	var g1SessionCalls atomic.Int32
	var g2Active atomic.Int32
	var g2FirstRun atomic.Int32

	runSession := func(
		ctx context.Context, _ *TurnParams, _ *net.UDPAddr, _ *Dispatcher, _ string,
		getConf bool, cc chan<- string, wid int, creds *Credentials, _, _ string, _ *Stats, onConfigAttempt func(bool),
	) (bool, error) {
		if creds.User == "user-"+hashA {
			n := g1SessionCalls.Add(1)
			select {
			case g1Started <- struct{}{}:
			default:
			}
			select {
			case <-triggerG1Fail:
				// Имитируем TURN 401 ДО доставки WG-конфига (onConfigAttempt не вызван).
				if n <= 2 {
					return false, errors.New("TURN allocate error 401: Unauthorized")
				}
				return false, errors.New("unexpected extra session after quota exhaustion")
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		g2Active.Add(1)
		defer g2Active.Add(-1)
		select {
		case g2Started <- struct{}{}:
		default:
		}
		if getConf && cc != nil {
			cc <- "[Interface]\nPrivateKey = test\n"
			if onConfigAttempt != nil {
				onConfigAttempt(true)
			}
			<-ctx.Done()
			return true, ctx.Err()
		}
		if g2FirstRun.CompareAndSwap(0, 1) {
			select {
			case <-triggerG2Reconnect:
				// Первая сессия B быстро переподключается после выхода A и подхватывает GETCONF.
				return false, context.DeadlineExceeded
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		<-ctx.Done()
		return false, ctx.Err()
	}

	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	var pause int32
	g1Done := make(chan struct{})
	g2Done := make(chan struct{})
	go func() {
		defer close(g1Done)
		workerGroupWithHooks(parentCtx, 1, 0, tp, nil, nil, "9000", true, configCh, []int{1, 2}, &pause,
			"dev", "pwd", NewStats(), nil, nil, "account", fetchCreds, runSession, 0)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-g1Started:
		case <-time.After(3 * time.Second):
			t.Fatal("group 1 workers did not start")
		}
	}
	// Группа 2 запускается после группы 1 (пока GETCONF удерживает группа 1).
	go func() {
		defer close(g2Done)
		workerGroupWithHooks(parentCtx, 2, 1, tp, nil, nil, "9000", true, configCh, []int{3, 4}, &pause,
			"dev", "pwd", NewStats(), nil, nil, "account", fetchCreds, runSession, 0)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-g2Started:
		case <-time.After(3 * time.Second):
			t.Fatal("group 2 workers did not start")
		}
	}

	// Ссылка A умирает до доставки WG-конфига, а B полностью занята группой 2 (2/2).
	aDead.Store(true)
	close(triggerG1Fail)

	select {
	case <-g1Done:
	case <-time.After(3 * time.Second):
		t.Fatal("group 1 must exit when link A dies and all live links are at quota")
	}

	// После выхода группы 1 рабочая группа 2 должна суметь получить WG-конфиг.
	close(triggerG2Reconnect)
	select {
	case gotConf := <-configCh:
		if !strings.Contains(gotConf, "[Interface]") {
			t.Fatalf("unexpected WG config from group 2: %q", gotConf)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("group 2 failed to deliver WG config after group 1 exited before GETCONF")
	}

	// Группа 1 не должна запускать новые сессии после отказа обновления, а группа 2
	// продолжает работать на B с прежней квотой.
	if calls := g1SessionCalls.Load(); calls > 2 {
		t.Fatalf("group 1 retried RunSession after quota exhaustion: %d calls (want <= 2)", calls)
	}
	if active := g2Active.Load(); active != 2 {
		t.Fatalf("group 2 must keep running on B, active=%d (want 2)", active)
	}
	if quota.usedFor(hashA) != 0 || quota.usedFor(hashB) != 2 {
		t.Fatalf("unexpected quota after group 1 exit: A=%d B=%d", quota.usedFor(hashA), quota.usedFor(hashB))
	}

	cancelParent()
	select {
	case <-g2Done:
	case <-time.After(3 * time.Second):
		t.Fatal("group 2 did not exit on parent cancel")
	}
	if quota.usedFor(hashB) != 0 {
		t.Fatalf("group 2 did not release quota on exit: B=%d", quota.usedFor(hashB))
	}
}

func TestSessionVkAuthModePinnedAcrossLiveModeSwitch(t *testing.T) {
	prevMode := GetVkAuthMode()
	prevHandler := GetVkAccountCredsHandler()
	t.Cleanup(func() {
		SetVkAuthMode(prevMode)
		SetVkAccountCredsHandler(prevHandler)
		InvalidateInjectedTurnCreds("pinned-acc-link")
		InvalidateInjectedTurnCreds("pinned-anon-link")
	})
	InvalidateInjectedTurnCreds("pinned-acc-link")
	InvalidateInjectedTurnCreds("pinned-anon-link")

	var accountHandlerCalls atomic.Int32
	SetVkAccountCredsHandler(func(_ context.Context, _ string) (string, string, []string, error) {
		accountHandlerCalls.Add(1)
		return "acc-u", "acc-p", []string{"192.0.2.9:3478"}, nil
	})

	// Сессия закреплена в режиме account: переключение глобального режима на
	// anonymous не мешает ей остаться в режиме account.
	SetVkAuthMode("anonymous")
	getStreamCache(9101).invalidate(9101)
	u, _, _, err := GetCredsForMode(context.Background(), "pinned-acc-link", 9101, "account")
	if err != nil || u != "acc-u" || accountHandlerCalls.Load() != 1 {
		t.Fatalf("pinned account mode ignored: u=%q calls=%d err=%v", u, accountHandlerCalls.Load(), err)
	}

	// Сессия закреплена в режиме anonymous: глобальное переключение в account во
	// время работы НЕ должно переводить её на account-хендлер (иначе 18 воркеров
	// без accountQuota ушли бы в режим аккаунта).
	SetVkAuthMode("account")
	getStreamCache(9102).invalidate(9102)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, _ = GetCredsForMode(ctx, "pinned-anon-link", 9102, "anonymous")
	if accountHandlerCalls.Load() != 1 {
		t.Fatalf("pinned anonymous mode invoked account handler after live mode switch: calls=%d", accountHandlerCalls.Load())
	}
}

func TestCoreLogsRedactInviteLinkBytes(t *testing.T) {
	prevMode := GetVkAuthMode()
	prevHandler := GetVkAccountCredsHandler()
	prevOut := log.Writer()
	var buf bytes.Buffer
	var logMu sync.Mutex
	log.SetOutput(&lockedWriter{mu: &logMu, buf: &buf})
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		SetVkAuthMode(prevMode)
		SetVkAccountCredsHandler(prevHandler)
		InvalidateInjectedTurnCreds("test-cache-miss")
	})
	InvalidateInjectedTurnCreds("test-cache-miss")

	const (
		reqLink  = "test-cache-miss"
		deadLink = "deadLinkAlpha99"
		liveLink = "liveLinkBeta88"
		shortID  = "ab12"
	)

	SetVkAuthMode("account")
	SetVkAccountCredsHandler(func(_ context.Context, _ string) (string, string, []string, error) {
		return "u", "p", []string{"192.0.2.1:3478"}, nil
	})
	if _, _, _, err := requestAccountTurnCreds(context.Background(), reqLink, 77); err != nil {
		t.Fatalf("requestAccountTurnCreds: %v", err)
	}

	_, _, ok := acquireInitialCredsWithQuota(
		context.Background(), 1, []string{deadLink, liveLink}, 0, 100,
		time.Millisecond, time.Millisecond, nil, 0,
		func(_ context.Context, h string, _ int) (string, string, []string, error) {
			if h == deadLink {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call unavailable"}
			}
			return "u", "p", []string{"192.0.2.1:3478"}, nil
		},
	)
	if !ok {
		t.Fatal("acquireInitialCredsWithQuota failed")
	}

	if tag := shortLink(shortID); !strings.HasPrefix(tag, "#") || len(tag) != 7 || strings.Contains(tag, shortID) {
		t.Fatalf("shortLink(%q) = %q, want non-reversible 6-hex #tag", shortID, tag)
	}

	logMu.Lock()
	logged := buf.String()
	logMu.Unlock()
	for _, wantTag := range []string{hashLogTag(reqLink), hashLogTag(deadLink), hashLogTag(liveLink)} {
		if !strings.Contains(logged, wantTag) {
			t.Fatalf("expected SHA-256 tag %s in core logs:\n%s", wantTag, logged)
		}
	}
	for _, leak := range []string{"test-cac", reqLink, "deadLink", deadLink, "liveLink", liveLink} {
		if strings.Contains(logged, leak) {
			t.Fatalf("core log leaked invite bytes %q:\n%s", leak, logged)
		}
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// assertGroupSizes mirrors Core.Start: ceil(total/size) groups, each of size
// workers except the last one, which receives the remainder.
func assertGroupSizes(t *testing.T, name string, total, size int) {
	t.Helper()
	numGroups := (total + size - 1) / size
	remaining := total
	for g := 0; g < numGroups; g++ {
		this := size
		if remaining < size {
			this = remaining
		}
		if this < 1 || this > size {
			t.Fatalf("%s: group %d has %d workers (size %d)", name, g, this, size)
		}
		remaining -= this
	}
	if remaining != 0 {
		t.Fatalf("%s: %d workers left unassigned", name, remaining)
	}
}
