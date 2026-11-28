package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAcquireInitialCredsHashFailoverImmediate(t *testing.T) {
	hashes := []string{"deadhash0001", "deadhash0002", "livehash0003"}
	var tried []string

	start := time.Now()
	creds, activeIdx, ok := acquireInitialCreds(
		context.Background(),
		1,
		hashes,
		0,
		100,
		2*time.Second,
		5*time.Second,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			tried = append(tried, hash)
			switch hash {
			case "deadhash0001":
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call ended"}
			case "deadhash0002":
				return "", "", nil, fmt.Errorf("wrapped: %w", &CallUnavailableError{Code: 954, Message: "call unavailable"})
			case "livehash0003":
				return "user3", "pass3", []string{"turn:90.156.1.1:443"}, nil
			default:
				return "", "", nil, fmt.Errorf("unexpected hash %q", hash)
			}
		},
	)
	elapsed := time.Since(start)

	if !ok {
		t.Fatal("expected acquireInitialCreds to succeed")
	}
	if activeIdx != 2 {
		t.Fatalf("expected activeIdx=2, got %d", activeIdx)
	}
	if creds == nil || creds.User != "user3" || creds.Pass != "pass3" || creds.CacheStreamID != 100 {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wantTried := []string{"deadhash0001", "deadhash0002", "livehash0003"}
	if !reflect.DeepEqual(tried, wantTried) {
		t.Fatalf("tried hashes = %v, want %v", tried, wantTried)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("dead hash failover slept unexpectedly: elapsed=%v", elapsed)
	}
}

func TestAcquireInitialCredsHashFailoverWrapAround(t *testing.T) {
	hashes := []string{"livehash0000", "deadhash0001", "deadhash0002"}
	var tried []string

	creds, activeIdx, ok := acquireInitialCreds(
		context.Background(),
		2,
		hashes,
		1,
		200,
		2*time.Second,
		5*time.Second,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			tried = append(tried, hash)
			if hash == "livehash0000" {
				return "user0", "pass0", []string{"turn:95.163.1.1:443"}, nil
			}
			return "", "", nil, &CallUnavailableError{Code: 9001, Message: "dead call"}
		},
	)

	if !ok {
		t.Fatal("expected acquireInitialCreds to succeed after wrap-around")
	}
	if activeIdx != 0 {
		t.Fatalf("expected activeIdx=0, got %d", activeIdx)
	}
	if creds == nil || creds.User != "user0" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wantTried := []string{"deadhash0001", "deadhash0002", "livehash0000"}
	if !reflect.DeepEqual(tried, wantTried) {
		t.Fatalf("tried hashes = %v, want %v", tried, wantTried)
	}
}

// captureEvents перехватывает события ядра на время теста.
func captureEvents(t *testing.T) func() []Event {
	t.Helper()
	var mu sync.Mutex
	var got []Event
	SetEmitEvent(func(ev Event) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	})
	t.Cleanup(func() { SetEmitEvent(nil) })
	return func() []Event {
		mu.Lock()
		defer mu.Unlock()
		return append([]Event(nil), got...)
	}
}

func eventsNamed(evs []Event, name string) []Event {
	var out []Event
	for _, ev := range evs {
		if ev.Name == name {
			out = append(out, ev)
		}
	}
	return out
}

func TestAcquireInitialCredsSingleDeadHashFailsFast(t *testing.T) {
	events := captureEvents(t)
	calls := 0
	start := time.Now()
	creds, _, ok := acquireInitialCreds(
		context.Background(),
		1,
		[]string{"deadhash1234"},
		0,
		100,
		5*time.Second,
		5*time.Second,
		func(_ context.Context, _ string, _ int) (string, string, []string, error) {
			calls++
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "Call not found"}
		},
	)
	elapsed := time.Since(start)

	if ok || creds != nil {
		t.Fatalf("expected fast failure, got ok=%v creds=%+v", ok, creds)
	}
	if calls != 1 {
		t.Fatalf("expected exactly 1 fetch, got %d", calls)
	}
	if elapsed >= time.Second {
		t.Fatalf("dead hash must not wait retryWait: elapsed=%v", elapsed)
	}
	fatal := eventsNamed(events(), "vk_fatal")
	if len(fatal) != 1 {
		t.Fatalf("expected one vk_fatal event, got %+v", events())
	}
	if !strings.Contains(fatal[0].Data, "deadhash…") || strings.Contains(fatal[0].Data, "deadhash1234") {
		t.Fatalf("vk_fatal must name only the hash prefix, got %q", fatal[0].Data)
	}
}

func TestAcquireInitialCredsAllHashesDeadFailsFast(t *testing.T) {
	events := captureEvents(t)
	hashes := []string{"deadhash0001", "otherdead002"}
	var tried []string
	start := time.Now()
	creds, _, ok := acquireInitialCreds(
		context.Background(),
		1,
		hashes,
		0,
		100,
		5*time.Second,
		5*time.Second,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			tried = append(tried, hash)
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "Call not found"}
		},
	)
	if ok || creds != nil {
		t.Fatalf("expected fast failure, got ok=%v creds=%+v", ok, creds)
	}
	if !reflect.DeepEqual(tried, hashes) {
		t.Fatalf("expected one pass over all hashes, got %v", tried)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("all-dead pool must not wait retryWait: elapsed=%v", elapsed)
	}
	fatal := eventsNamed(events(), "vk_fatal")
	if len(fatal) != 1 || !strings.Contains(fatal[0].Data, "deadhash…") || !strings.Contains(fatal[0].Data, "otherdea…") {
		t.Fatalf("expected vk_fatal naming both prefixes, got %+v", events())
	}
}

func TestAcquireInitialCredsDeadPlusHealthyHashSucceeds(t *testing.T) {
	events := captureEvents(t)
	creds, activeIdx, ok := acquireInitialCreds(
		context.Background(),
		1,
		[]string{"deadhash1234", "goodhash5678"},
		0,
		100,
		5*time.Second,
		5*time.Second,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			if hash == "deadhash1234" {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "Call not found"}
			}
			return "u", "p", []string{"turn:90.156.1.1:443"}, nil
		},
	)
	if !ok || creds == nil || activeIdx != 1 {
		t.Fatalf("expected failover to goodhash, got ok=%v idx=%d creds=%+v", ok, activeIdx, creds)
	}
	evs := events()
	if fatal := eventsNamed(evs, "vk_fatal"); len(fatal) != 0 {
		t.Fatalf("vk_fatal must not be emitted when failover succeeds: %+v", fatal)
	}
	if len(eventsNamed(evs, "vk_start")) == 0 {
		t.Fatalf("expected vk_start when dead hash is skipped before next hash, got %+v", evs)
	}
}

func TestAcquireInitialCredsDNSErrorEmitsDNSEvent(t *testing.T) {
	events := captureEvents(t)
	calls := 0
	creds, _, ok := acquireInitialCreds(
		context.Background(),
		1,
		[]string{"hash0001"},
		0,
		100,
		5*time.Millisecond,
		5*time.Millisecond,
		func(_ context.Context, _ string, _ int) (string, string, []string, error) {
			calls++
			switch calls {
			case 1:
				return "", "", nil, fmt.Errorf("vk calls: %w", &net.DNSError{Err: "no such host", Name: "api.vk.example"})
			case 2:
				return "", "", nil, errors.New("temporary network timeout")
			}
			return "u", "p", []string{"turn:90.156.1.1:443"}, nil
		},
	)
	if !ok || creds == nil {
		t.Fatalf("expected success after retries, got ok=%v", ok)
	}
	evs := events()
	if len(eventsNamed(evs, "dns_error")) != 1 {
		t.Fatalf("expected one dns_error event, got %+v", evs)
	}
	if len(eventsNamed(evs, "vk_start")) != 1 {
		t.Fatalf("expected vk_start after non-DNS error, got %+v", evs)
	}
}

func TestAcquireInitialCredsPreservesNonFailoverErrors(t *testing.T) {
	hashes := []string{"hash0001", "hash0002"}

	t.Run("fatal_auth", func(t *testing.T) {
		calls := 0
		creds, activeIdx, ok := acquireInitialCreds(
			context.Background(),
			1,
			hashes,
			0,
			100,
			2*time.Second,
			2*time.Second,
			func(_ context.Context, _ string, _ int) (string, string, []string, error) {
				calls++
				return "", "", nil, errors.New("FATAL_AUTH: invalid password")
			},
		)
		if ok || creds != nil {
			t.Fatalf("expected abort on FATAL_AUTH, got ok=%v creds=%+v", ok, creds)
		}
		if calls != 1 || activeIdx != 0 {
			t.Fatalf("expected 1 call on index 0, got calls=%d activeIdx=%d", calls, activeIdx)
		}
	})

	t.Run("captcha_wait", func(t *testing.T) {
		events := captureEvents(t)
		var tried []string
		captchaWait := 35 * time.Millisecond
		start := time.Now()
		creds, activeIdx, ok := acquireInitialCreds(
			context.Background(),
			1,
			hashes,
			0,
			100,
			5*time.Millisecond,
			captchaWait,
			func(_ context.Context, hash string, _ int) (string, string, []string, error) {
				tried = append(tried, hash)
				if len(tried) == 1 {
					return "", "", nil, errors.New("CAPTCHA_WAIT_REQUIRED")
				}
				return "u", "p", []string{"turn:90.156.1.1:443"}, nil
			},
		)
		elapsed := time.Since(start)
		if !ok || creds == nil || activeIdx != 0 {
			t.Fatalf("expected success on hash 0, got ok=%v activeIdx=%d creds=%+v", ok, activeIdx, creds)
		}
		if !reflect.DeepEqual(tried, []string{"hash0001", "hash0001"}) {
			t.Fatalf("expected retry on same hash, got %v", tried)
		}
		if elapsed < 25*time.Millisecond {
			t.Fatalf("expected captcha wait before retry, elapsed=%v", elapsed)
		}
		evs := events()
		if len(eventsNamed(evs, "captcha_wait")) != 1 {
			t.Fatalf("expected captcha_wait event on CAPTCHA_WAIT_REQUIRED, got %+v", evs)
		}
		if len(eventsNamed(evs, "vk_start")) != 1 {
			t.Fatalf("expected vk_start event after captcha wait completes, got %+v", evs)
		}
	})

	t.Run("transient_error", func(t *testing.T) {
		var tried []string
		retryWait := 30 * time.Millisecond
		start := time.Now()
		creds, activeIdx, ok := acquireInitialCreds(
			context.Background(),
			1,
			hashes,
			0,
			100,
			retryWait,
			200*time.Millisecond,
			func(_ context.Context, hash string, _ int) (string, string, []string, error) {
				tried = append(tried, hash)
				if len(tried) == 1 {
					return "", "", nil, errors.New("temporary network timeout")
				}
				return "u", "p", []string{"turn:90.156.1.1:443"}, nil
			},
		)
		elapsed := time.Since(start)
		if !ok || creds == nil || activeIdx != 0 {
			t.Fatalf("expected success on hash 0, got ok=%v activeIdx=%d creds=%+v", ok, activeIdx, creds)
		}
		if !reflect.DeepEqual(tried, []string{"hash0001", "hash0001"}) {
			t.Fatalf("expected retry on same hash, got %v", tried)
		}
		if elapsed < 20*time.Millisecond {
			t.Fatalf("expected retry wait on transient error, elapsed=%v", elapsed)
		}
	})
}

func TestFetchCredsWithHashFailoverRefresh(t *testing.T) {
	hashes := []string{"hashA001", "hashB002", "hashC003"}
	dead := map[string]bool{"hashA001": true}

	var invalidated []string
	var tried []string
	fetch := func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		tried = append(tried, hash)
		if dead[hash] {
			return "", "", nil, &CallUnavailableError{Code: 954, Message: "call not found"}
		}
		return "user-" + hash, "pass-" + hash, []string{"turn:90.156.1.2:443"}, nil
	}

	creds, activeIdx, err := fetchCredsWithHashFailover(
		context.Background(),
		hashes,
		0,
		100,
		"TURN allocation error",
		func(hash string) { invalidated = append(invalidated, hash) },
		fetch,
	)
	if err != nil {
		t.Fatalf("expected refresh failover to succeed, got err=%v", err)
	}
	if activeIdx != 1 {
		t.Fatalf("expected activeIdx=1, got %d", activeIdx)
	}
	if creds == nil || creds.User != "user-hashB002" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wantOrder := []string{"hashA001", "hashB002"}
	if !reflect.DeepEqual(tried, wantOrder) {
		t.Fatalf("tried = %v, want %v", tried, wantOrder)
	}
	if !reflect.DeepEqual(invalidated, wantOrder) {
		t.Fatalf("invalidated = %v, want %v", invalidated, wantOrder)
	}

	// Next refresh starts directly at updated activeIdx (1), then wraps if B & C die while A recovers.
	dead["hashA001"] = false
	dead["hashB002"] = true
	dead["hashC003"] = true
	tried = nil

	creds, activeIdx, err = fetchCredsWithHashFailover(
		context.Background(),
		hashes,
		activeIdx,
		100,
		"TURN allocation error",
		nil,
		fetch,
	)
	if err != nil {
		t.Fatalf("expected wrapped refresh failover to succeed, got err=%v", err)
	}
	if activeIdx != 0 {
		t.Fatalf("expected activeIdx=0 after wrap-around, got %d", activeIdx)
	}
	if creds == nil || creds.User != "user-hashA001" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	wantWrapped := []string{"hashB002", "hashC003", "hashA001"}
	if !reflect.DeepEqual(tried, wantWrapped) {
		t.Fatalf("tried = %v, want %v", tried, wantWrapped)
	}
}

func TestFetchCredsWithHashFailoverRefreshErrors(t *testing.T) {
	hashes := []string{"hashA001", "hashB002", "hashC003"}

	t.Run("all_dead", func(t *testing.T) {
		var tried []string
		creds, _, err := fetchCredsWithHashFailover(
			context.Background(),
			hashes,
			1,
			100,
			"TURN allocation error",
			nil,
			func(_ context.Context, hash string, _ int) (string, string, []string, error) {
				tried = append(tried, hash)
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call ended"}
			},
		)
		if err == nil || creds != nil {
			t.Fatalf("expected error when all hashes are dead, got creds=%+v err=%v", creds, err)
		}
		wantTried := []string{"hashB002", "hashC003", "hashA001"}
		if !reflect.DeepEqual(tried, wantTried) {
			t.Fatalf("tried = %v, want %v", tried, wantTried)
		}
	})

	t.Run("transient_does_not_rotate", func(t *testing.T) {
		var tried []string
		creds, activeIdx, err := fetchCredsWithHashFailover(
			context.Background(),
			hashes,
			0,
			100,
			"TURN allocation error",
			nil,
			func(_ context.Context, hash string, _ int) (string, string, []string, error) {
				tried = append(tried, hash)
				return "", "", nil, errors.New("network timeout")
			},
		)
		if err == nil || creds != nil || activeIdx != 0 {
			t.Fatalf("expected transient error on index 0, got activeIdx=%d creds=%+v err=%v", activeIdx, creds, err)
		}
		if !reflect.DeepEqual(tried, []string{"hashA001"}) {
			t.Fatalf("transient error must not rotate hashes, tried=%v", tried)
		}
	})

	t.Run("single_hash_dead", func(t *testing.T) {
		calls := 0
		creds, _, err := fetchCredsWithHashFailover(
			context.Background(),
			[]string{"onlyhash"},
			0,
			100,
			"TURN allocation error",
			nil,
			func(_ context.Context, _ string, _ int) (string, string, []string, error) {
				calls++
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call ended"}
			},
		)
		if err == nil || creds != nil || calls != 1 {
			t.Fatalf("expected 1 attempt error on single dead hash, got calls=%d creds=%+v err=%v", calls, creds, err)
		}
	})
}

func TestRefreshGroupCredsPreservesIndexAfterTimeout(t *testing.T) {
	hashes := []string{"hashA001", "hashB002"}
	activeIdx := 0
	initialCreds := &Credentials{User: "user-initial", Pass: "pass-initial", TurnURLs: []string{"turn:1.1.1.1:3478"}, CacheStreamID: 100}
	published := initialCreds

	// First refresh: A returns CallUnavailableError, B times out with remaining budget.
	var firstTried []string
	creds, err := refreshGroupCreds(
		context.Background(),
		hashes,
		&activeIdx,
		100,
		"TURN allocation error",
		nil,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			firstTried = append(firstTried, hash)
			if hash == "hashA001" {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call not found"}
			}
			return "", "", nil, context.DeadlineExceeded
		},
		func(updated *Credentials) {
			published = updated
		},
	)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded on first refresh, got err=%v", err)
	}
	if creds != nil {
		t.Fatalf("expected nil creds on failed refresh, got %+v", creds)
	}
	if published != initialCreds {
		t.Fatalf("existing credentials must survive failed refresh, got %+v", published)
	}
	if activeIdx != 1 {
		t.Fatalf("expected activeIdx=1 preserved after B timeout, got %d", activeIdx)
	}
	if !reflect.DeepEqual(firstTried, []string{"hashA001", "hashB002"}) {
		t.Fatalf("firstTried = %v, want [hashA001 hashB002]", firstTried)
	}

	// Second refresh: starts directly at B with a fresh budget and publishes B's credentials.
	var secondTried []string
	creds, err = refreshGroupCreds(
		context.Background(),
		hashes,
		&activeIdx,
		100,
		"TURN allocation error",
		nil,
		func(_ context.Context, hash string, _ int) (string, string, []string, error) {
			secondTried = append(secondTried, hash)
			if hash == "hashA001" {
				return "", "", nil, &CallUnavailableError{Code: 951, Message: "call not found"}
			}
			return "user-B", "pass-B", []string{"turn:1.2.3.4:3478"}, nil
		},
		func(updated *Credentials) {
			published = updated
		},
	)
	if err != nil {
		t.Fatalf("expected second refresh starting at B to succeed, got err=%v", err)
	}
	if activeIdx != 1 || creds == nil || published != creds || published.User != "user-B" {
		t.Fatalf("unexpected second refresh result: activeIdx=%d creds=%+v published=%+v", activeIdx, creds, published)
	}
	if !reflect.DeepEqual(secondTried, []string{"hashB002"}) {
		t.Fatalf("second refresh must start directly at B, tried=%v", secondTried)
	}
}

func TestHashLabelMasksShortAndUTF8(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"deadhash1234", "deadhash…"},
		{"abcdef", "abc…"},
		{"a", "…"},
		{"абвгдеёжзий", "абвгдеёж…"},
		{"абвгде", "абв…"},
		{"", "…"},
	}
	for _, tc := range cases {
		if got := hashLabel(tc.in); got != tc.want {
			t.Errorf("hashLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
