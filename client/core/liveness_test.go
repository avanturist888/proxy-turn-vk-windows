package core

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func wgKeepalive() []byte {
	p := make([]byte, wgKeepaliveLen)
	p[0] = 4
	return p
}

func wgData(n int) []byte {
	p := make([]byte, n)
	p[0] = 4
	return p
}

func TestLivenessIdleIsNotDeath(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLiveness(t0)
	// Простой: только keepalive WireGuard, сервер молчит.
	for i := 0; i < 20; i++ {
		l.sent(wgKeepalive(), t0.Add(time.Duration(i)*25*time.Second))
	}
	if dead, _ := l.dead(t0.Add(10*time.Minute), 45*time.Second); dead {
		t.Fatal("idle session with only WireGuard keepalives was declared dead")
	}
}

func TestLivenessUnansweredDataIsDeath(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLiveness(t0)
	l.sent(wgData(160), t0.Add(time.Minute))
	l.sent(wgData(160), t0.Add(time.Minute+time.Second))
	if dead, _ := l.dead(t0.Add(time.Minute+40*time.Second), 45*time.Second); dead {
		t.Fatal("declared dead before the limit")
	}
	// Ещё пакеты не сдвигают начало ожидания.
	l.sent(wgData(160), t0.Add(time.Minute+44*time.Second))
	dead, silent := l.dead(t0.Add(time.Minute+46*time.Second), 45*time.Second)
	if !dead {
		t.Fatal("unanswered data for 46s: want dead")
	}
	if silent != 106*time.Second {
		t.Fatalf("silent = %v, want 1m46s", silent)
	}
}

func TestLivenessAnswerResets(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLiveness(t0)
	l.sent(wgData(148), t0) // handshake initiation
	l.received(t0.Add(time.Second))
	if dead, _ := l.dead(t0.Add(time.Hour), 45*time.Second); dead {
		t.Fatal("answered session declared dead")
	}
	for i := 0; i < minUnanswered; i++ {
		l.sent(wgData(1400), t0.Add(time.Hour))
	}
	if dead, _ := l.dead(t0.Add(time.Hour+46*time.Second), 45*time.Second); !dead {
		t.Fatal("new unanswered packet after an answer: want dead")
	}
}

func TestExpectsReply(t *testing.T) {
	if expectsReply(nil) {
		t.Error("empty packet must not expect a reply")
	}
	if expectsReply(buildKeepalivePacket("dev-test")) {
		t.Error("DTLS 0xFF keepalive must not expect a reply")
	}
	if expectsReply(wgKeepalive()) {
		t.Error("WireGuard keepalive must not expect a reply")
	}
	if !expectsReply(wgData(148)) || !expectsReply(wgData(128)) {
		t.Error("data packets longer than a bare ACK expect a reply")
	}
	for _, n := range []int{80, 96, 112} {
		if expectsReply(wgData(n)) {
			t.Errorf("%d-byte transport packet (bare ACK size) must not expect a reply", n)
		}
	}
	hs := make([]byte, 148)
	hs[0] = 1
	if !expectsReply(hs) {
		t.Error("handshake initiation expects a reply")
	}
	p := make([]byte, wgKeepaliveLen)
	p[0] = 1
	if !expectsReply(p) {
		t.Error("32-byte non-transport message expects a reply")
	}
}

// Простой на worker: после ответа сервера клиент шлёт последний ACK, и
// больше ничего не приходит. Это не смерть.
func TestLivenessTrailingAckIsNotDeath(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLiveness(t0)
	l.sent(wgData(400), t0)
	l.received(t0.Add(100 * time.Millisecond))
	l.sent(wgData(80), t0.Add(101*time.Millisecond)) // чистый ACK
	l.sent(wgData(96), t0.Add(2*time.Second))        // ACK с метками времени
	if dead, _ := l.dead(t0.Add(10*time.Minute), 45*time.Second); dead {
		t.Fatal("trailing bare ACKs declared the session dead")
	}
}

// Одиночный пакет с данными без ответа (UDP «в одну сторону») — тоже не смерть.
func TestLivenessSingleUnansweredIsNotDeath(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLiveness(t0)
	l.sent(wgData(300), t0)
	if dead, _ := l.dead(t0.Add(10*time.Minute), 45*time.Second); dead {
		t.Fatal("one unanswered packet declared the session dead")
	}
}

func TestDeniedReason(t *testing.T) {
	if r, ok := deniedReason([]byte("DENIED:device_mismatch")); !ok || r != "device_mismatch" {
		t.Fatalf("got %q %v", r, ok)
	}
	for _, p := range [][]byte{[]byte("DENIED:"), []byte("READY_OK"), {0x04, 0, 0, 0}, nil} {
		if _, ok := deniedReason(p); ok {
			t.Fatalf("%q must not be a denial", p)
		}
	}
}

type livenessSim struct {
	t0   time.Time
	now  time.Time
	l    *liveness
	p    *livenessPlanner
	sent []time.Duration
}

func newLivenessSim(shared *atomic.Bool) *livenessSim {
	t0 := time.Unix(1_000_000, 0)
	l := newLivenessShared(t0, shared)
	return &livenessSim{
		t0:  t0,
		now: t0,
		l:   l,
		p:   newLivenessPlanner(l, t0, sessionDeadAfter),
	}
}

func (s *livenessSim) run(d time.Duration, answerPong bool) time.Duration {
	end := s.now.Add(d)
	for s.now.Before(end) {
		s.now = s.now.Add(livenessTick)
		st := s.p.step(s.now)
		if st.dead {
			return s.now.Sub(s.t0)
		}
		if st.sendKeepalive {
			s.sent = append(s.sent, s.now.Sub(s.t0))
			if answerPong {
				s.l.receivedPong(s.now)
			}
		}
	}
	return 0
}

func (s *livenessSim) freeze(d time.Duration) { s.now = s.now.Add(d) }

func (s *livenessSim) keepalivesBetween(from, to time.Duration) int {
	n := 0
	for _, at := range s.sent {
		if at > from && at <= to {
			n++
		}
	}
	return n
}

func TestLivenessPongServerDetectsDeathIn15s(t *testing.T) {
	s := newLivenessSim(new(atomic.Bool))
	if dead := s.run(30*time.Second, true); dead != 0 {
		t.Fatalf("answering server declared dead at %v", dead)
	}
	if got := s.keepalivesBetween(0, 30*time.Second); got != 6 {
		t.Fatalf("keepalives in 30s = %d, want 6 (every 5s)", got)
	}
	start := s.now.Sub(s.t0)
	dead := s.run(time.Minute, false)
	if dead == 0 || dead-start > 16*time.Second {
		t.Fatalf("death after pong stop = %v, want <= 16s", dead-start)
	}
}

func TestLivenessLegacyServerIdleNeverKillsWithKeepalives(t *testing.T) {
	s := newLivenessSim(new(atomic.Bool))
	// Старый сервер не отвечает pong; keepalive (0xFF) отправляются и пропускаются
	// в expectsReply, простой 10 минут не убивает воркер.
	for i := 0; i < 600; i++ {
		s.now = s.now.Add(livenessTick)
		st := s.p.step(s.now)
		if st.dead {
			t.Fatalf("legacy idle session died at %v", s.now.Sub(s.t0))
		}
		if st.sendKeepalive {
			pkt := buildKeepalivePacket("win-dev")
			s.l.sent(pkt, s.now)
			putPktBuf(pkt)
		}
	}
}

func TestLivenessSharedPongCoversFreshWorker(t *testing.T) {
	shared := new(atomic.Bool)
	old := newLivenessSim(shared)
	old.run(10*time.Second, true)

	fresh := newLivenessSim(shared)
	dead := fresh.run(time.Minute, false)
	if dead == 0 || dead > 16*time.Second {
		t.Fatalf("fresh worker on pong-capable server died at %v, want <= 16s", dead)
	}
}

func TestLivenessSurvivesAndRecoversAfterFreeze(t *testing.T) {
	// Живой поток после сна 10 минут получает grace и сразу шлёт keepalive.
	live := newLivenessSim(new(atomic.Bool))
	live.run(10*time.Second, true)
	live.freeze(10 * time.Minute)
	thaw := live.now.Sub(live.t0)
	if dead := live.run(30*time.Second, true); dead != 0 {
		t.Fatalf("live flow died after freeze at %v", dead)
	}
	if live.keepalivesBetween(thaw, thaw+time.Second) != 1 {
		t.Fatal("keepalive must be sent immediately on first tick after freeze")
	}

	// Мёртвый поток после сна снимается за <= 7 с.
	broken := newLivenessSim(new(atomic.Bool))
	broken.run(10*time.Second, true)
	broken.freeze(10 * time.Minute)
	thaw = broken.now.Sub(broken.t0)
	dead := broken.run(time.Minute, false)
	if dead == 0 || dead-thaw > 7*time.Second {
		t.Fatalf("dead flow after freeze dropped at +%v, want <= 7s", dead-thaw)
	}
}

func TestLivenessFreezeUsesWallClockNotMonotonic(t *testing.T) {
	now := time.Now()
	if !strings.Contains(now.String(), " m=") {
		t.Fatalf("expected monotonic reading in time.Now(): %q", now.String())
	}
	l := newLivenessShared(now, new(atomic.Bool))
	p := newLivenessPlanner(l, now, sessionDeadAfter)
	if strings.Contains(p.lastTick.String(), " m=") {
		t.Fatalf("lastTick must strip monotonic clock, got %q", p.lastTick.String())
	}
	if !strings.Contains(p.nextKeepalive.String(), " m=") {
		t.Fatalf("nextKeepalive must keep monotonic clock, got %q", p.nextKeepalive.String())
	}

	// Имитация suspend: настенные часы ушли вперёд на 10 мин, пока процесс спал.
	beforeSuspend := now.Add(-10 * time.Minute).Round(0)
	l.receivedPong(beforeSuspend)
	p.lastTick = beforeSuspend

	st := p.step(now)
	if st.dead {
		t.Fatalf("first tick after suspend must grant grace, not kill immediately (silent=%v)", st.silent)
	}
	if !st.woke || !st.sendKeepalive {
		t.Fatalf("expected woke=true sendKeepalive=true on suspend wake, got %+v", st)
	}
	if strings.Contains(p.lastTick.String(), " m=") {
		t.Fatalf("lastTick regained monotonic clock after step: %q", p.lastTick.String())
	}
	if !strings.Contains(p.nextKeepalive.String(), " m=") {
		t.Fatalf("nextKeepalive lost monotonic clock after step: %q", p.nextKeepalive.String())
	}

	// Без ответа после пробуждения мёртвый поток снимается за <= 7 с.
	var droppedAt time.Duration
	for sec := 1; sec <= 10; sec++ {
		st = p.step(now.Add(time.Duration(sec) * time.Second))
		if st.dead {
			droppedAt = time.Duration(sec) * time.Second
			break
		}
	}
	if droppedAt == 0 || droppedAt > 7*time.Second {
		t.Fatalf("dead flow after suspend dropped at +%v, want <= 7s", droppedAt)
	}
}

func TestLivenessGraceNeverShortensFreshWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := newLivenessShared(t0, new(atomic.Bool))
	l.receivedPong(t0)
	l.grace(t0.Add(time.Second), pongLivenessTimeout, sessionDeadAfter)
	if got := l.lastRx.Load(); got != t0.UnixNano() {
		t.Fatalf("grace moved fresh lastRx backwards: got %d want %d", got, t0.UnixNano())
	}
}
