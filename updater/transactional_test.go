package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock advances only on demand.
type fakeClock struct {
	mu      sync.Mutex
	cond    *sync.Cond
	now     time.Time
	waiters []fakeTimer
}

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock {
	c := &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.waiters = append(c.waiters, fakeTimer{c.now.Add(d), ch})
	c.cond.Broadcast()
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	left := c.waiters[:0]
	for _, w := range c.waiters {
		if w.at.After(c.now) {
			left = append(left, w)
		} else {
			w.ch <- c.now
		}
	}
	c.waiters = left
}

// waitTimer blocks until some timer is due exactly d from now.
func (c *fakeClock) waitTimer(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		for _, w := range c.waiters {
			if w.at.Equal(c.now.Add(d)) {
				return
			}
		}
		c.cond.Wait()
	}
}

type fakeProcess struct {
	spec    LaunchSpec
	done    chan struct{}
	once    sync.Once
	code    int
	stopped bool
}

func (p *fakeProcess) Done() <-chan struct{} { return p.done }
func (p *fakeProcess) ExitCode() int         { <-p.done; return p.code }
func (p *fakeProcess) exit(code int)         { p.once.Do(func() { p.code = code; close(p.done) }) }
func (p *fakeProcess) Stop()                 { p.once.Do(func() { p.stopped = true; close(p.done) }) }

// rig is a supervisor over a temporary version tree with fake processes.
type rig struct {
	t        *testing.T
	tx       *Transaction
	clk      *fakeClock
	sup      *Supervisor
	launched chan *fakeProcess
	exits    chan struct{}
	stable   chan string

	mu       sync.Mutex
	startErr map[string]error
	healthy  func(p *fakeProcess, needTunnel bool) error
	probe    func() error
	stopped  bool // the user turned the tunnel off
}

func newRig(t *testing.T) *rig {
	t.Helper()
	root := t.TempDir()
	r := &rig{
		t:        t,
		clk:      newFakeClock(),
		launched: make(chan *fakeProcess, 32),
		exits:    make(chan struct{}, 32),
		stable:   make(chan string, 4),
		startErr: map[string]error{},
		healthy:  func(*fakeProcess, bool) error { return nil },
		probe:    func() error { return nil },
	}
	r.tx = &Transaction{
		VersionsDir: filepath.Join(root, "versions"),
		StateFile:   filepath.Join(root, "update_state.json"),
		Verify:      func(string) error { return nil },
		Clock:       r.clk,
	}
	r.sup = &Supervisor{
		Tx:         r.tx,
		BuiltinExe: filepath.Join(root, "builtin", ServiceExe),
		Launch: func(spec LaunchSpec) (Process, error) {
			r.mu.Lock()
			err := r.startErr[spec.Version]
			r.mu.Unlock()
			if err != nil {
				return nil, err
			}
			p := &fakeProcess{spec: spec, done: make(chan struct{})}
			r.launched <- p
			return p, nil
		},
		Healthy: func(_ context.Context, p Process, need bool) error {
			r.mu.Lock()
			f := r.healthy
			r.mu.Unlock()
			return f(p.(*fakeProcess), need)
		},
		ExitProbe: func(context.Context) error {
			r.mu.Lock()
			f := r.probe
			r.mu.Unlock()
			return f()
		},
		AfterExit: func() { r.exits <- struct{}{} },
		UserStopped: func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.stopped
		},
		OnStable: func(v string) { r.stable <- v },
	}
	return r
}

// install puts a version into the tree as StageUpdate would.
func (r *rig) install(version string) {
	r.t.Helper()
	files := map[string]string{}
	for rel, content := range map[string]string{ServiceExe: "MZ-svc-" + version, "wdtt.exe": "MZ-gui-" + version} {
		path := filepath.Join(r.tx.VersionDir(version), rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			r.t.Fatal(err)
		}
		files[rel], _ = hashFileSHA256(path)
	}
	if err := os.WriteFile(filepath.Join(r.tx.VersionDir(version), manifestName), formatManifest(files), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) begin(version string, connected bool) {
	r.t.Helper()
	r.install(version)
	if err := r.tx.BeginSwitch(version, connected, "alpha"); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) state() TxState {
	r.t.Helper()
	st, err := r.tx.State()
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

func (r *rig) run() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.sup.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					r.t.Errorf("Run: %v", err)
				}
			case <-time.After(10 * time.Second):
				r.t.Error("supervisor did not stop")
			}
		})
	}
	r.t.Cleanup(stop)
	return stop
}

func (r *rig) next() *fakeProcess {
	r.t.Helper()
	select {
	case p := <-r.launched:
		return p
	case <-time.After(10 * time.Second):
		r.t.Fatal("no process launched")
		return nil
	}
}

func (r *rig) none() {
	r.t.Helper()
	select {
	case p := <-r.launched:
		r.t.Fatalf("unexpected launch of %s", p.spec.Version)
	default:
	}
}

func (r *rig) committed(version string) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if st := r.state(); st.Active == version && st.Pending == "" {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("version not committed: %+v", r.state())
		}
	}
}

func (r *rig) userStop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

func TestSwitchCommitsHealthyVersion(t *testing.T) {
	r := newRig(t)
	var probes atomic.Int32
	r.probe = func() error { probes.Add(1); return nil }
	r.healthy = func(_ *fakeProcess, need bool) error {
		if !need {
			return errors.New("the tunnel was up before the switch and must be required")
		}
		return nil
	}
	r.begin("2.0.0.1", true)
	if st := r.state(); !st.CommitDeadline.Equal(r.clk.Now().Add(30*time.Second)) || st.Active != BuiltinVersion || st.Previous != BuiltinVersion || st.BootAttempts != 0 {
		t.Fatalf("state after BeginSwitch: %+v", st)
	}
	r.run()
	p := r.next()
	if p.spec.Version != "2.0.0.1" || !p.spec.Restore || p.spec.Profile != "alpha" || filepath.Base(p.spec.Exe) != ServiceExe {
		t.Fatalf("launch: %+v", p.spec)
	}
	r.committed("2.0.0.1")
	st := r.state()
	if st.Active != "2.0.0.1" || st.Previous != BuiltinVersion || st.Pending != "" || len(st.QuarantinedVersions) != 0 {
		t.Fatalf("state after commit: %+v", st)
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("exit probes: %d", n)
	}
	r.none() // the proven process keeps running
}

func TestSwitchWithoutTunnelSkipsExitProbe(t *testing.T) {
	r := newRig(t)
	r.probe = func() error { return errors.New("no tunnel — must not be probed") }
	r.begin("2.0.0.1", false)
	r.run()
	if p := r.next(); p.spec.Restore {
		t.Fatal("tunnel restored although it was down")
	}
	r.committed("2.0.0.1")
}

func TestCrashRollsBackAndRestoresTunnel(t *testing.T) {
	r := newRig(t)
	r.healthy = func(p *fakeProcess, _ bool) error {
		if p.spec.Version == "2.0.0.1" {
			p.exit(2)
		}
		return errors.New("not up")
	}
	r.begin("2.0.0.1", true)
	r.run()
	r.next()
	old := r.next()
	if old.spec.Version != BuiltinVersion || !old.spec.Restore || old.spec.Profile != "alpha" {
		t.Fatalf("after rollback: %+v", old.spec)
	}
	st := r.state()
	if st.Active != BuiltinVersion || st.Pending != "" || !strings.Contains(st.QuarantinedVersions["2.0.0.1"], "code 2") {
		t.Fatalf("state after rollback: %+v", st)
	}
	if len(r.exits) != 1 {
		t.Fatal("DNS cleanup did not run after the crash")
	}
	if err := r.tx.BeginSwitch("2.0.0.1", true, "alpha"); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("quarantined version accepted again: %v", err)
	}
	if err := r.tx.ClearQuarantine("2.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := r.tx.BeginSwitch("2.0.0.1", true, "alpha"); err != nil {
		t.Fatalf("explicit retry: %v", err)
	}
}

// The user turns the tunnel off while a healthy version is still bringing it
// up: the version is not at fault and must be committed.
func TestUserStopDuringVerificationCommits(t *testing.T) {
	r := newRig(t)
	r.healthy = func(_ *fakeProcess, need bool) error {
		if need {
			return errors.New("the tunnel is not up yet")
		}
		return nil
	}
	r.begin("2.0.0.1", true)
	r.run()
	p := r.next()
	r.clk.waitTimer(500 * time.Millisecond) // the first check has failed
	r.userStop()
	r.clk.Advance(500 * time.Millisecond)
	r.committed("2.0.0.1")
	st := r.state()
	if len(st.QuarantinedVersions) != 0 || !st.UserStopped || st.WasConnected || p.stopped {
		t.Fatalf("state: %+v, process stopped: %v", st, p.stopped)
	}
	r.none()
}

// The stop comes while a check that still requires the tunnel is hanging, and
// the deadline passes before the next one.
func TestUserStopAtTheDeadlineCommits(t *testing.T) {
	r := newRig(t)
	hang := make(chan struct{})
	defer close(hang)
	r.healthy = func(_ *fakeProcess, need bool) error {
		if need {
			<-hang
		}
		return nil
	}
	r.begin("2.0.0.1", true)
	r.run()
	r.next()
	r.clk.waitTimer(30 * time.Second)
	r.userStop()
	r.clk.Advance(30 * time.Second)
	r.committed("2.0.0.1")
	if st := r.state(); len(st.QuarantinedVersions) != 0 {
		t.Fatalf("healthy version quarantined: %+v", st)
	}
}

// A faulty version is still rolled back after the user's stop, but the tunnel
// must not come back against the user's will.
func TestRollbackAfterUserStopKeepsTunnelDown(t *testing.T) {
	r := newRig(t)
	r.healthy = func(p *fakeProcess, _ bool) error {
		if p.spec.Version == "2.0.0.1" {
			r.userStop()
			p.exit(2)
		}
		return errors.New("not up")
	}
	r.begin("2.0.0.1", true)
	r.run()
	if p := r.next(); !p.spec.Restore {
		t.Fatalf("launch: %+v", p.spec)
	}
	if old := r.next(); old.spec.Version != BuiltinVersion || old.spec.Restore {
		t.Fatalf("the rollback turns the tunnel on: %+v", old.spec)
	}
	if st := r.state(); st.QuarantinedVersions["2.0.0.1"] == "" || st.WasConnected || !st.UserStopped {
		t.Fatalf("state: %+v", st)
	}
}

func TestStartErrorRollsBack(t *testing.T) {
	r := newRig(t)
	r.startErr["2.0.0.1"] = errors.New("bad image")
	r.begin("2.0.0.1", true)
	r.run()
	if p := r.next(); p.spec.Version != BuiltinVersion || !p.spec.Restore {
		t.Fatalf("after rollback: %+v", p.spec)
	}
	if st := r.state(); !strings.Contains(st.QuarantinedVersions["2.0.0.1"], "bad image") {
		t.Fatalf("quarantine: %+v", st)
	}
}

func TestDeadlineRollsBack(t *testing.T) {
	for name, breakIt := range map[string]func(*rig){
		"service unhealthy": func(r *rig) {
			r.healthy = func(p *fakeProcess, _ bool) error { return errors.New("tunnel is down") }
		},
		"no traffic": func(r *rig) {
			r.probe = func() error { return errors.New("no route to the internet") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			breakIt(r)
			r.begin("2.0.0.1", true)
			r.run()
			p := r.next()
			for i := 0; i < 59; i++ { // 29.5 s of failing checks
				r.clk.waitTimer(500 * time.Millisecond)
				r.clk.Advance(500 * time.Millisecond)
				if st := r.state(); st.Pending == "" {
					t.Fatalf("rolled back early, after %d checks", i+1)
				}
			}
			r.clk.waitTimer(500 * time.Millisecond)
			r.clk.Advance(500 * time.Millisecond)
			if old := r.next(); old.spec.Version != BuiltinVersion || !old.spec.Restore {
				t.Fatalf("after rollback: %+v", old.spec)
			}
			if !p.stopped {
				t.Fatal("failed version is still running")
			}
			if st := r.state(); st.QuarantinedVersions["2.0.0.1"] == "" || !strings.Contains(st.LastResult, "rolled back") {
				t.Fatalf("state: %+v", st)
			}
		})
	}
}

// A check that hangs must not outlive the deadline, and a late success must
// not commit.
func TestHangingHealthCheckRollsBack(t *testing.T) {
	r := newRig(t)
	release := make(chan struct{})
	r.healthy = func(p *fakeProcess, _ bool) error { <-release; return nil }
	r.begin("2.0.0.1", false)
	r.run()
	r.next()
	r.clk.waitTimer(30 * time.Second)
	r.clk.Advance(30 * time.Second)
	close(release)
	if old := r.next(); old.spec.Version != BuiltinVersion {
		t.Fatalf("after deadline: %+v", old.spec)
	}
	if st := r.state(); st.Active != BuiltinVersion || st.QuarantinedVersions["2.0.0.1"] == "" {
		t.Fatalf("version committed after the deadline: %+v", st)
	}
}

func TestPowerLossDuringSwitchRollsBack(t *testing.T) {
	r := newRig(t)
	r.begin("2.0.0.1", true)
	r.clk.Advance(time.Minute) // the machine was off past the deadline
	r.run()
	if p := r.next(); p.spec.Version != BuiltinVersion || !p.spec.Restore {
		t.Fatalf("after reboot: %+v", p.spec)
	}
}

func TestBootAttemptsBounded(t *testing.T) {
	r := newRig(t)
	r.begin("2.0.0.1", false)
	for i := 0; i < maxBootAttempts; i++ { // the supervisor died with each launch
		if _, err := r.tx.noteBoot(); err != nil {
			t.Fatal(err)
		}
	}
	r.run()
	if p := r.next(); p.spec.Version != BuiltinVersion {
		t.Fatalf("launched %s after %d attempts", p.spec.Version, maxBootAttempts)
	}
	if st := r.state(); st.QuarantinedVersions["2.0.0.1"] == "" {
		t.Fatalf("state: %+v", st)
	}
}

func TestServiceStopDuringSwitchDoesNotQuarantine(t *testing.T) {
	r := newRig(t)
	r.healthy = func(*fakeProcess, bool) error { return errors.New("connecting") }
	r.begin("2.0.0.1", true)
	stop := r.run()
	p := r.next()
	stop()
	st := r.state()
	if !p.stopped || st.Pending != "" || st.Active != BuiltinVersion || len(st.QuarantinedVersions) != 0 {
		t.Fatalf("stopped=%v state=%+v", p.stopped, st)
	}
}

func TestCrashOfActiveVersionRestartsWithBackoff(t *testing.T) {
	r := newRig(t)
	r.run()
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		p := r.next()
		if p.spec.Version != BuiltinVersion || p.spec.Restore {
			t.Fatalf("launch: %+v", p.spec)
		}
		p.exit(1)
		r.clk.waitTimer(delay)
		r.none()
		r.clk.Advance(delay)
	}
	p := r.next()
	r.clk.Advance(stableRun)
	p.exit(1)
	r.clk.waitTimer(time.Second) // a long run resets the backoff
	r.clk.Advance(time.Second)
	r.next()
}

// A version that passed the check but keeps crashing right after the update is
// rolled back and quarantined.
func TestRepeatedCrashesAfterCommitRollBack(t *testing.T) {
	r := newRig(t)
	r.tx.StabilityWindow, r.tx.MaxPostCommitCrashes = time.Minute, 2
	r.begin("2.0.0.1", true)
	r.run()
	p := r.next()
	r.committed("2.0.0.1")
	p.exit(2)
	r.clk.waitTimer(time.Second)
	if st := r.state(); st.Active != "2.0.0.1" || st.PostCommitCrashes != 1 {
		t.Fatalf("after the first crash: %+v", st)
	}
	r.clk.Advance(time.Second)
	p = r.next()
	if p.spec.Version != "2.0.0.1" {
		t.Fatalf("one crash is not a reason to roll back: %+v", p.spec)
	}
	p.exit(2)
	old := r.next() // at once, without the backoff
	if old.spec.Version != BuiltinVersion {
		t.Fatalf("after repeated crashes: %+v", old.spec)
	}
	st := r.state()
	if st.Active != BuiltinVersion || !strings.Contains(st.QuarantinedVersions["2.0.0.1"], "crashed 2 times") ||
		!strings.HasPrefix(st.LastResult, "rolled back 2.0.0.1") {
		t.Fatalf("state: %+v", st)
	}
	if len(r.exits) != 2 {
		t.Fatalf("DNS cleanup ran %d times, want 2", len(r.exits))
	}
	// Nothing to return to any more: only the restart backoff is left.
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		old.exit(1)
		r.clk.waitTimer(delay)
		r.clk.Advance(delay)
		if old = r.next(); old.spec.Version != BuiltinVersion {
			t.Fatalf("launched %s", old.spec.Version)
		}
	}
	if len(r.stable) != 0 {
		t.Fatal("rolled back version reported as stable")
	}
}

func TestCrashesOutsideStabilityWindowDoNotRollBack(t *testing.T) {
	r := newRig(t)
	r.tx.StabilityWindow, r.tx.MaxPostCommitCrashes = time.Minute, 2
	r.begin("2.0.0.1", false)
	r.run()
	p := r.next()
	r.committed("2.0.0.1")
	r.clk.waitTimer(time.Minute)
	if len(r.stable) != 0 {
		t.Fatal("reported as stable at once")
	}
	r.clk.Advance(time.Minute)
	select {
	case v := <-r.stable:
		if v != "2.0.0.1" {
			t.Fatalf("stable: %s", v)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not reported as stable")
	}
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		p.exit(2)
		r.clk.waitTimer(delay)
		r.clk.Advance(delay)
		if p = r.next(); p.spec.Version != "2.0.0.1" {
			t.Fatalf("launched %s", p.spec.Version)
		}
	}
	if st := r.state(); st.Active != "2.0.0.1" || len(st.QuarantinedVersions) != 0 {
		t.Fatalf("state: %+v", st)
	}
}

func TestHandoverExitStartsSwitchAtOnce(t *testing.T) {
	r := newRig(t)
	r.run()
	p := r.next()
	r.begin("2.0.0.1", false)
	p.exit(ExitRestart)
	if n := r.next(); n.spec.Version != "2.0.0.1" {
		t.Fatalf("launched %s", n.spec.Version)
	}
	r.committed("2.0.0.1")
	if len(r.exits) != 0 {
		t.Fatal("handover treated as a crash")
	}
}

// Damaged files of the active version: the builtin one runs instead.
func TestDamagedActiveVersionFallsBackToBuiltin(t *testing.T) {
	r := newRig(t)
	r.begin("2.0.0.1", false)
	if err := r.tx.CommitPending(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.tx.VersionDir("2.0.0.1"), ServiceExe), []byte("MZ-damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run()
	if p := r.next(); p.spec.Version != BuiltinVersion {
		t.Fatalf("launched damaged %s", p.spec.Version)
	}
}

func TestCorruptStateStartsBuiltin(t *testing.T) {
	for _, content := range []string{"{", `{"active":"..\\..\\evil"}`} {
		r := newRig(t)
		if err := os.WriteFile(r.tx.StateFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		stop := r.run()
		if p := r.next(); p.spec.Version != BuiltinVersion {
			t.Fatalf("%q: launched %s", content, p.spec.Version)
		}
		if b, err := os.ReadFile(r.tx.StateFile + ".corrupt"); err != nil || string(b) != content {
			t.Fatalf("damaged state not kept: %v", err)
		}
		stop()
	}
}

func TestCommitKeepsOnlyActiveAndPrevious(t *testing.T) {
	r := newRig(t)
	for _, v := range []string{"2.0.0.1", "2.0.0.2", "2.0.0.3"} {
		r.begin(v, false)
		if err := r.tx.CommitPending(); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(r.tx.VersionsDir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if fmt.Sprint(names) != "[2.0.0.2 2.0.0.3]" {
		t.Fatalf("versions left: %v", names)
	}
	if st := r.state(); st.Active != "2.0.0.3" || st.Previous != "2.0.0.2" {
		t.Fatalf("state: %+v", st)
	}
	// Rollback of the next one returns to 2.0.0.3, not to the builtin version.
	r.begin("2.0.0.4", false)
	if st, err := r.tx.RollbackPending("test"); err != nil || st.Active != "2.0.0.3" {
		t.Fatalf("rollback: %+v, %v", st, err)
	}
}

func TestTransactionMisuse(t *testing.T) {
	r := newRig(t)
	if err := r.tx.CommitPending(); !errors.Is(err, ErrNoSwitch) {
		t.Fatalf("commit: %v", err)
	}
	if _, err := r.tx.RollbackPending("x"); !errors.Is(err, ErrNoSwitch) {
		t.Fatalf("rollback: %v", err)
	}
	if err := r.tx.BeginSwitch("2.0.0.9", false, ""); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("switch to a missing version: %v", err)
	}
	if err := r.tx.BeginSwitch(`..\evil`, false, ""); err == nil {
		t.Fatal("path traversal accepted")
	}
	r.begin("2.0.0.1", false)
	r.install("2.0.0.2")
	if err := r.tx.BeginSwitch("2.0.0.2", false, ""); !errors.Is(err, ErrSwitchPending) {
		t.Fatalf("second switch: %v", err)
	}
}

func TestAdoptBuiltin(t *testing.T) {
	r := newRig(t)
	r.begin("2.0.0.5", false)
	if err := r.tx.CommitPending(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ builtin, active string }{{"2.0.0.4", "2.0.0.5"}, {"2.0.0.5", "2.0.0.5"}, {"2.0.0.6", BuiltinVersion}} {
		if err := r.tx.AdoptBuiltin(tc.builtin); err != nil {
			t.Fatal(err)
		}
		if st := r.state(); st.Active != tc.active {
			t.Fatalf("builtin %s: active %s, want %s", tc.builtin, st.Active, tc.active)
		}
	}
}

func TestStateFileFormat(t *testing.T) {
	r := newRig(t)
	r.begin("2.0.0.1", true)
	b, err := os.ReadFile(r.tx.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"active", "previous", "pending", "pending_since", "commit_deadline", "was_connected", "active_profile", "user_stopped", "boot_attempts", "committed_at", "post_commit_crashes", "quarantined_versions"} {
		if _, ok := m[k]; !ok {
			t.Errorf("no %q in %s", k, b)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(r.tx.StateFile), "*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

// downloadRelease runs the real download path against a local server.
func downloadRelease(t *testing.T, version string, entries map[string][]byte) (Config, *PendingUpdate) {
	t.Helper()
	raw, sum := buildTestZip(t, entries)
	mux := http.NewServeMux()
	mux.HandleFunc("/zip", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, "%s  %s\n", sum, UpdateAssetName()) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	cfg := Config{StageRoot: t.TempDir()}
	p, err := StageRelease(context.Background(), cfg, ReleaseInfo{Version: version, AssetName: UpdateAssetName(),
		AssetURL: srv.URL + "/zip", ChecksumsURL: srv.URL + "/sums"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, p
}

func TestStageUpdate(t *testing.T) {
	entries := map[string][]byte{"wdtt.exe": []byte("MZ-gui"), "cli/wdtt.exe": []byte("MZ-cli"), ServiceExe: []byte("MZ-svc")}

	t.Run("installs verified files", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", entries)
		var verified []string
		r.tx.Verify = func(path string) error { verified = append(verified, filepath.Base(path)); return nil }
		if err := r.tx.StageUpdate(cfg, p); err != nil {
			t.Fatal(err)
		}
		if len(verified) != 3 {
			t.Fatalf("signatures checked: %v", verified)
		}
		if err := r.tx.VerifyVersion("2.0.0.1"); err != nil {
			t.Fatal(err)
		}
		assertFileBytes(t, filepath.Join(r.tx.VersionDir("2.0.0.1"), "cli", "wdtt.exe"), []byte("MZ-cli"))
		if err := r.tx.BeginSwitch("2.0.0.1", false, ""); err != nil {
			t.Fatal(err)
		}
	})

	refused := func(t *testing.T, r *rig, cfg Config, p *PendingUpdate, want error) {
		t.Helper()
		err := r.tx.StageUpdate(cfg, p)
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("StageUpdate = %v, want %v", err, want)
		}
		if left, _ := os.ReadDir(r.tx.VersionsDir); len(left) != 0 {
			t.Fatalf("files left after refusal: %v", left)
		}
	}
	t.Run("bad signature", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", entries)
		r.tx.Verify = func(string) error { return ErrUnsigned }
		refused(t, r, cfg, p, ErrUnsigned)
	})
	t.Run("no verifier", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", entries)
		r.tx.Verify = nil
		refused(t, r, cfg, p, nil)
	})
	t.Run("changed after download", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", entries)
		if err := os.WriteFile(filepath.Join(p.StageDir, ServiceExe), []byte("MZ-evil"), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, r, cfg, p, ErrChecksum)
	})
	t.Run("quarantined", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", entries)
		if err := r.tx.update(func(st *TxState) error { st.QuarantinedVersions["2.0.0.1"] = "crash"; return nil }); err != nil {
			t.Fatal(err)
		}
		refused(t, r, cfg, p, ErrQuarantined)
	})
	t.Run("release without service", func(t *testing.T) {
		r := newRig(t)
		cfg, p := downloadRelease(t, "2.0.0.1", map[string][]byte{"wdtt.exe": []byte("MZ-gui")})
		refused(t, r, cfg, p, nil)
	})
}

func TestStageUpdateSignedRelease(t *testing.T) {
	pub, priv := newKey(t)
	other, _ := newKey(t)
	// setup stages a release signed by the pinned key. Authenticode rejects every
	// file unless the test says otherwise.
	setup := func(t *testing.T, signed bool) (*rig, Config, *PendingUpdate) {
		t.Helper()
		s := newSignedServer(t)
		if signed {
			s.sig = mustSign(t, priv, sigRepo, "2.0.0.1", s.sums)
		}
		cfg := s.config(t, pub)
		p, err := s.stage(t, cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := newRig(t)
		r.tx.Verify = func(string) error { return ErrUnsigned }
		r.tx.VerifyRelease = VerifyPendingRelease
		return r, cfg, p
	}

	t.Run("needs no Authenticode", func(t *testing.T) {
		r, cfg, p := setup(t, true)
		if err := r.tx.StageUpdate(cfg, p); err != nil {
			t.Fatal(err)
		}
		if err := r.tx.BeginSwitch("2.0.0.1", false, ""); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unsigned release", func(t *testing.T) {
		r, cfg, p := setup(t, false)
		if err := r.tx.StageUpdate(cfg, p); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("StageUpdate = %v", err)
		}
		r.tx.Verify = func(string) error { return nil } // allowed by the administrator
		if err := r.tx.StageUpdate(cfg, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("changed after download", func(t *testing.T) {
		r, cfg, p := setup(t, true)
		if err := os.WriteFile(filepath.Join(p.StageDir, ServiceExe), []byte("MZ-evil"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := r.tx.StageUpdate(cfg, p); !errors.Is(err, ErrChecksum) {
			t.Fatalf("StageUpdate = %v", err)
		}
	})
	for name, spoil := range map[string]func(r *rig, cfg *Config, p *PendingUpdate){
		"sums":            func(_ *rig, _ *Config, p *PendingUpdate) { p.ReleaseSums[0] ^= 1 },
		"signature":       func(_ *rig, _ *Config, p *PendingUpdate) { p.ReleaseSig = "signed" },
		"archive":         func(_ *rig, _ *Config, p *PendingUpdate) { p.ArchiveSHA256 = strings.Repeat("0", 64) },
		"version":         func(_ *rig, _ *Config, p *PendingUpdate) { p.Version = "2.0.0.2" },
		"repository":      func(_ *rig, cfg *Config, _ *PendingUpdate) { cfg.Repo = "example/other" },
		"replaced key":    func(_ *rig, cfg *Config, _ *PendingUpdate) { cfg.ReleasePubKeys = []ed25519.PublicKey{other} },
		"no keys":         func(_ *rig, cfg *Config, _ *PendingUpdate) { cfg.ReleasePubKeys = []ed25519.PublicKey{} },
		"nobody to check": func(r *rig, _ *Config, _ *PendingUpdate) { r.tx.VerifyRelease = nil },
	} {
		t.Run("bad "+name, func(t *testing.T) {
			r, cfg, p := setup(t, true)
			// Even with unsigned updates allowed.
			r.tx.Verify = func(string) error { return nil }
			spoil(r, &cfg, p)
			if err := r.tx.StageUpdate(cfg, p); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("StageUpdate = %v", err)
			}
			if left, _ := os.ReadDir(r.tx.VersionsDir); len(left) != 0 {
				t.Fatalf("files left after refusal: %v", left)
			}
		})
	}
}

func TestSyncInstalled(t *testing.T) {
	r := newRig(t)
	r.install("2.0.0.1")
	dir := t.TempDir()
	gui := filepath.Join(dir, "wdtt.exe")
	if err := os.WriteFile(gui, []byte("MZ-old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.tx.SyncInstalled("2.0.0.1", dir); err != nil {
		t.Fatal(err)
	}
	assertFileBytes(t, gui, []byte("MZ-gui-2.0.0.1"))
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("extra files installed: %v", entries)
	}
}
