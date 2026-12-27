package updater

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"wdtt-desktop/control"
)

// Transactional A/B updates for the Windows service.
//
// Versions live side by side in <root>/versions/<ver>. A supervisor
// (Supervisor) runs one of them as a child process. Switching is a transaction
// recorded in update_state.json:
//
//	StageUpdate → BeginSwitch → (new version proves itself) → CommitPending
//	                          ↘ crash, start error, deadline → RollbackPending
//
// Until CommitPending the old version stays "active", so any interruption —
// even a power loss — ends on the version that is known to work. For a while
// after the commit (StabilityWindow) the previous version is still the way
// out: repeated crashes of the new one return to it as well (NoteCrash).

const (
	// BuiltinVersion names the version shipped next to the supervisor itself.
	BuiltinVersion = "builtin"
	// ServiceExe is the service binary inside a version directory.
	ServiceExe = "wdtt-svc.exe"
	// DefaultCommitWindow is how long a new version has to prove itself.
	DefaultCommitWindow = 30 * time.Second
	// DefaultStabilityWindow is how long after the commit crashes of the new
	// version still count against the update.
	DefaultStabilityWindow = 5 * time.Minute
	// DefaultMaxPostCommitCrashes within the stability window roll it back.
	DefaultMaxPostCommitCrashes = 3
	// maxBootAttempts bounds launches of a pending version across supervisor
	// restarts.
	maxBootAttempts = 2

	manifestName = "SHA256SUMS.txt"
)

var (
	ErrQuarantined   = errors.New("version is quarantined after a failed update")
	ErrSwitchPending = errors.New("another version switch is in progress")
	ErrNoSwitch      = errors.New("no version switch in progress")
	ErrNotStaged     = errors.New("version is not staged")
	// ErrUnsigned means the file carries no Authenticode signature at all, as
	// opposed to an invalid one.
	ErrUnsigned = errors.New("file is not signed")
)

// TxState is the persisted transaction state (update_state.json).
type TxState struct {
	Active         string    `json:"active"`
	Previous       string    `json:"previous"`
	Pending        string    `json:"pending"`
	PendingSince   time.Time `json:"pending_since"`
	CommitDeadline time.Time `json:"commit_deadline"`
	WasConnected   bool      `json:"was_connected"`
	ActiveProfile  string    `json:"active_profile"`
	// UserStopped: the user turned the tunnel off while the version was being
	// verified. WasConnected is cleared then: the tunnel is neither required
	// from the new version nor restored by a rollback.
	UserStopped  bool `json:"user_stopped"`
	BootAttempts int  `json:"boot_attempts"`
	// CommittedAt is when Active was committed by an update; zero if it came
	// with the installer or by a rollback.
	CommittedAt         time.Time         `json:"committed_at"`
	PostCommitCrashes   int               `json:"post_commit_crashes"`
	QuarantinedVersions map[string]string `json:"quarantined_versions"` // version -> reason
	LastResult          string            `json:"last_result,omitempty"`
}

// Clock is the time source of the transaction and its supervisor.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Transaction manages the version tree and update_state.json. The supervisor
// and the running service use separate instances in separate processes, but
// never at the same moment: the service writes only while the supervisor merely
// waits for it to exit and no switch is pending, the supervisor only while a
// switch is pending or the service is gone.
type Transaction struct {
	// VersionsDir is <root>/versions.
	VersionsDir string
	// StateFile is <root>/update_state.json.
	StateFile string
	// Verify checks the Authenticode signature of every staged executable.
	// It is not consulted for a release whose signature VerifyRelease accepts.
	Verify func(path string) error
	// VerifyRelease checks the signature of a signed release (normally
	// VerifyPendingRelease). Without it signed releases are refused.
	VerifyRelease func(cfg Config, p *PendingUpdate) error
	// CommitWindow defaults to DefaultCommitWindow.
	CommitWindow time.Duration
	// StabilityWindow and MaxPostCommitCrashes default to the constants above.
	StabilityWindow      time.Duration
	MaxPostCommitCrashes int
	Clock                Clock

	mu sync.Mutex
}

func (t *Transaction) clock() Clock {
	if t.Clock != nil {
		return t.Clock
	}
	return realClock{}
}

func (t *Transaction) window() time.Duration {
	if t.CommitWindow > 0 {
		return t.CommitWindow
	}
	return DefaultCommitWindow
}

func (t *Transaction) stabilityWindow() time.Duration {
	if t.StabilityWindow > 0 {
		return t.StabilityWindow
	}
	return DefaultStabilityWindow
}

func (t *Transaction) maxCrashes() int {
	if t.MaxPostCommitCrashes > 0 {
		return t.MaxPostCommitCrashes
	}
	return DefaultMaxPostCommitCrashes
}

// VersionDir returns the directory of a staged version.
func (t *Transaction) VersionDir(version string) string {
	return filepath.Join(t.VersionsDir, version)
}

// State returns the current state; a missing file is a fresh installation.
func (t *Transaction) State() (TxState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.load()
}

func (t *Transaction) load() (TxState, error) {
	st := TxState{Active: BuiltinVersion, QuarantinedVersions: map[string]string{}}
	b, err := os.ReadFile(t.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read update state: %w", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return TxState{}, fmt.Errorf("parse update state: %w", err)
	}
	if st.QuarantinedVersions == nil {
		st.QuarantinedVersions = map[string]string{}
	}
	// The names become paths executed by the service: never trust them blindly.
	for _, v := range []*string{&st.Active, &st.Previous, &st.Pending} {
		if *v == "" {
			continue
		}
		if _, err := sanitizeVersionDir(*v); err != nil {
			return TxState{}, fmt.Errorf("update state: %w", err)
		}
	}
	if st.Active == "" {
		st.Active = BuiltinVersion
	}
	return st, nil
}

func (t *Transaction) save(st TxState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := control.WriteFileAtomic(t.StateFile, b); err != nil {
		return fmt.Errorf("write update state: %w", err)
	}
	return nil
}

func (t *Transaction) update(fn func(*TxState) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, err := t.load()
	if err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	return t.save(st)
}

// ResetCorruptState replaces an unreadable state file with a fresh one (the
// builtin version), keeping the old file next to it. The service must start
// even after its state was damaged.
func (t *Transaction) ResetCorruptState() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.load(); err == nil {
		return nil
	}
	bad := t.StateFile + ".corrupt"
	_ = os.Remove(bad)
	if err := os.Rename(t.StateFile, bad); err != nil {
		return err
	}
	return t.save(TxState{Active: BuiltinVersion, QuarantinedVersions: map[string]string{}, LastResult: "state reset"})
}

// StageUpdate installs a downloaded release into versions/<ver>. The archive
// was already checked against the release SHA256SUMS.txt by StageRelease;
// here every file is re-hashed while it is copied. A signed release must pass
// VerifyRelease, with no way around it; in an unsigned one every executable must
// pass Authenticode verification before the directory gets its final name.
func (t *Transaction) StageUpdate(cfg Config, p *PendingUpdate) error {
	if err := VerifyPending(cfg, p); err != nil {
		return err
	}
	version, err := sanitizeVersionDir(p.Version)
	if err != nil {
		return err
	}
	if version == BuiltinVersion || strings.HasPrefix(version, ".") {
		return fmt.Errorf("reserved version name %q", version)
	}
	if p.Files[ServiceExe] == "" {
		return fmt.Errorf("release %s does not contain %s", version, ServiceExe)
	}
	if t.Verify == nil {
		return errors.New("signature verifier is not configured")
	}
	signed := p.ReleaseSig != ""
	if signed {
		if t.VerifyRelease == nil {
			return fmt.Errorf("%w: release verifier is not configured", ErrSignatureInvalid)
		}
		if err := t.VerifyRelease(cfg, p); err != nil {
			return err
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	st, err := t.load()
	if err != nil {
		return err
	}
	if reason, ok := st.QuarantinedVersions[version]; ok {
		return fmt.Errorf("%w: %s (%s)", ErrQuarantined, version, reason)
	}
	if st.Pending != "" {
		return ErrSwitchPending
	}
	if st.Active == version {
		return fmt.Errorf("version %s is already active", version)
	}

	if err := os.MkdirAll(t.VersionsDir, 0o700); err != nil {
		return err
	}
	t.pruneTemp()
	tmp, err := os.MkdirTemp(t.VersionsDir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for rel, hash := range p.Files {
		dst := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		part, err := copyVerifiedTemp(filepath.Join(p.StageDir, filepath.FromSlash(rel)), filepath.Dir(dst), hash)
		if err != nil {
			return fmt.Errorf("stage %s: %w", rel, err)
		}
		if err := os.Rename(part, dst); err != nil {
			return err
		}
		if !signed && strings.HasSuffix(rel, ".exe") {
			if err := t.Verify(dst); err != nil {
				return fmt.Errorf("signature of %s: %w", rel, err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, manifestName), formatManifest(p.Files), 0o600); err != nil {
		return err
	}
	final := t.VersionDir(version)
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	return renameWithRetry(tmp, final)
}

func formatManifest(files map[string]string) []byte {
	names := make([]string, 0, len(files))
	for rel := range files {
		names = append(names, rel)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, rel := range names {
		fmt.Fprintf(&b, "%s  %s\n", strings.ToLower(files[rel]), rel)
	}
	return b.Bytes()
}

// Manifest returns the files of a staged version with their SHA-256.
func (t *Transaction) Manifest(version string) (map[string]string, error) {
	version, err := sanitizeVersionDir(version)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(t.VersionDir(version), manifestName))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrNotStaged, version, err)
	}
	files := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		hash, rel, ok := strings.Cut(sc.Text(), "  ")
		if !ok || !isHexSHA256(hash) || !isAllowlistedRelPath(rel) {
			return nil, fmt.Errorf("version %s: malformed %s", version, manifestName)
		}
		files[rel] = hash
	}
	if files[ServiceExe] == "" {
		return nil, fmt.Errorf("version %s: no %s in %s", version, ServiceExe, manifestName)
	}
	return files, nil
}

// VerifyVersion re-hashes a staged version against its manifest.
func (t *Transaction) VerifyVersion(version string) error {
	files, err := t.Manifest(version)
	if err != nil {
		return err
	}
	for rel, want := range files {
		got, err := hashFileSHA256(filepath.Join(t.VersionDir(version), filepath.FromSlash(rel)))
		if err != nil {
			return fmt.Errorf("version %s: %w", version, err)
		}
		if got != want {
			return fmt.Errorf("%w: %s in version %s", ErrChecksum, rel, version)
		}
	}
	return nil
}

// BeginSwitch opens the transaction: version becomes pending and has the
// commit window to prove itself. Call it after the tunnel is down, so the
// teardown does not eat into the window.
func (t *Transaction) BeginSwitch(version string, wasConnected bool, profile string) error {
	if err := t.VerifyVersion(version); err != nil {
		return err
	}
	return t.update(func(st *TxState) error {
		if st.Pending != "" {
			return ErrSwitchPending
		}
		if reason, ok := st.QuarantinedVersions[version]; ok {
			return fmt.Errorf("%w: %s (%s)", ErrQuarantined, version, reason)
		}
		if st.Active == version {
			return fmt.Errorf("version %s is already active", version)
		}
		now := t.clock().Now()
		st.Previous = st.Active
		st.Pending = version
		st.PendingSince = now
		st.CommitDeadline = now.Add(t.window())
		st.WasConnected = wasConnected
		st.ActiveProfile = profile
		st.UserStopped = false
		st.BootAttempts = 0
		st.LastResult = ""
		return nil
	})
}

// noteBoot counts a launch of the pending version before it happens, so a
// launch that takes the whole machine down is counted too.
func (t *Transaction) noteBoot() (attempts int, err error) {
	err = t.update(func(st *TxState) error {
		if st.Pending == "" {
			return ErrNoSwitch
		}
		st.BootAttempts++
		attempts = st.BootAttempts
		return nil
	})
	return attempts, err
}

// NoteUserStop records that the user turned the tunnel off during the switch.
func (t *Transaction) NoteUserStop() error {
	return t.update(func(st *TxState) error {
		if st.Pending == "" {
			return ErrNoSwitch
		}
		st.WasConnected = false
		st.UserStopped = true
		return nil
	})
}

// closeSwitch clears the pending part of the state.
func (st *TxState) closeSwitch(result string) {
	st.Pending = ""
	st.PendingSince = time.Time{}
	st.CommitDeadline = time.Time{}
	st.BootAttempts = 0
	st.LastResult = result
}

// CommitPending makes the pending version active and removes versions that are
// neither active nor previous.
func (t *Transaction) CommitPending() error {
	err := t.update(func(st *TxState) error {
		if st.Pending == "" {
			return ErrNoSwitch
		}
		st.Active = st.Pending
		st.CommittedAt = t.clock().Now()
		st.PostCommitCrashes = 0
		st.closeSwitch("committed " + st.Active)
		return nil
	})
	if err != nil {
		return err
	}
	t.prune()
	return nil
}

// RollbackPending returns to the previous version and quarantines the failed
// one: the same release must not be tried again on its own. The returned state
// still tells whether (and where) the tunnel has to be restored.
func (t *Transaction) RollbackPending(reason string) (TxState, error) {
	var out TxState
	err := t.update(func(st *TxState) error {
		if st.Pending == "" {
			return ErrNoSwitch
		}
		st.QuarantinedVersions[st.Pending] = reason
		result := fmt.Sprintf("rolled back %s: %s", st.Pending, reason)
		st.returnToPrevious(result)
		out = *st
		return nil
	})
	return out, err
}

// returnToPrevious makes the previous version active and closes the update.
func (st *TxState) returnToPrevious(result string) {
	if st.Previous != "" {
		st.Active = st.Previous
	}
	// The version before the active one is unknown now; keeping Previous equal
	// to Active would only hide that.
	st.Previous = ""
	st.CommittedAt = time.Time{}
	st.PostCommitCrashes = 0
	st.closeSwitch(result)
}

// NoteCrash counts an unexpected exit of version. A version that keeps crashing
// within the stability window after its commit is quarantined and the previous
// one becomes active again (rolledBack). Later crashes, and versions with
// nothing to return to, are left to the supervisor's restart backoff.
func (t *Transaction) NoteCrash(version string) (rolledBack bool, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, err := t.load()
	if err != nil {
		return false, err
	}
	if st.Pending != "" || st.Active != version || st.CommittedAt.IsZero() ||
		st.Previous == "" || st.Previous == st.Active {
		return false, nil
	}
	if age := t.clock().Now().Sub(st.CommittedAt); age < 0 || age >= t.stabilityWindow() {
		return false, nil
	}
	st.PostCommitCrashes++
	if st.PostCommitCrashes >= t.maxCrashes() {
		reason := fmt.Sprintf("crashed %d times within %s after the update", st.PostCommitCrashes, t.stabilityWindow())
		st.QuarantinedVersions[version] = reason
		st.returnToPrevious(fmt.Sprintf("rolled back %s: %s", version, reason))
		rolledBack = true
	}
	return rolledBack, t.save(st)
}

// AbortPending returns to the previous version without quarantine: the switch
// was interrupted from outside (service stop, reboot), the release is not at
// fault.
func (t *Transaction) AbortPending(reason string) error {
	return t.update(func(st *TxState) error {
		if st.Pending == "" {
			return ErrNoSwitch
		}
		st.closeSwitch(fmt.Sprintf("interrupted %s: %s", st.Pending, reason))
		return nil
	})
}

// ClearQuarantine lets an explicit user request retry a failed version.
func (t *Transaction) ClearQuarantine(version string) error {
	return t.update(func(st *TxState) error {
		delete(st.QuarantinedVersions, version)
		return nil
	})
}

// AdoptBuiltin makes the builtin version active when the installer has put a
// newer one next to the supervisor than the active staged version.
func (t *Transaction) AdoptBuiltin(builtinVersion string) error {
	st, err := t.State()
	if err != nil {
		return err
	}
	if st.Pending != "" || st.Active == BuiltinVersion || !IsNewerVersion(st.Active, builtinVersion) {
		return nil
	}
	return t.update(func(st *TxState) error {
		st.Previous = st.Active
		st.Active = BuiltinVersion
		st.CommittedAt = time.Time{}
		st.PostCommitCrashes = 0
		st.LastResult = "installed " + builtinVersion
		return nil
	})
}

// prune removes version directories other than active, previous and pending.
// A directory still in use stays until the next time.
func (t *Transaction) prune() {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, err := t.load()
	if err != nil {
		return
	}
	entries, _ := os.ReadDir(t.VersionsDir)
	for _, e := range entries {
		if n := e.Name(); e.IsDir() && n != st.Active && n != st.Previous && n != st.Pending {
			if err := os.RemoveAll(filepath.Join(t.VersionsDir, n)); err != nil {
				log.Printf("[Update] cannot remove old version %s yet: %v", n, err)
			}
		}
	}
}

func (t *Transaction) pruneTemp() {
	entries, _ := os.ReadDir(t.VersionsDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			_ = os.RemoveAll(filepath.Join(t.VersionsDir, e.Name()))
		}
	}
}

// SyncInstalled replaces the window and console binaries in installDir with
// those of a committed version. Files absent from the installation are not
// added; the supervisor binary itself is left to the installer.
func (t *Transaction) SyncInstalled(version, installDir string) error {
	files, err := t.Manifest(version)
	if err != nil {
		return err
	}
	var errs []error
	for _, rel := range []string{"wdtt.exe", "cli/wdtt.exe"} {
		want := files[rel]
		dst := filepath.Join(installDir, filepath.FromSlash(rel))
		have, err := hashFileSHA256(dst)
		if want == "" || err != nil || have == want {
			continue
		}
		if err := replaceFile(filepath.Join(t.VersionDir(version), filepath.FromSlash(rel)), dst, want); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
		}
	}
	return errors.Join(errs...)
}

// replaceFile swaps dst for a verified copy of src; a running executable can
// be renamed but not overwritten.
func replaceFile(src, dst, hash string) error {
	tmp, err := copyVerifiedTemp(src, filepath.Dir(dst), hash)
	if err != nil {
		return err
	}
	prev := chooseBackupPath(dst)
	if err := renameWithRetry(dst, prev); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := renameWithRetry(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return errors.Join(err, renameWithRetry(prev, dst))
	}
	_ = os.Remove(prev) // still running: stays until the next update
	return nil
}

// ─── Supervisor ──────────────────────────────────────────────────────────────

// ExitRestart is the exit code by which the service hands a prepared switch
// over to the supervisor.
const ExitRestart = 75

// LaunchSpec tells the launcher what to run.
type LaunchSpec struct {
	Version string
	Exe     string
	// Restore asks the service to bring the tunnel back to Profile.
	Restore bool
	Profile string
}

// Process is a running service process.
type Process interface {
	// Done is closed once the process has exited.
	Done() <-chan struct{}
	// ExitCode is valid after Done.
	ExitCode() int
	// Stop asks the process to tear the tunnel down and exit, kills it if it
	// does not, and returns after the exit.
	Stop()
}

// Supervisor runs the active version, restarts it after crashes and carries
// out version switches with automatic rollback.
type Supervisor struct {
	Tx         *Transaction
	BuiltinExe string

	Launch func(LaunchSpec) (Process, error)
	// Healthy reports whether the process answers and, with needTunnel,
	// whether its tunnel is up. It must respect ctx.
	Healthy func(ctx context.Context, p Process, needTunnel bool) error
	// ExitProbe reaches a known foreign address: a tunnel can be up without
	// passing traffic.
	ExitProbe func(ctx context.Context) error
	// AfterExit runs after every exit except a handover, before the next launch
	// (return DNS settings left by a crashed or killed process).
	AfterExit func()
	// UserStopped reports that the user explicitly turned the tunnel off and has
	// not turned it on since — as opposed to a tunnel that is still coming up.
	UserStopped func() bool
	// OnStable runs once a committed version has outlived the stability window,
	// i.e. can no longer be rolled back, and on every later start of it.
	OnStable func(version string)

	// PollInterval between health checks; default 500 ms.
	PollInterval time.Duration
}

const (
	restartMinDelay = time.Second
	restartMaxDelay = 30 * time.Second
	// userStopGrace is for the last health check when the user turned the
	// tunnel off so late that the running check still required it.
	userStopGrace = 10 * time.Second
	// stableRun — a process that lived longer restarts without backoff history.
	stableRun = 5 * time.Minute
)

func (s *Supervisor) clock() Clock { return s.Tx.clock() }

// Run supervises until ctx is cancelled; the child is stopped before return.
func (s *Supervisor) Run(ctx context.Context) error {
	delay := restartMinDelay
	var restore LaunchSpec // Restore/Profile after a rollback
	// failed is a version whose rollback could not be written to disk: it must
	// not be launched again even though the state file still calls it pending.
	failed := ""
	for ctx.Err() == nil {
		st, err := s.Tx.State()
		if err != nil {
			log.Printf("[SVC] %v — starting the builtin version", err)
			if err := s.Tx.ResetCorruptState(); err != nil {
				return err
			}
			continue
		}

		var proc Process
		var running string
		started := s.clock().Now()
		if st.Pending != "" && st.Pending != failed {
			p, err := s.trySwitch(ctx, &st)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				log.Printf("[SVC] switch to %s failed: %v", st.Pending, err)
				failed = st.Pending
				restore = LaunchSpec{Restore: st.WasConnected, Profile: st.ActiveProfile}
				delay = restartMinDelay
				continue
			}
			proc, running = p, st.Pending
		} else {
			p, version, err := s.launchActive(st, restore)
			if err != nil {
				log.Printf("[SVC] start failed: %v", err)
				if !s.sleep(ctx, &delay) {
					return nil
				}
				continue
			}
			proc, running = p, version
		}
		restore, failed = LaunchSpec{}, ""

		stable := s.stableTimer(running)
		for exited := false; !exited; {
			select {
			case <-ctx.Done():
				proc.Stop()
				s.afterExit() // no-op after a clean exit, cleanup after a forced one
				return nil
			case <-stable:
				stable = nil
				s.OnStable(running)
			case <-proc.Done():
				exited = true
			}
		}
		if proc.ExitCode() == ExitRestart {
			if st, err := s.Tx.State(); err == nil && st.Pending != "" {
				delay = restartMinDelay
				continue
			}
		}
		log.Printf("[SVC] service process exited with code %d, restarting", proc.ExitCode())
		s.afterExit()
		if ctx.Err() != nil {
			return nil
		}
		if rolledBack, err := s.Tx.NoteCrash(running); err != nil {
			log.Printf("[SVC] %v", err)
		} else if rolledBack {
			log.Printf("[SVC] version %s keeps crashing after the update — returning to the previous one", running)
			delay = restartMinDelay
			continue
		}
		if s.clock().Now().Sub(started) >= stableRun {
			delay = restartMinDelay
		}
		if !s.sleep(ctx, &delay) {
			return nil
		}
	}
	return nil
}

// sleep waits *delay and doubles it; false — ctx is done.
func (s *Supervisor) sleep(ctx context.Context, delay *time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-s.clock().After(*delay):
	}
	if *delay *= 2; *delay > restartMaxDelay {
		*delay = restartMaxDelay
	}
	return true
}

func (s *Supervisor) afterExit() {
	if s.AfterExit != nil {
		s.AfterExit()
	}
}

// stableTimer fires when version leaves its stability window; nil — version is
// not an updated one.
func (s *Supervisor) stableTimer(version string) <-chan time.Time {
	st, err := s.Tx.State()
	if s.OnStable == nil || err != nil || st.Active != version || st.CommittedAt.IsZero() {
		return nil
	}
	return s.clock().After(st.CommittedAt.Add(s.Tx.stabilityWindow()).Sub(s.clock().Now()))
}

// honourUserStop drops the tunnel requirement of the switch if the user has
// turned the tunnel off since it began.
func (s *Supervisor) honourUserStop(st *TxState) {
	if !st.WasConnected || s.UserStopped == nil || !s.UserStopped() {
		return
	}
	log.Printf("[SVC] the user turned the tunnel off — it is not required from %s", st.Pending)
	st.WasConnected, st.UserStopped = false, true
	if err := s.Tx.NoteUserStop(); err != nil {
		log.Printf("[SVC] %v", err)
	}
}

// launchActive starts the active version and returns the version it started: if
// the files are damaged or gone it is the builtin one, so the machine is not
// left without a tunnel.
func (s *Supervisor) launchActive(st TxState, restore LaunchSpec) (Process, string, error) {
	spec := LaunchSpec{Version: st.Active, Exe: s.BuiltinExe, Restore: restore.Restore, Profile: restore.Profile}
	if st.Active != BuiltinVersion {
		err := s.Tx.VerifyVersion(st.Active)
		if err == nil {
			spec.Exe = filepath.Join(s.Tx.VersionDir(st.Active), ServiceExe)
			var p Process
			if p, err = s.Launch(spec); err == nil {
				return p, spec.Version, nil
			}
		}
		log.Printf("[SVC] active version %s is unusable (%v) — starting the builtin one", st.Active, err)
		spec.Version, spec.Exe = BuiltinVersion, s.BuiltinExe
	}
	p, err := s.Launch(spec)
	return p, spec.Version, err
}

// trySwitch launches the pending version and commits it once it proves itself.
// On any failure the process is stopped and the switch rolled back. st tells the
// caller whether the tunnel is still wanted.
func (s *Supervisor) trySwitch(ctx context.Context, st *TxState) (Process, error) {
	fail := func(p Process, reason error) (Process, error) {
		s.honourUserStop(st)
		if p != nil {
			p.Stop()
			s.afterExit()
		}
		if ctx.Err() != nil {
			return nil, errors.Join(ctx.Err(), s.Tx.AbortPending("service stopped"))
		}
		if _, err := s.Tx.RollbackPending(reason.Error()); err != nil {
			return nil, errors.Join(reason, err)
		}
		return nil, reason
	}

	if !s.clock().Now().Before(st.CommitDeadline) {
		return fail(nil, errors.New("commit deadline passed"))
	}
	attempts, err := s.Tx.noteBoot()
	if err != nil {
		return fail(nil, err)
	}
	if attempts > maxBootAttempts {
		return fail(nil, fmt.Errorf("did not come up in %d attempts", maxBootAttempts))
	}
	if err := s.Tx.VerifyVersion(st.Pending); err != nil {
		return fail(nil, err)
	}
	proc, err := s.Launch(LaunchSpec{
		Version: st.Pending,
		Exe:     filepath.Join(s.Tx.VersionDir(st.Pending), ServiceExe),
		Restore: st.WasConnected,
		Profile: st.ActiveProfile,
	})
	if err != nil {
		return fail(nil, fmt.Errorf("start: %w", err))
	}
	if err := s.awaitHealth(ctx, proc, st); err != nil {
		return fail(proc, err)
	}
	if err := s.Tx.CommitPending(); err != nil {
		return fail(proc, err)
	}
	log.Printf("[SVC] version %s committed", st.Pending)
	return proc, nil
}

// awaitHealth is the commit gate: nil once the process is healthy (and, if the
// tunnel was up before the switch and the user has not turned it off, once
// traffic passes through it) before the commit deadline.
func (s *Supervisor) awaitHealth(ctx context.Context, proc Process, st *TxState) error {
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	poll := s.PollInterval
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	deadline := s.clock().After(st.CommitDeadline.Sub(s.clock().Now()))
	expires := st.CommitDeadline
	var last error
	for {
		s.honourUserStop(st)
		needTunnel := st.WasConnected
		result := make(chan error, 1)
		go func() { result <- s.check(probeCtx, proc, needTunnel) }()
		wait := result
		var again <-chan time.Time
		for again != nil || wait != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-proc.Done():
				return fmt.Errorf("process exited with code %d", proc.ExitCode())
			case <-deadline:
				// A tunnel the user turned off in the last moment must not fail
				// a working version: check once more, without the tunnel.
				if s.honourUserStop(st); needTunnel && !st.WasConnected {
					expires = s.clock().Now().Add(userStopGrace)
					deadline = s.clock().After(userStopGrace)
					last, wait, again = nil, nil, nil
					continue
				}
				if last == nil {
					last = errors.New("no answer to the health check")
				}
				return fmt.Errorf("not healthy within %s: %w", st.CommitDeadline.Sub(st.PendingSince), last)
			case err := <-wait:
				if err == nil {
					return s.confirm(proc, expires)
				}
				last, wait = err, nil
				again = s.clock().After(poll)
			case <-again:
				again = nil
			}
		}
	}
}

// confirm re-checks what may have changed while the last check was running.
func (s *Supervisor) confirm(proc Process, expires time.Time) error {
	select {
	case <-proc.Done():
		return fmt.Errorf("process exited with code %d", proc.ExitCode())
	default:
	}
	if !s.clock().Now().Before(expires) {
		return errors.New("commit deadline passed")
	}
	return nil
}

func (s *Supervisor) check(ctx context.Context, proc Process, needTunnel bool) error {
	if err := s.Healthy(ctx, proc, needTunnel); err != nil {
		return err
	}
	if !needTunnel || s.ExitProbe == nil {
		return nil
	}
	if err := s.ExitProbe(ctx); err != nil {
		return fmt.Errorf("exit probe: %w", err)
	}
	return nil
}
