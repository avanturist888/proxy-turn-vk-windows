package backend

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// UpdateInfo holds the result of a version check.
type UpdateInfo struct {
	Available    bool   `json:"available"`
	Version      string `json:"version"`
	URL          string `json:"url"`
	Body         string `json:"body"`
	AssetName    string `json:"assetName,omitempty"`
	AssetURL     string `json:"assetUrl,omitempty"`
	ChecksumsURL string `json:"checksumsUrl,omitempty"`
	Prerelease   bool   `json:"prerelease,omitempty"`
}

// UpdateStatus describes the live update pipeline state for the frontend.
type UpdateStatus struct {
	State          string `json:"state"` // idle, checking, available, downloading, ready, applying, error
	CurrentVersion string `json:"currentVersion"`
	Version        string `json:"version,omitempty"`
	URL            string `json:"url,omitempty"`
	Body           string `json:"body,omitempty"`
	Prerelease     bool   `json:"prerelease,omitempty"`
	Progress       int    `json:"progress"`
	Staged         bool   `json:"staged"`
	Error          string `json:"error,omitempty"`
}

// Hooks overridable in tests.
var (
	// updateControlPingFn returns true if another WDTT instance is running or busy
	// (only control.ErrNotRunning is treated as "not running").
	updateControlPingFn = func() bool {
		_, err := control.Call(control.Request{Cmd: control.CmdStatus}, 300*time.Millisecond)
		return !errors.Is(err, control.ErrNotRunning)
	}
	updateExecutableFn = os.Executable
	updateLaunchExeFn  = updater.LaunchExe
)

func resolveUpdaterConfig(base updater.Config) updater.Config {
	cfg := base
	if cfg.UserAgent == "" {
		cfg.UserAgent = "WDTT-Desktop/" + appVersion
	}
	if cfg.StageRoot == "" {
		if exe, err := updateExecutableFn(); err == nil {
			cfg.StageRoot = updater.StageRootForExe(exe)
		}
	}
	return cfg
}

func (a *App) updaterConfig() updater.Config {
	return resolveUpdaterConfig(a.updateCfg)
}

// WaitForParentExitIfRequested blocks briefly if this binary was spawned by an
// updating instance passing --wait-pid <pid>, preventing SingleInstanceLock races.
func WaitForParentExitIfRequested(args []string) {
	pid, _ := updater.StripWaitPIDArgs(args)
	if pid != 0 {
		// Дольше, чем stopTimeout: прежний процесс может ещё снимать туннель.
		updater.WaitForPID(pid, 30*time.Second)
	}
}

// ApplyPendingUpdateOnStartup runs in main() before Init()/wails.Run():
//  1. Tracks boot health of a freshly applied binary and automatically rolls back
//     to .prev if it crashed repeatedly before reaching App.Startup().
//  2. Silently swaps a verified staged update on cold launch (when no other WDTT
//     instance is running) and relaunches the new binary with --wait-pid.
//
// Returns true if a swap or rollback relaunch succeeded and the caller should exit.
func ApplyPendingUpdateOnStartup(args []string) bool {
	return applyPendingUpdateOnStartupWithCfg(resolveUpdaterConfig(updater.Config{}), appVersion, args)
}

func applyPendingUpdateOnStartupWithCfg(cfg updater.Config, currentVersion string, args []string) bool {
	exe, err := updateExecutableFn()
	if err != nil {
		log.Printf("[Update] startup check skipped (executable path): %v", err)
		return false
	}

	// 1. Check crash-loop guard for the newly applied version BEFORE Init()/wails.Run().
	// Never call ConfirmHealth here: .prev and Attempts must stay intact until Startup() succeeds.
	rolledBack, rbErr := updater.CheckBootHealthAndRollback(cfg, currentVersion, exe)
	if rbErr != nil {
		log.Printf("[Update] boot health rollback error: %v", rbErr)
	}
	if rolledBack {
		_, cleanArgs := updater.StripWaitPIDArgs(args)
		relaunchArgs := append(cleanArgs, updater.WaitPIDFlag, strconv.Itoa(os.Getpid()))
		if err := updateLaunchExeFn(exe, relaunchArgs); err != nil {
			log.Printf("[Update] relaunch after crash-loop rollback failed: %v", err)
			return false
		}
		log.Printf("[Update] rolled back %s after repeated startup crashes; relaunching previous version", currentVersion)
		return true
	}

	// 2. Check for a pending staged update newer than currentVersion.
	pending, err := updater.LoadPending(cfg)
	if err != nil {
		return false
	}
	if !updater.IsNewerVersion(currentVersion, pending.Version) {
		// Leave ConfirmHealth to App.Startup() so .prev stays available if Init()/wails.Run() crashes.
		return false
	}
	// If another WDTT instance is already running or busy, never swap binaries under it.
	if updateControlPingFn() {
		return false
	}

	backup, err := updater.ApplyPending(cfg, exe, pending)
	if err != nil {
		log.Printf("[Update] startup swap skipped for %s: %v", pending.Version, err)
		return false
	}

	_, cleanArgs := updater.StripWaitPIDArgs(args)
	relaunchArgs := append(cleanArgs, updater.WaitPIDFlag, strconv.Itoa(os.Getpid()))
	if err := updateLaunchExeFn(exe, relaunchArgs); err != nil {
		log.Printf("[Update] relaunch failed after swap, rolling back: %v", err)
		if rbErr := updater.RollbackSwap(backup); rbErr != nil {
			log.Printf("[Update] rollback error: %v", rbErr)
		}
		updater.ClearApplyingState(cfg)
		return false
	}
	log.Printf("[Update] swapped to %s on startup; handing off to new process", pending.Version)
	return true
}

// CheckUpdate checks GitHub latest release for a newer version matching OS/arch.
func (a *App) CheckUpdate() UpdateInfo {
	if a.svc != nil {
		_, info := a.checkThroughService(false)
		return releaseToUpdateInfo(info)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	info, err := updater.CheckRelease(ctx, a.updaterConfig(), appVersion, false)
	if err != nil {
		return UpdateInfo{}
	}
	return releaseToUpdateInfo(info)
}

func releaseToUpdateInfo(r updater.ReleaseInfo) UpdateInfo {
	return UpdateInfo{
		Available:    r.Available,
		Version:      r.Version,
		URL:          r.URL,
		Body:         r.Body,
		AssetName:    r.AssetName,
		AssetURL:     r.AssetURL,
		ChecksumsURL: r.ChecksumsURL,
		Prerelease:   r.Prerelease,
	}
}

// GetUpdateStatus returns the current update state snapshot for the frontend.
func (a *App) GetUpdateStatus() UpdateStatus {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	st := a.updateStatus
	if st.State == "" {
		st.State = "idle"
	}
	st.CurrentVersion = appVersion
	return st
}

func (a *App) setUpdateStatus(st UpdateStatus) {
	st.CurrentVersion = appVersion
	a.updateMu.Lock()
	a.updateStatus = st
	a.updateMu.Unlock()
	if a.ctx != nil {
		ui.EventsEmit(a.ctx, "update_status", st)
	}
}

func (a *App) notifyUpdatePromptOnce(info updater.ReleaseInfo, st UpdateStatus) {
	a.updateMu.Lock()
	already := a.updateNotifiedVer == info.Version
	if !already {
		a.updateNotifiedVer = info.Version
	}
	a.updateMu.Unlock()
	if already || a.ctx == nil {
		return
	}
	ui.EventsEmit(a.ctx, "update_available", info.Version, info.URL, info.Body, info.AssetURL)
	ui.EventsEmit(a.ctx, "update_prompt", st)
}

// CheckUpdateNow performs an explicit user-initiated release check.
func (a *App) CheckUpdateNow(prerelease bool) UpdateStatus {
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()

	if a.updateApplied.Load() {
		return a.GetUpdateStatus()
	}

	a.setUpdateStatus(UpdateStatus{State: "checking"})
	if a.svc != nil {
		st, _ := a.checkThroughService(prerelease)
		a.setUpdateStatus(st)
		return st
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg := a.updaterConfig()
	info, err := updater.CheckRelease(ctx, cfg, appVersion, prerelease)
	if err != nil {
		st := UpdateStatus{State: "error", Error: "Не удалось проверить обновления: " + err.Error()}
		a.setUpdateStatus(st)
		return st
	}
	if !info.Available {
		st := UpdateStatus{State: "idle"}
		a.setUpdateStatus(st)
		return st
	}

	// Check if already staged and verified on disk.
	if pending, err := updater.LoadPending(cfg); err == nil && pending.Version == info.Version && updater.VerifyPending(cfg, pending) == nil {
		st := UpdateStatus{
			State:      "ready",
			Version:    info.Version,
			URL:        info.URL,
			Body:       info.Body,
			Prerelease: info.Prerelease,
			Progress:   100,
			Staged:     true,
		}
		a.setUpdateStatus(st)
		return st
	}

	st := UpdateStatus{
		State:      "available",
		Version:    info.Version,
		URL:        info.URL,
		Body:       info.Body,
		Prerelease: info.Prerelease,
	}
	a.setUpdateStatus(st)
	return st
}

// InstallUpdate downloads (if not already staged), verifies SHA-256, stops the tunnel cleanly,
// atomically swaps binaries with rollback on error, and relaunches the updated version.
// Explicit user clicks clear any prior crash-loop block for the target version.
func (a *App) InstallUpdate(prerelease bool) error {
	if a.svc != nil {
		return a.installThroughService(prerelease)
	}
	if a.updateApplied.Load() {
		return nil
	}
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	if a.updateApplied.Load() {
		return nil
	}

	prev := a.GetUpdateStatus()
	a.setUpdateStatus(UpdateStatus{
		State:      "checking",
		Version:    prev.Version,
		URL:        prev.URL,
		Body:       prev.Body,
		Prerelease: prerelease || prev.Prerelease,
		Progress:   prev.Progress,
		Staged:     prev.Staged,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	pending, _, err := a.ensureStagedLocked(ctx, prerelease, true)
	if err != nil {
		return err
	}
	return a.applyStagedAndRestartLocked(pending, true)
}

func (a *App) ensureStagedLocked(ctx context.Context, prerelease, manualRetry bool) (*updater.PendingUpdate, updater.ReleaseInfo, error) {
	cfg := a.updaterConfig()

	info, err := updater.CheckRelease(ctx, cfg, appVersion, prerelease)
	if err != nil {
		// If GitHub is momentarily unreachable, fall back to an already-verified pending stage
		// when stable channel is requested.
		if !prerelease {
			if p, perr := updater.LoadPending(cfg); perr == nil &&
				updater.IsNewerVersion(appVersion, p.Version) &&
				updater.VerifyPending(cfg, p) == nil {
				if manualRetry {
					updater.ClearVersionBlock(cfg, p.Version)
				}
				fallbackInfo := updater.ReleaseInfo{
					Available:  true,
					Version:    p.Version,
					URL:        p.ReleaseURL,
					Body:       p.ReleaseNotes,
					Prerelease: p.Prerelease,
				}
				return p, fallbackInfo, nil
			}
		}
		msg := "Не удалось получить сведения о релизе: " + err.Error()
		a.setUpdateStatus(UpdateStatus{State: "error", Error: msg})
		return nil, updater.ReleaseInfo{}, errors.New(msg)
	}
	if !info.Available {
		a.setUpdateStatus(UpdateStatus{State: "idle"})
		return nil, updater.ReleaseInfo{}, errors.New("у вас уже установлена последняя версия")
	}
	if info.AssetURL == "" || info.ChecksumsURL == "" {
		msg := "Релиз " + info.Version + " ещё не содержит архив или SHA256SUMS.txt"
		a.setUpdateStatus(UpdateStatus{State: "error", Version: info.Version, URL: info.URL, Error: msg})
		return nil, info, errors.New(msg)
	}
	if manualRetry {
		updater.ClearVersionBlock(cfg, info.Version)
	}

	a.setUpdateStatus(UpdateStatus{
		State:      "downloading",
		Version:    info.Version,
		URL:        info.URL,
		Body:       info.Body,
		Prerelease: info.Prerelease,
		Progress:   0,
	})

	pending, err := updater.StageRelease(ctx, cfg, info, func(pct int) {
		a.setUpdateStatus(UpdateStatus{
			State:      "downloading",
			Version:    info.Version,
			URL:        info.URL,
			Body:       info.Body,
			Prerelease: info.Prerelease,
			Progress:   pct,
		})
	})
	if err != nil {
		msg := "Ошибка загрузки/проверки обновления: " + err.Error()
		a.setUpdateStatus(UpdateStatus{
			State:      "error",
			Version:    info.Version,
			URL:        info.URL,
			Body:       info.Body,
			Prerelease: info.Prerelease,
			Error:      msg,
		})
		return nil, info, errors.New(msg)
	}

	a.setUpdateStatus(UpdateStatus{
		State:      "ready",
		Version:    info.Version,
		URL:        info.URL,
		Body:       info.Body,
		Prerelease: info.Prerelease,
		Progress:   100,
		Staged:     true,
	})
	return pending, info, nil
}

func (a *App) reconnectAfterUpdateFailure(profile string) {
	if a.reconnectFn != nil {
		a.reconnectFn(profile)
		return
	}
	if a.orch == nil {
		return
	}
	go func() {
		if err := a.ensureDNSLock(5 * time.Second); err != nil {
			log.Printf("[Update] VPN recovery skipped (DNS lock): %v", err)
			return
		}
		if err := a.orch.SwitchTo(profile); err != nil {
			log.Printf("[Update] VPN recovery failed for %q: %v", profile, err)
		}
	}()
}

// applyStagedAndRestartLocked must be called with a.updateOpMu held.
func (a *App) applyStagedAndRestartLocked(pending *updater.PendingUpdate, allowBlocked bool) error {
	if a.updateApplied.Load() {
		return nil
	}

	cfg := a.updaterConfig()
	exe, err := updateExecutableFn()
	if err != nil {
		msg := "Не удалось определить путь к программе: " + err.Error()
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}
	// Pre-flight checks BEFORE disconnecting the tunnel.
	if !updater.CanWriteDir(filepath.Dir(exe)) {
		msg := "Нет прав на запись в папку " + filepath.Dir(exe)
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}
	if err := updater.VerifyPending(cfg, pending); err != nil {
		msg := "Ошибка проверки загруженного обновления: " + err.Error()
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: false, Error: msg})
		return errors.New(msg)
	}
	if allowBlocked {
		updater.ClearVersionBlock(cfg, pending.Version)
	} else if updater.IsVersionBlocked(cfg, pending.Version) {
		msg := "Версия " + pending.Version + " ранее не запустилась и заблокирована защитой от сбоев"
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}

	a.setUpdateStatus(UpdateStatus{
		State:      "applying",
		Version:    pending.Version,
		URL:        pending.ReleaseURL,
		Body:       pending.ReleaseNotes,
		Prerelease: pending.Prerelease,
		Progress:   100,
		Staged:     true,
	})

	wasConnected := false
	currentProfile := ""
	if a.tunnelStateFn != nil {
		wasConnected, currentProfile = a.tunnelStateFn()
	} else if a.orch != nil {
		st := a.orch.Status()
		wasConnected = a.orch.IsRunning()
		currentProfile = st.Profile
	}

	// Clean teardown before swapping binaries so DNS and routes are restored properly.
	core.StopCaptiveWatcher()
	stopped := true
	if a.stopTunnelFn != nil {
		stopped = a.stopTunnelFn()
	} else if a.orch != nil {
		stopped = a.orch.Stop()
	}
	if !stopped {
		// Restarting now would cut the teardown short: keep the current version
		// running and bring the VPN back once the old session is gone.
		if wasConnected {
			a.reconnectAfterUpdateFailure(currentProfile)
		}
		msg := "Не удалось остановить туннель вовремя — обновление отложено"
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}
	a.stopControl()

	wrotePendingConnect := false
	if wasConnected {
		_ = os.MkdirAll(control.ConfigDir(), 0755)
		if err := os.WriteFile(control.PendingConnectPath(), []byte(currentProfile), 0600); err == nil {
			wrotePendingConnect = true
		}
	}

	backup, err := updater.ApplyPending(cfg, exe, pending)
	if err != nil {
		if wrotePendingConnect {
			_ = os.Remove(control.PendingConnectPath())
		}
		a.startControlListener()
		if wasConnected {
			a.reconnectAfterUpdateFailure(currentProfile)
		}
		msg := "Не удалось заменить файлы: " + err.Error()
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}

	relaunchArgs := []string{updater.WaitPIDFlag, strconv.Itoa(os.Getpid())}
	if err := updateLaunchExeFn(exe, relaunchArgs); err != nil {
		if rbErr := updater.RollbackSwap(backup); rbErr != nil {
			log.Printf("[Update] rollback error: %v", rbErr)
		}
		updater.ClearApplyingState(cfg)
		if wrotePendingConnect {
			_ = os.Remove(control.PendingConnectPath())
		}
		a.startControlListener()
		if wasConnected {
			a.reconnectAfterUpdateFailure(currentProfile)
		}
		msg := "Не удалось запустить новую версию (выполнен откат): " + err.Error()
		a.setUpdateStatus(UpdateStatus{State: "error", Version: pending.Version, Staged: true, Error: msg})
		return errors.New(msg)
	}

	a.updateApplied.Store(true)
	a.quitApp()
	return nil
}

// startUpdateLoop confirms post-update health (only after Startup() is reached)
// and periodically checks & stages latest releases.
func (a *App) startUpdateLoop() {
	cfg := a.updaterConfig()
	if exe, err := updateExecutableFn(); err == nil {
		updater.ConfirmHealth(cfg, appVersion, exe)
		// Retry cleanup shortly after start in case the previous process was still unloading.
		go func(target string) {
			time.Sleep(3 * time.Second)
			updater.CleanupBackupFiles(target)
		}(exe)
	}

	// If a verified staged update newer than appVersion already exists, expose it right away.
	if pending, err := updater.LoadPending(cfg); err == nil &&
		updater.IsNewerVersion(appVersion, pending.Version) &&
		!updater.IsVersionBlocked(cfg, pending.Version) &&
		updater.VerifyPending(cfg, pending) == nil {
		st := UpdateStatus{
			State:      "ready",
			Version:    pending.Version,
			URL:        pending.ReleaseURL,
			Body:       pending.ReleaseNotes,
			Prerelease: pending.Prerelease,
			Progress:   100,
			Staged:     true,
		}
		a.setUpdateStatus(st)
		a.notifyUpdatePromptOnce(updater.ReleaseInfo{
			Available:  true,
			Version:    pending.Version,
			URL:        pending.ReleaseURL,
			Body:       pending.ReleaseNotes,
			Prerelease: pending.Prerelease,
		}, st)
	}

	loopCtx, cancel := context.WithCancel(context.Background())
	a.updateMu.Lock()
	a.updateCancel = cancel
	if a.updateNetCh == nil {
		a.updateNetCh = make(chan struct{}, 1)
	}
	netCh := a.updateNetCh
	a.updateMu.Unlock()

	initialWait := a.updateInitialWait
	if initialWait <= 0 {
		initialWait = 15 * time.Second
	}
	connectWait := a.updateConnectWait
	if connectWait <= 0 {
		connectWait = 5 * time.Second
	}
	retryWait := a.updateRetryWait
	if retryWait <= 0 {
		retryWait = 15 * time.Minute
	}

	go func() {
		initialTimer := time.NewTimer(initialWait)
		defer initialTimer.Stop()
		retryTimer := time.NewTimer(time.Hour)
		if !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
		defer retryTimer.Stop()
		ticker := time.NewTicker(12 * time.Hour)
		defer ticker.Stop()

		lastSuccess := false
		var lastNetCheck time.Time

		runCycle := func() {
			if a.backgroundCheckAndStage(loopCtx) {
				lastSuccess = true
				retryTimer.Stop()
			} else {
				// Retry sooner after transient offline/DNS errors rather than waiting 12 hours.
				retryTimer.Reset(retryWait)
			}
		}

		for {
			select {
			case <-loopCtx.Done():
				return
			case <-initialTimer.C:
				runCycle()
			case <-retryTimer.C:
				runCycle()
			case <-netCh:
				if lastSuccess {
					continue
				}
				// At most one immediate post-connect check per retry window (prevents loops
				// on persistent server/checksum failures or flapping connections).
				if !lastNetCheck.IsZero() && time.Since(lastNetCheck) < retryWait {
					continue
				}
				// Wait briefly for routing/DNS to stabilize after VPN connect.
				select {
				case <-loopCtx.Done():
					return
				case <-time.After(connectWait):
				}
				if !lastSuccess && (lastNetCheck.IsZero() || time.Since(lastNetCheck) >= retryWait) {
					lastNetCheck = time.Now()
					runCycle()
				}
			case <-ticker.C:
				runCycle()
			}
		}
	}()
}

func (a *App) stopUpdateLoop() {
	a.updateMu.Lock()
	cancel := a.updateCancel
	a.updateCancel = nil
	a.updateMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// notifyTunnelState edge-triggers a single post-connect update check when the
// tunnel transitions to live (connected && workers > 0), resetting on disconnect.
func (a *App) notifyTunnelState(connected bool, workers int32) {
	if !connected {
		a.updateTunnelUp.Store(false)
		return
	}
	if workers <= 0 {
		return
	}
	if !a.updateTunnelUp.CompareAndSwap(false, true) {
		return
	}
	a.updateMu.Lock()
	ch := a.updateNetCh
	a.updateMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// backgroundCheckAndStage returns true when GitHub responded cleanly (whether or not
// an update was available) and any discovered update staged successfully.
func (a *App) backgroundCheckAndStage(ctx context.Context) bool {
	if a.updateApplied.Load() || !a.updateOpMu.TryLock() {
		return false
	}
	defer a.updateOpMu.Unlock()

	cfg := a.updaterConfig()
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	info, err := updater.CheckRelease(checkCtx, cfg, appVersion, false)
	cancel()
	if err != nil {
		return false
	}
	if !info.Available {
		return true
	}
	if updater.IsVersionBlocked(cfg, info.Version) {
		log.Printf("[Update] skipping version %s (blocked by crash-loop guard)", info.Version)
		return true
	}
	if info.AssetURL == "" || info.ChecksumsURL == "" {
		return true
	}

	stageCtx, stageCancel := context.WithTimeout(ctx, 5*time.Minute)
	defer stageCancel()
	pending, err := updater.StageRelease(stageCtx, cfg, info, nil)
	if err != nil {
		log.Printf("[Update] background stage failed for %s: %v", info.Version, err)
		return false
	}

	st := UpdateStatus{
		State:      "ready",
		Version:    pending.Version,
		URL:        pending.ReleaseURL,
		Body:       pending.ReleaseNotes,
		Prerelease: pending.Prerelease,
		Progress:   100,
		Staged:     true,
	}
	a.setUpdateStatus(st)
	a.notifyUpdatePromptOnce(info, st)
	return true
}

// handleControlUpdate serves `wdtt update [--check] [--prerelease]` over the control pipe.
func (a *App) handleControlUpdate(req control.Request) control.Response {
	cfg := a.updaterConfig()

	// --check is read-only: never block behind a slow background download.
	if req.CheckOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		info, err := updater.CheckRelease(ctx, cfg, appVersion, req.Prerelease)
		if err != nil {
			return control.Response{Error: "не удалось проверить обновления: " + err.Error()}
		}
		res := &control.UpdateResult{
			Available:      info.Available,
			CurrentVersion: appVersion,
			LatestVersion:  info.Version,
			Prerelease:     info.Prerelease,
			URL:            info.URL,
		}
		if !info.Available {
			return control.Response{
				OK:      true,
				Message: fmt.Sprintf("у вас актуальная версия (%s)", appVersion),
				Update:  res,
			}
		}
		if p, err := updater.LoadPending(cfg); err == nil && p.Version == info.Version && updater.VerifyPending(cfg, p) == nil {
			res.Staged = true
		}
		tag := info.Version
		if info.Prerelease {
			tag += " (pre-release)"
		}
		return control.Response{
			OK:      true,
			Message: fmt.Sprintf("доступно обновление: %s → %s", appVersion, tag),
			Update:  res,
		}
	}

	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()

	if a.updateApplied.Load() || a.updateScheduled.Load() {
		st := a.GetUpdateStatus()
		return control.Response{
			OK:      true,
			Message: "обновление уже применяется — выполняется перезапуск…",
			Update: &control.UpdateResult{
				Available:      true,
				CurrentVersion: appVersion,
				LatestVersion:  st.Version,
				Staged:         true,
				Applying:       true,
			},
		}
	}

	exe, err := updateExecutableFn()
	if err != nil {
		return control.Response{Error: "не удалось определить путь к программе: " + err.Error()}
	}
	if !updater.CanWriteDir(filepath.Dir(exe)) {
		return control.Response{Error: "нет прав на запись в " + filepath.Dir(exe)}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pending, info, err := a.ensureStagedLocked(ctx, req.Prerelease, true)
	if err != nil {
		if strings.Contains(err.Error(), "последняя версия") {
			return control.Response{
				OK:      true,
				Message: fmt.Sprintf("у вас актуальная версия (%s)", appVersion),
				Update:  &control.UpdateResult{Available: false, CurrentVersion: appVersion},
			}
		}
		return control.Response{Error: err.Error()}
	}

	// Stage and verification succeeded synchronously; schedule a single swap+restart
	// right after the control-pipe response is flushed to the CLI client.
	a.updateScheduled.Store(true)
	go func(p *updater.PendingUpdate) {
		time.Sleep(200 * time.Millisecond)
		a.updateOpMu.Lock()
		defer a.updateOpMu.Unlock()
		if err := a.applyStagedAndRestartLocked(p, true); err != nil {
			a.updateScheduled.Store(false)
			log.Printf("[Update] CLI apply failed: %v", err)
		}
	}(pending)

	return control.Response{
		OK:      true,
		Message: fmt.Sprintf("обновление %s загружено и проверено — перезапуск…", pending.Version),
		Update: &control.UpdateResult{
			Available:      true,
			CurrentVersion: appVersion,
			LatestVersion:  pending.Version,
			Prerelease:     info.Prerelease,
			Staged:         true,
			Applying:       true,
			URL:            info.URL,
		},
	}
}

// isNewerVersion and parseVersion delegate to updater for compatibility with existing tests.
func isNewerVersion(current, latest string) bool { return updater.IsNewerVersion(current, latest) }
func parseVersion(v string) [4]int               { return updater.ParseVersion(v) }
