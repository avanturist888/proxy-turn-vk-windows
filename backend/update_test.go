package backend

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
)

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"2.1.6.0-dev", "2.1.6.1", true},
		{"2.1.6.1", "2.1.6.1", false},
		{"2.1.6.1", "2.1.6.2", true},
		{"2.1.6.2", "2.1.6.1", false},
		{"2.1.6.3", "2.1.7", true},
		{"2.1.5", "v2.1.6.1", true},
		{"2.1.6.1", "2.1.6", false},
		{"2.2.0-fork.captive.17", "2.2.0.21", true},
		{"2.2.0-fork.captive.20", "2.2.0.20", false},
	}
	for _, c := range cases {
		if got := isNewerVersion(c.cur, c.latest); got != c.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", c.cur, c.latest, got, c.want)
		}
	}
}

func makeUpdateServer(t *testing.T, version string, guiBytes []byte) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("wdtt.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(guiBytes)
	_ = zw.Close()
	zipBytes := buf.Bytes()
	sum := sha256.Sum256(zipBytes)
	zipHex := hex.EncodeToString(sum[:])
	assetName := updater.UpdateAssetName()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/avanturist888/proxy-turn-vk-windows/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v" + version,
				"html_url":   "https://github.com/avanturist888/proxy-turn-vk-windows/releases/tag/v" + version,
				"body":       "Test notes",
				"draft":      false,
				"prerelease": false,
				"assets": []map[string]string{
					{"name": assetName, "browser_download_url": srv.URL + "/zip"},
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums"},
				},
			})
		case "/sums":
			fmt.Fprintf(w, "%s  %s\n", zipHex, assetName)
		case "/zip":
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv
}

func TestApplyPendingUpdateOnStartup_SwapsAndRelaunches(t *testing.T) {
	oldPing, oldExe, oldLaunch := updateControlPingFn, updateExecutableFn, updateLaunchExeFn
	defer func() {
		updateControlPingFn, updateExecutableFn, updateLaunchExeFn = oldPing, oldExe, oldLaunch
	}()

	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, err := updater.CheckRelease(context.Background(), cfg, "2.2.0-fork.captive.20", false)
	if err != nil || !info.Available {
		t.Fatalf("CheckRelease: %+v err=%v", info, err)
	}
	if _, err := updater.StageRelease(context.Background(), cfg, info, nil); err != nil {
		t.Fatalf("StageRelease: %v", err)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	var launchedExe string
	var launchedArgs []string
	updateControlPingFn = func() bool { return false }
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error {
		launchedExe = exe
		launchedArgs = append([]string(nil), args...)
		return nil
	}

	if !applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0-fork.captive.20", []string{"--connect"}) {
		t.Fatalf("expected startup apply to return true")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-new-21" {
		t.Fatalf("expected swapped exe content, got %q", got)
	}
	if launchedExe != exePath || len(launchedArgs) != 3 || launchedArgs[0] != "--connect" || launchedArgs[1] != updater.WaitPIDFlag {
		t.Fatalf("unexpected launch: exe=%q args=%v", launchedExe, launchedArgs)
	}
}

func TestApplyPendingUpdateOnStartup_SkipsWhenInstanceRunning(t *testing.T) {
	oldPing, oldExe, oldLaunch := updateControlPingFn, updateExecutableFn, updateLaunchExeFn
	defer func() {
		updateControlPingFn, updateExecutableFn, updateLaunchExeFn = oldPing, oldExe, oldLaunch
	}()

	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, _ := updater.CheckRelease(context.Background(), cfg, "2.2.0.20", false)
	if _, err := updater.StageRelease(context.Background(), cfg, info, nil); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	updateControlPingFn = func() bool { return true }
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error {
		t.Fatalf("must not launch when instance is running")
		return nil
	}

	if applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0.20", nil) {
		t.Fatalf("expected false when another instance is alive")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-old-20" {
		t.Fatalf("exe must stay untouched, got %q", got)
	}
}

func TestApplyPendingUpdateOnStartup_RollsBackOnLaunchError(t *testing.T) {
	oldPing, oldExe, oldLaunch := updateControlPingFn, updateExecutableFn, updateLaunchExeFn
	defer func() {
		updateControlPingFn, updateExecutableFn, updateLaunchExeFn = oldPing, oldExe, oldLaunch
	}()

	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, _ := updater.CheckRelease(context.Background(), cfg, "2.2.0.20", false)
	if _, err := updater.StageRelease(context.Background(), cfg, info, nil); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	updateControlPingFn = func() bool { return false }
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error { return errors.New("spawn failed") }

	if applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0.20", nil) {
		t.Fatalf("expected false when relaunch fails")
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-old-20" {
		t.Fatalf("expected rollback to old binary, got %q", got)
	}
}

func TestAppInstallUpdateAndControlCheck(t *testing.T) {
	oldExe, oldLaunch, oldVer := updateExecutableFn, updateLaunchExeFn, appVersion
	defer func() {
		updateExecutableFn, updateLaunchExeFn, appVersion = oldExe, oldLaunch, oldVer
	}()

	appVersion = "2.2.0-fork.captive.20"
	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	var quitCalled bool
	var launched bool
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error {
		launched = true
		return nil
	}

	app := &App{
		updateCfg: updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()},
		quitAppFn: func() { quitCalled = true },
	}

	// Control --check
	resp := app.handleControlUpdate(control.Request{Cmd: control.CmdUpdate, CheckOnly: true})
	if !resp.OK || resp.Update == nil || !resp.Update.Available || resp.Update.LatestVersion != "2.2.0.21" {
		t.Fatalf("unexpected control check response: %+v", resp)
	}

	// Full in-app 1-click InstallUpdate
	if err := app.InstallUpdate(false); err != nil {
		t.Fatalf("InstallUpdate: %v", err)
	}
	if !launched || !quitCalled {
		t.Fatalf("expected relaunch (%v) and quit (%v)", launched, quitCalled)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-new-21" {
		t.Fatalf("expected updated exe, got %q", got)
	}
}

func TestAppInstallUpdate_DoubleClickLaunchesOnce(t *testing.T) {
	oldExe, oldLaunch, oldVer := updateExecutableFn, updateLaunchExeFn, appVersion
	defer func() {
		updateExecutableFn, updateLaunchExeFn, appVersion = oldExe, oldLaunch, oldVer
	}()

	appVersion = "2.2.0.20"
	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	var launches, quits int
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error {
		launches++
		return nil
	}

	app := &App{
		updateCfg: updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()},
		quitAppFn: func() { quits++ },
	}

	if err := app.InstallUpdate(false); err != nil {
		t.Fatalf("first InstallUpdate: %v", err)
	}
	if err := app.InstallUpdate(false); err != nil {
		t.Fatalf("second InstallUpdate: %v", err)
	}
	if launches != 1 || quits != 1 {
		t.Fatalf("expected single launch/quit on double-click, got launches=%d quits=%d", launches, quits)
	}
}

func TestApplyPendingUpdateOnStartup_PreservesPrevAndRollsBackOnCrashLoop(t *testing.T) {
	oldPing, oldExe, oldLaunch := updateControlPingFn, updateExecutableFn, updateLaunchExeFn
	defer func() {
		updateControlPingFn, updateExecutableFn, updateLaunchExeFn = oldPing, oldExe, oldLaunch
	}()

	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, _ := updater.CheckRelease(context.Background(), cfg, "2.2.0.20", false)
	if _, err := updater.StageRelease(context.Background(), cfg, info, nil); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)

	var launchCount int
	updateControlPingFn = func() bool { return false }
	updateExecutableFn = func() (string, error) { return exePath, nil }
	updateLaunchExeFn = func(exe string, args []string) error {
		launchCount++
		return nil
	}

	// Old version swaps to 2.2.0.21 and relaunches.
	if !applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0.20", nil) {
		t.Fatalf("old version should swap and relaunch")
	}
	if launchCount != 1 {
		t.Fatalf("expected launchCount=1, got %d", launchCount)
	}

	// New version boots #1 and #2 crash before Startup(): must NOT call ConfirmHealth or delete .prev!
	for boot := 1; boot <= 2; boot++ {
		if applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0.21", nil) {
			t.Fatalf("boot %d should continue to Startup, not exit early", boot)
		}
		if _, err := os.Stat(exePath + ".prev"); err != nil {
			t.Fatalf("boot %d prematurely removed .prev: %v", boot, err)
		}
	}

	// Boot #3 rolls back .prev -> wdtt.exe, marks 2.2.0.21 blocked, and relaunches restored old binary.
	if !applyPendingUpdateOnStartupWithCfg(cfg, "2.2.0.21", nil) {
		t.Fatalf("boot 3 expected rollback relaunch")
	}
	if launchCount != 2 {
		t.Fatalf("expected rollback relaunch (launchCount=2), got %d", launchCount)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-old-20" {
		t.Fatalf("expected rollback to MZ-old-20, got %q", got)
	}
	if !updater.IsVersionBlocked(cfg, "2.2.0.21") {
		t.Fatalf("expected 2.2.0.21 blocked after crash loop")
	}
}

func TestAppApplyFailedLaunchTriggersReconnectAndPrecheckBlocksBeforeStop(t *testing.T) {
	oldExe, oldLaunch, oldVer := updateExecutableFn, updateLaunchExeFn, appVersion
	defer func() {
		updateExecutableFn, updateLaunchExeFn, appVersion = oldExe, oldLaunch, oldVer
	}()

	appVersion = "2.2.0.20"
	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()

	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, _ := updater.CheckRelease(context.Background(), cfg, "2.2.0.20", false)
	pending, err := updater.StageRelease(context.Background(), cfg, info, nil)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)
	updateExecutableFn = func() (string, error) { return exePath, nil }

	// 1. Blocked version with allowBlocked=false must fail BEFORE stopping tunnel.
	_ = updater.SaveGuardState(cfg, updater.GuardState{
		FailedVersions: map[string]string{"2.2.0.21": "crash_loop"},
	})
	var stopCalls int
	var reconnectedProfile string
	app := &App{
		updateCfg:     cfg,
		tunnelStateFn: func() (bool, string) { return true, "s1" },
		stopTunnelFn:  func() bool { stopCalls++; return true },
		reconnectFn:   func(profile string) { reconnectedProfile = profile },
	}
	defer app.stopControl() // откат снова открывает канал управления
	app.updateOpMu.Lock()
	err = app.applyStagedAndRestartLocked(pending, false)
	app.updateOpMu.Unlock()
	if err == nil {
		t.Fatalf("expected blocked version to fail precheck")
	}
	if stopCalls != 0 {
		t.Fatalf("blocked precheck must NOT stop tunnel, got stopCalls=%d", stopCalls)
	}

	// 2. Manual retry clears block; if relaunch fails, binary rolls back, ApplyingVersion clears, and VPN reconnects.
	updateLaunchExeFn = func(exe string, args []string) error { return errors.New("launch failed") }
	app.updateOpMu.Lock()
	err = app.applyStagedAndRestartLocked(pending, true)
	app.updateOpMu.Unlock()
	if err == nil {
		t.Fatalf("expected error on launch failure")
	}
	if stopCalls != 1 {
		t.Fatalf("expected stopCalls=1, got %d", stopCalls)
	}
	if reconnectedProfile != "s1" {
		t.Fatalf("expected VPN reconnect to s1 after failed launch, got %q", reconnectedProfile)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "MZ-old-20" {
		t.Fatalf("expected rollback on launch failure, got %q", got)
	}
	if st := updater.LoadGuardState(cfg); st.ApplyingVersion != "" {
		t.Fatalf("expected ApplyingVersion cleared after rollback, got %+v", st)
	}
}

// Teardown did not finish in time: nothing is swapped, relaunched or quit.
func TestAppApplyAbortsWhenTunnelStopTimesOut(t *testing.T) {
	oldExe, oldLaunch, oldVer := updateExecutableFn, updateLaunchExeFn, appVersion
	defer func() {
		updateExecutableFn, updateLaunchExeFn, appVersion = oldExe, oldLaunch, oldVer
	}()
	t.Setenv("APPDATA", t.TempDir())

	appVersion = "2.2.0.20"
	srv := makeUpdateServer(t, "2.2.0.21", []byte("MZ-new-21"))
	defer srv.Close()
	cfg := updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	info, _ := updater.CheckRelease(context.Background(), cfg, "2.2.0.20", false)
	pending, err := updater.StageRelease(context.Background(), cfg, info, nil)
	if err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(t.TempDir(), "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)
	updateExecutableFn = func() (string, error) { return exePath, nil }
	launches, quits, reconnected := 0, 0, ""
	updateLaunchExeFn = func(string, []string) error { launches++; return nil }

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	app := &App{
		updateCfg:     cfg,
		controlLn:     ln,
		tunnelStateFn: func() (bool, string) { return true, "s1" },
		stopTunnelFn:  func() bool { return false },
		reconnectFn:   func(profile string) { reconnected = profile },
		quitAppFn:     func() { quits++ },
	}
	app.updateOpMu.Lock()
	err = app.applyStagedAndRestartLocked(pending, true)
	app.updateOpMu.Unlock()
	if err == nil {
		t.Fatal("expected error when the tunnel does not stop in time")
	}
	if got, _ := os.ReadFile(exePath); string(got) != "MZ-old-20" {
		t.Errorf("binary swapped mid-teardown: %q", got)
	}
	if _, err := os.Stat(control.PendingConnectPath()); err == nil {
		t.Error("pending_connect left behind")
	}
	if launches != 0 || quits != 0 || app.updateApplied.Load() || app.allowExit.Load() {
		t.Errorf("launches=%d quits=%d applied=%v allowExit=%v", launches, quits, app.updateApplied.Load(), app.allowExit.Load())
	}
	if app.controlLn != ln {
		t.Error("control channel was stopped")
	}
	if st := app.GetUpdateStatus(); st.State != "error" || st.Version != "2.2.0.21" || !st.Staged || st.Error != err.Error() {
		t.Errorf("status = %+v", st)
	}
	if reconnected != "s1" {
		t.Errorf("VPN recovery to %q, want s1", reconnected)
	}
}

func TestStartUpdateLoop_EdgeTriggeredPostConnectNoSpamOnFailure(t *testing.T) {
	oldExe, oldVer := updateExecutableFn, appVersion
	defer func() {
		updateExecutableFn, appVersion = oldExe, oldVer
	}()
	appVersion = "2.2.0.20"
	exePath := filepath.Join(t.TempDir(), "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-20"), 0755)
	updateExecutableFn = func() (string, error) { return exePath, nil }

	assetName := updater.UpdateAssetName()
	var apiHits atomic.Int32
	var zipHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/avanturist888/proxy-turn-vk-windows/releases/latest":
			apiHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.2.0.21",
				"assets": []map[string]string{
					{"name": assetName, "browser_download_url": srv.URL + "/zip"},
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums"},
				},
			})
		case "/sums":
			fmt.Fprintf(w, "%s  %s\n", strings.Repeat("0", 64), assetName) // intentional mismatch
		case "/zip":
			zipHits.Add(1)
			_, _ = w.Write([]byte("corrupt-archive"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	app := &App{
		updateCfg:         updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()},
		updateInitialWait: time.Hour,       // isolate post-connect path
		updateConnectWait: 10 * time.Millisecond,
		updateRetryWait:   time.Hour,       // ensure retryTimer does not fire during test
	}
	app.startUpdateLoop()
	defer app.stopUpdateLoop()

	// 1. Early connected ticks with workers=0 must NOT trigger or burn the post-connect check.
	for i := 0; i < 5; i++ {
		app.notifyTunnelState(true, 0)
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
	if apiHits.Load() != 0 || zipHits.Load() != 0 {
		t.Fatalf("workers=0 ticks must not trigger checks: api=%d zip=%d", apiHits.Load(), zipHits.Load())
	}

	// 2. Live tunnel ticks (statsLoop every 2s) repeated 20 times during persistent failure
	// must trigger AT MOST ONE post-connect attempt (no infinite download/API loop).
	for i := 0; i < 20; i++ {
		app.notifyTunnelState(true, 8)
		time.Sleep(15 * time.Millisecond)
	}
	// 3. Rapid disconnect/reconnect flapping within retryWait must also not re-trigger.
	for i := 0; i < 5; i++ {
		app.notifyTunnelState(false, 0)
		app.notifyTunnelState(true, 8)
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	if apiHits.Load() != 1 || zipHits.Load() != 1 {
		t.Fatalf("expected exactly 1 post-connect check and 1 download attempt, got api=%d zip=%d", apiHits.Load(), zipHits.Load())
	}
}
