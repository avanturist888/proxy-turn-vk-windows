package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func buildTestZip(t *testing.T, entries map[string][]byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestParseVersionAndIsNewer(t *testing.T) {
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
		{"2.2.0-fork.captive.12", "2.2.0.21", true},
		{"2.2.0-fork.captive.17", "2.2.0.21", true},
		{"2.2.0-fork.captive.20", "2.2.0.20", false},
		{"2.2.0-fork.captive.20", "2.2.0.21", true},
		{"2.2.0-dev", "2.2.0.1", true},
	}
	for _, c := range cases {
		if got := IsNewerVersion(c.cur, c.latest); got != c.want {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", c.cur, c.latest, got, c.want)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	validHex := strings.Repeat("a1", 32)
	otherHex := strings.Repeat("b2", 32)
	body := fmt.Sprintf("# comment\n%s  wdtt-setup-windows-amd64.exe\n%s *./wdtt-windows-amd64.zip\n", otherHex, strings.ToUpper(validHex))

	got, err := ParseSHA256Sums(body, "wdtt-windows-amd64.zip")
	if err != nil {
		t.Fatalf("ParseSHA256Sums failed: %v", err)
	}
	if got != validHex {
		t.Fatalf("got %q, want %q", got, validHex)
	}

	if _, err := ParseSHA256Sums(body, "missing.zip"); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum for missing file, got %v", err)
	}
	if _, err := ParseSHA256Sums("not-a-hash  wdtt-windows-amd64.zip\n", "wdtt-windows-amd64.zip"); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum for malformed hash, got %v", err)
	}
}

func TestCheckReleaseLatestAndPrerelease(t *testing.T) {
	assetName := UpdateAssetName()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/example/wdtt/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v2.2.0.21",
				"html_url":   "https://github.com/example/wdtt/releases/tag/v2.2.0.21",
				"body":       "Stable release",
				"draft":      false,
				"prerelease": false,
				"assets": []map[string]string{
					{"name": assetName, "browser_download_url": srv.URL + "/dl/21.zip"},
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/dl/21.sums"},
				},
			})
		case "/repos/example/wdtt/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name":   "v2.2.0.23",
					"draft":      false,
					"prerelease": true,
					"assets":     []map[string]string{}, // still building, no assets -> must skip
				},
				{
					"tag_name":   "v2.2.0.22",
					"html_url":   "https://github.com/example/wdtt/releases/tag/v2.2.0.22",
					"body":       "Beta build",
					"draft":      false,
					"prerelease": true,
					"assets": []map[string]string{
						{"name": assetName, "browser_download_url": srv.URL + "/dl/22.zip"},
						{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/dl/22.sums"},
					},
				},
				{
					"tag_name":   "v2.2.0.21",
					"draft":      false,
					"prerelease": false,
					"assets": []map[string]string{
						{"name": assetName, "browser_download_url": srv.URL + "/dl/21.zip"},
						{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/dl/21.sums"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := Config{Repo: "example/wdtt", APIBase: srv.URL, StageRoot: t.TempDir()}

	stable, err := CheckRelease(context.Background(), cfg, "2.2.0-fork.captive.20", false)
	if err != nil {
		t.Fatalf("CheckRelease stable: %v", err)
	}
	if !stable.Available || stable.Version != "2.2.0.21" || stable.Prerelease {
		t.Fatalf("unexpected stable info: %+v", stable)
	}

	pre, err := CheckRelease(context.Background(), cfg, "2.2.0.21", true)
	if err != nil {
		t.Fatalf("CheckRelease prerelease: %v", err)
	}
	if !pre.Available || pre.Version != "2.2.0.22" || !pre.Prerelease {
		t.Fatalf("unexpected prerelease info: %+v", pre)
	}
}

func TestStageReleaseSuccessAndIdempotentReuse(t *testing.T) {
	assetName := UpdateAssetName()
	zipBytes, zipHash := buildTestZip(t, map[string][]byte{
		"wdtt.exe":     append([]byte("MZ"), []byte("new-gui-binary")...),
		"cli/wdtt.exe": append([]byte("MZ"), []byte("new-cli-binary")...),
		"install.ps1":  []byte("# install script\n"),
	})

	var zipHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sums":
			fmt.Fprintf(w, "%s  %s\n", zipHash, assetName)
		case "/zip":
			zipHits.Add(1)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(zipBytes)))
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := Config{StageRoot: t.TempDir()}
	info := ReleaseInfo{
		Available:    true,
		Version:      "2.2.0.21",
		URL:          "https://github.com/example/wdtt/releases/tag/v2.2.0.21",
		Body:         "notes",
		AssetName:    assetName,
		AssetURL:     srv.URL + "/zip",
		ChecksumsURL: srv.URL + "/sums",
	}

	var lastPct int
	pending, err := StageRelease(context.Background(), cfg, info, func(pct int) { lastPct = pct })
	if err != nil {
		t.Fatalf("StageRelease: %v", err)
	}
	if lastPct != 100 {
		t.Fatalf("expected final progress 100, got %d", lastPct)
	}
	if pending.Version != "2.2.0.21" || len(pending.Files) != 3 {
		t.Fatalf("unexpected pending: %+v", pending)
	}
	if err := VerifyPending(cfg, pending); err != nil {
		t.Fatalf("VerifyPending failed: %v", err)
	}

	// Second call must reuse staged files without re-downloading.
	pending2, err := StageRelease(context.Background(), cfg, info, nil)
	if err != nil {
		t.Fatalf("second StageRelease: %v", err)
	}
	if pending2.Version != "2.2.0.21" || zipHits.Load() != 1 {
		t.Fatalf("expected single download (got %d)", zipHits.Load())
	}
}

func TestStageReleaseFailClosedErrors(t *testing.T) {
	assetName := UpdateAssetName()
	goodZip, goodHash := buildTestZip(t, map[string][]byte{
		"wdtt.exe": append([]byte("MZ"), []byte("gui")...),
	})
	slipZip, slipHash := buildTestZip(t, map[string][]byte{
		"../evil.exe": []byte("MZevil"),
		"wdtt.exe":    []byte("MZok"),
	})
	badPEZip, badPEHash := buildTestZip(t, map[string][]byte{
		"wdtt.exe": []byte("NOT_A_PE_BINARY"),
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-sums":
			fmt.Fprintf(w, "%s  %s\n", strings.Repeat("0", 64), assetName)
		case "/good-zip":
			_, _ = w.Write(goodZip)
		case "/slip-sums":
			fmt.Fprintf(w, "%s  %s\n", slipHash, assetName)
		case "/slip-zip":
			_, _ = w.Write(slipZip)
		case "/badpe-sums":
			fmt.Fprintf(w, "%s  %s\n", badPEHash, assetName)
		case "/badpe-zip":
			_, _ = w.Write(badPEZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Checksum mismatch
	cfg1 := Config{StageRoot: t.TempDir()}
	_, err := StageRelease(context.Background(), cfg1, ReleaseInfo{
		Available: true, Version: "2.2.0.21", AssetName: assetName,
		AssetURL: srv.URL + "/good-zip", ChecksumsURL: srv.URL + "/bad-sums",
	}, nil)
	if !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum, got %v (goodHash=%s)", err, goodHash)
	}
	if _, lerr := LoadPending(cfg1); lerr == nil {
		t.Fatalf("pending.json must not be written on checksum failure")
	}

	// 2. Missing SHA256SUMS.txt URL
	_, err = StageRelease(context.Background(), cfg1, ReleaseInfo{
		Available: true, Version: "2.2.0.21", AssetName: assetName,
		AssetURL: srv.URL + "/good-zip", ChecksumsURL: "",
	}, nil)
	if !errors.Is(err, ErrNoAsset) {
		t.Fatalf("expected ErrNoAsset, got %v", err)
	}

	// 3. Zip-Slip path traversal
	cfg2 := Config{StageRoot: t.TempDir()}
	_, err = StageRelease(context.Background(), cfg2, ReleaseInfo{
		Available: true, Version: "2.2.0.21", AssetName: assetName,
		AssetURL: srv.URL + "/slip-zip", ChecksumsURL: srv.URL + "/slip-sums",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("expected zip-slip rejection, got %v", err)
	}

	// 4. Non-PE wdtt.exe
	cfg3 := Config{StageRoot: t.TempDir()}
	_, err = StageRelease(context.Background(), cfg3, ReleaseInfo{
		Available: true, Version: "2.2.0.21", AssetName: assetName,
		AssetURL: srv.URL + "/badpe-zip", ChecksumsURL: srv.URL + "/badpe-sums",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "PE") {
		t.Fatalf("expected PE check failure, got %v", err)
	}

	// 5. Non-HTTPS remote URL rejected
	_, err = StageRelease(context.Background(), cfg3, ReleaseInfo{
		Available: true, Version: "2.2.0.21", AssetName: assetName,
		AssetURL: "http://example.com/wdtt.zip", ChecksumsURL: "https://example.com/SHA256SUMS.txt",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("expected non-HTTPS rejection, got %v", err)
	}
}

func stageFixture(t *testing.T, cfg Config, version string, entries map[string][]byte) *PendingUpdate {
	t.Helper()
	assetName := UpdateAssetName()
	zipBytes, zipHash := buildTestZip(t, entries)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sums" {
			fmt.Fprintf(w, "%s  %s\n", zipHash, assetName)
			return
		}
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	p, err := StageRelease(context.Background(), cfg, ReleaseInfo{
		Available: true, Version: version, AssetName: assetName,
		AssetURL: srv.URL + "/zip", ChecksumsURL: srv.URL + "/sums",
	}, nil)
	if err != nil {
		t.Fatalf("stageFixture: %v", err)
	}
	return p
}

func TestApplyPendingInstalledLayoutAndRollback(t *testing.T) {
	cfg := Config{StageRoot: t.TempDir()}
	installDir := t.TempDir()
	cliDir := filepath.Join(installDir, "cli")
	if err := os.MkdirAll(cliDir, 0755); err != nil {
		t.Fatal(err)
	}

	oldGUI := []byte("MZ-old-gui")
	oldCLI := []byte("MZ-old-cli")
	oldScript := []byte("# old script")
	guiPath := filepath.Join(installDir, "wdtt.exe")
	cliPath := filepath.Join(cliDir, "wdtt.exe")
	scriptPath := filepath.Join(installDir, "install.ps1")
	_ = os.WriteFile(guiPath, oldGUI, 0755)
	_ = os.WriteFile(cliPath, oldCLI, 0755)
	_ = os.WriteFile(scriptPath, oldScript, 0644)
	svcPath := filepath.Join(installDir, ServiceExe)
	oldSvc, newSvc := []byte("MZ-old-svc"), []byte("MZ-new-svc-21")
	_ = os.WriteFile(svcPath, oldSvc, 0755)

	newGUI := []byte("MZ-new-gui-21")
	newCLI := []byte("MZ-new-cli-21")
	newScript := []byte("# new script 21")
	pending := stageFixture(t, cfg, "2.2.0.21", map[string][]byte{
		"wdtt.exe":     newGUI,
		"cli/wdtt.exe": newCLI,
		"install.ps1":  newScript,
		ServiceExe:     newSvc,
	})

	backup, err := ApplyPending(cfg, guiPath, pending)
	if err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	assertFileBytes(t, guiPath, newGUI)
	assertFileBytes(t, cliPath, newCLI)
	assertFileBytes(t, scriptPath, newScript)
	assertFileBytes(t, svcPath, newSvc)

	if err := RollbackSwap(backup); err != nil {
		t.Fatalf("RollbackSwap: %v", err)
	}
	assertFileBytes(t, guiPath, oldGUI)
	assertFileBytes(t, cliPath, oldCLI)
	assertFileBytes(t, scriptPath, oldScript)
	assertFileBytes(t, svcPath, oldSvc)
}

func TestApplyPendingPortableSingleFile(t *testing.T) {
	cfg := Config{StageRoot: t.TempDir()}
	portableDir := t.TempDir()
	// Portable user renamed executable and has no cli/ or install.ps1 alongside.
	exePath := filepath.Join(portableDir, "WDTT-Portable.exe")
	_ = os.WriteFile(exePath, []byte("MZ-old-portable"), 0755)

	newGUI := []byte("MZ-new-portable-21")
	pending := stageFixture(t, cfg, "2.2.0.21", map[string][]byte{
		"wdtt.exe":     newGUI,
		"cli/wdtt.exe": []byte("MZ-cli"),
		"install.ps1":  []byte("# install"),
	})

	if _, err := ApplyPending(cfg, exePath, pending); err != nil {
		t.Fatalf("ApplyPending portable: %v", err)
	}
	assertFileBytes(t, exePath, newGUI)
	if _, err := os.Stat(filepath.Join(portableDir, "cli")); !os.IsNotExist(err) {
		t.Fatalf("portable mode must not create cli/ directory")
	}
	if _, err := os.Stat(filepath.Join(portableDir, "install.ps1")); !os.IsNotExist(err) {
		t.Fatalf("portable mode must not create install.ps1")
	}

	ConfirmHealth(cfg, "2.2.0.21", exePath)
	if _, err := os.Stat(exePath + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("ConfirmHealth must remove .prev backup")
	}
	if _, err := LoadPending(cfg); err == nil {
		t.Fatalf("ConfirmHealth must clear pending.json once running updated version")
	}
}

func TestBootCrashLoopGuardRollsBackPrevAndBlocksVersion(t *testing.T) {
	cfg := Config{StageRoot: t.TempDir()}
	dir := t.TempDir()
	cliDir := filepath.Join(dir, "cli")
	_ = os.MkdirAll(cliDir, 0755)
	exePath := filepath.Join(dir, "wdtt.exe")
	cliPath := filepath.Join(cliDir, "wdtt.exe")
	_ = os.WriteFile(exePath, []byte("MZ-v20-gui"), 0755)
	_ = os.WriteFile(cliPath, []byte("MZ-v20-cli"), 0755)

	pending := stageFixture(t, cfg, "2.2.0.21", map[string][]byte{
		"wdtt.exe":     []byte("MZ-v21-gui"),
		"cli/wdtt.exe": []byte("MZ-v21-cli"),
	})

	if _, err := ApplyPending(cfg, exePath, pending); err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	assertFileBytes(t, exePath, []byte("MZ-v21-gui"))
	if _, err := os.Stat(exePath + ".prev"); err != nil {
		t.Fatalf("expected .prev backup after swap: %v", err)
	}
	if st := LoadGuardState(cfg); st.ApplyingVersion != "2.2.0.21" || st.Attempts != 0 {
		t.Fatalf("unexpected guard state after swap: %+v", st)
	}

	// Boot #1 crashes before Startup(): Attempts becomes 1, .prev stays intact.
	rb, err := CheckBootHealthAndRollback(cfg, "2.2.0.21", exePath)
	if err != nil || rb {
		t.Fatalf("boot 1: rb=%v err=%v", rb, err)
	}
	if st := LoadGuardState(cfg); st.Attempts != 1 {
		t.Fatalf("boot 1 expected Attempts=1, got %+v", st)
	}
	if _, err := os.Stat(exePath + ".prev"); err != nil {
		t.Fatalf("boot 1 must keep .prev until Startup()")
	}

	// Boot #2 crashes before Startup(): Attempts becomes 2, .prev stays intact.
	rb, err = CheckBootHealthAndRollback(cfg, "2.2.0.21", exePath)
	if err != nil || rb {
		t.Fatalf("boot 2: rb=%v err=%v", rb, err)
	}
	if st := LoadGuardState(cfg); st.Attempts != 2 {
		t.Fatalf("boot 2 expected Attempts=2, got %+v", st)
	}

	// Boot #3 triggers automatic rollback of both GUI and CLI back to v20 and blocks 2.2.0.21.
	rb, err = CheckBootHealthAndRollback(cfg, "2.2.0.21", exePath)
	if err != nil || !rb {
		t.Fatalf("boot 3 expected rollback: rb=%v err=%v", rb, err)
	}
	assertFileBytes(t, exePath, []byte("MZ-v20-gui"))
	assertFileBytes(t, cliPath, []byte("MZ-v20-cli"))
	if !IsVersionBlocked(cfg, "2.2.0.21") {
		t.Fatalf("expected 2.2.0.21 blocked after crash-loop rollback")
	}
	if _, err := LoadPending(cfg); err == nil {
		t.Fatalf("pending.json must be removed after crash-loop rollback")
	}

	// Explicit manual ClearVersionBlock unblocks the version.
	ClearVersionBlock(cfg, "2.2.0.21")
	if IsVersionBlocked(cfg, "2.2.0.21") {
		t.Fatalf("expected ClearVersionBlock to clear block")
	}
}

func TestApplyPendingFailedSwapDoesNotPoisonGuardState(t *testing.T) {
	cfg := Config{StageRoot: t.TempDir()}
	dir := t.TempDir()
	// Target exe path does not exist -> rename backup fails immediately.
	missingExe := filepath.Join(dir, "wdtt.exe")

	pending := stageFixture(t, cfg, "2.2.0.21", map[string][]byte{
		"wdtt.exe": []byte("MZ-v21"),
	})

	if _, err := ApplyPending(cfg, missingExe, pending); err == nil {
		t.Fatalf("expected ApplyPending to fail when target exe is missing")
	}
	if st := LoadGuardState(cfg); st.ApplyingVersion != "" || st.Attempts != 0 {
		t.Fatalf("failed rename must restore previous guard state, got %+v", st)
	}
	if IsVersionBlocked(cfg, "2.2.0.21") {
		t.Fatalf("transient swap error must not block version")
	}
}

func TestStageRootForExeBoundary(t *testing.T) {
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		installed := filepath.Join(pf, "WDTT", "wdtt.exe")
		got := StageRootForExe(installed)
		want := filepath.Join(pf, "WDTT", ".update-stage")
		if !strings.EqualFold(got, want) {
			t.Fatalf("StageRootForExe(%q) = %q, want %q", installed, got, want)
		}
	}
	portable := filepath.Join(t.TempDir(), "wdtt.exe")
	if got := StageRootForExe(portable); got != DefaultStageRoot() {
		t.Fatalf("portable StageRootForExe = %q, want %q", got, DefaultStageRoot())
	}
}

func TestStripWaitPIDArgs(t *testing.T) {
	pid, rest := StripWaitPIDArgs([]string{"--connect", "--wait-pid", "4242", "--other"})
	if pid != 4242 || len(rest) != 2 || rest[0] != "--connect" || rest[1] != "--other" {
		t.Fatalf("got pid=%d rest=%v", pid, rest)
	}
	pid2, rest2 := StripWaitPIDArgs([]string{"--wait-pid=9001"})
	if pid2 != 9001 || len(rest2) != 0 {
		t.Fatalf("got pid=%d rest=%v", pid2, rest2)
	}
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s content mismatch: got %q, want %q", path, got, want)
	}
}
