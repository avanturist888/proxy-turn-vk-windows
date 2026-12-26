package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
)

func TestParseUpdateArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want updateArgs
	}{
		{nil, updateArgs{}},
		{[]string{"--check", "--prerelease"}, updateArgs{checkOnly: true, prerelease: true}},
		{[]string{"apply"}, updateArgs{}},
		{[]string{"apply", "--force"}, updateArgs{force: true}},
		{[]string{"status"}, updateArgs{status: true}},
	} {
		if got, err := parseUpdateArgs(c.args); err != nil || got != c.want {
			t.Errorf("%v: %+v, %v", c.args, got, err)
		}
	}
	for _, bad := range [][]string{{"--unknown"}, {"--check", "apply"}} {
		if _, err := parseUpdateArgs(bad); err == nil {
			t.Errorf("%v: ошибки нет", bad)
		}
	}
}

func TestCmdUpdateStandalone_CheckAndApply(t *testing.T) {
	oldCfg, oldCall, oldExe, oldPIDs, oldVer := updateCfg, updateControlCall, updateGUIExe, updateGUIPIDs, cliVersion
	defer func() {
		updateCfg, updateControlCall, updateGUIExe, updateGUIPIDs, cliVersion = oldCfg, oldCall, oldExe, oldPIDs, oldVer
	}()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w1, _ := zw.Create("wdtt.exe")
	_, _ = w1.Write([]byte("MZ-gui-21"))
	w2, _ := zw.Create("cli/wdtt.exe")
	_, _ = w2.Write([]byte("MZ-cli-21"))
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
				"tag_name": "v2.2.0.21",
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
	defer srv.Close()

	installDir := t.TempDir()
	cliDir := filepath.Join(installDir, "cli")
	_ = os.MkdirAll(cliDir, 0755)
	guiPath := filepath.Join(installDir, "wdtt.exe")
	cliPath := filepath.Join(cliDir, "wdtt.exe")
	_ = os.WriteFile(guiPath, []byte("MZ-gui-20"), 0755)
	_ = os.WriteFile(cliPath, []byte("MZ-cli-20"), 0755)

	cliVersion = "2.2.0.20"
	updateCfg = updater.Config{APIBase: srv.URL, StageRoot: t.TempDir()}
	updateControlCall = func(req control.Request, timeout time.Duration) (control.Response, error) {
		return control.Response{}, control.ErrNotRunning
	}
	updateGUIExe = func() string { return guiPath }
	updateGUIPIDs = func() []uint32 { return nil }

	// --check does not modify files
	if code := cmdUpdate([]string{"--check"}); code != 0 {
		t.Fatalf("cmdUpdate --check exit %d, want 0", code)
	}
	if b, _ := os.ReadFile(guiPath); string(b) != "MZ-gui-20" {
		t.Fatalf("--check modified guiPath: %q", b)
	}

	// Full standalone apply updates both gui and cli and clears pending.json
	if code := cmdUpdate(nil); code != 0 {
		t.Fatalf("cmdUpdate standalone exit %d, want 0", code)
	}
	if b, _ := os.ReadFile(guiPath); string(b) != "MZ-gui-21" {
		t.Fatalf("guiPath not updated: %q", b)
	}
	if b, _ := os.ReadFile(cliPath); string(b) != "MZ-cli-21" {
		t.Fatalf("cliPath not updated: %q", b)
	}
	if _, err := updater.LoadPending(updateCfg); err == nil {
		t.Fatalf("pending.json should be cleared after standalone apply")
	}
}

func TestCmdUpdateStandalone_RefusesWhenHungGUIExists(t *testing.T) {
	oldCall, oldPIDs := updateControlCall, updateGUIPIDs
	defer func() {
		updateControlCall, updateGUIPIDs = oldCall, oldPIDs
	}()

	updateControlCall = func(req control.Request, timeout time.Duration) (control.Response, error) {
		return control.Response{}, control.ErrNotRunning
	}
	updateGUIPIDs = func() []uint32 { return []uint32{99999} }

	if code := cmdUpdate(nil); code == 0 {
		t.Fatalf("expected non-zero exit when hung wdtt.exe exists")
	}
}
