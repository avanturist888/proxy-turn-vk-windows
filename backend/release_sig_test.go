package backend

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
)

// Подписанный релиз служба ставит без Authenticode; неверную подпись отвергает.
// Подпись удостоверяет архив, поэтому файлы, подложенные вместе с pending.json,
// служба не берёт, даже если подпись в нём настоящая.
func TestServiceInstallsSignedRelease(t *testing.T) {
	h := testHost(t)
	h.cfg.Tx.Verify = func(string) error { return updater.ErrUnsigned }
	h.cfg.Tx.VerifyRelease = updater.VerifyPendingRelease
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	const version = "99.0.0.1"
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string]string{"wdtt.exe": "MZ-gui", updater.ServiceExe: "MZ-svc"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	archive := buf.Bytes()
	sums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(archive), updater.UpdateAssetName())
	sig, err := updater.SignReleaseSums(priv, updater.DefaultRepo, "99.0.0.0", sums) // другая версия
	if err != nil {
		t.Fatal(err)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + version, "assets": []map[string]string{
				{"name": updater.UpdateAssetName(), "browser_download_url": srv.URL + "/zip"},
				{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums"},
				{"name": updater.SignatureAssetName, "browser_download_url": srv.URL + "/sig"},
			}})
		case r.URL.Path == "/zip":
			_, _ = w.Write(archive)
		case r.URL.Path == "/sums":
			_, _ = w.Write(sums)
		case r.URL.Path == "/sig":
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := updater.Config{APIBase: srv.URL, StageRoot: h.cfg.Layout.StagingDir(), ReleasePubKeys: []ed25519.PublicKey{pub}}
	h.app.updateCfg = cfg

	if _, _, err := h.stageUpdate(control.Request{}); !errors.Is(err, updater.ErrSignatureInvalid) || !strings.Contains(err.Error(), "установка отклонена") {
		t.Fatalf("подпись другой версии: %v", err)
	}
	if sig, err = updater.SignReleaseSums(priv, updater.DefaultRepo, version, sums); err != nil {
		t.Fatal(err)
	}

	evil := []byte("MZ-evil")
	dir := filepath.Join(cfg.StageRoot, "stage", version)
	plant := func() {
		t.Helper()
		files := map[string]string{}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"wdtt.exe", updater.ServiceExe} {
			if err := os.WriteFile(filepath.Join(dir, name), evil, 0o600); err != nil {
				t.Fatal(err)
			}
			files[name] = fmt.Sprintf("%x", sha256.Sum256(evil))
		}
		planted := &updater.PendingUpdate{Version: version, StageDir: dir, Files: files, Repo: updater.DefaultRepo,
			ArchiveSHA256: fmt.Sprintf("%x", sha256.Sum256(archive)), ReleaseSums: sums, ReleaseSig: string(sig)}
		b, err := json.Marshal(planted)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfg.StageRoot, "pending.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		// Кэш годный: без SkipCache взяли бы его.
		if err := errors.Join(updater.VerifyPendingRelease(cfg, planted), updater.VerifyPending(cfg, planted)); err != nil {
			t.Fatal(err)
		}
	}

	// Открытые файлы Windows удалить не даёт: очистка кэша бессильна, но
	// подложенное всё равно не ставится.
	plant()
	var held []*os.File
	for _, path := range []string{filepath.Join(cfg.StageRoot, "pending.json"), filepath.Join(dir, "wdtt.exe"), filepath.Join(dir, updater.ServiceExe)} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		held = append(held, f)
	}
	if got, _, err := h.stageUpdate(control.Request{}); err == nil {
		t.Fatalf("поставлена %q поверх неудаляемого кэша", got)
	}
	for _, f := range held {
		if b, err := os.ReadFile(f.Name()); err != nil || len(b) == 0 {
			t.Fatalf("%s не удержан: %v", f.Name(), err)
		}
		_ = f.Close()
	}
	if _, err := os.Stat(h.cfg.Tx.VersionDir(version)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("каталог версии: %v", err)
	}

	// Кэш на месте и цел, но служба берёт файлы из подписанного архива.
	plant()

	got, _, err := h.stageUpdate(control.Request{})
	if err != nil || got != version {
		t.Fatalf("подписанный релиз: %q, %v", got, err)
	}
	if b, err := os.ReadFile(filepath.Join(h.cfg.Tx.VersionDir(version), updater.ServiceExe)); err != nil || string(b) != "MZ-svc" {
		t.Fatalf("установлено %q, %v", b, err)
	}
}
