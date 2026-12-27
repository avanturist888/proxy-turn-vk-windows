//go:build windows

package main

import (
	"crypto/ed25519"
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
	"testing"

	"wdtt-desktop/service"
	"wdtt-desktop/updater"
)

// Транзакция службы с настоящей проверкой Authenticode: файлы не подписаны,
// решают подпись релиза закреплённым ключом и allow_unsigned_updates.
func TestReleaseSignatureInService(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old := updater.ReleasePubKeysHex
	defer func() { updater.ReleasePubKeysHex = old }()
	updater.ReleasePubKeysHex = []string{hex.EncodeToString(pub)}

	const version = "2.0.0.2"
	src := newReleaseServer(t) // только ради сборки архива
	src.publish(t, version, []byte("MZ-service"))
	sums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(src.zip), updater.UpdateAssetName())
	sign := func(key ed25519.PrivateKey, repo, version string) []byte {
		sig, err := updater.SignReleaseSums(key, repo, version, sums)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	for _, c := range []struct {
		name          string
		sig           []byte
		allowUnsigned bool
		want          error
	}{
		{"верная подпись", sign(priv, updater.DefaultRepo, version), false, nil},
		{"чужой ключ", sign(stranger, updater.DefaultRepo, version), true, updater.ErrSignatureInvalid},
		{"подпись другой версии", sign(priv, updater.DefaultRepo, "2.0.0.1"), true, updater.ErrSignatureInvalid},
		{"подпись другого репозитория", sign(priv, "example/other", version), true, updater.ErrSignatureInvalid},
		{"без подписи", nil, false, updater.ErrUnsigned},
		{"без подписи с разрешением", nil, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/releases/latest"):
					assets := []map[string]string{
						{"name": updater.UpdateAssetName(), "browser_download_url": srv.URL + "/zip"},
						{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/sums"},
					}
					if c.sig != nil {
						assets = append(assets, map[string]string{"name": updater.SignatureAssetName, "browser_download_url": srv.URL + "/sig"})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + version, "assets": assets})
				case r.URL.Path == "/zip":
					_, _ = w.Write(src.zip)
				case r.URL.Path == "/sums":
					_, _ = w.Write(sums)
				case r.URL.Path == "/sig":
					_, _ = w.Write(c.sig)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			layout := service.Layout{Root: t.TempDir(), Isolated: true}
			if err := os.WriteFile(layout.OptionsFile(), fmt.Appendf(nil, `{"allow_unsigned_updates":%v}`, c.allowUnsigned), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := updater.Config{APIBase: srv.URL, StageRoot: layout.StagingDir()}
			tx := newTransaction(layout)
			info, err := updater.CheckRelease(t.Context(), cfg, "2.0.0.1", false)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := updater.StageRelease(t.Context(), cfg, info, nil)
			if err == nil {
				err = tx.StageUpdate(cfg, pending)
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("получено %v, ожидалось %v", err, c.want)
			}
			if err == nil {
				err = tx.VerifyVersion(version)
			}
			if (err == nil) != (c.want == nil) {
				t.Fatalf("версия: %v", err)
			}
		})
	}
}

// Сторонний Authenticode-сертификат не должен обходить Ed25519, пока в publisher
// не закреплён собственный издатель.
func TestUnpinnedAuthenticodeDoesNotBypassEd25519(t *testing.T) {
	signedExe := filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")
	if _, err := os.Stat(signedExe); err != nil {
		t.Skipf("нет системного подписанного файла %s: %v", signedExe, err)
	}
	if err := (updater.AuthenticodeVerifier{}).Verify(signedExe); err != nil {
		t.Skipf("%s не прошёл Authenticode в этом окружении: %v", signedExe, err)
	}

	layout := service.Layout{Root: t.TempDir(), Isolated: true}
	tx := newTransaction(layout)
	if err := tx.Verify(signedExe); !errors.Is(err, updater.ErrUnsigned) {
		t.Fatalf("незакреплённый Authenticode пропустил %s: err=%v, ожидалось ErrUnsigned", signedExe, err)
	}
}
