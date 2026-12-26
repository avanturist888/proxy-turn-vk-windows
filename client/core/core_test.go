package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wg-turn-client/wdttcore/transport"
)

func TestSolveCaptchaRouting(t *testing.T) {
	t.Cleanup(func() { SetCaptchaHandler(nil); SetEmitEvent(nil) })
	SetCaptchaHandler(func(_ context.Context, mode, uri, token string) (string, error) { return mode + uri + token, nil })
	if got, err := solveCaptcha(context.Background(), "a", "b", "c"); err != nil || got != "abc" {
		t.Fatalf("окно: %q, %v", got, err)
	}
	if _, err := solveCaptcha(WithoutInteraction(context.Background()), "a", "b", "c"); !errors.Is(err, ErrInteractionRequired) {
		t.Fatalf("фоновая проверка открыла окно: %v", err)
	}

	SetCaptchaHandler(nil)
	c := New(Config{})
	SetEmitEvent(func(ev Event) {
		if ev.Name == "captcha_required" && ev.Data == "auto|uri|session" {
			go c.SolveCaptcha(" token ")
		}
	})
	if got, err := solveCaptcha(context.Background(), "auto", "uri", "session"); err != nil || got != "token" {
		t.Fatalf("внешний решатель: %q, %v", got, err)
	}
}

// Окно VK видит креды, полученные другим запросом, но не те, что ядро отвергло.
func TestAccountCredsVisibleUntilRequestedAgain(t *testing.T) {
	prev := GetVkAccountCredsHandler()
	t.Cleanup(func() { SetVkAccountCredsHandler(prev) })
	const link = "visible-creds-link"
	fail := false
	SetVkAccountCredsHandler(func(context.Context, string) (string, string, []string, error) {
		if fail {
			if _, _, _, ok := GetInjectedTurnCreds(link); ok {
				t.Error("отвергнутые креды ещё видны")
			}
			return "", "", nil, errors.New("отказ")
		}
		return "u", "p", []string{"turn:192.0.2.1:3478?transport=udp", "turn:без-порта"}, nil
	})
	if _, _, _, err := requestAccountCreds(context.Background(), link); err != nil {
		t.Fatal(err)
	}
	if u, p, urls, ok := GetInjectedTurnCreds(link); !ok || u != "u" || p != "p" || len(urls) != 1 || urls[0] != "192.0.2.1:3478" {
		t.Fatalf("креды: %q %q %v %v", u, p, urls, ok)
	}
	fail = true
	if _, _, _, err := requestAccountCreds(context.Background(), link); err == nil {
		t.Fatal("ошибка потеряна")
	}
}

func TestTokenDir(t *testing.T) {
	t.Cleanup(func() { SetTokenDir("") })
	SetTokenDir("")
	var store tokenDir
	if err := store.Save(transport.TokenTeamsCreds, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(transport.TokenTeamsCreds); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("без папки: %v", err)
	}
	dir := t.TempDir()
	SetTokenDir(dir)
	if err := store.Save(transport.TokenTeamsCreds, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "teams_creds.json")); err != nil || string(b) != "x" {
		t.Fatalf("файл кэша: %q, %v", b, err)
	}
}

// Адаптер не поднимается, если сессию остановили до прихода конфига.
func TestConfigAfterStopIsIgnored(t *testing.T) {
	orig := setupWireGuardFn
	t.Cleanup(func() { setupWireGuardFn = orig })
	calls := 0
	var gotConf string
	setupWireGuardFn = func(conf, _ string, dns, _ []string) error {
		calls++
		gotConf = conf
		if len(dns) != 2 {
			t.Errorf("DNS по умолчанию: %v", dns)
		}
		return nil
	}
	c := New(Config{AutoWG: true})
	conf := transport.TunnelConfig{WireGuard: "[Interface]\nPrivateKey = secret\nMTU = 1420"}
	ctx, cancel := context.WithCancel(context.Background())
	c.applyConfig(ctx, conf)
	if calls != 1 || gotConf != "[Interface]\nMTU = 1280\nPrivateKey = secret" {
		t.Fatalf("подъём: %d, конфиг %q", calls, gotConf)
	}
	cancel()
	c.applyConfig(ctx, conf)
	if calls != 1 {
		t.Fatal("адаптер поднят после остановки")
	}
}
