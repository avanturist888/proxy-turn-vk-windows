//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wdtt-desktop/control"
)

// callService подменяет службу и возвращает код, вывод и дошедшие запросы.
func callService(t *testing.T, data any, run func() int) (int, string, []control.Request) {
	t.Helper()
	orig := svcCall
	defer func() { svcCall = orig }()
	var got []control.Request
	svcCall = func(req control.Request, _ time.Duration) (control.Response, error) {
		got = append(got, req)
		b, err := json.Marshal(data)
		return control.Response{OK: true, Data: b}, err
	}
	stdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := run()
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	return code, string(out), got
}

func TestFailoverCommand(t *testing.T) {
	st := control.FailoverStatus{Entries: []string{"b"}, Fallback: true, Running: true, Carrier: control.CarrierOlcRTC, Healthy: true,
		LastSwitch: &control.FailoverEvent{At: "2030-01-02T03:04:05Z", From: "vk", To: "olcrtc", Reason: "нет выхода"}}
	code, out, got := callService(t, st, func() int { return cmdFailover([]string{"status"}) })
	if code != 0 || len(got) != 1 || got[0].Cmd != control.CmdFailover || len(got[0].Params) != 0 {
		t.Fatalf("status: код %d, запросы %+v", code, got)
	}
	for _, want := range []string{"резервный (olcRTC)", "связь есть", "vk → olcrtc (нет выхода)", "Запасные серверы: b", "включён"} {
		if !strings.Contains(out, want) {
			t.Errorf("нет %q в выводе:\n%s", want, out)
		}
	}
	code, _, got = callService(t, st, func() int { return cmdFailover([]string{"set", "--entries", "a, b", "--fallback", "off"}) })
	if code != 0 || string(got[0].Params) != `{"entries":["a","b"],"fallback":false}` {
		t.Fatalf("set: код %d, %s", code, got[0].Params)
	}
	code, _, got = callService(t, st, func() int { return cmdFailover([]string{"set", "--entries", "none"}) })
	if code != 0 || string(got[0].Params) != `{"entries":[]}` {
		t.Fatalf("очистка: код %d, %s", code, got[0].Params)
	}
	for _, bad := range [][]string{{"set"}, {"set", "--entries"}, {"set", "--fallback", "да"}, {"set", "--binary", "x"}, {"start"}} {
		if code, _, got := callService(t, st, func() int { return cmdFailover(bad) }); code != 2 || len(got) != 0 {
			t.Errorf("%v: код %d, запросов %d", bad, code, len(got))
		}
	}
}

func TestConfigCommand(t *testing.T) {
	st := control.RemoteConfigStatus{Enabled: true, Seq: 7, Applied: true, ExpiresAt: "2030-01-02T03:04:05Z", Entries: []string{"a"}, DevicePublicKey: "PUB"}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, []byte(`{"payload":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, got := callService(t, st, func() int { return cmdConfig([]string{"apply", path}) })
	if code != 0 || got[0].Cmd != control.CmdConfigApply || string(got[0].Params) != `{"payload":"x"}` || !strings.Contains(out, "7 (применён)") {
		t.Fatalf("apply: код %d, %+v\n%s", code, got, out)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", maxConfigFile+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, got := callService(t, st, func() int { return cmdConfig([]string{"apply", path}) }); code != 1 || len(got) != 0 {
		t.Errorf("огромный файл: код %d", code)
	}
	if code, _, _ := callService(t, st, func() int { return cmdConfig([]string{"apply"}) }); code != 2 {
		t.Errorf("без файла: код %d", code)
	}
}
