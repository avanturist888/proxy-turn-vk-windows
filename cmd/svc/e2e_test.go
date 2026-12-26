//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
)

// Сквозной прогон настоящими процессами: супервизор → рабочий процесс →
// канал → загрузка релиза с локального сервера → смена версии и откат.
// Каталог, канал, %ProgramData% и %APPDATA% — временные; туннель не
// поднимается, диспетчер служб, DNS и адаптеры не затрагиваются.

// build собирает пакет с версией ver и возвращает путь к exe.
func build(t *testing.T, dir, name, pkg, ver string) string {
	t.Helper()
	exe := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", exe, "-ldflags", "-X wdtt-desktop/backend.appVersion="+ver, pkg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	return exe
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// releaseServer раздаёт «последний релиз», который можно сменить.
type releaseServer struct {
	*httptest.Server
	mu      sync.Mutex
	version string
	zip     []byte
}

func newReleaseServer(t *testing.T) *releaseServer {
	s := &releaseServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + s.version, "assets": []map[string]string{
				{"name": updater.UpdateAssetName(), "browser_download_url": s.URL + "/zip"},
				{"name": "SHA256SUMS.txt", "browser_download_url": s.URL + "/sums"},
			}})
		case r.URL.Path == "/zip":
			_, _ = w.Write(s.zip)
		case r.URL.Path == "/sums":
			fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(s.zip), updater.UpdateAssetName())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *releaseServer) publish(t *testing.T, version string, svcExe []byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{"wdtt.exe": []byte("MZ-window"), updater.ServiceExe: svcExe} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version, s.zip = version, buf.Bytes()
}

// waitService ждёт готовую службу, для которой ok возвращает true.
func waitService(t *testing.T, what string, ok func(*control.ServiceInfo, *control.UpdateState) bool) *control.ServiceInfo {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		info, err := control.PingService(2 * time.Second)
		if err == nil && info.Ready {
			resp, err := control.CallService(control.Request{Cmd: control.CmdUpdateStatus}, 2*time.Second)
			if err == nil && resp.OK && ok(info, resp.SvcUpdate) {
				return info
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("не дождались: %s", what)
	return nil
}

func processGone(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	defer p.Release()
	done := make(chan struct{})
	go func() { _, _ = p.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

func isolate(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ProgramData", "APPDATA", "LOCALAPPDATA"} {
		if k == "LOCALAPPDATA" { // кэш сборки Go остаётся общим
			if out, err := exec.Command("go", "env", "GOCACHE").Output(); err == nil {
				t.Setenv("GOCACHE", strings.TrimSpace(string(out)))
			}
		}
		t.Setenv(k, t.TempDir())
	}
	t.Setenv("WDTT_NO_ELEVATE", "1")
	t.Setenv(service.DataDirEnv, "")
	t.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-svc-e2e-%d`, time.Now().UnixNano()))
}

func TestServiceUpdateCommitAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("собирает и запускает настоящие процессы")
	}
	isolate(t)
	bin := t.TempDir()
	var wg sync.WaitGroup
	var v1, v2, v4, crash string
	for _, job := range []func(){
		func() { v1 = build(t, bin, "v1.exe", ".", "2.0.0.1") },
		func() { v2 = build(t, bin, "v2.exe", ".", "2.0.0.2") },
		func() { v4 = build(t, bin, "v4.exe", ".", "2.0.0.4") },
		func() { crash = build(t, bin, "crash.exe", "./testdata/crash", "2.0.0.3") },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); job() }()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}

	releases := newReleaseServer(t)
	t.Setenv(releaseAPIEnv, releases.URL)
	layout, err := service.ResolveLayout(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Secure(); err != nil {
		t.Fatal(err)
	}

	sup := exec.Command(v1, "--console", "--data-dir", layout.Root, "--pipe", os.Getenv("WDTT_PIPE"))
	var logBuf syncBuffer
	sup.Stdout, sup.Stderr = &logBuf, &logBuf
	if err := sup.Start(); err != nil {
		t.Fatal(err)
	}
	var exited atomic.Bool
	supervisorDone := make(chan struct{})
	go func() { _ = sup.Wait(); exited.Store(true); close(supervisorDone) }()
	t.Cleanup(func() {
		_ = sup.Process.Kill()
		<-supervisorDone
		if t.Failed() {
			t.Logf("супервизор:\n%s", logBuf.String())
			if b, err := os.ReadFile(filepath.Join(layout.ConfigDir(), "logs", "startup.log")); err == nil {
				t.Logf("рабочий процесс:\n%s", b)
			}
		}
	})

	first := waitService(t, "первая версия", func(i *control.ServiceInfo, _ *control.UpdateState) bool { return i.Version == "2.0.0.1" })
	if first.Slot != updater.BuiltinVersion || first.PID == sup.Process.Pid {
		t.Fatalf("рабочий процесс: %+v", first)
	}
	apply := func(force bool) control.Response {
		t.Helper()
		resp, err := control.CallService(control.Request{Cmd: control.CmdApplyUpdate, Force: force}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Неподписанный релиз по умолчанию отвергается.
	releases.publish(t, "2.0.0.2", readFile(t, v2))
	if r := apply(false); r.OK || !strings.Contains(r.Error, "не подписана") {
		t.Fatalf("неподписанный релиз: %+v", r)
	}
	if err := os.WriteFile(layout.OptionsFile(), []byte(`{"allow_unsigned_updates":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Исправная версия проходит проверку и становится активной.
	if r := apply(false); !r.OK || r.Update == nil || !r.Update.Applying {
		t.Fatalf("обновление: %+v", r)
	}
	second := waitService(t, "переход на 2.0.0.2", func(i *control.ServiceInfo, u *control.UpdateState) bool {
		return i.Version == "2.0.0.2" && u.Active == "2.0.0.2" && u.Pending == ""
	})
	if second.Slot != "2.0.0.2" || !processGone(first.PID) {
		t.Fatalf("после обновления: %+v", second)
	}

	// Сбойная версия откатывается и попадает в карантин.
	releases.publish(t, "2.0.0.3", readFile(t, crash))
	if r := apply(false); !r.OK {
		t.Fatalf("обновление на сбойную: %+v", r)
	}
	back := waitService(t, "откат на 2.0.0.2", func(i *control.ServiceInfo, u *control.UpdateState) bool {
		return i.Version == "2.0.0.2" && i.PID != second.PID && len(u.Quarantined) == 1 && u.Quarantined[0] == "2.0.0.3"
	})
	if r := apply(false); r.OK || !strings.Contains(r.Error, "--force") {
		t.Fatalf("карантин не действует: %+v", r)
	}

	// Падение рабочего процесса: супервизор разбирает его журнал маршрутов и
	// поднимает его снова. Таблицу маршрутов Windows изолированный прогон не
	// трогает.
	kill := func(pid int) {
		t.Helper()
		p, err := os.FindProcess(pid)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	if err := layout.Routes().Add(service.HostRoute{Dest: netip.MustParseAddr("192.0.2.1"), Gateway: netip.MustParseAddr("198.51.100.1")}); err != nil {
		t.Fatal(err)
	}
	kill(back.PID)
	again := waitService(t, "перезапуск после падения", func(i *control.ServiceInfo, _ *control.UpdateState) bool { return i.PID != back.PID })
	if _, err := os.Stat(layout.RoutesFile()); !os.IsNotExist(err) {
		t.Fatalf("журнал маршрутов не разобран: %v", err)
	}
	if !strings.Contains(logBuf.String(), "маршрут 192.0.2.1 через 198.51.100.1 только вычеркнут") {
		t.Fatal("маршрут удаляли из системы")
	}

	// Версия прошла проверку, но сразу после обновления падает раз за разом:
	// служба возвращает прежнюю.
	releases.publish(t, "2.0.0.4", readFile(t, v4))
	if r := apply(false); !r.OK {
		t.Fatalf("обновление: %+v", r)
	}
	last := waitService(t, "переход на 2.0.0.4", func(i *control.ServiceInfo, u *control.UpdateState) bool {
		return i.Version == "2.0.0.4" && u.Active == "2.0.0.4" && u.Pending == ""
	})
	for n := 1; n < updater.DefaultMaxPostCommitCrashes; n++ {
		pid := last.PID
		kill(pid)
		last = waitService(t, "перезапуск 2.0.0.4", func(i *control.ServiceInfo, _ *control.UpdateState) bool {
			return i.PID != pid && i.Version == "2.0.0.4"
		})
	}
	kill(last.PID)
	again = waitService(t, "откат падающей версии на 2.0.0.2", func(i *control.ServiceInfo, u *control.UpdateState) bool {
		return i.Version == "2.0.0.2" && u.Active == "2.0.0.2" && slices.Contains(u.Quarantined, "2.0.0.4")
	})

	// Супервизора не стало — рабочий процесс не остаётся без присмотра.
	if exited.Load() {
		t.Fatal("супервизор завершился раньше времени")
	}
	_ = sup.Process.Kill()
	<-supervisorDone
	if !processGone(again.PID) {
		t.Fatal("рабочий процесс пережил супервизора")
	}
}

// Настоящую таблицу маршрутов меняет только установленная служба.
func TestRecoverRoutesIsolation(t *testing.T) {
	old := deleteHostRoute
	defer func() { deleteHostRoute = old }()
	var deleted []service.HostRoute
	deleteHostRoute = func(r service.HostRoute) (bool, error) { deleted = append(deleted, r); return true, nil }
	route := service.HostRoute{Dest: netip.MustParseAddr("192.0.2.1"), Gateway: netip.MustParseAddr("198.51.100.1")}
	for _, isolated := range []bool{true, false} {
		layout := service.Layout{Root: t.TempDir(), Isolated: isolated}
		if err := layout.Routes().Add(route); err != nil {
			t.Fatal(err)
		}
		deleted = nil
		recoverRoutes(layout)
		if _, err := os.Stat(layout.RoutesFile()); !os.IsNotExist(err) {
			t.Fatalf("isolated=%v: журнал не разобран: %v", isolated, err)
		}
		if (len(deleted) == 0) != isolated {
			t.Fatalf("isolated=%v: удалено %v", isolated, deleted)
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestSelfTestOnly(t *testing.T) {
	isolate(t)
	data := filepath.Join(t.TempDir(), "data")
	if code := run([]string{"--self-test-only", "--data-dir", data}); code != 0 {
		t.Fatalf("код %d", code)
	}
	control.SetConfigDir("")
	if err := os.WriteFile(filepath.Join(data, "service.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--self-test-only", "--data-dir", data}); code != 1 {
		t.Fatalf("испорченный service.json: код %d", code)
	}
}

func TestMigrateFlag(t *testing.T) {
	isolate(t)
	src, data := t.TempDir(), filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(filepath.Join(src, "device_id"), []byte("win-pc-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--migrate-from", src, "--data-dir", data}); code != 0 {
		t.Fatalf("код %d", code)
	}
	if got := string(readFile(t, filepath.Join(data, "config", "device_id"))); got != "win-pc-1" {
		t.Fatalf("device_id = %q", got)
	}
}

func TestBadFlags(t *testing.T) {
	for _, args := range [][]string{{"--nope"}, {"extra"}} {
		if _, err := parseFlags(args, io.Discard); err == nil {
			t.Errorf("%v приняты", args)
		}
	}
}

func TestStdinCommand(t *testing.T) {
	for in, want := range map[string]string{"stop\n": cmdStop, "shutdown\n": cmdShutdown, "": cmdStop, "?\n": cmdStop} {
		if got := <-stdinCommand(strings.NewReader(in)); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
}

func TestProbeAny(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte("страница портала"))
	}))
	defer srv.Close()
	if err := probeAny(t.Context(), []string{srv.URL + "/portal", srv.URL + "/ok"}); err != nil {
		t.Fatal(err)
	}
	if err := probeAny(t.Context(), []string{srv.URL + "/portal"}); err == nil {
		t.Fatal("ответ портала принят за выход в интернет")
	}
}

// Служба собирается без окна: Wails и WebView2 ей не нужны и недоступны.
func TestNoWindowDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if strings.Contains(dep, "wailsapp") || strings.Contains(dep, "webview2") {
			t.Errorf("лишняя зависимость: %s", dep)
		}
	}
}
