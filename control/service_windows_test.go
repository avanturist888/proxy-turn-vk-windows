//go:build windows

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func testPipe(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\wdtt-control-svc-test-%d`, time.Now().UnixNano())
	t.Setenv("WDTT_PIPE", name)
	return name
}

func TestServicePipeSDDL(t *testing.T) {
	sddl := servicePipeSDDL("S-1-5-18", true)
	if _, err := windows.SecurityDescriptorFromString(sddl); err != nil {
		t.Fatalf("SDDL не разбирается: %v", err)
	}
	// Запрет анонимного входа — раньше разрешений.
	dacl := sddl[strings.Index(sddl, "D:P"):strings.Index(sddl, "S:")]
	if !strings.HasPrefix(dacl, "D:P(D;;GA;;;AN)") {
		t.Fatalf("запрет должен идти первым: %s", dacl)
	}
	for _, wide := range []string{";;;WD", ";;;AU", ";;;BU", ";;;NU"} {
		if strings.Contains(dacl, wide) {
			t.Fatalf("лишний доступ %s: %s", wide, dacl)
		}
	}
	if !strings.Contains(sddl, "(ML;;NWNR;;;ME)") {
		t.Fatalf("нет метки целостности: %s", sddl)
	}
}

// Интерактивный пользователь пишет в канал, но не может создать его второй
// экземпляр и отвечать вместо службы.
func TestServicePipeUserCannotCreateInstance(t *testing.T) {
	name := testPipe(t)
	const createInstance = 0x4 // FILE_CREATE_PIPE_INSTANCE == FILE_APPEND_DATA
	if pipeClientAccess&createInstance != 0 {
		t.Fatal("клиент запрашивает право создавать экземпляры")
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	l, err := listenSDDL(name, servicePipeSDDL(u.User.Sid.String(), true)) // дескриптор настоящей службы
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("у администратора полный доступ — проверка только без прав")
	}
	p, _ := windows.UTF16PtrFromString(name)
	h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX, 0, windows.PIPE_UNLIMITED_INSTANCES, 0, 0, 0, nil)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("пользователь создал второй экземпляр канала службы")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("CreateNamedPipe: %v, нужен ERROR_ACCESS_DENIED", err)
	}
}

func TestListenRefusesOccupiedName(t *testing.T) {
	testPipe(t)
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l2, err := ListenWithOptions(ListenOptions{ServiceMode: true}); err == nil {
		l2.Close()
		t.Fatal("служба открыла канал, занятый другим процессом")
	}
}

func TestPingServiceTellsServiceFromApp(t *testing.T) {
	testPipe(t)
	if _, err := PingService(time.Second); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("без канала: %v", err)
	}
	service := false
	l, err := ListenWithOptions(ListenOptions{ServiceMode: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, func(r Request) Response {
		if r.Cmd == CmdPingService && service {
			return Response{OK: true, Service: &ServiceInfo{PID: 7, Version: "1.2.3.4", Ready: true}}
		}
		return Response{Error: "неизвестная команда"}
	})
	if _, err := PingService(5 * time.Second); !errors.Is(err, ErrNotService) {
		t.Fatalf("приложение принято за службу: %v", err)
	}
	service = true
	info, err := PingService(5 * time.Second)
	if err != nil || info.PID != 7 || !info.Ready {
		t.Fatalf("PingService = %+v, %v", info, err)
	}
}

// Канал, который открыл не SYSTEM, службой не считается: пароли в него не
// уходят.
func TestPipeOwnerCheck(t *testing.T) {
	name := testPipe(t)
	l, err := ListenWithOptions(ListenOptions{ServiceMode: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, func(Request) Response { return Response{OK: true} })
	h, err := openPipe(name, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := checkPipeOwner(h, windows.WinLocalSystemSid); !errors.Is(err, ErrNotService) {
		t.Fatalf("чужой канал принят за службу: %v", err)
	}
}

// CallPipe говорит только с программой своего пользователя: чужому каналу
// запрос не отправляется.
func TestCallPipeChecksOwner(t *testing.T) {
	name := testPipe(t)
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var asked atomic.Int32
	go Serve(l, func(Request) Response { asked.Add(1); return Response{OK: true} })
	if resp, err := CallPipe(name, Request{Cmd: CmdQuit}, 5*time.Second); err != nil || !resp.OK {
		t.Fatalf("свой канал: %+v, %v", resp, err)
	}

	orig := ownPipeSID
	t.Cleanup(func() { ownPipeSID = orig })
	ownPipeSID = func() (*windows.SID, error) { return windows.CreateWellKnownSid(windows.WinLocalSystemSid) }
	if _, err := CallPipe(name, Request{Cmd: CmdQuit}, 5*time.Second); !errors.Is(err, ErrNotService) || asked.Load() != 1 {
		t.Fatalf("чужой канал: %v, запросов %d", err, asked.Load())
	}
}

// Канал без доступа и канал, который всё время занят, тоже не наша программа.
func TestCallPipeDeniedOrBusy(t *testing.T) {
	for what, c := range map[string]struct {
		sddl string
		want error
	}{
		"нет доступа": {"D:P(D;;GA;;;WD)", os.ErrPermission},
		"занят":       {"D:P(A;;GA;;;WD)", ErrNotService},
	} {
		t.Run(what, func(t *testing.T) {
			name := testPipe(t)
			sd, err := windows.SecurityDescriptorFromString(c.sddl)
			if err != nil {
				t.Fatal(err)
			}
			sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
			sa.Length = uint32(unsafe.Sizeof(*sa))
			p, _ := windows.UTF16PtrFromString(name)
			h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, sa)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			if c.want == ErrNotService { // единственный экземпляр занят своим же клиентом
				own, err := openPipe(name, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(own)
			}
			if _, err := CallPipe(name, Request{Cmd: CmdStatus}, time.Second); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, нужен %v", err, c.want)
			}
		})
	}
}

func TestServiceNotExpectedOnCustomPipe(t *testing.T) {
	testPipe(t)
	if ServiceExpected() {
		t.Fatal("с WDTT_PIPE диспетчер служб не опрашивается")
	}
}

func TestOversizedRequestRejected(t *testing.T) {
	testPipe(t)
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	handled := make(chan struct{}, 1)
	go Serve(l, func(Request) Response { handled <- struct{}{}; return Response{OK: true} })
	huge := Request{Cmd: CmdStatus, Profile: string(bytes.Repeat([]byte("x"), maxRequestBytes+1024))}
	resp, err := Call(huge, 5*time.Second)
	if err == nil && resp.OK {
		t.Fatal("слишком большой запрос принят")
	}
	select {
	case <-handled:
		t.Fatal("слишком большой запрос дошёл до обработчика")
	default:
	}
}

func TestCallHonoursDeadline(t *testing.T) {
	testPipe(t)
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	release := make(chan struct{})
	defer close(release)
	go Serve(l, func(Request) Response { <-release; return Response{OK: true} })
	start := time.Now()
	if _, err := Call(Request{Cmd: CmdStatus}, 200*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, нужен ErrDeadlineExceeded", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("вызов ждал %v", d)
	}
}

// Прежний клиент не знает новых полей, прежнее приложение — новых команд.
func TestProtocolBackwardCompatible(t *testing.T) {
	b, _ := json.Marshal(Request{Cmd: CmdStatus})
	if string(b) != `{"cmd":"status"}` {
		t.Fatalf("запрос прежней команды изменился: %s", b)
	}
	b, _ = json.Marshal(Response{OK: true})
	if string(b) != `{"ok":true}` {
		t.Fatalf("ответ прежней команды изменился: %s", b)
	}
}

func TestConfigDirOverride(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	def := ConfigDir()
	dir := t.TempDir()
	SetConfigDir(dir)
	t.Cleanup(func() { SetConfigDir("") })
	if ConfigDir() != dir || !strings.HasPrefix(PendingConnectPath(), dir) {
		t.Fatalf("ConfigDir = %q", ConfigDir())
	}
	SetConfigDir("")
	if ConfigDir() != def {
		t.Fatal("папка пользователя не вернулась")
	}
}
