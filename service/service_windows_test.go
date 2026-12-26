//go:build windows

package service

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func daclOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestDirectorySDDL(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	admin := directorySDDL(true, user)
	if admin != "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
		t.Fatalf("каталог службы: %s", admin)
	}
	if isolated := directorySDDL(false, user); !strings.Contains(isolated, user) {
		t.Fatalf("изолированный прогон не сможет читать свой каталог: %s", isolated)
	}
}

// Наследование отключено, лишних записей нет — и на новом, и на существующем
// каталоге с доступом «всем».
func TestSecureAppliesProtectedDACL(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	everyone, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := everyone.DACL()
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	l := Layout{Root: root, Isolated: true}
	for i := 0; i < 2; i++ { // повторный запуск ничего не меняет
		if err := l.Secure(); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{l.Root, l.ConfigDir(), l.VersionsDir(), l.StagingDir(), l.BackupDir()} {
		sddl := daclOf(t, dir)
		if !strings.HasPrefix(sddl, "D:P") {
			t.Errorf("%s: наследование не отключено: %s", dir, sddl)
		}
		want := 2 // SYSTEM и администраторы
		if !privileged() {
			want = 3
		}
		if strings.Contains(sddl, ";;;WD)") || strings.Count(sddl, "(A;") != want {
			t.Errorf("%s: лишний доступ: %s", dir, sddl)
		}
	}
	// Новый файл наследует закрытый доступ.
	file := filepath.Join(l.ConfigDir(), "secret.json")
	write(t, file, "{}")
	if sddl := daclOf(t, file); strings.Contains(sddl, ";;;WD)") || strings.Contains(sddl, ";;;BU)") {
		t.Errorf("файл с секретом открыт: %s", sddl)
	}
}

func TestSecureSystemDirNeedsAdmin(t *testing.T) {
	if privileged() {
		t.Skip("нужен процесс без прав администратора")
	}
	l := Layout{Root: filepath.Join(t.TempDir(), "WDTT")}
	if err := l.Secure(); !errors.Is(err, ErrNotPrivileged) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(l.Root); err == nil {
		t.Fatal("каталог создан без прав")
	}
}

// Junction, подложенный под именем нашего каталога, не используется и не
// удаляется.
func TestSecureMovesJunctionAside(t *testing.T) {
	root, target := filepath.Join(t.TempDir(), "data"), t.TempDir()
	write(t, filepath.Join(target, "keep.txt"), "чужой файл")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junction не создан: %v %s", err, out)
	}
	l := Layout{Root: root, Isolated: true}
	if err := l.Secure(); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(l.ConfigDir(), "secret.json"), "{}")
	if _, err := os.Stat(filepath.Join(target, "secret.json")); err == nil {
		t.Fatal("секрет ушёл по ссылке")
	}
	if left, _ := filepath.Glob(filepath.Join(root, "config.untrusted-*")); len(left) != 1 {
		t.Fatalf("ссылка не сохранена: %v", left)
	}
	read(t, filepath.Join(target, "keep.txt"))
}

// scm — диспетчер служб для Handler.
type scm struct {
	t        *testing.T
	requests chan svc.ChangeRequest
	status   chan svc.Status
	exited   chan uint32
}

func startHandler(t *testing.T, h *Handler) *scm {
	t.Helper()
	s := &scm{t: t, requests: make(chan svc.ChangeRequest), status: make(chan svc.Status, 64), exited: make(chan uint32, 1)}
	go func() {
		_, code := h.Execute(nil, s.requests, s.status)
		s.exited <- code
	}()
	return s
}

func (s *scm) want(state svc.State) svc.Status {
	s.t.Helper()
	select {
	case st := <-s.status:
		if st.State != state {
			s.t.Fatalf("состояние %d, нужно %d", st.State, state)
		}
		return st
	case <-time.After(5 * time.Second):
		s.t.Fatalf("нет состояния %d", state)
		return svc.Status{}
	}
}

func (s *scm) exit() uint32 {
	s.t.Helper()
	select {
	case code := <-s.exited:
		return code
	case <-time.After(5 * time.Second):
		s.t.Fatal("служба не завершилась")
		return 0
	}
}

func TestHandlerStopWaitsForTeardown(t *testing.T) {
	for _, tc := range []struct {
		cmd  svc.Cmd
		fast bool
	}{{svc.Stop, false}, {svc.Shutdown, true}, {svc.PreShutdown, true}} {
		fast, torn := false, false
		release := make(chan struct{})
		s := startHandler(t, &Handler{
			CheckpointInterval: 5 * time.Millisecond,
			OnShutdown:         func() { fast = true },
			Run: func(ctx context.Context) error {
				<-ctx.Done()
				<-release
				torn = true
				return nil
			},
		})
		s.want(svc.StartPending)
		if st := s.want(svc.Running); st.Accepts&svc.AcceptPreShutdown == 0 || st.Accepts&svc.AcceptStop == 0 {
			t.Fatalf("принимаемые команды: %v", st.Accepts)
		}
		s.requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
		s.want(svc.Running)
		s.requests <- svc.ChangeRequest{Cmd: tc.cmd}
		first := s.want(svc.StopPending)
		if second := s.want(svc.StopPending); second.CheckPoint <= first.CheckPoint {
			t.Fatal("диспетчер не видит, что остановка идёт")
		}
		select {
		case <-s.exited:
			t.Fatal("служба завершилась до снятия туннеля")
		default:
		}
		close(release)
		if code := s.exit(); code != 0 || !torn || fast != tc.fast {
			t.Fatalf("cmd %d: code=%d torn=%v fast=%v", tc.cmd, code, torn, fast)
		}
	}
}

func TestHandlerReportsUnexpectedExit(t *testing.T) {
	s := startHandler(t, &Handler{Run: func(context.Context) error { return errors.New("сбой") }})
	if code := s.exit(); code == 0 {
		t.Fatal("сбой службы не виден диспетчеру")
	}
}

// Из таблицы удаляется только статический /32 с теми же адресом и шлюзом.
func TestDeleteHostRoute(t *testing.T) {
	oldRead, oldDelete := readRoutesFn, deleteRouteRowFn
	defer func() { readRoutesFn, deleteRouteRowFn = oldRead, oldDelete }()
	row := func(index uint32, dest string, bits uint8, gw string, proto uint32) windows.MibIpForwardRow2 {
		r := windows.MibIpForwardRow2{InterfaceIndex: index, Protocol: proto}
		r.DestinationPrefix.PrefixLength = bits
		set := func(sa *windows.RawSockaddrInet, addr string) {
			in := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
			in.Family, in.Addr = windows.AF_INET, netip.MustParseAddr(addr).As4()
		}
		set(&r.DestinationPrefix.Prefix, dest)
		set(&r.NextHop, gw)
		return r
	}
	readRoutesFn = func() ([]windows.MibIpForwardRow2, error) {
		return []windows.MibIpForwardRow2{
			row(1, "192.0.2.1", 32, "198.51.100.1", windows.MIB_IPPROTO_NETMGMT),
			row(2, "192.0.2.1", 32, "198.51.100.2", windows.MIB_IPPROTO_NETMGMT), // другой шлюз
			row(3, "192.0.2.1", 24, "198.51.100.1", windows.MIB_IPPROTO_NETMGMT), // подсеть
			row(4, "192.0.2.1", 32, "198.51.100.1", windows.MIB_IPPROTO_LOCAL),   // системный
			row(5, "192.0.2.9", 32, "198.51.100.1", windows.MIB_IPPROTO_NETMGMT),
		}, nil
	}
	var deleted []uint32
	deleteRouteRowFn = func(r *windows.MibIpForwardRow2) error { deleted = append(deleted, r.InterfaceIndex); return nil }
	if found, err := DeleteHostRoute(hostRoute("192.0.2.1", "198.51.100.1")); !found || err != nil || len(deleted) != 1 || deleted[0] != 1 {
		t.Fatalf("found=%v err=%v deleted=%v", found, err, deleted)
	}
	if found, err := DeleteHostRoute(hostRoute("192.0.2.5", "198.51.100.1")); found || err != nil {
		t.Fatalf("несуществующий маршрут: %v, %v", found, err)
	}
	deleteRouteRowFn = func(*windows.MibIpForwardRow2) error { return windows.ERROR_NOT_FOUND }
	if found, err := DeleteHostRoute(hostRoute("192.0.2.1", "198.51.100.1")); found || err != nil {
		t.Fatalf("маршрут исчез: %v, %v", found, err)
	}
	deleteRouteRowFn = func(*windows.MibIpForwardRow2) error { return windows.ERROR_ACCESS_DENIED }
	if _, err := DeleteHostRoute(hostRoute("192.0.2.1", "198.51.100.1")); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("отказ: %v", err)
	}
}

// Настоящая таблица читается (только чтение) — лишь по явной просьбе: обычный
// прогон к системе не обращается.
func TestReadRoutes(t *testing.T) {
	if os.Getenv("WDTT_LIVE_ROUTES") != "1" {
		t.Skip("читает таблицу маршрутов системы: задайте WDTT_LIVE_ROUTES=1")
	}
	if _, err := readRoutes(); err != nil {
		t.Fatal(err)
	}
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("junction не создан: %v %s", err, out)
	}
}

// Ни папка настроек, ни папка над ней, ни profiles, ни сами файлы не могут
// быть ссылкой: иначе администратор прочитал бы для пользователя чужое.
func TestMigrateRejectsLinks(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, real string) string{
		"сама папка": func(t *testing.T, real string) string {
			link := filepath.Join(t.TempDir(), "wdtt")
			junction(t, link, real)
			return link
		},
		"папка выше": func(t *testing.T, real string) string {
			link := filepath.Join(t.TempDir(), "roaming")
			junction(t, link, filepath.Dir(real))
			return filepath.Join(link, filepath.Base(real))
		},
		"ссылка в никуда": func(t *testing.T, _ string) string {
			link, gone := filepath.Join(t.TempDir(), "wdtt"), filepath.Join(t.TempDir(), "gone")
			if err := os.Mkdir(gone, 0o700); err != nil {
				t.Fatal(err)
			}
			junction(t, link, gone)
			if err := os.Remove(gone); err != nil {
				t.Fatal(err)
			}
			return link
		},
		"profiles": func(t *testing.T, real string) string {
			src := t.TempDir()
			junction(t, filepath.Join(src, "profiles"), filepath.Join(real, "profiles"))
			return src
		},
		"profiles внутри той же папки": func(t *testing.T, _ string) string {
			src := t.TempDir()
			write(t, filepath.Join(src, "other", "x.json"), "{}")
			junction(t, filepath.Join(src, "profiles"), filepath.Join(src, "other"))
			return src
		},
		"junction вместо файла": func(t *testing.T, real string) string {
			src := t.TempDir()
			junction(t, filepath.Join(src, "device_id"), real)
			return src
		},
		"symlink вместо файла": func(t *testing.T, real string) string {
			src := t.TempDir()
			if err := os.Symlink(filepath.Join(real, "device_id"), filepath.Join(src, "device_id")); err != nil {
				t.Skipf("symlink не создан: %v", err)
			}
			return src
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := testLayout(t)
			src := prepare(t, migrationSource(t))
			if res, err := l.Migrate(src, validJSON); err == nil {
				t.Fatalf("перенос по ссылке: %+v", res)
			}
			if entries, _ := os.ReadDir(l.ConfigDir()); len(entries) != 0 {
				t.Fatalf("в каталог службы что-то записано: %v", entries)
			}
		})
	}
}

// Папка, открытая через ссылку, не совпадает с запрошенным путём — даже если
// проверка пути ссылку не застала.
func TestVerifyOpenedPath(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	junction(t, link, real)
	for path, ok := range map[string]bool{real: true, strings.ToUpper(real): true, link: false} {
		dir, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyOpenedPath(dir, path); (err == nil) != ok {
			t.Errorf("%s: %v", path, err)
		}
		dir.Close()
	}
}

func TestOpenInsideRejectsLinks(t *testing.T) {
	real := t.TempDir()
	write(t, filepath.Join(real, "secret.log"), "секрет")
	logs := filepath.Join(t.TempDir(), "logs")
	junction(t, logs, real)
	if f, err := OpenInside(logs, "secret.log"); err == nil {
		f.Close()
		t.Fatal("открыт файл по ссылке на каталог")
	}
}
