//go:build windows

package control

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

// Права клиента на канал: чтение и запись данных без FILE_CREATE_PIPE_INSTANCE
// (он входит в GENERIC_WRITE), поэтому канал службы может не давать этого
// права пользователю.
const pipeClientAccess = windows.FILE_GENERIC_READ | windows.FILE_WRITE_DATA | windows.FILE_WRITE_ATTRIBUTES

func dial(path string, timeout time.Duration) (pipeConn, error) {
	h, err := openPipe(path, timeout)
	if err != nil {
		return nil, err
	}
	return newPipeConn(h, path)
}

func dialService(path string, timeout time.Duration) (pipeConn, error) {
	h, err := openPipe(path, timeout)
	if err != nil {
		return nil, err
	}
	if !customPipe() {
		if err := checkPipeOwner(h, windows.WinLocalSystemSid); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
	}
	return newPipeConn(h, path)
}

// ownPipeSID — чей канал считается своим; подменяется в тестах.
var ownPipeSID = func() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("token user: %w", err)
	}
	return u.User.Sid, nil
}

func dialOwn(path string, timeout time.Duration) (pipeConn, error) {
	want, err := ownPipeSID()
	if err != nil {
		return nil, err
	}
	h, err := openPipe(path, timeout)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// Своя программа сразу открывает следующий экземпляр; всё время занят
		// только канал, который кто-то держит нарочно.
		return nil, fmt.Errorf("%w: канал всё время занят", ErrNotService)
	}
	if err != nil {
		return nil, err
	}
	owner, err := pipeOwner(h)
	if err == nil && !owner.Equals(want) {
		err = ErrNotService
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return newPipeConn(h, path)
}

// openPipe подключается к каналу; занятый канал ждёт до timeout.
// SECURITY_ANONYMOUS: сервер канала не сможет действовать от имени клиента.
func openPipe(path string, timeout time.Duration) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(name, pipeClientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
		if err == nil {
			return h, nil
		}
		if err != windows.ERROR_PIPE_BUSY {
			return 0, &os.PathError{Op: "open", Path: path, Err: err}
		}
		if !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newPipeConn(h windows.Handle, path string) (pipeConn, error) {
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("канал %s: неверный дескриптор", path)
	}
	return f, nil
}

// checkPipeOwner — ErrNotService, если канал создал не want. Процесс без прав
// не может назначить владельцем объекта SYSTEM.
func checkPipeOwner(h windows.Handle, want windows.WELL_KNOWN_SID_TYPE) error {
	owner, err := pipeOwner(h)
	if err != nil {
		return err
	}
	if !owner.IsWellKnown(want) {
		return ErrNotService
	}
	return nil
}

func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("владелец канала: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("владелец канала: %w", err)
	}
	return owner, nil
}

// ListenOptions — параметры канала.
type ListenOptions struct {
	// Name — имя канала; пусто — PipeName().
	Name string
	// ServiceMode — канал службы: доступ у SYSTEM, администраторов и
	// вошедшего в систему локального пользователя.
	ServiceMode bool
}

// serviceDACL — кому доступен канал службы:
//   - анонимным входам (AN) — запрет, проверяется первым;
//   - SYSTEM и администраторам — полный доступ;
//   - интерактивному пользователю (IU) — чтение и запись данных. Именно эти
//     права, а не GRGW: GENERIC_WRITE у канала включает FILE_CREATE_PIPE_INSTANCE,
//     и пользователь смог бы открыть свой экземпляр канала службы и отвечать
//     вместо неё.
//
// Сетевому входу (NU) доступ не выдан: сетевой токен не бывает интерактивным, а
// клиентов с других машин отвергает сам канал. Явного запрета NU нет намеренно:
// под него попал бы администратор, вошедший по SSH.
//
// Метка Medium с NW+NR не пускает процессы с низкой целостностью (песочницы
// браузеров) ни писать, ни читать.
const (
	serviceDACL = "D:P(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)"
	mediumLabel = "S:(ML;;NWNR;;;ME)"
)

// PipeSDDL — дескриптор безопасности канала в форме SDDL.
//
// Обычный режим (приложение): SYSTEM и администраторы — полный доступ,
// владелец процесса — чтение и запись; метка Medium, иначе консоль без
// повышения не сможет писать в канал процесса с High.
func PipeSDDL(service bool) (string, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("token user: %w", err)
	}
	sid := u.User.Sid.String()
	if service {
		// Владелец — сам процесс службы (SYSTEM): по нему клиент узнаёт
		// настоящую службу (см. CallService).
		return servicePipeSDDL(sid, tok.IsElevated()), nil
	}
	return fmt.Sprintf("O:%sD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)S:(ML;;NW;;;ME)", sid, sid), nil
}

// servicePipeSDDL — канал службы. Служба без прав администратора бывает только
// в изолированных прогонах; тогда ей самой нужен полный доступ, чтобы
// открывать следующие экземпляры канала.
func servicePipeSDDL(sid string, privileged bool) string {
	dacl := serviceDACL
	if !privileged {
		dacl += "(A;;GA;;;" + sid + ")"
	}
	return "O:" + sid + dacl + mediumLabel
}

// Listen открывает канал управления приложения.
func Listen() (net.Listener, error) { return ListenWithOptions(ListenOptions{}) }

// ListenWithOptions открывает канал управления. Имя, уже занятое другим
// процессом, — ошибка (первый экземпляр создаётся с FILE_CREATE — это
// FILE_FLAG_FIRST_PIPE_INSTANCE уровня Win32), удалённые клиенты отвергаются
// (FILE_PIPE_REJECT_REMOTE_CLIENTS): и то, и другое ставит namedpipe.
func ListenWithOptions(o ListenOptions) (net.Listener, error) {
	name := o.Name
	if name == "" {
		name = PipeName()
	}
	sddl, err := PipeSDDL(o.ServiceMode)
	if err != nil {
		return nil, err
	}
	return listenSDDL(name, sddl)
}

func listenSDDL(name, sddl string) (net.Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("security descriptor: %w", err)
	}
	cfg := namedpipe.ListenConfig{SecurityDescriptor: sd}
	return cfg.Listen(name)
}

// serviceInstalled спрашивает диспетчер служб: доступно без прав
// администратора.
func serviceInstalled() bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return false
	}
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	var need uint32
	_ = windows.QueryServiceConfig(h, nil, 0, &need)
	if need == 0 {
		return true
	}
	// Буфер из uint64: структура содержит указатели и требует выравнивания.
	buf := make([]uint64, need/8+1)
	cfg := queryConfigPtr(buf)
	if err := windows.QueryServiceConfig(h, cfg, uint32(len(buf)*8), &need); err != nil {
		return true
	}
	return cfg.StartType != windows.SERVICE_DISABLED
}

func queryConfigPtr(buf []uint64) *windows.QUERY_SERVICE_CONFIG {
	return (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
}
