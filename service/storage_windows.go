//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dirDACL — полный доступ SYSTEM и администраторам, наследование сверху
// отключено (P), вниз — включено (OICI).
const dirDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// trustedInstaller — NT SERVICE\TrustedInstaller.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func privileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

func checkPrivileges(isolated bool) error {
	if !isolated && !privileged() {
		return ErrNotPrivileged
	}
	return nil
}

func currentSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("token user: %w", err)
	}
	return u.User.Sid.String(), nil
}

// directorySDDL — дескриптор каталога службы. Без прав администратора (только
// изолированный прогон) доступ нужен и самому процессу.
func directorySDDL(isAdmin bool, sid string) string {
	if isAdmin {
		return "O:BA" + dirDACL
	}
	return dirDACL + "(A;OICI;FA;;;" + sid + ")"
}

// secureDir создаёт каталог сразу с нужным дескриптором или приводит к нему
// существующий.
func secureDir(path string) error {
	sid, err := currentSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(directorySDDL(privileged(), sid))
	if err != nil {
		return err
	}
	if err := rejectForeign(path); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = windows.CreateDirectory(name, sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("создание: %w", err)
	}
	// Между проверкой и созданием каталог мог подставить посторонний.
	if ok, err := trustedObject(path); err != nil || !ok {
		return fmt.Errorf("каталог создан посторонним процессом (%v)", err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("это не каталог")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// rejectForeign убирает в сторону ссылку (symlink, junction) или объект,
// которым владеет не администратор.
func rejectForeign(path string) error {
	ok, err := trustedObject(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return moveAside(path)
}

// trustedObject — обычный файл или каталог, владелец которого SYSTEM,
// администраторы или TrustedInstaller (без прав администратора — ещё и сам
// процесс).
func trustedObject(path string) (bool, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attr, err := windows.GetFileAttributes(name)
	if err != nil {
		return false, err
	}
	if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, nil
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		owner.String() == trustedInstaller {
		return true, nil
	}
	if privileged() {
		return false, nil
	}
	self, err := currentSID()
	return err == nil && owner.String() == self, err
}
