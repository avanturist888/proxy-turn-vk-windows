//go:build windows

package service

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileDeleteChild — FILE_DELETE_CHILD: удалять и переименовывать содержимое каталога.
const fileDeleteChild = 0x40

// writeAccess — права, с которыми объект можно подменить или переписать.
const writeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// CheckTrustedFiles проверяет, что каталог dir и файлы names в нём создал
// администратор и посторонний не может их подменить: служба запускает их от
// SYSTEM.
func CheckTrustedFiles(dir string, names ...string) error {
	paths := []string{filepath.Dir(dir), dir}
	for _, n := range names {
		paths = append(paths, filepath.Join(dir, n))
	}
	for i, p := range paths {
		ok, err := trustedObject(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if !ok {
			return fmt.Errorf("%s: создан не администратором или это ссылка", p)
		}
		mask := uint32(writeAccess)
		if i == 0 {
			// В самой Program Files посторонний может что-то создать, только
			// если это позволено; нам важно, что он не переименует наш каталог.
			mask = fileDeleteChild | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL
		}
		if err := checkNoForeignWrite(p, mask); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// checkNoForeignWrite: права из mask есть только у администраторов и системы.
func checkNoForeignWrite(path string, mask uint32) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("доступ открыт всем")
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("права доступа нестандартного вида")
		}
		if uint32(ace.Mask)&mask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			sid.String() == trustedInstaller {
			continue
		}
		return fmt.Errorf("запись разрешена посторонним (%s)", sid)
	}
	return nil
}
