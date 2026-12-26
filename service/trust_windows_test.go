//go:build windows

package service

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCheckTrustedFiles(t *testing.T) {
	const (
		readOnly = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;WD)"
		writable = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;WD)"
	)
	parent := t.TempDir()
	dir := filepath.Join(parent, "app")
	exe := filepath.Join(dir, "tool.exe")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	sid, err := currentSID()
	if err != nil {
		t.Fatal(err)
	}
	// После проверки каталог должен удалиться вместе с тестом.
	t.Cleanup(func() {
		for _, p := range []string{parent, dir, exe} {
			setTestDACL(t, p, "D:P(A;OICI;FA;;;"+sid+")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
		}
	})
	for _, p := range []string{exe, dir, parent} {
		setTestDACL(t, p, readOnly)
	}
	if err := CheckTrustedFiles(dir, "tool.exe"); err != nil {
		t.Fatalf("защищённый каталог отвергнут: %v", err)
	}
	if err := CheckTrustedFiles(dir, "tool.exe", "missing.dll"); err == nil {
		t.Error("отсутствующий файл не замечен")
	}
	for _, p := range []string{exe, dir, parent} {
		setTestDACL(t, p, writable)
		err := CheckTrustedFiles(dir, "tool.exe")
		if p == parent {
			// Создавать файлы рядом можно, переименовать каталог — нет: DELETE
			// на родителе к дочернему каталогу не относится.
			if err != nil {
				t.Errorf("родитель с правом создания: %v", err)
			}
		} else if err == nil {
			t.Errorf("%s доступен на запись всем, но принят", p)
		}
		setTestDACL(t, p, readOnly)
	}
}
