//go:build windows

package backend

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// programFilesDir берёт путь у системы, а не из окружения процесса.
func programFilesDir() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return ""
	}
	return dir
}

type hiddenProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *hiddenProcess) Done() <-chan struct{} { return p.done }
func (p *hiddenProcess) Kill() error           { return p.cmd.Process.Kill() }

func hiddenCommand(cmd *exec.Cmd) *exec.Cmd {
	cmd.Dir = filepath.Dir(cmd.Path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.ABOVE_NORMAL_PRIORITY_CLASS}
	return cmd
}

func launchHidden(exe string, args []string) (olcrtcProcess, error) {
	cmd := hiddenCommand(exec.Command(exe, args...))
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &hiddenProcess{cmd: cmd, done: make(chan struct{})}
	go func() { defer close(p.done); _ = cmd.Wait() }()
	return p, nil
}

func runHiddenCommand(ctx context.Context, exe string, args []string) error {
	if err := hiddenCommand(exec.CommandContext(ctx, exe, args...)).Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(exe), err)
	}
	return nil
}
