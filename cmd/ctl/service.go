//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"wdtt-desktop/control"
)

// Управление службой wdtt-svc. Служба слушает тот же канал, что и приложение,
// поэтому обычные команды идут к ней без изменений; здесь — то, что с ней
// отличается. Прав администратора и UAC служба не требует.

// Подменяются в тестах.
var (
	svcCall     = control.CallService
	svcPing     = control.PingService
	svcExpected = control.ServiceExpected
	svcPoll     = time.Second
	svcWait     = 2 * time.Minute
)

const serviceDownHint = "Служба WDTT установлена, но не отвечает: она запускается или остановлена.\n" +
	"Проверить: wdtt svc status. Запустить (от администратора): sc start " + control.ServiceName

// viaService — на канале отвечает служба.
func viaService() bool {
	_, err := svcPing(3 * time.Second)
	return err == nil
}

func cmdSvc(args []string) int {
	if len(args) > 1 || (len(args) == 1 && !strings.EqualFold(args[0], "status")) {
		fmt.Println("Поддерживается только: wdtt svc status")
		return 2
	}
	info, err := svcPing(5 * time.Second)
	switch {
	case errors.Is(err, control.ErrNotService):
		fmt.Println("Служба не запущена: на канале управления отвечает приложение WDTT.")
		return 1
	case errors.Is(err, control.ErrNotRunning) && svcExpected():
		fmt.Println(serviceDownHint)
		return 1
	case errors.Is(err, control.ErrNotRunning):
		fmt.Println("Служба WDTT не установлена (установка — scripts\\install-svc.ps1).")
		return 1
	case err != nil:
		fmt.Println("Служба WDTT не ответила:", err)
		return 1
	}
	state := "работает"
	if !info.Ready {
		state = "запускается"
	}
	fmt.Printf("Служба:    %s (pid %d)\nВерсия:    %s\n", state, info.PID, info.Version)
	if u, err := updateState(); err == nil {
		printUpdateState(u)
	}
	if !info.Ready {
		return 1
	}
	return 0
}

func updateState() (*control.UpdateState, error) {
	resp, err := svcCall(control.Request{Cmd: control.CmdUpdateStatus}, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.SvcUpdate == nil {
		return nil, errors.New(resp.Error)
	}
	return resp.SvcUpdate, nil
}

func printUpdateState(u *control.UpdateState) {
	if u.Pending != "" {
		fmt.Printf("Обновление: проверяется %s, прежняя версия вернётся сама, если проверка не пройдёт до %s\n", u.Pending, u.Deadline)
	}
	if u.LastResult != "" {
		fmt.Printf("Последнее обновление: %s\n", u.LastResult)
	}
	if len(u.Quarantined) > 0 {
		fmt.Printf("Не прошли проверку: %s\n", strings.Join(u.Quarantined, ", "))
	}
}

// cmdServiceUpdate — wdtt update через службу.
func cmdServiceUpdate(o updateArgs) int {
	if o.status {
		u, err := updateState()
		if err != nil {
			fmt.Println("Ошибка:", err)
			return 1
		}
		fmt.Printf("Версия:    %s\n", u.Current)
		printUpdateState(u)
		return 0
	}
	req, timeout := control.Request{Cmd: control.CmdApplyUpdate, Prerelease: o.prerelease, Force: o.force}, 6*time.Minute
	if o.checkOnly {
		req, timeout = control.Request{Cmd: control.CmdUpdate, CheckOnly: true, Prerelease: o.prerelease}, 40*time.Second
	}
	resp, err := svcCall(req, timeout)
	if err != nil {
		fmt.Println("Служба WDTT не ответила:", err)
		return 1
	}
	if code := report(resp); code != 0 || resp.Update == nil || !resp.Update.Applying {
		return code
	}
	return waitServiceUpdate(resp.Update.LatestVersion)
}

// waitServiceUpdate ждёт, пока новая версия докажет, что работает, или служба
// вернёт прежнюю.
func waitServiceUpdate(target string) int {
	deadline := time.Now().Add(svcWait)
	idle := 0
	for time.Now().Before(deadline) {
		time.Sleep(svcPoll)
		u, err := updateState()
		if err != nil {
			idle = 0
			continue // служба перезапускается
		}
		for _, v := range u.Quarantined {
			if v == target {
				fmt.Printf("Версия %s не прошла проверку, служба вернула прежнюю (%s).\n", target, u.Current)
				printUpdateState(u)
				return 1
			}
		}
		switch {
		case u.Pending != "" || u.Busy:
			idle = 0
		case u.Active == target:
			fmt.Printf("✓ Обновлено до версии %s\n", u.Current)
			return 0
		default:
			if idle++; idle >= 5 {
				fmt.Println("Служба отложила обновление — причина в логе: wdtt logs")
				return 1
			}
		}
	}
	fmt.Printf("Служба не подтвердила версию %s за %s — проверьте: wdtt update status\n", target, svcWait)
	return 1
}

// serviceLogs — лог службы: её файлы без прав администратора не прочитать.
func serviceLogs(n int) int {
	resp, err := svcCall(control.Request{Cmd: control.CmdLogs, Lines: n}, 10*time.Second)
	if err != nil {
		fmt.Println("Служба WDTT не ответила:", err)
		return 1
	}
	if !resp.OK {
		fmt.Println("Ошибка:", resp.Error)
		return 1
	}
	var tail control.LogTail
	if err := json.Unmarshal(resp.Data, &tail); err != nil {
		fmt.Println("Неверный ответ службы:", err)
		return 1
	}
	fmt.Println("Лог:", tail.File)
	for _, l := range tail.Lines {
		fmt.Println(l)
	}
	return 0
}

// serviceSelected — сервер, выбранный в службе для следующего подключения.
func serviceSelected() string {
	resp, err := svcCall(control.Request{Cmd: control.CmdSettings}, 5*time.Second)
	if err != nil || !resp.OK {
		return ""
	}
	var s struct {
		Selected string `json:"selected"`
	}
	_ = json.Unmarshal(resp.Data, &s)
	return s.Selected
}

// serviceStarting — служба установлена, но команд ещё не принимает: её канала
// нет или она открыла его раньше, чем загрузилась.
func serviceStarting() bool {
	info, err := svcPing(3 * time.Second)
	if err != nil {
		return !errors.Is(err, control.ErrNotService) && svcExpected()
	}
	return !info.Ready
}

// connectWhenServiceUp ждёт готовности службы и отправляет ей команду.
func connectWhenServiceUp(req control.Request) (control.Response, bool) {
	fmt.Println("Служба WDTT запускается — жду…")
	for deadline := time.Now().Add(svcWait); time.Now().Before(deadline); time.Sleep(svcPoll) {
		if info, err := svcPing(3 * time.Second); err != nil || !info.Ready {
			continue
		}
		if resp, err := svcCall(req, 90*time.Second); err == nil {
			return resp, true
		}
	}
	return control.Response{}, false
}
