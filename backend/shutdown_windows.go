//go:build windows

package backend

import (
	"log"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/win"
)

// Завершение сеанса Windows (выключение, перезагрузка после обновлений,
// выход из системы). Wails не обрабатывает WM_QUERYENDSESSION/WM_ENDSESSION,
// а обычное отключение туннеля ждёт сессию до 20 с — ОС завершает процесс
// раньше, и подменённый DNS остаётся в постоянной конфигурации адаптеров.
// Поэтому отдельное скрытое окно верхнего уровня (message-only окна
// HWND_MESSAGE эти сообщения не получают) синхронно возвращает DNS, пока
// ОС ждёт ответа на WM_ENDSESSION. Если сеанс не завершается, а приложение
// просят закрыться (ENDSESSION_CLOSEAPP — Restart Manager при обновлении),
// после отката DNS приложение выходит само.

// endSessionCloseApp — флаг ENDSESSION_CLOSEAPP в lParam WM_ENDSESSION.
const endSessionCloseApp = 0x00000001

var (
	procShutdownBlockReasonCreate  = user32.NewProc("ShutdownBlockReasonCreate")
	procShutdownBlockReasonDestroy = user32.NewProc("ShutdownBlockReasonDestroy")

	sessionEndMu      sync.Mutex
	sessionEndHandler func()
	sessionCloseApp   func()

	// Колбэк создаётся один раз: число syscall.NewCallback в процессе ограничено.
	sessionEndWndProc = syscall.NewCallback(func(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
		switch msg {
		case win.WM_QUERYENDSESSION:
			if reason, err := syscall.UTF16PtrFromString("WDTT возвращает настройки DNS"); err == nil {
				_, _, _ = procShutdownBlockReasonCreate.Call(uintptr(hwnd), uintptr(unsafe.Pointer(reason)))
			}
			return 1 // никогда не запрещаем завершение сеанса
		case win.WM_ENDSESSION:
			if wp != 0 {
				sessionEndMu.Lock()
				h, closeApp := sessionEndHandler, sessionCloseApp
				sessionEndMu.Unlock()
				if h != nil {
					h()
				}
				_, _, _ = procShutdownBlockReasonDestroy.Call(uintptr(hwnd))
				// Выход — асинхронно: завершение приложения закрывает и это
				// окно, а WndProc должна сначала вернуть ответ ОС.
				if lp&endSessionCloseApp != 0 && closeApp != nil {
					go closeApp()
				}
				return 0
			}
			_, _, _ = procShutdownBlockReasonDestroy.Call(uintptr(hwnd))
			return 0
		case win.WM_CLOSE:
			win.DestroyWindow(hwnd)
			return 0
		case win.WM_DESTROY:
			win.PostQuitMessage(0)
			return 0
		}
		return win.DefWindowProc(hwnd, msg, wp, lp)
	})
)

// startSessionEndListener создаёт скрытое окно, которое синхронно вызывает
// onEnd при завершении сеанса Windows, а при ENDSESSION_CLOSEAPP после него —
// onCloseApp (асинхронно). Возвращает функцию остановки.
func startSessionEndListener(onEnd, onCloseApp func()) (stop func()) {
	sessionEndMu.Lock()
	sessionEndHandler, sessionCloseApp = onEnd, onCloseApp
	sessionEndMu.Unlock()

	ready := make(chan win.HWND, 1)
	go func() {
		// Окно принадлежит создавшему его потоку ОС: цикл сообщений обязан
		// работать на нём же.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		className, _ := syscall.UTF16PtrFromString("wdtt_session_end")
		hInst := win.GetModuleHandle(nil)
		wc := win.WNDCLASSEX{
			CbSize:        uint32(unsafe.Sizeof(win.WNDCLASSEX{})),
			LpfnWndProc:   sessionEndWndProc,
			HInstance:     hInst,
			LpszClassName: className,
		}
		win.RegisterClassEx(&wc) // повторная регистрация того же класса безвредна
		// Родитель 0 и без WS_VISIBLE: окно верхнего уровня, но невидимое.
		hwnd := win.CreateWindowEx(0, className, className, win.WS_OVERLAPPED, 0, 0, 0, 0, 0, 0, hInst, nil)
		ready <- hwnd
		if hwnd == 0 {
			log.Printf("[SESSION] Не удалось создать окно для завершения сеанса: %v", syscall.GetLastError())
			return
		}
		var msg win.MSG
		for win.GetMessage(&msg, 0, 0, 0) > 0 {
			win.TranslateMessage(&msg)
			win.DispatchMessage(&msg)
		}
	}()
	hwnd := <-ready
	return func() {
		if hwnd != 0 {
			win.PostMessage(hwnd, win.WM_CLOSE, 0, 0)
		}
	}
}
