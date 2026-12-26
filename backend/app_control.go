package backend

import (
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"wdtt-desktop/control"
	"wg-turn-client/core"
)

// startControl открывает канал управления для консольной утилиты (wdtt.exe
// в папке cli) и выполняет отложенную просьбу «подключиться при запуске».
func (a *App) startControl() {
	a.startControlListener()
	a.connectIfRequested()
}

// Подменяются в тестах.
var (
	controlListenFn         = control.Listen
	controlListenRetryDelay = 200 * time.Millisecond
)

const controlListenAttempts = 5

// startControlListener открывает канал управления. При быстром перезапуске
// прежний процесс ещё может закрывать свой канал — пробуем несколько раз,
// иначе приложение осталось бы недоступным из консоли до следующего запуска.
func (a *App) startControlListener() {
	a.controlMu.Lock()
	if a.controlLn != nil {
		a.controlMu.Unlock()
		return
	}
	l, err := controlListenFn()
	for i := 1; err != nil && i < controlListenAttempts; i++ {
		time.Sleep(controlListenRetryDelay)
		l, err = controlListenFn()
	}
	if err != nil {
		a.controlMu.Unlock()
		log.Printf("[CTL] Канал управления не открыт: %v", err)
		return
	}
	a.controlLn = l
	a.controlMu.Unlock()
	go control.Serve(l, a.handleControl)
}

func (a *App) stopControl() {
	a.controlMu.Lock()
	l := a.controlLn
	a.controlLn = nil
	a.controlMu.Unlock()
	if l != nil {
		_ = l.Close()
	}
}

// ConnectFlag — ключ командной строки «подключиться при запуске»: с ним
// приложение ставит в автозапуск (после входа в Windows туннель
// поднимается сам, а не только открывается окно).
const ConnectFlag = "--connect"

// RequestConnectIfFlagged вызывается в main до передачи запуска задаче
// планировщика (она аргументов не передаёт): ключ --connect превращается в
// файл-просьбу pending_connect, которую прочитает запущенный экземпляр.
func RequestConnectIfFlagged(args []string) {
	for _, a := range args {
		if a == ConnectFlag {
			_ = os.MkdirAll(control.ConfigDir(), 0755)
			if _, err := os.Stat(control.PendingConnectPath()); err != nil {
				_ = os.WriteFile(control.PendingConnectPath(), nil, 0600)
			}
			return
		}
	}
}

// connectIfRequested — консольная утилита запустила приложение с просьбой
// подключиться (файл pending_connect с именем профиля, пусто — последний).
func (a *App) connectIfRequested() {
	path := control.PendingConnectPath()
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = os.Remove(path)
	name := strings.TrimSpace(string(b))
	go func() {
		if err := a.ensureDNSLock(5 * time.Second); err != nil {
			log.Printf("[CTL] Подключение при запуске отменено: %v", err)
			return
		}
		if err := a.orch.SwitchTo(name); err == errNoLastParams {
			// Параметров ещё нет — пусть подключит окно, как кнопкой. Окно
			// в этот момент может быть ещё не загружено, поэтому ставим флаг
			// (TakeConnectRequest) и одновременно шлём событие на случай, если
			// окно уже смонтировалось до этой горутины.
			// Названный сервер сначала делаем выбранным — если профиль не
			// найден или не сохранился, не подменяем его другим сервером.
			target := ""
			if name != "" {
				var found bool
				target, found = findProfile(a.profileInfos(), name)
				if !found {
					log.Printf("[CTL] Подключение при запуске: нет профиля %q", name)
					return
				}
				if err := a.orch.SelectProfile(target); err != nil {
					log.Printf("[CTL] Подключение при запуске: %v", err)
					return
				}
			}
			a.uiConnectRequested.Store(true)
			if a.ctx != nil {
				ui.EventsEmit(a.ctx, "startup_request_connect")
			}
		} else if err != nil {
			log.Printf("[CTL] Подключение при запуске не удалось: %v", err)
		}
	}()
}

// TakeConnectRequest — окно при загрузке спрашивает, просили ли подключиться
// при запуске (консольная утилита, установщик). Флаг одноразовый.
func (a *App) TakeConnectRequest() bool {
	return a.uiConnectRequested.Swap(false)
}

// GetLastSelectedProfile — имя ручного профиля из profiles/, выбранного для
// подключения (последнее ручное подключение или `wdtt select`). Для профиля
// подписки (PeerAddr != "") возвращает пустую строку, чтобы окно сохранило
// собственный выбор подписки в localStorage.
func (a *App) GetLastSelectedProfile() string {
	if a.svc != nil {
		st, _ := a.svc.settings(nil)
		return st.Selected
	}
	if a.orch == nil {
		return ""
	}
	if p, ok := a.orch.LastParams(); ok && p.PeerAddr == "" {
		return p.Profile
	}
	return ""
}

func (a *App) profileInfos() []control.ProfileInfo {
	all, _ := a.store.ListProfiles()
	out := make([]control.ProfileInfo, 0, len(all))
	for name, p := range all {
		out = append(out, control.ProfileInfo{Name: name, Peer: p.PeerAddr})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// nextProfile — профиль после current по алфавиту (по кругу).
func nextProfile(profiles []control.ProfileInfo, current string) (string, bool) {
	if len(profiles) < 2 {
		return "", false
	}
	for i, p := range profiles {
		if p.Name == current {
			return profiles[(i+1)%len(profiles)].Name, true
		}
	}
	return profiles[0].Name, true
}

func findProfile(profiles []control.ProfileInfo, name string) (string, bool) {
	for _, p := range profiles {
		if strings.EqualFold(p.Name, name) {
			return p.Name, true
		}
	}
	// Можно назвать сервер адресом: «203.0.113.10» или «203.0.113.10:3478».
	for _, p := range profiles {
		if p.Peer == name || strings.HasPrefix(p.Peer, name+":") {
			return p.Name, true
		}
	}
	return "", false
}

func (a *App) handleControl(req control.Request) control.Response {
	profiles := a.profileInfos()
	status := func() *control.Status {
		st := a.tunnel().Status()
		st.Profiles = profiles
		return &st
	}
	fail := func(msg string) control.Response { return control.Response{Error: msg, Status: status()} }
	ok := func(msg string) control.Response { return control.Response{OK: true, Message: msg, Status: status()} }

	switch req.Cmd {
	case control.CmdStatus:
		return ok("")

	case control.CmdSwitch, control.CmdStart, control.CmdReconnect:
		if err := a.ensureDNSLock(5 * time.Second); err != nil {
			return fail(err.Error())
		}
		cur := a.tunnel().Status().Profile
		if cur == "" {
			if p, has := a.orch.LastParams(); has {
				cur = p.Profile
			}
		}
		target := ""
		switch {
		case req.Cmd == control.CmdReconnect:
			target = cur
		case req.Profile != "":
			name, found := findProfile(profiles, req.Profile)
			if !found {
				return fail("нет сервера «" + req.Profile + "» — список: wdtt servers")
			}
			target = name
		case req.Cmd == control.CmdSwitch:
			name, has := nextProfile(profiles, cur)
			if !has {
				return fail("сохранён только один сервер — переключаться некуда")
			}
			target = name
		}
		if req.Cmd == control.CmdStart && a.tunnel().IsRunning() && (target == "" || target == cur) {
			return ok("уже подключено или подключается")
		}
		ui.EventsEmit(a.ctx, "log", "INFO", "[CTL] Команда из консоли: "+req.Cmd+" "+target)
		if err := a.tunnel().SwitchTo(target); err != nil {
			if err == errNoLastParams && req.Cmd == control.CmdStart {
				ui.EventsEmit(a.ctx, "tray_request_connect", target)
				return ok("подключаю из окна (параметров прошлого подключения ещё нет)")
			}
			return fail(err.Error())
		}
		return ok("подключаюсь к " + displayName(profiles, target))

	case control.CmdSelect:
		if strings.TrimSpace(req.Profile) == "" {
			return fail("укажите сервер: wdtt select <сервер> — список: wdtt servers")
		}
		name, found := findProfile(profiles, req.Profile)
		if !found {
			return fail("нет сервера «" + req.Profile + "» — список: wdtt servers")
		}
		if a.tunnel().IsRunning() {
			return fail(errSelectWhileRunning.Error())
		}
		if err := a.orch.SelectProfile(name); err != nil {
			return fail(err.Error())
		}
		return ok("выбран сервер " + displayName(profiles, name))

	case control.CmdStop:
		if !a.tunnel().Stop() {
			return fail("таймаут остановки туннеля — завершение ещё продолжается")
		}
		return ok("туннель отключён")

	case control.CmdShow:
		ui.WindowShow(a.ctx)
		ui.WindowUnminimise(a.ctx)
		return ok("")

	case control.CmdRestoreDNS:
		// Под мьютексом DNS этого процесса и только без сессии: при активном
		// туннеле подмена штатная, приложение вернёт DNS при отключении.
		if err := a.ensureDNSLock(0); err != nil {
			return fail(err.Error())
		}
		if a.tunnel().IsRunning() {
			return fail("туннель активен — DNS вернётся при отключении; сначала: wdtt stop")
		}
		restored, err := restoreStaleDNS()
		if err != nil {
			return fail("не удалось вернуть DNS: " + err.Error())
		}
		return ok(restoreDNSMessage(restored))

	case control.CmdUpdate:
		return a.handleControlUpdate(req)

	case control.CmdQuit:
		// Останавливаем до ответа: выход посреди снятия оставил бы маршруты и
		// DNS неубранными, а отправитель должен узнать об отказе.
		if a.orch != nil && !a.orch.Stop() {
			return fail("таймаут остановки туннеля — выход отменён, завершение ещё продолжается")
		}
		go func() {
			time.Sleep(200 * time.Millisecond) // ответ успевает уйти
			a.quitApp()
		}()
		return ok("приложение закрывается")
	}
	return fail("неизвестная команда «" + req.Cmd + "»")
}

// quitApp закрывает приложение без вопроса о закрытии окна.
func (a *App) quitApp() {
	a.allowExit.Store(true)
	if a.quitAppFn != nil {
		a.quitAppFn()
	} else if a.ctx != nil {
		ui.Quit(a.ctx)
	}
}

// restoreStaleDNS — подменяется в тестах, чтобы не трогать живые адаптеры.
var restoreStaleDNS = core.RestoreStaleDNSBackupWithFallback

func restoreDNSMessage(restored []string) string {
	if len(restored) == 0 {
		return "подменённого DNS не найдено"
	}
	return "DNS возвращён: " + strings.Join(restored, ", ")
}

func displayName(profiles []control.ProfileInfo, name string) string {
	for _, p := range profiles {
		if p.Name == name && p.Peer != "" && p.Peer != name {
			return name + " (" + p.Peer + ")"
		}
	}
	return name
}
