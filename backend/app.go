package backend

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	stdruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// killOldInstances removed to reduce VirusTotal behavior alerts.
// See process_windows.go for history.

// appVersion — версия сборки. Релизы форка ставят её из тега:
// -ldflags "-X wdtt-desktop/backend.appVersion=2.1.6.1" (база upstream +
// номер сборки форка). Локальная сборка — «…-dev».
var appVersion = "2.1.6.0-dev"

// App — Wails App, связующее звено между UI и Orchestrator.
type App struct {
	ctx         context.Context
	store       *Store
	orch        *Orchestrator // nil в тонком режиме
	failover    *failoverController // только в службе
	svc         *serviceClient // служба, если окно работает через неё
	trayEnabled atomic.Bool
	trayIcon    []byte
	closeAction atomic.Value // string: "ask" / "hide" / "exit"
	allowExit   atomic.Bool  // одноразовый флаг для runtime.Quit без remember

	uiConnectRequested atomic.Bool // подключиться из окна при его загрузке (см. TakeConnectRequest)

	stopSessionEnd func() // снимает слушатель завершения сеанса Windows
	dnsLockMu      sync.Mutex
	unlockDNS      func() // освобождает мьютекс DNS (держим всё время работы)

	controlMu sync.Mutex
	controlLn net.Listener

	updateMu          sync.Mutex
	updateOpMu        sync.Mutex
	updateStatus      UpdateStatus
	updateCancel      context.CancelFunc
	updateNetCh       chan struct{}
	updateNotifiedVer string
	updateCfg         updater.Config
	updateApplied     atomic.Bool
	updateScheduled   atomic.Bool
	updateTunnelUp    atomic.Bool
	updateInitialWait time.Duration
	updateConnectWait time.Duration
	updateRetryWait   time.Duration
	quitAppFn         func()
	reconnectFn       func(profile string)
	tunnelStateFn     func() (running bool, profile string)
	stopTunnelFn      func() bool
}

var lockDNSFn = control.LockDNS

func (a *App) ensureDNSLock(wait time.Duration) error {
	a.dnsLockMu.Lock()
	defer a.dnsLockMu.Unlock()
	if a.unlockDNS != nil {
		return nil
	}
	unlock, err := lockDNSFn(wait)
	if err != nil {
		return err
	}
	a.unlockDNS = unlock
	return nil
}

// releaseDNSLock отдаёт право менять DNS.
func (a *App) releaseDNSLock() {
	a.dnsLockMu.Lock()
	unlock := a.unlockDNS
	a.unlockDNS = nil
	a.dnsLockMu.Unlock()
	if unlock != nil {
		unlock()
	}
}

// tunnelOps — подключение, которым управляют команды.
type tunnelOps interface {
	SwitchTo(name string) error
	Stop() bool
	IsRunning() bool
	Status() control.Status
}

func (a *App) tunnel() tunnelOps {
	if a.failover != nil {
		return a.failover
	}
	return a.orch
}

func NewApp(trayIcon []byte) *App {
	a := &App{
		trayIcon: trayIcon,
		store:    NewStore(),
	}
	a.closeAction.Store("ask")
	return a
}

// Startup вызывается Wails при инициализации. Здесь создаём Orchestrator
// и регистрируем трей (если включён).
func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
	log.Printf("[APP] Запуск: версия %s, pid %d", appVersion, os.Getpid())
	if a.svc != nil {
		a.startThin()
		return
	}
	// Мьютекс DNS держим всё время работы: «wdtt restore-dns» видит, что
	// приложение запущено, и не трогает адаптеры в обход него. Если консоль
	// как раз возвращает DNS — дожидаемся её. Без владения мьютексом
	// операции с DNS (в т.ч. восстановление и подключение) не выполняются.
	if lockErr := a.ensureDNSLock(30 * time.Second); lockErr == nil {
		if _, err := core.RestoreStaleDNSBackup(); err != nil {
			log.Printf("[DNS] Не удалось вернуть DNS из резервной копии: %v", err)
		}
	} else {
		log.Printf("[DNS] Мьютекс DNS не получен: %v", lockErr)
	}
	log.Printf("[APP] Проверка резервной копии DNS завершена")
	// При выключении/перезагрузке ОС обычное отключение не успевает вернуть
	// DNS. Restart Manager (ENDSESSION_CLOSEAPP) просит само приложение
	// закрыться — выходим без вопроса о закрытии и без ухода в трей.
	a.stopSessionEnd = startSessionEndListener(core.RestoreDNSOnShutdown, func() {
		a.allowExit.Store(true)
		ui.Quit(a.ctx)
	})
	a.restoreSettings()
	a.orch = NewOrchestrator(ctx, a.onTrayUpdate)
	a.startTrayIfNeeded()
	a.startControl()
	log.Printf("[APP] Канал управления и подключение при запуске обработаны")
	a.startUpdateLoop()
}

// OnSecondInstance — приложение запустили ещё раз: показываем окно этого
// экземпляра вместо второго (два экземпляра делили бы один WG-интерфейс).
func (a *App) OnSecondInstance() {
	if a.ctx == nil {
		return
	}
	ui.WindowShow(a.ctx)
	ui.WindowUnminimise(a.ctx)
}

// restoreSettings loads persisted settings and applies them to core / UI state.
func (a *App) restoreSettings() {
	st := a.store.GetSettings()
	a.closeAction.Store(st.CloseAction)
	a.applyTunnelSettings(st)
	if st.AutoStart {
		_ = SetAutoStart(true)
	}
}

// applyTunnelSettings передаёт ядру сохранённые настройки туннеля.
func (a *App) applyTunnelSettings(st AppSettings) {
	core.SetVkAuthMode(st.VkAuthMode)
	core.SetAccountWorkersPerHash(st.AccountWorkersPerHash)
	core.SetObfsMode(st.ObfsMode)
	core.SetTokenDir(a.store.configDir)
}

// onTrayUpdate вызывается Orchestrator при обновлении статистики.
// Транслирует в Windows tray (если он активен).
func (a *App) onTrayUpdate(connected bool, rx, tx int64, workers int32) {
	setTrayStatus(connected, rx, tx, workers)
	a.notifyTunnelState(connected, workers)
}

// OnBeforeClose обрабатывает клик по X:
//   - allowExit = true → разовый выход (без remember), return false
//   - "ask"  → emit "show_close_dialog" на фронт, return true (отмена закрытия)
//   - "hide" → WindowHide, return true
//   - "exit" → return false (разрешить закрытие)
//
// "ask" — дефолт; фронт показывает диалог с галочкой "Запомнить выбор"
// и вызывает SetCloseAction для смены режима.
func (a *App) OnBeforeClose(ctx context.Context) bool {
	if a.allowExit.Load() {
		a.allowExit.Store(false)
		return false
	}
	act, _ := a.closeAction.Load().(string)
	switch act {
	case "hide":
		ui.WindowHide(ctx)
		return true
	case "exit":
		// Останавливаем туннель в фоне, не блокируя закрытие окна
		go func() {
			if a.orch != nil {
				a.orch.Stop()
			}
		}()
		return false
	default: // "ask"
		ui.EventsEmit(a.ctx, "show_close_dialog")
		return true
	}
}

// SetCloseAction — вызывается фронтом из диалога при клике пользователя.
//   action   = "hide" | "exit"  → применить сейчас
//   remember = true             → сохранить в atomic (влияет на будущие OnBeforeClose)
//   remember = false            → только применить, не сохранять
// При action="exit" без remember устанавливается одноразовый флаг allowExit,
// чтобы runtime.Quit не зациклился через повторный OnBeforeClose.
func (a *App) SetCloseAction(action string, remember bool) {
	if remember {
		a.closeAction.Store(action)
		_ = a.store.UpdateSettings(func(st AppSettings) AppSettings {
			st.CloseAction = action
			return st
		})
	}
	switch action {
	case "hide":
		ui.WindowHide(a.ctx)
	case "exit":
		// Запускаем остановку туннеля в фоне, не блокируя закрытие окна
		if a.orch != nil {
			go a.orch.Stop()
		}
		if !remember {
			a.allowExit.Store(true)
		}
		ui.Quit(a.ctx)
	}
}

// SetCloseActionPreference — вызывается фронтом при старте, чтобы синхронизировать
// ранее сохранённый выбор (из localStorage) с Go-стороной. Ничего не применяет.
func (a *App) SetCloseActionPreference(action string) {
	if action == "hide" || action == "exit" || action == "ask" {
		a.closeAction.Store(action)
	}
}

// GetSettings returns persisted app settings to the frontend.
func (a *App) GetSettings() AppSettings { return a.store.GetSettings() }

// SaveSettings persists app settings from the frontend.
func (a *App) SaveSettings(st AppSettings) error { return a.store.SaveSettings(st) }

// ListSubscriptions returns all persisted subscriptions.
func (a *App) ListSubscriptions() []Subscription { return a.store.ListSubscriptions() }

// AddSubscription fetches and persists a new subscription.
func (a *App) AddSubscription(url string) (Subscription, error) { return a.store.AddSubscription(url) }

// UpdateSubscription re-fetches a subscription by id.
func (a *App) UpdateSubscription(id string) (Subscription, error) { return a.store.UpdateSubscription(id) }

// DeleteSubscription removes a subscription and its profiles.
func (a *App) DeleteSubscription(id string) error { return a.store.DeleteSubscription(id) }

// GetSubscriptionProfiles returns all profiles from subscription directories.
func (a *App) GetSubscriptionProfiles() map[string]ProfileData { return a.store.GetSubscriptionProfiles() }

// OpenSubscriptionFolder opens the subscription profiles folder in Explorer.
func (a *App) OpenSubscriptionFolder(id string) error {
	dir := filepath.Join(a.store.configDir, "subscriptions", id)
	_ = os.MkdirAll(dir, 0755)
	var cmd string
	var args []string
	switch stdruntime.GOOS {
	case "windows":
		cmd = "explorer"
		args = []string{dir}
	case "darwin":
		cmd = "open"
		args = []string{dir}
	default:
		cmd = "xdg-open"
		args = []string{dir}
	}
	return exec.Command(cmd, args...).Start()
}

// SetAutoStartSetting enables/disables auto-start and persists the choice.
func (a *App) SetAutoStartSetting(enabled bool) error {
	if err := SetAutoStart(enabled); err != nil {
		return err
	}
	return a.store.UpdateSettings(func(st AppSettings) AppSettings {
		st.AutoStart = enabled
		return st
	})
}

// ─── Методы, вызываемые из JS (Wails binding) ───

// Connect — запустить сессию.
func (a *App) Connect(p ConnectParams) error {
	if a.svc != nil {
		return a.svc.do(control.Request{Cmd: control.CmdStart}, p, nil, 90*time.Second)
	}
	if err := a.ensureDNSLock(5 * time.Second); err != nil {
		return err
	}
	return a.orch.Start(p)
}

// Disconnect — остановить сессию.
func (a *App) Disconnect() {
	if a.svc != nil {
		if err := a.svc.disconnect(); err != nil {
			ui.EventsEmit(a.ctx, "log", "ERROR", "[СЛУЖБА] "+err.Error())
		}
		return
	}
	a.orch.Stop()
}

// ForceDisconnect — принудительный сброс состояния (если сессия зависла).
func (a *App) ForceDisconnect() {
	stopped := false
	if a.svc != nil {
		stopped = a.svc.disconnect() == nil
	} else {
		stopped = a.orch.Stop()
	}
	if !stopped {
		// О завершении сообщит сама сессия, когда закончит снятие.
		ui.EventsEmit(a.ctx, "log", "WARN", "Туннель ещё снимается — подождите")
		return
	}
	ui.EventsEmit(a.ctx, "state_changed", "disconnected")
	ui.EventsEmit(a.ctx, "log", "WARN", "Принудительный сброс состояния туннеля")
}

// IsRunning — работает ли туннель прямо сейчас.
// Version returns the current app version.
func (a *App) Version() string { return appVersion }

func (a *App) IsRunning() bool {
	if a.svc != nil {
		return a.svc.running()
	}
	return a.orch.IsRunning()
}

// Pause / Resume — doze-режим воркеров.
func (a *App) Pause() {
	if a.orch != nil {
		a.orch.Pause()
	}
}

func (a *App) Resume() {
	if a.orch != nil {
		a.orch.Resume()
	}
}

func (a *App) SendCaptchaResult(token string) {
	if a.svc != nil {
		a.svc.submitCaptcha(token)
		return
	}
	a.orch.SendCaptchaResult(token)
}

// SendTurnCreds — передаёт TURN-креды от VK-аккаунта в ядро.
func (a *App) SendTurnCreds(payload string) {
	if a.orch != nil {
		a.orch.SendTurnCreds(payload)
	}
}

// GetVkAuthMode — текущий режим VK-авторизации.
func (a *App) GetVkAuthMode() string {
	if a.svc != nil {
		if st, err := a.svc.settings(nil); err == nil && st.VkAuthMode != nil {
			return *st.VkAuthMode
		}
		return a.store.GetSettings().VkAuthMode
	}
	return core.GetVkAuthMode()
}

// SetVkAuthMode — установить режим VK-авторизации.
func (a *App) SetVkAuthMode(mode string) string {
	if a.svc != nil {
		if st, err := a.svc.settings(&tunnelSettings{VkAuthMode: &mode}); err == nil && st.VkAuthMode != nil {
			return *st.VkAuthMode
		}
		return a.GetVkAuthMode()
	}
	result := core.SetVkAuthMode(mode)
	_ = a.store.UpdateSettings(func(st AppSettings) AppSettings {
		st.VkAuthMode = result
		return st
	})
	return result
}

// GetAccountWorkersPerHash — число потоков на ссылку VK в режиме аккаунта (1..10).
func (a *App) GetAccountWorkersPerHash() int {
	if a.svc != nil {
		if st, err := a.svc.settings(nil); err == nil && st.AccountWorkersPerHash != nil {
			return *st.AccountWorkersPerHash
		}
	}
	return core.GetAccountWorkersPerHash()
}

// SetAccountWorkersPerHash — установить и сохранить число потоков на ссылку VK
// в режиме аккаунта (1..10; <=0 — значение по умолчанию 8).
func (a *App) SetAccountWorkersPerHash(n int) int {
	if a.svc != nil {
		if st, err := a.svc.settings(&tunnelSettings{AccountWorkersPerHash: &n}); err == nil && st.AccountWorkersPerHash != nil {
			return *st.AccountWorkersPerHash
		}
		return a.GetAccountWorkersPerHash()
	}
	result := core.SetAccountWorkersPerHash(n)
	_ = a.store.UpdateSettings(func(st AppSettings) AppSettings {
		st.AccountWorkersPerHash = result
		return st
	})
	return result
}

// GetObfsMode returns the current RTP masking mode (unified/audio/video).
func (a *App) GetObfsMode() string {
	if a.svc != nil {
		if st, err := a.svc.settings(nil); err == nil && st.ObfsMode != nil {
			return *st.ObfsMode
		}
	}
	return core.NormalizeObfsMode(a.store.GetSettings().ObfsMode)
}

// SetObfsMode persists and applies the RTP masking mode.
// Updates the process value only after the settings file write succeeds.
func (a *App) SetObfsMode(mode string) (string, error) {
	if a.svc != nil {
		st, err := a.svc.settings(&tunnelSettings{ObfsMode: &mode})
		if err != nil {
			return "", err
		}
		if st.ObfsMode != nil {
			mode = *st.ObfsMode
		}
		return mode, nil
	}
	normalized := core.NormalizeObfsMode(mode)
	if err := a.store.UpdateSettings(func(st AppSettings) AppSettings {
		st.ObfsMode = normalized
		return st
	}); err != nil {
		return "", err
	}
	return core.SetObfsMode(normalized), nil
}

// GetVkAuthStatus — статус авторизации VK (для UI).
func (a *App) GetVkAuthStatus() map[string]interface{} {
	mode := a.GetVkAuthMode()
	result := map[string]interface{}{
		"mode":   mode,
		"active": mode == "account",
	}
	if mode == "account" {
		result["cachedHashes"] = core.CountInjectedCreds()
	}
	return result
}

// startTrayIfNeeded — инициализация Windows tray (запускается из Startup).
// Безусловно: тред сам спит до первого SetTrayEnabled(true).
// Shutdown вызывается Wails при завершении приложения (OnShutdown).
// Останавливает туннель (WireGuard, DNS-прокси, маршруты), если он был активен.
func (a *App) Shutdown(ctx context.Context) {
	log.Printf("[APP] Завершение работы")
	if a.svc != nil {
		a.stopThin() // туннель остаётся у службы
		return
	}
	a.stopUpdateLoop()
	a.stopControl()
	core.StopCaptiveWatcher()
	if a.orch != nil && !a.orch.Stop() {
		log.Printf("[APP] Туннель не успел сняться до выхода")
	}
	// Слушатель живёт до конца отключения: завершение сеанса ОС может
	// прийти, пока туннель ещё снимается.
	if a.stopSessionEnd != nil {
		a.stopSessionEnd()
	}
	a.dnsLockMu.Lock()
	unlock := a.unlockDNS
	a.unlockDNS = nil
	a.dnsLockMu.Unlock()
	if unlock != nil {
		unlock()
	}
	log.Printf("[APP] Завершение работы: готово")
}

func (a *App) startTrayIfNeeded() {
	startTray(a.trayIcon,
		func() { // onShow — открыть/показать окно
			ui.WindowShow(a.ctx)
		},
		func() { // onToggle — подключиться/отключиться
			if a.svc != nil && a.svc.running() {
				_ = a.svc.disconnect()
			} else if a.orch != nil && a.orch.IsRunning() {
				a.orch.Stop()
			} else {
				ui.EventsEmit(a.ctx, "tray_request_connect")
			}
		},
		func() { // onQuit — закрыть приложение полностью (обходит OnBeforeClose)
			if a.orch != nil {
				a.orch.Stop()
			}
			a.allowExit.Store(true)
			ui.Quit(a.ctx)
		},
	)
}

// CheckVPN — список активных VPN-интерфейсов (исключая наш wg-turn).
func (a *App) CheckVPN() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		n := strings.ToLower(iface.Name)
		if n == wgIface {
			continue
		}
		if strings.HasPrefix(n, "tun") ||
			strings.HasPrefix(n, "tap") ||
			strings.HasPrefix(n, "wg") ||
			strings.HasPrefix(n, "ppp") ||
			strings.HasPrefix(n, "nordlynx") ||
			strings.HasPrefix(n, "proton") ||
			strings.HasPrefix(n, "utun") ||
			strings.HasPrefix(n, "ipsec") {
			found = append(found, iface.Name)
		}
	}
	return found
}

// ─── Профили ───

// SaveProfile — сохранить профиль по имени.
func (a *App) SaveProfile(name string, p ProfileData) error {
	if a.svc != nil {
		return a.svc.do(control.Request{Cmd: control.CmdSaveProfile, Profile: name}, p, nil, 10*time.Second)
	}
	return a.store.SaveProfile(name, p)
}

// GetProfile — загрузить профиль.
func (a *App) GetProfile(name string) (*ProfileData, error) {
	if a.svc != nil {
		all, err := a.svc.profiles()
		if err != nil {
			return nil, err
		}
		p, ok := all[name]
		if !ok {
			return nil, fmt.Errorf("profile %q not found", name)
		}
		return &p, nil
	}
	return a.store.LoadProfile(name)
}

// DeleteProfile — удалить профиль.
func (a *App) DeleteProfile(name string) error {
	if a.svc != nil {
		_, err := a.svc.call(control.Request{Cmd: control.CmdDeleteProfile, Profile: name}, 10*time.Second)
		return err
	}
	return a.store.DeleteProfile(name)
}

// ListProfiles — список имён сохранённых профилей.
func (a *App) ListProfiles() []string {
	all, err := a.allProfiles()
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	return names
}

// ListProfilesMap returns all profiles keyed by name (useful for the UI).
func (a *App) ListProfilesMap() map[string]ProfileData {
	all, _ := a.allProfiles()
	return all
}

func (a *App) allProfiles() (map[string]ProfileData, error) {
	if a.svc != nil {
		return a.svc.profiles()
	}
	return a.store.ListProfiles()
}

