package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"wdtt-desktop/control"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// Тонкий режим: установлена служба wdtt-svc. Окно работает без прав
// администратора, туннель, профили и обновления принадлежат службе, а окно
// передаёт ей команды и показывает её события. Закрытие или падение окна
// туннель не трогает.

// serviceClient — связь окна со службой.
type serviceClient struct {
	callFn func(control.Request, time.Duration) (control.Response, error)
	// Паузы (в тестах короче).
	retryDelay time.Duration
	pollWait   time.Duration
	statusPoll time.Duration

	stop context.CancelFunc
	wg   sync.WaitGroup

	mu        sync.Mutex
	auth      map[string]context.CancelFunc // запросы авторизации, которые окно выполняет
	captchaID string
	shown     string // состояние туннеля, последним отправленное в окно
	shownSeq  int    // растёт с каждой отправкой
}

func newServiceClient() *serviceClient {
	return &serviceClient{callFn: control.CallService, retryDelay: time.Second, pollWait: 15 * time.Second, statusPoll: 3 * time.Second,
		auth: map[string]context.CancelFunc{}}
}

// ServiceAvailable — служба отвечает или установлена и ещё запускается.
func ServiceAvailable() bool {
	_, err := control.PingService(2 * time.Second)
	return err == nil || control.ServiceExpected()
}

// NewThinApp — окно поверх службы.
func NewThinApp(trayIcon []byte) *App {
	a := NewApp(trayIcon)
	a.svc = newServiceClient()
	return a
}

var errServiceDown = errors.New("служба WDTT не отвечает — она запускается или остановлена")

func (c *serviceClient) call(req control.Request, timeout time.Duration) (control.Response, error) {
	resp, err := c.callFn(req, timeout)
	if err != nil {
		if errors.Is(err, control.ErrNotRunning) || errors.Is(err, control.ErrNotService) {
			return resp, errServiceDown
		}
		return resp, fmt.Errorf("служба WDTT: %w", err)
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// do — команда с телом params (nil — без тела); ответ раскладывается в out.
func (c *serviceClient) do(req control.Request, params, out any, timeout time.Duration) error {
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		req.Params = b
	}
	resp, err := c.call(req, timeout)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(resp.Data, out)
}

func (c *serviceClient) status() (*control.Status, error) {
	resp, err := c.call(control.Request{Cmd: control.CmdStatus}, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.Status == nil {
		return nil, errors.New("служба WDTT не сообщила состояние")
	}
	return resp.Status, nil
}

func (c *serviceClient) running() bool {
	st, err := c.status()
	return err == nil && st.State != control.StateDisconnected
}

func (c *serviceClient) disconnect() error {
	_, err := c.call(control.Request{Cmd: control.CmdStop}, 40*time.Second)
	return err
}

func (c *serviceClient) settings(patch *tunnelSettings) (tunnelSettings, error) {
	var out tunnelSettings
	var err error
	if patch != nil {
		err = c.do(control.Request{Cmd: control.CmdSettings}, patch, &out, 10*time.Second)
	} else {
		err = c.do(control.Request{Cmd: control.CmdSettings}, nil, &out, 10*time.Second)
	}
	return out, err
}

func (c *serviceClient) profiles() (map[string]ProfileData, error) {
	out := map[string]ProfileData{}
	err := c.do(control.Request{Cmd: control.CmdProfiles}, nil, &out, 10*time.Second)
	return out, err
}

func (c *serviceClient) exclusions(replace []string) ([]string, error) {
	out := []string{}
	var params any
	if replace != nil {
		params = replace
	}
	err := c.do(control.Request{Cmd: control.CmdExclusions}, params, &out, 10*time.Second)
	return out, err
}

// ─── Жизнь окна ───

// startThin — Startup тонкого режима: ни прав, ни DNS, ни своего канала.
func (a *App) startThin() {
	ctx, cancel := context.WithCancel(context.Background())
	a.svc.stop = cancel
	st := a.store.GetSettings()
	a.closeAction.Store(st.CloseAction)
	if st.AutoStart {
		_ = SetAutoStart(true)
	}
	a.stopSessionEnd = startSessionEndListener(nil, func() {
		a.allowExit.Store(true)
		ui.Quit(a.ctx)
	})
	a.startTrayIfNeeded()
	a.svc.wg.Add(3)
	go func() { defer a.svc.wg.Done(); a.pumpServiceEvents(ctx) }()
	go func() { defer a.svc.wg.Done(); a.pollServiceStatus(ctx) }()
	go func() { defer a.svc.wg.Done(); a.checkServiceUpdates(ctx) }()

	// Просьба «подключиться при запуске» (--connect).
	if b, err := os.ReadFile(control.PendingConnectPath()); err == nil {
		_ = os.Remove(control.PendingConnectPath())
		a.svc.wg.Add(1)
		go func() { defer a.svc.wg.Done(); a.startThroughService(ctx, strings.TrimSpace(string(b))) }()
	}
	log.Printf("[APP] Окно работает через службу WDTT")
}

func (a *App) stopThin() {
	a.svc.stop()
	a.svc.cancelAuth(nil)
	if a.stopSessionEnd != nil {
		a.stopSessionEnd()
	}
}

// ready — служба загрузилась и принимает команды. Канал открывается раньше,
// и start до этого момента она отвергла бы.
func (c *serviceClient) ready() bool {
	resp, err := c.callFn(control.Request{Cmd: control.CmdPingService}, 3*time.Second)
	return err == nil && resp.Service != nil && resp.Service.Ready
}

// startThroughService ждёт запуска службы (отложенный автозапуск — до пары
// минут) и просит её подключиться.
func (a *App) startThroughService(ctx context.Context, profile string) {
	deadline := time.Now().Add(5 * time.Minute)
	for {
		err := errServiceDown
		if a.svc.ready() {
			_, err = a.svc.call(control.Request{Cmd: control.CmdStart, Profile: profile}, 90*time.Second)
		}
		if err == nil {
			return
		}
		if !errors.Is(err, errServiceDown) || !time.Now().Before(deadline) {
			log.Printf("[APP] Подключение при запуске не удалось: %v", err)
			return
		}
		if !sleepCtx(ctx, a.svc.retryDelay) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// uiState — состояние туннеля в событиях окна.
func uiState(state string) string {
	switch state {
	case control.StateConnected, control.StateStalled:
		return "running"
	case control.StateConnecting, control.StateReconnecting:
		return state
	}
	return "disconnected"
}

// noteState запоминает состояние, которое сейчас видит окно.
func (c *serviceClient) noteState(state string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch state {
	case "stopped", "error":
		state = "disconnected"
	case "running", "connecting", "reconnecting", "disconnected":
	default:
		return // промежуточные состояния ядра окно не показывает
	}
	c.shown = state
	c.shownSeq++
}

func (c *serviceClient) shownState() (string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shown, c.shownSeq
}

func (a *App) emitServiceState(state string) {
	a.svc.noteState(state)
	ui.EventsEmit(a.ctx, "state_changed", state, "")
}

// pumpServiceEvents повторяет события службы в окне.
func (a *App) pumpServiceEvents(ctx context.Context) {
	client, instance := uuid.NewString(), ""
	since := int64(-1) // первый запрос только узнаёт текущую позицию
	online := true
	for ctx.Err() == nil {
		resp, err := a.svc.callFn(control.Request{Cmd: control.CmdEvents, Client: client, Since: since,
			WaitMs: int(a.svc.pollWait / time.Millisecond)}, a.svc.pollWait+10*time.Second)
		if err != nil || !resp.OK || resp.Events == nil {
			if online && ctx.Err() == nil {
				online = false
				// Во время обновления службы это несколько секунд; туннель
				// вернёт она сама.
				ui.EventsEmit(a.ctx, "log", "WARN", "[СЛУЖБА] "+errServiceDown.Error())
				a.emitServiceState("reconnecting")
			}
			if !sleepCtx(ctx, a.svc.retryDelay) {
				return
			}
			continue
		}
		b := resp.Events
		if b.Instance != instance || !online {
			restarted := instance != "" && b.Instance != instance
			instance, online = b.Instance, true
			a.syncServiceState(restarted)
			if restarted {
				since = 0 // у новой службы счёт событий начат заново
				continue
			}
		}
		for _, e := range b.Events {
			a.replayServiceEvent(e)
		}
		since = b.Next
		a.handleAuthRequests(ctx, b.Auth)
	}
}

func (a *App) syncServiceState(restarted bool) {
	if st, err := a.svc.status(); err == nil {
		a.emitServiceState(uiState(st.State))
	}
	if !restarted {
		return
	}
	a.setUpdateStatus(UpdateStatus{State: "idle"})
	if resp, err := a.svc.call(control.Request{Cmd: control.CmdUpdateStatus}, 5*time.Second); err == nil && resp.SvcUpdate != nil {
		u := resp.SvcUpdate
		ui.EventsEmit(a.ctx, "log", "INFO", fmt.Sprintf("[СЛУЖБА] Перезапущена, версия %s", u.Current))
		if strings.HasPrefix(u.LastResult, "rolled back") {
			a.setUpdateStatus(UpdateStatus{State: "error", Error: "Новая версия не прошла проверку, возвращена прежняя: " + u.LastResult})
		}
	}
}

func (a *App) replayServiceEvent(e control.UIEvent) {
	args := make([]interface{}, len(e.Args))
	for i, raw := range e.Args {
		if json.Unmarshal(raw, &args[i]) != nil {
			return
		}
	}
	if e.Name == "state_changed" && len(args) > 0 {
		if s, ok := args[0].(string); ok {
			a.svc.noteState(s)
		}
	}
	if e.Name == "update_status" && len(e.Args) == 1 {
		var st UpdateStatus
		if json.Unmarshal(e.Args[0], &st) == nil {
			a.updateMu.Lock()
			a.updateStatus = st
			a.updateMu.Unlock()
		}
	}
	ui.EventsEmit(a.ctx, e.Name, args...)
}

// pollServiceStatus обновляет значок в трее и исправляет состояние в окне, если
// оно разошлось со службой: событие могло потеряться или прийти раньше, чем
// окно начало слушать.
func (a *App) pollServiceStatus(ctx context.Context) {
	prev, prevSeq := "", 0
	for {
		st, err := a.svc.status()
		if err == nil {
			state := uiState(st.State)
			shown, seq := a.svc.shownState()
			// Два одинаковых ответа подряд без событий между ними: само
			// событие обычно приходит первым, опрос не должен его обгонять.
			if state != shown && state == prev && seq == prevSeq {
				a.emitServiceState(state)
			}
			prev, prevSeq = state, seq
		} else {
			prev = "" // недоступность службы показывает pumpServiceEvents
		}
		if a.trayEnabled.Load() {
			if err == nil {
				up := st.State == control.StateConnected || st.State == control.StateStalled
				setTrayStatus(up, st.RxBytes, st.TxBytes, st.Workers)
			} else {
				setTrayStatus(false, 0, 0, 0)
			}
		}
		if !sleepCtx(ctx, a.svc.statusPoll) {
			return
		}
	}
}

// AppState — снимок для окна, которое только что загрузилось: события, что
// были раньше, оно уже не получит.
type AppState struct {
	State   string       `json:"state"`             // как в событии state_changed
	Profile string       `json:"profile,omitempty"` // сервер работающего туннеля (для подписки пусто)
	Service bool         `json:"service"`           // туннель держит служба Windows
	Update  UpdateStatus `json:"update"`
}

// GetCurrentState вызывает окно после подписки на события.
func (a *App) GetCurrentState() AppState {
	out := AppState{State: uiState(control.StateDisconnected), Service: a.svc != nil, Update: a.GetUpdateStatus()}
	switch {
	case a.svc != nil:
		st, err := a.svc.status()
		if err != nil {
			out.State = "reconnecting" // служба запускается или обновляется
			return out
		}
		out.State = uiState(st.State)
		if out.Update.State == "idle" {
			// Обновление начали до открытия окна.
			resp, err := a.svc.call(control.Request{Cmd: control.CmdUpdateStatus}, 5*time.Second)
			if u := resp.SvcUpdate; err == nil && u != nil && (u.Busy || u.Pending != "") {
				out.Update.State, out.Update.Version = "applying", u.Pending
			}
		}
	case a.orch != nil:
		out.State = uiState(a.orch.Status().State)
	}
	if out.State != "disconnected" {
		out.Profile = a.GetLastSelectedProfile()
	}
	return out
}

// ─── Капча и вход VK ───

// handleAuthRequests выполняет новые запросы службы и бросает те, что она
// отозвала.
func (a *App) handleAuthRequests(ctx context.Context, open []control.AuthRequest) {
	keep := make(map[string]bool, len(open))
	for _, r := range open {
		keep[r.ID] = true
	}
	a.svc.cancelAuth(keep)
	for _, r := range open {
		a.svc.mu.Lock()
		if _, busy := a.svc.auth[r.ID]; busy {
			a.svc.mu.Unlock()
			continue
		}
		authCtx, cancel := context.WithCancel(ctx)
		a.svc.auth[r.ID] = cancel
		if r.Kind == control.AuthCaptcha {
			a.svc.captchaID = r.ID
		}
		a.svc.mu.Unlock()
		go func() {
			defer cancel()
			res := a.runAuth(authCtx, r)
			if authCtx.Err() != nil {
				return
			}
			res.ID = r.ID
			if err := a.svc.submitAuth(res); err != nil {
				log.Printf("[VK Auth] Результат не принят службой: %v", err)
			}
		}()
	}
}

func (a *App) runAuth(ctx context.Context, r control.AuthRequest) (res control.AuthResult) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[VK Auth] PANIC: %v", p)
			res = control.AuthResult{Error: "сбой окна авторизации VK"}
		}
	}()
	var err error
	switch r.Kind {
	case control.AuthCaptcha:
		res.Token, err = currentAuthUI().SolveCaptcha(r.Mode, r.RedirectURI, r.SessionToken)
	case control.AuthTurnCreds:
		if r.Quiet {
			ctx = core.WithoutInteraction(ctx)
		}
		res.User, res.Pass, res.URLs, err = currentAuthUI().FetchTurnCreds(ctx, a.ctx, r.Link, func() {
			go a.svc.authInteractive(r.ID) // окно ответа службы не ждёт
		})
	default:
		err = fmt.Errorf("окно не знает запроса %q — обновите приложение", r.Kind)
	}
	if err == nil {
		return res
	}
	var dead *core.CallUnavailableError
	switch {
	case errors.As(err, &dead) && dead.Code != 0:
		return control.AuthResult{DeadCode: dead.Code}
	case errors.Is(err, core.ErrVkAccountAuthCancelled):
		return control.AuthResult{Cancelled: true}
	}
	return control.AuthResult{Error: authErrorText(err.Error())}
}

// authInteractive сообщает службе, что запрос id ждёт пользователя: пока он
// отвечает, она не уходит на другой способ связи.
func (c *serviceClient) authInteractive(id string) {
	if _, err := c.call(control.Request{Cmd: control.CmdAuthInteractive, Auth: &control.AuthResult{ID: id}}, 10*time.Second); err != nil {
		log.Printf("[VK Auth] Служба не узнала об открытом окне: %v", err)
	}
}

func (c *serviceClient) submitAuth(res control.AuthResult) error {
	_, err := c.call(control.Request{Cmd: control.CmdSubmitAuth, Auth: &res}, 10*time.Second)
	return err
}

// submitCaptcha — ответ капчи, введённый в самом окне приложения.
func (c *serviceClient) submitCaptcha(token string) {
	c.mu.Lock()
	id := c.captchaID
	c.mu.Unlock()
	if id == "" {
		return
	}
	if err := c.submitAuth(control.AuthResult{ID: id, Token: token}); err != nil {
		log.Printf("[VK Auth] Ответ капчи не принят службой: %v", err)
	}
}

// cancelAuth бросает запросы, которых нет в keep.
func (c *serviceClient) cancelAuth(keep map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, cancel := range c.auth {
		if !keep[id] {
			cancel()
			delete(c.auth, id)
		}
	}
}

// ─── Обновления ───

// checkServiceUpdates изредка спрашивает службу о новой версии, чтобы
// предложить её в окне.
func (a *App) checkServiceUpdates(ctx context.Context) {
	wait := a.updateInitialWait
	if wait <= 0 {
		wait = 15 * time.Second
	}
	for sleepCtx(ctx, wait) {
		wait = 12 * time.Hour
		st, info := a.checkThroughService(false)
		if st.State == "error" {
			wait = 15 * time.Minute
			continue
		}
		if info.Available {
			a.setUpdateStatus(st)
			a.notifyUpdatePromptOnce(info, st)
		}
	}
}

func (a *App) checkThroughService(prerelease bool) (UpdateStatus, updater.ReleaseInfo) {
	resp, err := a.svc.call(control.Request{Cmd: control.CmdUpdate, CheckOnly: true, Prerelease: prerelease}, 40*time.Second)
	if err != nil {
		return UpdateStatus{State: "error", Error: "Не удалось проверить обновления: " + err.Error()}, updater.ReleaseInfo{}
	}
	u := resp.Update
	if u == nil || !u.Available {
		return UpdateStatus{State: "idle"}, updater.ReleaseInfo{}
	}
	return UpdateStatus{State: "available", Version: u.LatestVersion, URL: u.URL, Prerelease: u.Prerelease},
		updater.ReleaseInfo{Available: true, Version: u.LatestVersion, URL: u.URL, Prerelease: u.Prerelease}
}

// installThroughService — кнопка «Обновить». Версию в карантине она не ставит:
// служба ответит, почему та была отменена. Повтор вопреки карантину — отдельная
// явная команда wdtt update apply --force.
func (a *App) installThroughService(prerelease bool) error {
	_, err := a.svc.call(control.Request{Cmd: control.CmdApplyUpdate, Prerelease: prerelease}, 6*time.Minute)
	return err
}
