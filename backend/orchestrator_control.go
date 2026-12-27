package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"


	"wg-turn-client/core"
	"wdtt-desktop/control"
)

// Операции оркестратора для консольного управления (control).

var errNoLastParams = errors.New("приложение ещё ни разу не подключалось — подключитесь один раз из окна")

// releaseLog закрывает лог сессии и, если он ещё текущий, возвращает
// стандартный логгер на прежний вывод.
func (o *Orchestrator) releaseLog(lw *wailsLogWriter) {
	if lw == nil {
		return
	}
	if w, ok := log.Writer().(*wailsLogWriter); ok && w == lw {
		prev := o.prevLogWriter
		if prev == nil {
			prev = io.Discard
		}
		log.SetOutput(prev)
	}
	lw.close()
}

func lastParamsPath() string { return filepath.Join(configDir(), "last_connect.json") }

// rememberParams запоминает параметры подключения в памяти и на диске:
// по ним консольная утилита переключает сервер и подключается при запуске.
func (o *Orchestrator) rememberParams(p ConnectParams) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lastParams = p
	o.hasLastParams = true
	if err := writeLastParams(p); err != nil {
		log.Printf("[CTL] Не удалось сохранить параметры подключения: %v", err)
	}
}

// writeLastParams пишет last_connect.json атомарно (свой временный файл +
// rename): консольная утилита и окно не увидят файл, записанный наполовину.
// Вызывается под o.mu, чтобы записи из rememberParams и SelectProfile не
// перемешались.
func writeLastParams(p ConnectParams) error {
	b, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		return err
	}
	return control.WriteFileAtomic(lastParamsPath(), b)
}

var errSelectWhileRunning = errors.New("туннель активен — чтобы сменить сервер, используйте wdtt switch")

// SelectProfile делает профиль name выбранным для следующего подключения, не
// поднимая туннель: окно покажет его выбранным, а «Подключить», `wdtt start`
// и подключение при запуске пойдут на него. Пока туннель активен, выбор
// запрещён — работающий туннель переключает SwitchTo.
func (o *Orchestrator) SelectProfile(name string) error {
	if _, err := loadProfile(name); err != nil {
		return fmt.Errorf("нет профиля %q", name)
	}
	// Профиль из profiles/: разовые данные подписки (даже одноимённой)
	// сбрасываем — подключение пойдёт на сервер из файла профиля.
	base, _ := o.LastParams()
	p := manualParams(base, name)
	o.mu.Lock()
	if o.sess != nil || o.reconnectPending {
		o.mu.Unlock()
		return errSelectWhileRunning
	}
	err := writeLastParams(p)
	if err == nil {
		o.lastParams = p
		o.hasLastParams = true
	}
	o.mu.Unlock()
	if err != nil {
		return fmt.Errorf("не удалось сохранить выбор сервера: %w", err)
	}
	log.Printf("[CTL] Выбран профиль %s (без подключения)", name)
	if o.appCtx != nil {
		ui.EventsEmit(o.appCtx, "profile_switched", name)
	}
	return nil
}

// LastParams — параметры последнего подключения (из памяти или с диска).
func (o *Orchestrator) LastParams() (ConnectParams, bool) {
	o.mu.Lock()
	if o.hasLastParams {
		p := o.lastParams
		o.mu.Unlock()
		return p, true
	}
	o.mu.Unlock()
	p, err := o.readLastParams()
	return p, err == nil
}

// readLastParams читает last_connect.json. В службе (strict) недопустимые
// параметры — то же, что их отсутствие.
func (o *Orchestrator) readLastParams() (ConnectParams, error) {
	b, err := os.ReadFile(lastParamsPath())
	if err != nil {
		return ConnectParams{}, err
	}
	var p ConnectParams
	if err := json.Unmarshal(b, &p); err != nil {
		return ConnectParams{}, err
	}
	if p.Profile == "" {
		return ConnectParams{}, errors.New("профиль не указан")
	}
	if o.strict {
		if err := validateParams(&p); err != nil {
			return ConnectParams{}, err
		}
	}
	return p, nil
}

// paramsForProfile — параметры прошлого подключения, перенаправленные на
// профиль name из profiles/. Разовые данные профиля подписки сбрасываем,
// иначе подключение ушло бы на прежний сервер.
func paramsForProfile(base ConnectParams, name string) ConnectParams {
	p := base
	if name == base.Profile && base.PeerAddr != "" {
		return p // тот же профиль подписки — данные остаются его
	}
	return manualParams(base, name)
}

// manualParams — параметры base для профиля name из profiles/, без разовых
// данных профиля подписки.
func manualParams(base ConnectParams, name string) ConnectParams {
	p := base
	p.Profile = name
	p.PeerAddr, p.Password, p.Listen, p.TurnHost, p.TurnPort, p.DeviceID = "", "", "", "", "", ""
	p.PHashes = nil
	return p
}

// selectionOnly — в параметрах только выбранный профиль (wdtt select до
// первого подключения), настроек подключения нет: подключает окно со своими
// настройками, как при errNoLastParams. Окно всегда передаёт captchaMode и
// хеши.
func selectionOnly(p ConnectParams) bool {
	return p.CaptchaMode == "" && len(p.Hashes) == 0 && p.VkAuthMode == ""
}

// switchParams — параметры прошлого подключения на профиле name с текущими
// настройками, которые окно читает при каждом подключении (консоль — тоже):
// исключения доменов с диска и режим VK-авторизации, а не их снимок в
// last_connect.json.
func switchParams(base ConnectParams, name string) ConnectParams {
	p := paramsForProfile(base, name)
	if domains, err := core.LoadExcludeDomains(configDir()); err == nil {
		p.ExcludeDomains = domains
	}
	return withCurrentVkAuthMode(p)
}

// withCurrentVkAuthMode — параметры с текущими настройками VK-авторизации:
// сохранённые параметры (last_connect.json, упавшая сессия) могут нести старый
// режим или лимит потоков на ссылку.
func withCurrentVkAuthMode(p ConnectParams) ConnectParams {
	p.VkAuthMode = core.GetVkAuthMode()
	p.AccountWorkersPerHash = core.GetAccountWorkersPerHash()
	p.ObfsMode = core.GetObfsMode()
	return p
}

var errStopTimeout = errors.New("предыдущая сессия не успела остановиться — повторите позже")

// SwitchTo останавливает текущую сессию (если есть) и подключается к
// профилю name с параметрами прошлого подключения. name == "" — к
// последнему профилю.
func (o *Orchestrator) SwitchTo(name string) error {
	p, err := o.prepareSwitch(name)
	if err != nil {
		return err
	}
	return o.switchWith(p)
}

// prepareSwitch собирает и проверяет параметры подключения к профилю name — до
// остановки: негодный профиль не должен обрывать работающий туннель.
func (o *Orchestrator) prepareSwitch(name string) (ConnectParams, error) {
	base, ok := o.LastParams()
	if !ok || selectionOnly(base) {
		return ConnectParams{}, errNoLastParams
	}
	if name == "" {
		name = base.Profile
	}
	p := switchParams(base, name)
	if _, err := o.resolveProfile(&p); errors.Is(err, os.ErrNotExist) {
		return p, fmt.Errorf("нет профиля %q", name)
	} else if err != nil {
		return p, err
	}
	return p, nil
}

func (o *Orchestrator) switchWith(p ConnectParams) error {
	log.Printf("[CTL] Переключение на профиль %s", p.Profile)
	if !o.Stop() {
		return errStopTimeout
	}
	if err := o.Start(p); err != nil {
		return err
	}
	o.announceProfile(p)
	return nil
}

// announceProfile сообщает окну о выбранном профиле (профили подписок оно
// ведёт само).
func (o *Orchestrator) announceProfile(p ConnectParams) {
	if p.PeerAddr == "" && o.appCtx != nil {
		ui.EventsEmit(o.appCtx, "profile_switched", p.Profile)
	}
}

// activate подключается к серверу p вместо текущего и ждёт, пока поднимется
// адаптер. Одна попытка: повторы и выбор сервера — дело вызывающего.
// needWindow — если креды VK без окна не получить, отказать сразу, а не ждать,
// пока его откроют.
func (o *Orchestrator) activate(ctx context.Context, p ConnectParams, needWindow bool) error {
	if !o.stopCurrent() {
		return errStopTimeout
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.AutoReconnect = false
	o.noWindow.Store(false)
	if err := o.start(p, false); err != nil {
		return err
	}
	o.mu.Lock()
	sess, pc := o.sess, o.pipeline
	o.mu.Unlock()
	if sess == nil {
		return errors.New("подключение сразу завершилось")
	}
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for !sess.wasUp.Load() {
		select {
		case <-t.C:
			// Если креды уже есть, без окна осталась лишь одна из следующих
			// групп: туннель поднимется и без неё.
			if needWindow && o.noWindow.Load() && (pc == nil || !pc.isCompleted(stepVK)) {
				o.stopSession(sess, true)
				return errNoWindow
			}
		case <-sess.done:
			if reason := pc.failure(); reason != "" {
				return errors.New(reason)
			}
			return errors.New("подключение завершилось до подъёма туннеля")
		case <-ctx.Done():
			o.stopSession(sess, true)
			return ctx.Err()
		}
	}
	return nil
}

// failure — чем закончилась схема подключения; пусто — ошибки не было.
func (pc *pipelineController) failure() string {
	if pc == nil {
		return ""
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.state.Failed == nil {
		return ""
	}
	if pc.state.Reason != "" {
		return pc.state.Reason
	}
	return "сбой на этапе " + *pc.state.Failed
}

// awaitingUser — перед пользователем открыто окно входа VK или ручной капчи.
// Молчание VK сюда не относится: на него срок подключения и рассчитан.
func (o *Orchestrator) awaitingUser() bool { return o.userWaits.Load() > 0 }

// received — сколько байт приняла текущая сессия.
func (o *Orchestrator) received() int64 {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil || sess.c == nil {
		return 0
	}
	return sess.c.Stats().TotalBytesDown
}

// pingEntry проверяет сервер p, не поднимая туннель.
func (o *Orchestrator) pingEntry(ctx context.Context, p ConnectParams) error {
	prof, err := o.resolveProfile(&p)
	if err != nil {
		return err
	}
	_, err = core.PingEntry(ctx, o.coreConfig(&p, prof))
	return err
}

// ConnectPersistent подключается к профилю name (пусто — к последнему) и
// повторяет попытки с нарастающей паузой, даже если не удалась первая: при
// запуске службы сети может ещё не быть. Повторы прекращают Stop, Start и
// отказ в авторизации.
func (o *Orchestrator) ConnectPersistent(name string) error {
	base, ok := o.LastParams()
	if !ok || selectionOnly(base) {
		return errNoLastParams
	}
	if name == "" {
		name = base.Profile
	}
	p := switchParams(base, name)
	p.AutoReconnect = true
	// Файл может быть временно недоступен — тогда поможет повтор, а
	// недопустимые данные он не исправит.
	var unreadable *os.PathError
	if _, err := o.resolveProfile(&p); err != nil && !errors.As(err, &unreadable) {
		return err
	}
	o.mu.Lock()
	if o.sess != nil || o.reconnectPending {
		o.mu.Unlock()
		return errors.New("already running")
	}
	o.reconnectPending = true
	o.reconnectProfile = name
	o.mu.Unlock()
	go o.doReconnect(p)
	return nil
}

// Status — состояние туннеля для консольной утилиты.
func (o *Orchestrator) Status() control.Status {
	o.mu.Lock()
	sess := o.sess
	pending := o.reconnectPending
	pendingProfile := o.reconnectProfile
	o.mu.Unlock()

	st := control.Status{State: control.StateDisconnected, PID: os.Getpid(), Version: appVersion}
	switch {
	case sess == nil && pending:
		st.State = control.StateReconnecting
		st.Profile = pendingProfile
	case sess == nil:
	case sess.c == nil:
		st.State = control.StateConnecting
	default:
		st.Profile = sess.params.Profile
		st.Peer = sess.peer
		st.LogFile = sess.lw.path()
		snap := sess.c.Stats()
		st.Workers = snap.ActiveConnections
		st.RxBytes, st.TxBytes = snap.TotalBytesDown, snap.TotalBytesUp
		switch {
		case !sess.wasUp.Load():
			st.State = control.StateConnecting
		case snap.ActiveConnections > 0:
			st.State = control.StateConnected
			st.UpSince = time.Unix(sess.upAt.Load(), 0).Format(time.RFC3339)
		default:
			st.State = control.StateStalled
		}
	}
	return st
}

// replaceSavedHashes меняет ссылки VK в параметрах прошлого подключения: они
// важнее ссылок профиля и иначе остались бы прежними.
func (o *Orchestrator) replaceSavedHashes(hashes []string) error {
	p, ok := o.LastParams()
	if !ok || len(p.Hashes) == 0 {
		return nil
	}
	p.Hashes = append([]string(nil), hashes...)
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := writeLastParams(p); err != nil {
		return err
	}
	o.lastParams, o.hasLastParams = p, true
	return nil
}
