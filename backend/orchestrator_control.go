package backend

import (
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
	base, ok := o.LastParams()
	if !ok || selectionOnly(base) {
		return errNoLastParams
	}
	if name == "" {
		name = base.Profile
	}
	p := switchParams(base, name)
	// До остановки: негодный профиль не должен обрывать работающий туннель.
	if _, err := o.resolveProfile(&p); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("нет профиля %q", name)
	} else if err != nil {
		return err
	}
	log.Printf("[CTL] Переключение на профиль %s", name)
	if !o.Stop() {
		return errStopTimeout
	}
	if err := o.Start(p); err != nil {
		return err
	}
	if p.PeerAddr == "" && o.appCtx != nil {
		ui.EventsEmit(o.appCtx, "profile_switched", name)
	}
	return nil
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
