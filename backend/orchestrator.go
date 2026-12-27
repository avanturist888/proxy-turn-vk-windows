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
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/uuid"
	"wdtt-desktop/control"
	"wg-turn-client/core"
)

// wailsLogWriter перехватывает log.Printf и направляет в Wails-события.
// Параллельно пишет полный лог в файл <config>/wdtt/logs/<session>.log.
// Буферизует UI-записи и флашит каждые 100ms чтобы не блокировать core.
type wailsLogWriter struct {
	ctx       context.Context
	mu        sync.Mutex
	buf       []logEntry
	stop      chan struct{}
	file      *os.File
	closeOnce sync.Once
}

// close останавливает флаш в UI и закрывает файл этой сессии.
func (w *wailsLogWriter) close() {
	w.closeOnce.Do(func() {
		if w.stop != nil {
			close(w.stop)
		}
		w.mu.Lock()
		if w.file != nil {
			w.file.Close()
			w.file = nil
		}
		w.mu.Unlock()
	})
}

func (w *wailsLogWriter) path() string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return ""
	}
	return w.file.Name()
}

type logEntry struct{ level, msg string }

const maxLogBuf = 500

// logNamePart — имя профиля как часть имени файла: без разделителей, «..» и
// управляющих символов. Служба создаёт логи от SYSTEM.
func logNamePart(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, strings.ReplaceAll(safeFileName(s), "..", "_"))
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return s
}

func newSessionLogFile(profile string) *os.File {
	dir := filepath.Join(configDir(), "logs")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil
	}
	ts := time.Now().Format("2006-01-02_15-04-05")
	name := ts + "_" + logNamePart(profile) + ".log"
	if filepath.Dir(filepath.Join(dir, name)) != filepath.Clean(dir) {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil
	}
	return f
}

func (w *wailsLogWriter) start() {
	w.stop = make(chan struct{})
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				w.flush()
			case <-w.stop:
				w.flush()
				return
			}
		}
	}()
}

func (w *wailsLogWriter) flush() {
	w.mu.Lock()
	if len(w.buf) == 0 {
		w.mu.Unlock()
		return
	}
	batch := w.buf
	w.buf = nil
	w.mu.Unlock()
	for _, e := range batch {
		ui.EventsEmit(w.ctx, "log", e.level, e.msg)
	}
}

func (w *wailsLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	// Обрезаем timestamp "2026/06/06 18:59:27.123456" из log.SetFlags
	if len(msg) > 20 && msg[4] == '/' {
		msg = strings.TrimSpace(msg[20:])
	}
	level := classifyLevel(msg)

	w.mu.Lock()
	// Пишем в файл сразу (без буфера)
	if w.file != nil {
		ts := time.Now().Format("15:04:05")
		fmt.Fprintf(w.file, "[%s] [%s] %s\n", ts, level, msg)
	}

	if len(w.buf) >= maxLogBuf {
		w.buf = w.buf[1:]
	}
	w.buf = append(w.buf, logEntry{level, msg})
	w.mu.Unlock()
	return len(p), nil
}

func classifyLevel(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "[хеш vk]"):
		// Пропущенный мёртвый хеш: подключение продолжается, но хеш стоит
		// убрать. В тексте есть ошибка VK («error»), поэтому тег — первым.
		return "WARN"
	case strings.Contains(low, "fatal_auth") ||
		strings.Contains(low, "ошибка") ||
		strings.Contains(low, "error") ||
		strings.Contains(low, "fatal") ||
		strings.Contains(low, "фатальн"):
		return "ERROR"
	case strings.Contains(low, "warn") ||
		strings.Contains(low, "не удалось") ||
		strings.Contains(low, "повторим") ||
		strings.Contains(low, "повторяем") ||
		strings.Contains(low, "retry"):
		return "WARN"
	case strings.Contains(low, "debug") ||
		strings.Contains(low, "obfs") ||
		strings.Contains(low, "unwrap") ||
		strings.Contains(low, "wrap:"):
		return "DEBUG"
	default:
		return "INFO"
	}
}

func configDir() string {
	dir := control.ConfigDir()
	_ = os.MkdirAll(dir, 0755)
	return dir
}

// localDeviceID — постоянный ID этой установки, хранится в <config>/wdtt/device_id.
// Сервер выдаёт WG-пир по device ID: без него все клиенты представлялись
// как "unknown", получали один и тот же ключ/адрес и отбивали друг у друга
// endpoint — туннель на обоих устройствах периодически замирал.
func localDeviceID() string {
	path := filepath.Join(configDir(), "device_id")
	if b, err := os.ReadFile(path); err == nil {
		// Испорченный или подложенный ID не используем — создаём новый.
		if id := strings.TrimSpace(string(b)); id != "" && plainTokenRe.MatchString(id) {
			return id
		}
	}
	host, _ := os.Hostname()
	host = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return -1
	}, host)
	if host == "" {
		host = "pc"
	}
	id := "win-" + host + "-" + uuid.NewString()[:8]
	if err := os.WriteFile(path, []byte(id), 0644); err != nil {
		log.Printf("[CORE] Не удалось сохранить device_id: %v", err)
	}
	return id
}

func profilePath(name string) string {
	return filepath.Join(configDir(), "profiles", name+".json")
}

// ProfileData — хранится в <config>/wdtt/profiles/<name>.json
type ProfileData struct {
	PeerAddr    string   `json:"peer"`
	Password    string   `json:"password"`
	Hashes      []string `json:"hashes"`
	Listen      string   `json:"listen,omitempty"`
	TurnHost    string   `json:"turn,omitempty"`
	TurnPort    string   `json:"port,omitempty"`
	DeviceID    string   `json:"device_id,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	ClientIDs   string   `json:"client_ids,omitempty"`
	ObfsMode    string   `json:"obfsMode,omitempty"`
}

// ConnectParams — runtime параметры от UI.
type ConnectParams struct {
	Profile               string   `json:"profile"`
	CaptchaMode           string   `json:"captchaMode"`
	VkAuthMode            string   `json:"vkAuthMode,omitempty"`
	Workers               int      `json:"workers,omitempty"`
	AccountWorkersPerHash int      `json:"accountWorkersPerHash,omitempty"`
	Fingerprint           string   `json:"fingerprint,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	Hashes      []string `json:"hashes,omitempty"`
	ObfsMode    string   `json:"obfsMode,omitempty"`

	// Runtime profile data (used for subscription-sourced profiles that have no file in profiles/).
	PeerAddr string   `json:"peer,omitempty"`
	Password string   `json:"password,omitempty"`
	Listen   string   `json:"listen,omitempty"`
	TurnHost string   `json:"turn,omitempty"`
	TurnPort string   `json:"port,omitempty"`
	DeviceID string   `json:"device_id,omitempty"`
	PHashes  []string `json:"profileHashes,omitempty"`

	// Флаги окружения (наш уникальный функционал)
	AutoWG      bool     `json:"autoWG,omitempty"`
	DNSUpstream []string `json:"dnsUpstream,omitempty"`
	NoDNSProxy  bool     `json:"noDNSProxy,omitempty"`
	WGInterface string   `json:"wgInterface,omitempty"`

	// ExcludeDomains — паттерны доменов для исключения из туннеля (wildcards поддерживаются).
	ExcludeDomains []string `json:"excludeDomains,omitempty"`

	// AutoReconnect — если ядро завершилось само (не по кнопке «Отключить»
	// и не из-за фатальной ошибки авторизации), поднять сессию заново с
	// экспоненциальной задержкой. Фронт передаёт значение из настроек.
	AutoReconnect bool `json:"autoReconnect,omitempty"`
}

func loadProfile(name string) (*ProfileData, error) {
	data, err := os.ReadFile(profilePath(name))
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", name, err)
	}
	var p ProfileData
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("profile %q parse: %w", name, err)
	}
	return &p, nil
}

// resolveProfile — данные сервера для параметров p: разовые (профиль подписки)
// или из profiles/. Через неё идёт каждое подключение, поэтому в службе
// (strict) здесь проверяется всё, что прочитано с диска.
func (o *Orchestrator) resolveProfile(p *ConnectParams) (*ProfileData, error) {
	if o.strict {
		if err := validateParams(p); err != nil {
			return nil, err
		}
	}
	if p.PeerAddr != "" {
		// Runtime profile data provided (e.g. subscription profiles) — use it directly.
		return &ProfileData{
			PeerAddr: p.PeerAddr,
			Password: p.Password,
			Hashes:   p.PHashes,
			Listen:   p.Listen,
			TurnHost: p.TurnHost,
			TurnPort: p.TurnPort,
			DeviceID: p.DeviceID,
		}, nil
	}
	prof, err := loadProfile(p.Profile)
	if err != nil {
		return nil, err
	}
	if o.strict {
		if err := validateProfile(prof); err != nil {
			return nil, fmt.Errorf("профиль %q: %w", p.Profile, err)
		}
	}
	return prof, nil
}

// coreSession — обёртка над запущенным core.
type coreSession struct {
	c      *core.Core
	doneCh <-chan core.Event // закрывается когда core завершился
	done   chan struct{}    // закрывается когда forwardEvents полностью вышел (включая WG-teardown)

	params      ConnectParams // для автопереподключения
	isReconnect bool          // сессия поднята автопереподключением
	peer        string        // адрес сервера этой сессии
	lw          *wailsLogWriter // лог этой сессии: закрывает только её teardown
	userStop    atomic.Bool   // остановлена пользователем (Disconnect/выход)
	fatal       atomic.Bool   // фатальная ошибка авторизации — не переподключаемся
	wasUp       atomic.Bool   // туннель хотя бы раз дошёл до wg_up
	upAt        atomic.Int64  // unix-время wg_up (для сброса backoff)
}

// connectionStep — этапы подключения, отслеживаемые pipeline.
type connectionStep string

const (
	stepStart    connectionStep = "start"
	stepDNS      connectionStep = "dns"
	stepVK       connectionStep = "vk"
	stepCaptcha  connectionStep = "captcha"
	stepWrap     connectionStep = "wrap"
	stepTurn     connectionStep = "turn"
	stepDTLS     connectionStep = "dtls"
	stepWorkers  connectionStep = "workers"
	stepWG       connectionStep = "wg"
	stepDone     connectionStep = "done"
	stepFailed   connectionStep = "failed"
)

// pipelineState — текущее состояние схемы подключения.
type pipelineState struct {
	Visible    bool           `json:"visible"`
	Current    connectionStep `json:"current"`
	Completed  []string       `json:"completed"`
	Failed     *string        `json:"failed,omitempty"`
	TimedOut   bool           `json:"timedOut"`
	TimeoutSec int            `json:"timeoutSec"`
	// Reason — понятная причина ошибки для UI (пусто, пока ошибки нет).
	Reason string `json:"reason,omitempty"`
}

// pipelineController следит за этапами подключения и останавливает туннель при ошибках/таймаутах.
//
// Важно: контроллер описывает ТОЛЬКО начальное подключение. После finish()
// (wg_up) он становится инертным. Раньше любое событие dtls_error /
// wrap_auth_timeout от любого воркера — в том числе при обычном
// переподключении воркера после обрыва сети — вызывало markFailed → Stop()
// и сносило работающий туннель целиком. Плюс каждый turn_allocated
// повторно взводил 12-секундный таймер этапа DTLS.
type pipelineController struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	state    pipelineState
	sess     *coreSession
	stopFunc func()
	timer    *time.Timer
	timerGen uint64
	// emit — отправка событий в UI (ui.EventsEmit; в тестах — заглушка).
	emit func(ctx context.Context, name string, data ...interface{})
	// hint — известная причина затянувшегося текущего этапа (например,
	// ошибка DNS); попадает в Reason, если этап упадёт по таймауту.
	hint string

	vkAuthMode  string
	stepTimeout func(step connectionStep, vkAuthMode string) time.Duration

	done         bool // wg_up получен — этапы больше не отслеживаем
	vkAuthWait   bool // ждём входа пользователя в аккаунт VK — этап VK без таймаута
	dtlsOK       bool // хотя бы один воркер прошёл DTLS
	dtlsFailures int  // провалов DTLS до первого успеха
}

func defaultStepTimeout(step connectionStep, vkAuthMode string) time.Duration {
	switch step {
	case stepDNS, stepVK:
		if strings.EqualFold(strings.TrimSpace(vkAuthMode), "teams") {
			// Холодный VK Teams делает до 5 последовательных HTTP-запросов (по 20с
			// каждый) с общим бюджетом core.TeamsInitialCredsTimeout (120с).
			return core.TeamsInitialCredsTimeout
		}
		// После pipeline_start (stepDNS) следующее событие — vk_creds_ok, так
		// что этот таймер фактически ограничивает получение VK-кредов. 12с
		// не хватало сразу после пробуждения/смены сети: первый запрос к VK
		// API мог висеть на TCP-коннекте, и таймаут убивал сессию раньше,
		// чем VK Auth успевал перейти на запасной путь.
		return 30 * time.Second
	case stepTurn, stepDTLS:
		// TURN allocate + DTLS через relay: 3 параллельных хендшейка по 20с
		// плюс retry воркеров. 12с было мало на медленных/лоссовых каналах.
		return 40 * time.Second
	default:
		return 12 * time.Second
	}
}

// dtlsFailuresBeforeFatal — сколько провалов DTLS-хендшейка (до первого
// успешного) считаем признаком неверного пароля/недоступного сервера.
// Провалы бывают массовыми и при верном пароле: если путь между частью
// relay-аллокаций VK и сервером мёртв, таймаутит каждая такая аллокация,
// пока воркеры не наберут живые (см. deadRelayFastRetries в core). 12
// провалов при 3 параллельных хендшейках по 8с — это ~30с, сопоставимо с
// таймаутом этапа DTLS.
const dtlsFailuresBeforeFatal = 12

func newPipelineController(stopFunc func()) *pipelineController {
	return newPipelineControllerForMode(stopFunc, "")
}

func newPipelineControllerForMode(stopFunc func(), vkAuthMode string) *pipelineController {
	ctx, cancel := context.WithCancel(context.Background())
	return &pipelineController{
		ctx:         ctx,
		cancel:      cancel,
		stopFunc:    stopFunc,
		emit:        ui.EventsEmit,
		vkAuthMode:  vkAuthMode,
		stepTimeout: defaultStepTimeout,
		state: pipelineState{
			Visible: true,
			// stepStart, а не stepDNS: иначе pipeline_start не меняет этап и
			// таймер DNS не взводится.
			Current:   stepStart,
			Completed: []string{},
		},
	}
}

func (pc *pipelineController) emitState(appCtx context.Context) {
	pc.mu.Lock()
	st := pc.state
	st.Completed = append([]string(nil), pc.state.Completed...)
	pc.mu.Unlock()
	pc.emit(appCtx, "pipeline_state", st)
}

func (pc *pipelineController) isCompletedLocked(step connectionStep) bool {
	for _, c := range pc.state.Completed {
		if c == string(step) {
			return true
		}
	}
	return false
}

// setCurrent переводит схему на этап step. Этапы двигаются только вперёд:
// повторные события от следующих воркеров (turn_allocated, dtls_ok…) не
// откатывают схему назад и не перевзводят таймер.
func (pc *pipelineController) setCurrent(appCtx context.Context, step connectionStep) {
	pc.mu.Lock()
	if pc.state.Failed != nil || pc.done || pc.isCompletedLocked(step) || pc.state.Current == step {
		pc.mu.Unlock()
		return
	}
	pc.state.Current = step
	pc.state.TimedOut = false
	pc.hint = ""
	pc.armTimeoutLocked(appCtx, step)
	pc.mu.Unlock()
	pc.emitState(appCtx)
}

// markCompleted отмечает этап пройденным. Возвращает true, если он отмечен
// впервые.
func (pc *pipelineController) markCompleted(appCtx context.Context, step connectionStep) bool {
	pc.mu.Lock()
	if pc.state.Failed != nil || pc.done || pc.isCompletedLocked(step) {
		pc.mu.Unlock()
		return false
	}
	pc.state.Completed = append(pc.state.Completed, string(step))
	pc.mu.Unlock()
	pc.emitState(appCtx)
	return true
}

func (pc *pipelineController) isCompleted(step connectionStep) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.isCompletedLocked(step)
}

// setHint запоминает причину, если схема всё ещё на этапе step.
func (pc *pipelineController) setHint(step connectionStep, hint string) {
	pc.mu.Lock()
	if pc.state.Current == step {
		pc.hint = hint
	}
	pc.mu.Unlock()
}

// markFailed фиксирует ошибку начального подключения и останавливает сессию.
// После finish() — no-op (кроме фатальной авторизации, см. markFatal).
// Возвращает true, если ошибка действительно перевела схему в failed.
func (pc *pipelineController) markFailed(appCtx context.Context, step connectionStep, timedOut bool, timeoutSec int, reason string) bool {
	pc.mu.Lock()
	if pc.done {
		pc.mu.Unlock()
		return false
	}
	return pc.failLocked(appCtx, step, timedOut, timeoutSec, reason)
}

// markFatal — ошибка авторизации (неверный/истёкший пароль): останавливаем
// даже работающий туннель, переподключаться бессмысленно.
func (pc *pipelineController) markFatal(appCtx context.Context, reason string) {
	pc.mu.Lock()
	pc.failLocked(appCtx, stepDTLS, false, 0, reason)
}

// failLocked — общая часть markFailed/markFatal. Вызывается с захваченным pc.mu
// и освобождает его сам.
func (pc *pipelineController) failLocked(appCtx context.Context, step connectionStep, timedOut bool, timeoutSec int, reason string) bool {
	if pc.state.Failed != nil {
		pc.mu.Unlock()
		return false
	}
	failed := string(step)
	pc.state.Failed = &failed
	pc.state.TimedOut = timedOut
	pc.state.TimeoutSec = timeoutSec
	pc.state.Reason = reason
	pc.state.Current = step
	pc.stopTimerLocked()
	pc.mu.Unlock()
	pc.emitState(appCtx)
	text := reason
	if timedOut {
		text = "таймаут этапа"
		if reason != "" {
			text += ": " + reason
		}
	}
	pc.emit(appCtx, "log", "ERROR", fmt.Sprintf("[СХЕМА] Ошибка на этапе %s: %s", step, text))
	go pc.stopFunc()
	return true
}

// onDTLSResult учитывает результат DTLS-хендшейка воркера. Возвращает true,
// если провал нужно считать фатальным для начального подключения.
func (pc *pipelineController) onDTLSResult(ok bool) (fatal bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if ok {
		pc.dtlsOK = true
		return false
	}
	if pc.done || pc.dtlsOK {
		return false
	}
	pc.dtlsFailures++
	return pc.dtlsFailures >= dtlsFailuresBeforeFatal
}

func (pc *pipelineController) finish(appCtx context.Context) {
	pc.mu.Lock()
	if pc.done {
		pc.mu.Unlock()
		return
	}
	pc.done = true
	pc.state.Current = stepDone
	pc.state.Completed = append(pc.state.Completed, string(stepDone))
	pc.stopTimerLocked()
	pc.mu.Unlock()
	pc.emitState(appCtx)
}

func (pc *pipelineController) stopTimerLocked() {
	pc.timerGen++
	if pc.timer != nil {
		pc.timer.Stop()
		pc.timer = nil
	}
}

func (pc *pipelineController) hide() {
	pc.mu.Lock()
	pc.state.Visible = false
	pc.mu.Unlock()
}

// waitVKAuth — ядро ждёт, пока пользователь войдёт в аккаунт VK (логин, 2FA):
// схема стоит на этапе VK без таймаута до vk_creds_ok или vk_fatal. Иначе
// 30-секундный таймер этапа оборвал бы сессию посреди ввода пароля.
func (pc *pipelineController) waitVKAuth(appCtx context.Context) {
	pc.mu.Lock()
	if pc.state.Failed != nil || pc.done || pc.isCompletedLocked(stepVK) {
		pc.mu.Unlock()
		return
	}
	if !pc.isCompletedLocked(stepDNS) {
		pc.state.Completed = append(pc.state.Completed, string(stepDNS))
	}
	pc.state.Current = stepVK
	pc.state.TimedOut = false
	pc.hint = ""
	pc.vkAuthWait = true
	pc.stopTimerLocked()
	pc.mu.Unlock()
	pc.emitState(appCtx)
}

// endVKAuthWait — получение кредов аккаунта VK закончилось (все ожидания).
// Если креды так и не пришли (ошибка, повтор), этап VK снова под обычным
// таймером; при успехе vk_creds_ok следом переведёт схему дальше.
func (pc *pipelineController) endVKAuthWait(appCtx context.Context) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if !pc.vkAuthWait {
		return
	}
	pc.vkAuthWait = false
	if pc.state.Failed == nil && !pc.done && pc.state.Current == stepVK && !pc.isCompletedLocked(stepVK) {
		pc.armTimeoutLocked(appCtx, stepVK)
	}
}

// armTimeoutLocked взводит таймер этапа. Вызывается с захваченным pc.mu.
func (pc *pipelineController) armTimeoutLocked(appCtx context.Context, step connectionStep) {
	pc.stopTimerLocked()
	// Workers, captcha и вход в аккаунт VK могут ждать пользователя;
	// WG — зависит от системы.
	if step == stepWorkers || step == stepCaptcha || step == stepWG || (step == stepVK && pc.vkAuthWait) {
		return
	}
	timeoutFn := pc.stepTimeout
	if timeoutFn == nil {
		timeoutFn = defaultStepTimeout
	}
	timeout := timeoutFn(step, pc.vkAuthMode)
	gen := pc.timerGen
	pc.timer = time.AfterFunc(timeout, func() {
		pc.onStepTimeout(appCtx, step, gen, timeout)
	})
}

func (pc *pipelineController) onStepTimeout(appCtx context.Context, step connectionStep, gen uint64, timeout time.Duration) {
	pc.mu.Lock()
	if pc.timerGen != gen || pc.done || pc.state.Current != step {
		pc.mu.Unlock()
		return
	}
	hint := pc.hint
	pc.failLocked(appCtx, step, true, int(timeout.Seconds()), hint)
}

func (pc *pipelineController) close() {
	pc.cancel()
	pc.mu.Lock()
	pc.stopTimerLocked()
	pc.mu.Unlock()
}

// Orchestrator — тонкий прокси между Wails UI и core.Core.
type Orchestrator struct {
	appCtx        context.Context
	mu            sync.Mutex
	sess          *coreSession
	prevLogWriter io.Writer
	onTray        func(connected bool, rx, tx int64, workers int32)
	// strict — работа от SYSTEM: сохранённые параметры и профили проверяются
	// при каждом подключении. Окно прежнего режима работает со своими файлами.
	strict   bool
	// managed — серверы выбирает переключатель (failoverController).
	managed  atomic.Bool
	// launchFn подменяется в тестах, чтобы не запускать ядро.
	launchFn func(p ConnectParams, isReconnect bool) (*coreSession, error)
	pipeline *pipelineController

	// Автопереподключение.
	reconnectTimer   *time.Timer
	reconnectPending bool
	reconnectAttempt int
	reconnectProfile string // профиль ожидающего переподключения (для статуса)

	// lastParams — параметры последнего подключения по кнопке или из
	// консоли; по ним консольная утилита переключает сервер, не дожидаясь UI.
	lastParams    ConnectParams
	hasLastParams bool

	// vkAuthInFlight — сколько получений кредов аккаунта VK идёт сейчас
	// (ожидание окна VK, вход пользователя). Пока оно > 0, ни таймер этапа
	// VK, ни watchdog не обрывают сессию. vkAuthMu упорядочивает переходы
	// счётчика вместе с переключением схемы.
	vkAuthMu       sync.Mutex
	vkAuthInFlight atomic.Int32

	// userWaits — сколько окон сейчас ждут человека (вход VK, ручная капча). В
	// отличие от vkAuthInFlight, автоматические запросы к VK сюда не входят.
	userWaits atomic.Int32
	// noWindow — текущей сессии понадобилось окно VK, а оно закрыто.
	noWindow atomic.Bool
}

// Параметры backoff автопереподключения.
const (
	reconnectMinDelay = 3 * time.Second
	reconnectMaxDelay = 60 * time.Second
	// Если туннель продержался дольше — считаем предыдущие попытки
	// «успешными» и начинаем backoff заново.
	reconnectStableAfter = 2 * time.Minute

	// tunnelDownRestartAfter — сколько поднятый туннель может прожить без
	// единого живого воркера, прежде чем сессия будет перезапущена целиком.
	//
	// Воркеры умеют переподключаться сами, но после сна системы / смены
	// сети это часто не удаётся: WG-интерфейс забирает весь трафик в мёртвый
	// туннель (включая DNS для запроса новых VK-кредов), а старые TURN-креды
	// отвечают 401 или молчат. Полный рестарт снимает WG, берёт свежие креды
	// через физическую сеть и поднимает всё заново.
	// Если воркеры восстанавливаются сами (обычно за 5–15 с) — не мешаем.
	tunnelDownRestartAfter = 30 * time.Second
	watchdogInterval       = 2 * time.Second
)

// stopTimeout — сколько Stop ждёт завершения сессии и снятия туннеля.
var stopTimeout = 20 * time.Second

// teardownWGFn подменяется в тестах, чтобы не трогать живой туннель.
var teardownWGFn = core.TeardownWindowsWireGuard

func NewOrchestrator(ctx context.Context, onTray func(bool, int64, int64, int32)) *Orchestrator {
	return &Orchestrator{appCtx: ctx, onTray: onTray}
}

// Start запускает сессию по кнопке пользователя. Возвращает ошибку, если уже запущена.
func (o *Orchestrator) Start(p ConnectParams) error {
	o.cancelReconnect()
	o.mu.Lock()
	o.reconnectAttempt = 0
	o.mu.Unlock()
	if err := o.start(p, false); err != nil {
		return err
	}
	o.rememberParams(p)
	return nil
}

func (o *Orchestrator) start(p ConnectParams, isReconnect bool) error {
	o.mu.Lock()
	if o.sess != nil {
		o.mu.Unlock()
		return fmt.Errorf("already running")
	}
	placeholder := &coreSession{}
	o.sess = placeholder
	o.mu.Unlock()

	launch := o.launchFn
	if launch == nil {
		launch = o.launch
	}
	sess, err := launch(p, isReconnect)
	if err != nil {
		o.mu.Lock()
		if o.sess == placeholder {
			o.sess = nil
		}
		o.mu.Unlock()
		return err
	}

	o.mu.Lock()
	o.sess = sess
	o.mu.Unlock()
	return nil
}

func (o *Orchestrator) launch(p ConnectParams, isReconnect bool) (*coreSession, error) {
	// До лога: его имя строится из имени профиля.
	prof, err := o.resolveProfile(&p)
	if err != nil {
		return nil, err
	}

	// Перехватываем стандартный логгер → Wails события
	if _, already := log.Writer().(*wailsLogWriter); !already {
		o.prevLogWriter = log.Writer()
	}
	lw := &wailsLogWriter{ctx: o.appCtx, file: newSessionLogFile(p.Profile)}
	lw.start()
	log.SetOutput(lw)
	ok := false
	defer func() {
		if !ok { // сессия не поднялась — её лог больше никому не нужен
			o.releaseLog(lw)
		}
	}()

	cfg := o.coreConfig(&p, prof)

	// Регистрируем решатель капчи и получатель кредов аккаунта VK
	core.SetCaptchaHandler(o.solveCaptcha)
	core.SetVkAccountCredsHandler(o.fetchVkAccountCreds)

	c := core.New(cfg)
	events, err := c.Start(o.appCtx)
	if err != nil {
		return nil, fmt.Errorf("core start: %w", err)
	}

	sess := &coreSession{c: c, doneCh: events, done: make(chan struct{}), params: p, isReconnect: isReconnect, peer: prof.PeerAddr, lw: lw}
	ok = true
	// Остановка по ошибке схемы — не «по кнопке»: для reconnect-сессий
	// она приведёт к следующей попытке с backoff.
	o.installPipeline(newPipelineControllerForMode(func() { o.stopSession(sess, false) }, p.VkAuthMode))
	go o.forwardEvents(sess)
	// Polling-цикл статистики для tray-иконки.
	if o.onTray != nil {
		go o.statsLoop(sess)
	}
	if p.AutoReconnect {
		go o.watchdogLoop(sess)
	}
	return sess, nil
}

// coreConfig собирает параметры ядра. Недостающие режимы дописываются в p:
// по нему сессию потом переподключают.
func (o *Orchestrator) coreConfig(p *ConnectParams, prof *ProfileData) core.Config {
	workers := p.Workers
	if workers <= 0 {
		workers = 24
	}

	hashes := prof.Hashes
	if len(p.Hashes) > 0 {
		hashes = p.Hashes
	}

	wgIfaceName := p.WGInterface
	if wgIfaceName == "" {
		wgIfaceName = "WDTT"
	}

	// Дефолты AutoWG=ON и DNS-прокси=ON заданы на стороне фронта (DEFAULT_SETTINGS).
	// Здесь просто уважаем выбор пользователя; если пакет AutoWG пуст/не передан,
	// CLI-сборка не работала без WG, а Wails оставляет туннель «готовым» без трафика.
	autoWG := p.AutoWG
	if !autoWG {
		autoWG = true
	}
	noDNS := p.NoDNSProxy
	var dnsUpstream []string
	if !noDNS {
		if len(p.DNSUpstream) > 0 {
			dnsUpstream = p.DNSUpstream
		} else {
			dnsUpstream = []string{"8.8.8.8", "1.1.1.1"}
		}
	}

	// Fingerprint: глобальный из настроек, если не передан — из профиля
	fingerprint := p.Fingerprint
	if fingerprint == "" {
		fingerprint = prof.Fingerprint
	}

	deviceID := prof.DeviceID
	if deviceID == "" {
		deviceID = localDeviceID()
	}

	// Пустой режим (старый last_connect.json, внешний вызов) — текущая
	// настройка, а не сброс ядра в «anonymous».
	if p.VkAuthMode == "" {
		p.VkAuthMode = core.GetVkAuthMode()
	}
	accountPerHash := p.AccountWorkersPerHash
	if accountPerHash <= 0 {
		accountPerHash = core.GetAccountWorkersPerHash()
	}
	obfsMode := p.ObfsMode
	if obfsMode == "" {
		obfsMode = prof.ObfsMode
	}
	if obfsMode == "" {
		obfsMode = core.GetObfsMode()
	}
	p.ObfsMode = core.NormalizeObfsMode(obfsMode)

	return core.Config{
		PeerAddr:              prof.PeerAddr,
		Password:              prof.Password,
		Hashes:                hashes,
		Listen:                prof.Listen,
		TurnHost:              prof.TurnHost,
		TurnPort:              prof.TurnPort,
		DeviceID:              deviceID,
		Fingerprint:           fingerprint,
		ClientIDs:             prof.ClientIDs,
		Workers:               workers,
		AccountWorkersPerHash: accountPerHash,
		CaptchaMode:           p.CaptchaMode,
		VkAuthMode:            p.VkAuthMode,
		WGConfigMTU:           p.MTU,

		// Наши уникальные фичи
		AutoWG:         autoWG,
		DNSUpstream:    dnsUpstream,
		NoDNSProxy:     noDNS,
		WGInterface:    wgIfaceName,
		ExcludeDomains: p.ExcludeDomains,
		ObfsMode:       p.ObfsMode,
	}
}

// watchdogLoop перезапускает сессию, если поднятый туннель слишком долго
// остаётся без живых воркеров (см. tunnelDownRestartAfter). Перезапуск идёт
// через обычный путь автопереподключения: stopSession(…, false) →
// forwardEvents → scheduleReconnect.
func (o *Orchestrator) watchdogLoop(sess *coreSession) {
	t := time.NewTicker(watchdogInterval)
	defer t.Stop()
	var wd tunnelWatchdog
	for {
		select {
		case <-sess.done:
			return
		case <-t.C:
		}
		restart, down := wd.check(time.Now(), sess.wasUp.Load(), sess.c.Stats().ActiveConnections, o.vkAuthInFlight.Load() > 0)
		if !restart {
			continue
		}
		// log.Printf попадает и в файл сессии, и в UI (через wailsLogWriter).
		log.Printf("[WATCHDOG] Нет живых воркеров %.0fs — перезапускаем сессию целиком", down.Seconds())
		o.stopSession(sess, false)
		return
	}
}

// tunnelWatchdog считает, сколько поднятый туннель живёт без воркеров.
type tunnelWatchdog struct {
	downSince time.Time
}

// check возвращает true, когда туннель без живых воркеров дольше
// tunnelDownRestartAfter. Пока идёт получение кредов аккаунта VK (окно входа,
// 2FA), отсчёт стоит: перезапуск оборвал бы вход, а новые креды как раз и
// поднимут воркеров. После него отсчёт начинается заново.
func (w *tunnelWatchdog) check(now time.Time, wasUp bool, active int32, vkAuthInFlight bool) (bool, time.Duration) {
	if !wasUp || active > 0 || vkAuthInFlight {
		w.downSince = time.Time{}
		return false, 0
	}
	if w.downSince.IsZero() {
		w.downSince = now
		return false, 0
	}
	down := now.Sub(w.downSince)
	return down >= tunnelDownRestartAfter, down
}

// statsLoop опрашивает core.Stats() каждые 2с и дёргает onTray callback.
// Работает пока жива сессия.
func (o *Orchestrator) statsLoop(sess *coreSession) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-sess.done:
			o.onTray(false, 0, 0, 0)
			return
		case <-t.C:
			snap := sess.c.Stats()
			o.onTray(true, snap.TotalBytesDown, snap.TotalBytesUp, snap.ActiveConnections)
		}
	}
}

func (o *Orchestrator) forwardEvents(sess *coreSession) {
	defer close(sess.done)
	for ev := range sess.doneCh {
		switch ev.Type {
		case core.EventState:
			ui.EventsEmit(o.appCtx, "state_changed", ev.Status, "")
			ui.EventsEmit(o.appCtx, "log", "INFO", fmt.Sprintf("[СОСТОЯНИЕ] %s", ev.Status))
		case core.EventLog:
			ui.EventsEmit(o.appCtx, "log", ev.Level, ev.Msg)
			if strings.Contains(ev.Msg, "VK_AUTH_REQUIRED|") {
				parts := strings.SplitN(ev.Msg, "VK_AUTH_REQUIRED|", 2)
				if len(parts) == 2 {
					hash := strings.TrimSpace(parts[1])
					ui.EventsEmit(o.appCtx, "vk_auth_required", hash)
				}
			}
		case core.EventError:
			ui.EventsEmit(o.appCtx, "error", ev.Msg)
			ui.EventsEmit(o.appCtx, "log", "ERROR", fmt.Sprintf("[ОШИБКА] %s", ev.Msg))
		case core.EventEvent:
			failed := o.handlePipelineEvent(ev)
			if ev.Name == "wg_config" {
				ui.EventsEmit(o.appCtx, "log", "INFO", "[WG] Применение конфига...")
				ui.EventsEmit(o.appCtx, "log", "INFO", "[WG] Конфиг применён, туннель активен ✓")
				ui.EventsEmit(o.appCtx, "state_changed", "running", "")
			}
			if ev.Name == "captcha_required" {
				ui.EventsEmit(o.appCtx, "captcha_required", ev.Data)
			}
			if ev.Name == "vk_auth_required" {
				ui.EventsEmit(o.appCtx, "vk_auth_required", ev.Data)
			}
			if ev.Name == "fatal_auth" {
				sess.fatal.Store(true)
				ui.EventsEmit(o.appCtx, "error", ev.Data)
			}
			if ev.Name == "vk_fatal" && failed {
				// Все хеши VK мёртвы на начальном подключении: переподключение
				// с теми же хешами бессмысленно, как и при неверном пароле.
				sess.fatal.Store(true)
			}
			if ev.Name == "wg_up" {
				sess.wasUp.Store(true)
				sess.upAt.Store(time.Now().Unix())
				if sess.isReconnect {
					ui.EventsEmit(o.appCtx, "log", "INFO", "[RECONNECT] Туннель восстановлен ✓")
				}
			}
			ui.EventsEmit(o.appCtx, "event", ev.Name, ev.Data)
		}
	}
	// Канал закрыт — core завершился. До конца снятия o.sess занят этой
	// сессией, поэтому новая не стартует и её интерфейс здесь не задеть.
	teardownWGFn()
	o.releaseLog(sess.lw)
	ts := time.Now().Format("15:04:05")
	ui.EventsEmit(o.appCtx, "log", "INFO", fmt.Sprintf("[%s] Сессия завершена", ts))
	ui.EventsEmit(o.appCtx, "log", "INFO", "[СОСТОЯНИЕ] Туннель остановлен")
	o.mu.Lock()
	if o.sess == sess {
		o.sess = nil
	}
	if o.pipeline != nil {
		o.pipeline.close()
		o.pipeline = nil
	}
	o.mu.Unlock()

	if o.scheduleReconnect(sess) {
		return
	}
	o.emitDisconnected()
}

// emitDisconnected сообщает окну, что сессии больше нет. Пока подключением
// управляет переключатель, это лишь пауза между серверами.
func (o *Orchestrator) emitDisconnected() {
	state := "disconnected"
	if o.managed.Load() {
		state = "reconnecting"
	}
	ui.EventsEmit(o.appCtx, "state_changed", state, "")
}

// scheduleReconnect решает, нужно ли поднимать сессию заново, и если да —
// взводит таймер. Возвращает true, если переподключение запланировано.
//
// Переподключаемся, если:
//   - включено в настройках (params.AutoReconnect);
//   - сессию не останавливал пользователь;
//   - не было фатальной ошибки авторизации;
//   - туннель хотя бы раз был поднят ИЛИ это уже reconnect-сессия
//     (иначе ошибка первого подключения показывается пользователю как раньше).
func (o *Orchestrator) scheduleReconnect(sess *coreSession) bool {
	if !sess.params.AutoReconnect || sess.userStop.Load() || sess.fatal.Load() {
		return false
	}
	if !sess.wasUp.Load() && !sess.isReconnect {
		return false
	}

	o.mu.Lock()
	o.reconnectProfile = sess.params.Profile
	if sess.wasUp.Load() && time.Since(time.Unix(sess.upAt.Load(), 0)) > reconnectStableAfter {
		o.reconnectAttempt = 0
	}
	attempt := o.reconnectAttempt
	o.reconnectAttempt++
	delay := reconnectMaxDelay
	if attempt < 8 {
		delay = reconnectMinDelay << uint(attempt)
		if delay > reconnectMaxDelay {
			delay = reconnectMaxDelay
		}
	}
	o.reconnectPending = true
	params := sess.params
	o.reconnectTimer = time.AfterFunc(delay, func() { o.doReconnect(params) })
	o.mu.Unlock()

	ui.EventsEmit(o.appCtx, "log", "WARN", fmt.Sprintf("[RECONNECT] Туннель упал, переподключение через %v (попытка %d)", delay, attempt+1))
	ui.EventsEmit(o.appCtx, "state_changed", "reconnecting", "")
	return true
}

func (o *Orchestrator) doReconnect(params ConnectParams) {
	o.mu.Lock()
	if !o.reconnectPending {
		o.mu.Unlock()
		return
	}
	o.reconnectPending = false
	o.reconnectTimer = nil
	o.mu.Unlock()

	// Режим VK-авторизации — текущая настройка, а не снимок упавшей сессии:
	// иначе core.New вернул бы ядру прежний режим.
	params = withCurrentVkAuthMode(params)
	ui.EventsEmit(o.appCtx, "log", "INFO", "[RECONNECT] Переподключение...")
	if err := o.start(params, true); err != nil {
		ui.EventsEmit(o.appCtx, "log", "ERROR", fmt.Sprintf("[RECONNECT] Не удалось запустить: %v", err))
		// Поднять не удалось (порт занят, профиль пропал…) — планируем ещё раз.
		fake := &coreSession{params: params, isReconnect: true}
		if !o.scheduleReconnect(fake) {
			ui.EventsEmit(o.appCtx, "state_changed", "disconnected", "")
		}
	}
}

// cancelReconnect отменяет запланированное переподключение (если есть).
// Возвращает true, если оно было запланировано.
func (o *Orchestrator) cancelReconnect() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.reconnectPending {
		return false
	}
	o.reconnectPending = false
	if o.reconnectTimer != nil {
		o.reconnectTimer.Stop()
		o.reconnectTimer = nil
	}
	return true
}

func (o *Orchestrator) handlePipelineEvent(ev core.Event) bool {
	o.mu.Lock()
	pc := o.pipeline
	o.mu.Unlock()
	if pc == nil {
		return false
	}
	switch ev.Name {
	case "pipeline_start":
		pc.setCurrent(o.appCtx, stepDNS)
	// VK ответил (успехом, капчей или ошибкой звонка) или хотя бы имя VK
	// разрешилось — этап DNS пройден, ошибки дальше на него не списываем.
	case "vk_start":
		pc.markCompleted(o.appCtx, stepDNS)
		// setCurrent игнорирует откат, если stepVK уже пройден, но вернёт
		// схему со stepCaptcha на stepVK и снова взведёт таймер этапа.
		pc.setCurrent(o.appCtx, stepVK)
	case "dns_error":
		pc.setHint(stepDNS, ev.Data)
		pc.setHint(stepVK, ev.Data)
	case "vk_auth_wait":
		pc.waitVKAuth(o.appCtx)
	case "vk_fatal":
		pc.markCompleted(o.appCtx, stepDNS)
		return pc.markFailed(o.appCtx, stepVK, false, 0, ev.Data)
	case "vk_creds_ok":
		pc.markCompleted(o.appCtx, stepDNS)
		pc.markCompleted(o.appCtx, stepVK)
		// WRAP обычно готов ещё до pipeline_start — тогда дальше сразу TURN,
		// иначе схема осталась бы на пройденном этапе с его таймером.
		if pc.isCompleted(stepWrap) {
			pc.setCurrent(o.appCtx, stepTurn)
		} else {
			pc.setCurrent(o.appCtx, stepWrap)
		}
	case "captcha_required", "captcha_wait":
		if pc.isCompleted(stepVK) {
			// Первая группа уже получила креды и двигает схему дальше (TURN/DTLS):
			// капча следующей группы не должна откатывать схему и снимать таймер.
			return false
		}
		pc.markCompleted(o.appCtx, stepDNS)
		pc.setCurrent(o.appCtx, stepCaptcha)
	case "wrap_ready":
		pc.markCompleted(o.appCtx, stepWrap)
		if pc.isCompleted(stepVK) {
			pc.setCurrent(o.appCtx, stepTurn)
		}
	case "turn_allocated":
		pc.markCompleted(o.appCtx, stepTurn)
		pc.setCurrent(o.appCtx, stepDTLS)
	case "dtls_ok":
		pc.onDTLSResult(true)
		pc.markCompleted(o.appCtx, stepDTLS)
		pc.setCurrent(o.appCtx, stepWorkers)
	case "worker_ready":
		pc.markCompleted(o.appCtx, stepWorkers)
		pc.setCurrent(o.appCtx, stepWG)
	case "wg_up":
		pc.markCompleted(o.appCtx, stepWG)
		pc.finish(o.appCtx)
	case "wrap_auth_timeout":
		reason := "WRAP/DTLS не подтверждён: неверный пароль, сервер недоступен или UDP режет оператор"
		if pc.onDTLSResult(false) {
			ui.EventsEmit(o.appCtx, "log", "ERROR", "[СХЕМА] Ошибка DTLS: "+reason)
			pc.markFailed(o.appCtx, stepDTLS, false, 0, reason)
		} else {
			ui.EventsEmit(o.appCtx, "log", "WARN", "[DTLS] Таймаут хендшейка воркера, повторим ("+ev.Data+")")
		}
	case "dtls_error":
		if pc.onDTLSResult(false) {
			ui.EventsEmit(o.appCtx, "log", "ERROR", "[СХЕМА] Ошибка DTLS: "+ev.Data)
			pc.markFailed(o.appCtx, stepDTLS, false, 0, ev.Data)
		} else {
			ui.EventsEmit(o.appCtx, "log", "WARN", "[DTLS] Ошибка хендшейка воркера, повторим ("+ev.Data+")")
		}
	case "fatal_auth":
		ui.EventsEmit(o.appCtx, "log", "ERROR", "[СХЕМА] Ошибка авторизации: "+ev.Data)
		pc.markFatal(o.appCtx, ev.Data)
	}
	return false
}

// Stop останавливает текущую сессию (если есть) и ЖДЁТ полного teardown.
// Без ожидания следующий Start() через миллисекунды получает "already running"
// потому что o.sess обнуляется только в forwardEvents после WG-teardown,
// а выход из процесса оборвал бы снятие маршрутов и DNS на полпути.
//
// Возвращает true, если туннель снят полностью, и false, если за stopTimeout
// снятие не закончилось (оно продолжается в фоне). Пока сессия не завершилась,
// она остаётся текущей: повторный Stop ждёт её же, а Start отказывает.
func (o *Orchestrator) Stop() bool {
	// Явное «Отключить» завершает и captive-вотчер; автоматический reconnect
	// идёт через stopSession(…, false) и сохраняет его состояние и правила.
	core.StopCaptiveWatcher()
	// Пользователь нажал «Отключить»: отменяем ожидающее переподключение.
	if o.cancelReconnect() {
		ui.EventsEmit(o.appCtx, "log", "INFO", "[RECONNECT] Автопереподключение отменено")
		o.emitDisconnected()
	}
	return o.stopCurrent()
}

// stopCurrent снимает текущую сессию, не трогая captive-вотчер: так один
// сервер сменяет другой.
func (o *Orchestrator) stopCurrent() bool {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil || sess.c == nil {
		// Сессии нет, но туннель может ещё сниматься другим вызовом Stop.
		// sess без ядра — подключение только запускается, оно не остановлено.
		return finishTeardown(time.After(stopTimeout)) && sess == nil
	}
	return o.stopSession(sess, true)
}

// finishTeardown снимает WireGuard (или дожидается уже идущего снятия).
// Возвращает false, если timeout сработал раньше.
func finishTeardown(timeout <-chan time.Time) bool {
	fn := teardownWGFn
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return true
	case <-timeout:
		log.Printf("[ORCH] Stop timeout: teardown is still running in background")
		return false
	}
}

// stopSession останавливает конкретную сессию. userInitiated=true помечает
// её как остановленную пользователем (автопереподключения не будет).
// Возвращает true, если сессия и снятие туннеля завершились в срок.
func (o *Orchestrator) stopSession(sess *coreSession, userInitiated bool) bool {
	if sess == nil || sess.c == nil {
		return true
	}
	if userInitiated {
		sess.userStop.Store(true)
	}
	sess.c.Stop()
	timeout := time.After(stopTimeout)
	if sess.done != nil {
		select {
		case <-sess.done:
		case <-timeout:
			// Ядро уже отменено: туннель снимет и o.sess освободит forwardEvents.
			log.Printf("[ORCH] Stop timeout: session is still finishing in background")
			return false
		}
	}
	o.mu.Lock()
	if o.sess == sess {
		o.sess = nil
	}
	o.mu.Unlock()
	return finishTeardown(timeout)
}

// SendCaptchaResult передаёт токен капчи в ядро.
func (o *Orchestrator) SendCaptchaResult(token string) {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil || sess.c == nil {
		return
	}
	sess.c.SolveCaptcha(token)
}

// fetchVkAccountCreds — получатель TURN-кредов аккаунта VK для ядра: тихо
// через сохранённый вход в WebView2, окно — только если нужен вход. Всё
// время получения (включая ожидание занятого окна VK, например открытого
// «Войти в VK») этап VK и watchdog не обрывают сессию.
func (o *Orchestrator) fetchVkAccountCreds(ctx context.Context, link string) (string, string, []string, error) {
	if core.InteractionAllowed(ctx) { // фоновая проверка к сессии не относится
		o.beginVKAuth()
		defer o.endVKAuth()
	}
	begin, end := o.userWait()
	defer end()
	user, pass, urls, err := currentAuthUI().FetchTurnCreds(ctx, o.appCtx, link, func() {
		begin()
		log.Printf("[VK Auth] Требуется вход в аккаунт VK — войдите в открывшемся окне")
	})
	if errors.Is(err, errNoWindow) && core.InteractionAllowed(ctx) {
		o.noWindow.Store(true)
	}
	return user, pass, urls, err
}

// solveCaptcha передаёт капчу окну. Человека ждут только ручные режимы: auto
// решает скрытое окно.
func (o *Orchestrator) solveCaptcha(ctx context.Context, mode, redirectURI, sessionToken string) (string, error) {
	if manualCaptcha(mode) {
		begin, end := o.userWait()
		begin()
		defer end()
		// Окно об отмене ctx не знает и может вернуться позже остановки сессии.
		defer context.AfterFunc(ctx, end)()
	}
	return currentAuthUI().SolveCaptcha(mode, redirectURI, sessionToken)
}

func manualCaptcha(mode string) bool { return mode == "manual" || mode == "selected" }

// userWait — границы одного ожидания человека. begin после end ничего не
// делает: сообщение окна может опоздать.
func (o *Orchestrator) userWait() (begin, end func()) {
	var mu sync.Mutex
	waiting, over := false, false
	begin = func() {
		mu.Lock()
		defer mu.Unlock()
		if !waiting && !over {
			waiting = true
			o.userWaits.Add(1)
		}
	}
	end = func() {
		mu.Lock()
		defer mu.Unlock()
		if waiting {
			o.userWaits.Add(-1)
		}
		waiting, over = false, true
	}
	return begin, end
}

func (o *Orchestrator) currentPipeline() *pipelineController {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.pipeline
}

// installPipeline привязывает контроллер новой сессии под vkAuthMu:
// если группа успела вызвать beginVKAuth до установки o.pipeline,
// новый контроллер сразу переводится в ожидание входа VK до pipeline_start.
func (o *Orchestrator) installPipeline(pc *pipelineController) {
	o.vkAuthMu.Lock()
	defer o.vkAuthMu.Unlock()
	o.mu.Lock()
	o.pipeline = pc
	o.mu.Unlock()
	if pc != nil && o.vkAuthInFlight.Load() > 0 {
		pc.waitVKAuth(o.appCtx)
	}
}

// beginVKAuth / endVKAuth — границы одного получения кредов аккаунта VK.
func (o *Orchestrator) beginVKAuth() {
	o.vkAuthMu.Lock()
	defer o.vkAuthMu.Unlock()
	o.vkAuthInFlight.Add(1)
	if pc := o.currentPipeline(); pc != nil {
		pc.waitVKAuth(o.appCtx)
	}
}

func (o *Orchestrator) endVKAuth() {
	o.vkAuthMu.Lock()
	defer o.vkAuthMu.Unlock()
	if o.vkAuthInFlight.Add(-1) > 0 {
		return
	}
	if pc := o.currentPipeline(); pc != nil {
		pc.endVKAuthWait(o.appCtx)
	}
}

// SendTurnCreds передаёт TURN-креды от VK-аккаунта в ядро.
func (o *Orchestrator) SendTurnCreds(payload string) {
	core.HandleTurnCredsPayload("TURN_CREDS|" + payload)
}

// Pause/Resume управляют doze-режимом воркеров.
func (o *Orchestrator) Pause() {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil || sess.c == nil {
		return
	}
	sess.c.Pause()
}

func (o *Orchestrator) Resume() {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil || sess.c == nil {
		return
	}
	sess.c.Resume()
}

// IsRunning — есть ли активная сессия или ожидающее автопереподключение.
func (o *Orchestrator) IsRunning() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return (o.sess != nil && o.sess.c != nil) || o.reconnectPending
}

