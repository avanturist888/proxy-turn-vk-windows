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

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// ServiceHost — приложение без окна внутри службы wdtt-svc: туннель, профили
// и обновления принадлежат ей, а окно и консоль без прав управляют ею через
// канал.
type ServiceHost struct {
	app    *App
	cfg    ServiceHostConfig
	events *eventHub
	ready  atomic.Bool

	failover *failoverController
	routes   *routeJournalWriter // nil в изолированном прогоне
	remote   *remoteConfig

	redactFn  atomic.Pointer[func(string) string]
	profileMu sync.Mutex // чтение-изменение-запись профилей и исключений
	updateMu  sync.Mutex // одно обновление за раз

	// connectMu упорядочивает команды подключения и сохранённую просьбу.
	connectMu  sync.Mutex
	restoreMu  sync.Mutex
	stopRetry  context.CancelFunc // отменяет ожидание мьютекса DNS при запуске
	lifeCtx    context.Context
	lifeCancel context.CancelFunc
}

// ServiceHostConfig — окружение службы.
type ServiceHostConfig struct {
	Layout service.Layout
	// Slot — запущенная версия из дерева versions.
	Slot string
	// Tx — A/B-обновление; nil — обновления недоступны.
	Tx *updater.Transaction
	// Updater — откуда брать релизы.
	Updater updater.Config
	// RequestRestart завершает процесс кодом updater.ExitRestart.
	RequestRestart func()
}

// NewServiceHost переводит процесс на каталог службы. Каталог должен быть
// подготовлен (Layout.Secure).
func NewServiceHost(cfg ServiceHostConfig) *ServiceHost {
	control.SetConfigDir(cfg.Layout.ConfigDir())
	h := &ServiceHost{cfg: cfg}
	h.lifeCtx, h.lifeCancel = context.WithCancel(context.Background())
	h.events = newEventHub(h.redact)
	SetUI(h.events)
	SetAuthUI(h.events)

	a := NewApp(nil)
	a.ctx = h.lifeCtx
	a.updateCfg = cfg.Updater
	a.applyTunnelSettings(a.store.GetSettings())
	a.orch = NewOrchestrator(h.lifeCtx, nil)
	a.orch.strict = true
	h.app = a
	a.failover = newFailoverController(a.orch, func() error { return a.ensureDNSLock(5 * time.Second) },
		newOlcRTCCarrier(defaultOlcRTCDeps(cfg.Layout.ConfigDir(), a.releaseDNSLock)))
	h.failover = a.failover
	h.remote = newRemoteConfig(cfg.Layout)
	if !cfg.Layout.Isolated {
		h.routes = newRouteJournalWriter(cfg.Layout.Routes())
		core.SetRouteJournalHook(h.routes.add, h.routes.remove)
	}
	h.refreshSecrets()
	return h
}

// Start готовит службу и восстанавливает туннель, если пользователь его не
// отключал. restore/profile — указание супервизора после смены версии.
func (h *ServiceHost) Start(restore bool, profile string) {
	log.Printf("[SVC] Запуск: версия %s (%s), pid %d", appVersion, h.cfg.Slot, os.Getpid())
	if !h.cfg.Layout.Isolated {
		// Изолированный прогон не трогает DNS машины, пока его не попросят
		// подключиться.
		if err := h.app.ensureDNSLock(30 * time.Second); err != nil {
			log.Printf("[DNS] Мьютекс DNS не получен: %v", err)
		} else if _, err := core.RestoreStaleDNSBackup(); err != nil {
			log.Printf("[DNS] Не удалось вернуть DNS из резервной копии: %v", err)
		}
	}
	if err := h.failover.Cleanup(); err != nil { // повторится перед подключением
		log.Printf("[РЕЗЕРВ] %v", err)
	}
	h.finishRemoteConfig()
	if _, err := h.app.orch.readLastParams(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[SVC] Параметры прошлого подключения не приняты: %v", err)
	}
	h.ready.Store(true)
	want := h.cfg.Layout.LoadDesired()
	// Явное «Отключить», нажатое во время проверки новой версии, важнее
	// указания супервизора.
	if restore && !want.Connected && !want.UserStopped {
		want = service.Desired{Connected: true, Profile: profile}
	}
	if want.Connected {
		h.restoreTunnel(want.Profile)
	}
}

// restoreTunnel подключается в фоне и повторяет попытки, пока место занято:
// мьютекс DNS может ещё держать задача восстановления DNS или закрывающееся
// приложение, а TUN — резервный носитель от прошлого запуска.
func (h *ServiceHost) restoreTunnel(profile string) {
	ctx, cancel := context.WithCancel(h.lifeCtx)
	h.restoreMu.Lock()
	if h.stopRetry != nil {
		h.stopRetry()
	}
	h.stopRetry = cancel
	h.restoreMu.Unlock()
	go func() {
		defer cancel()
		for {
			err := h.app.ensureDNSLock(5 * time.Second)
			if err == nil {
				h.connectMu.Lock()
				if ctx.Err() == nil {
					if err = h.ensureParams(profile); err == nil {
						err = h.failover.ConnectPersistent(profile)
					}
				}
				h.connectMu.Unlock()
				if !errors.Is(err, errReserveLeft) {
					if err != nil {
						log.Printf("[SVC] Туннель не восстановлен: %v", err)
					}
					return
				}
			}
			log.Printf("[SVC] Подключение отложено: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
}

func (h *ServiceHost) cancelRestore() {
	h.restoreMu.Lock()
	defer h.restoreMu.Unlock()
	if h.stopRetry != nil {
		h.stopRetry()
		h.stopRetry = nil
	}
}

// Shutdown снимает туннель и возвращает DNS. fast — система выключается:
// сначала DNS, остальное — насколько успеем. Просьба пользователя
// («подключено») сохраняется до следующего запуска.
func (h *ServiceHost) Shutdown(fast bool) bool {
	h.ready.Store(false) // новых команд не будет
	h.cancelRestore()
	if fast {
		core.RestoreDNSOnShutdown()
	}
	// Уже принятая команда подключения не должна поднять туннель после Stop.
	for i := 0; i < 30; i++ {
		if h.connectMu.TryLock() {
			defer h.connectMu.Unlock()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stopped := h.failover.Stop()
	if !stopped {
		log.Printf("[SVC] Туннель не успел сняться до выхода")
	}
	h.lifeCancel()
	h.routes.flush()
	h.app.releaseDNSLock()
	return stopped
}

// ─── Секреты ───

func (h *ServiceHost) redact(s string) string {
	if f := h.redactFn.Load(); f != nil {
		return (*f)(s)
	}
	return s
}

// refreshSecrets собирает секреты всех профилей и последнего подключения:
// их вырезаем из событий и логов для окна.
func (h *ServiceHost) refreshSecrets(extra ...ConnectParams) {
	var secrets []string
	add := func(password string, hashes ...string) {
		values := []string{password}
		for _, h := range hashes {
			values = append(values, hashForms(h)...)
		}
		for _, s := range values {
			secrets = append(secrets, s)
			if b, err := json.Marshal(s); err == nil { // так секрет выглядит внутри JSON
				secrets = append(secrets, strings.Trim(string(b), `"`))
			}
		}
	}
	profiles, _ := h.app.store.ListProfiles()
	for _, p := range profiles {
		add(p.Password, p.Hashes...)
	}
	if last, ok := h.app.orch.LastParams(); ok {
		extra = append(extra, last)
	}
	for _, p := range extra {
		add(p.Password, append(append([]string(nil), p.Hashes...), p.PHashes...)...)
	}
	f := service.NewRedactor(secrets)
	h.redactFn.Store(&f)
}

// hashForms — виды, в которых хеш приглашения попадает в логи: как сохранён
// (часто целой ссылкой), ссылка без параметров и сам хеш, с которым работает
// ядро.
func hashForms(h string) []string {
	forms := []string{h}
	if i := strings.IndexAny(h, "?#"); i > 0 {
		forms = append(forms, h[:i])
	}
	return append(forms, core.ParseHashes(h)...)
}

// ─── Команды ───

func (h *ServiceHost) fail(err error) control.Response {
	return control.Response{Error: h.redact(err.Error()), Status: h.status()}
}

// appControl — команда, которую выполняет само приложение.
func (h *ServiceHost) appControl(req control.Request) control.Response {
	return h.redactError(h.app.handleControl(req))
}

func (h *ServiceHost) redactError(r control.Response) control.Response {
	r.Error = h.redact(r.Error)
	return r
}

func (h *ServiceHost) status() *control.Status {
	st := h.failover.Status()
	st.Profiles = h.app.profileInfos()
	return &st
}

func dataResponse(v any) control.Response {
	b, err := json.Marshal(v)
	if err != nil {
		return control.Response{Error: err.Error()}
	}
	return control.Response{OK: true, Data: b}
}

// Handle выполняет команду канала управления. Клиент — любой вошедший в
// систему пользователь, поэтому его данные проверяются, а секреты в ответах
// замаскированы.
func (h *ServiceHost) Handle(req control.Request) control.Response {
	switch req.Cmd {
	case control.CmdPingService:
		return control.Response{OK: true, Service: &control.ServiceInfo{
			PID: os.Getpid(), Version: appVersion, Slot: h.cfg.Slot, Ready: h.ready.Load(),
		}}
	case control.CmdEvents:
		return control.Response{OK: true, Events: h.events.poll(req.Since, time.Duration(req.WaitMs)*time.Millisecond)}
	case control.CmdAuthInteractive:
		if req.Auth == nil || !h.events.interactive(req.Auth.ID) {
			return control.Response{Error: "запрос авторизации не найден или уже завершён"}
		}
		return control.Response{OK: true}
	case control.CmdSubmitAuth:
		if req.Auth != nil {
			if err := validateAuth(req.Auth); err != nil {
				return control.Response{Error: err.Error()}
			}
		}
		if req.Auth == nil || !h.events.submit(*req.Auth) {
			return control.Response{Error: "запрос авторизации не найден или уже завершён"}
		}
		return control.Response{OK: true}
	case control.CmdUpdateStatus:
		return h.updateStatus()
	case control.CmdLogs:
		return h.logs(req.Lines)
	case control.CmdProfiles:
		return h.profiles()
	}
	if !h.ready.Load() {
		return control.Response{Error: "служба запускается или останавливается — повторите через несколько секунд"}
	}
	switch req.Cmd {
	case control.CmdStatus, control.CmdSelect, control.CmdRestoreDNS:
		return h.appControl(req)
	case control.CmdStart, control.CmdSwitch, control.CmdReconnect:
		return h.connect(req)
	case control.CmdStop, control.CmdQuit:
		return h.disconnect(req.Cmd == control.CmdQuit)
	case control.CmdShow:
		return control.Response{OK: true, Message: "служба работает без окна — откройте приложение WDTT", Status: h.status()}
	case control.CmdSaveProfile:
		return h.saveProfile(req)
	case control.CmdDeleteProfile:
		return h.deleteProfile(req.Profile)
	case control.CmdSettings:
		return h.settings(req.Params)
	case control.CmdExclusions:
		return h.exclusions(req.Params)
	case control.CmdFailover:
		return h.failoverCommand(req.Params)
	case control.CmdConfigStatus:
		return dataResponse(h.remote.status())
	case control.CmdConfigApply:
		return h.applyRemoteConfig(req.Params)
	case control.CmdUpdate:
		if req.CheckOnly {
			return h.redactError(h.app.handleControlUpdate(req))
		}
		return h.applyUpdate(req)
	case control.CmdApplyUpdate:
		return h.applyUpdate(req)
	}
	return control.Response{Error: "неизвестная команда «" + req.Cmd + "»"}
}

// ensureParams готовит параметры подключения, если приложение ещё ни разу не
// подключалось: служба не может попросить об этом окно.
func (h *ServiceHost) ensureParams(name string) error {
	last, ok := h.app.orch.LastParams()
	if ok && !selectionOnly(last) {
		return nil
	}
	profiles := h.app.profileInfos()
	if name == "" {
		name = last.Profile
	}
	if name == "" && len(profiles) > 0 {
		name = profiles[0].Name
	}
	target, found := findProfile(profiles, name)
	if !found {
		return errors.New("нет сохранённых серверов — добавьте сервер в окне приложения")
	}
	h.app.orch.rememberParams(ConnectParams{
		Profile: target, CaptchaMode: "auto", VkAuthMode: core.GetVkAuthMode(), AutoWG: true, AutoReconnect: true,
	})
	return nil
}

func (h *ServiceHost) connect(req control.Request) control.Response {
	h.cancelRestore()
	h.connectMu.Lock()
	defer h.connectMu.Unlock()

	var resp control.Response
	if len(req.Params) > 0 {
		if req.Cmd != control.CmdStart {
			return h.fail(errors.New("параметры принимает только start"))
		}
		if err := h.startWithParams(req.Params); err != nil {
			return h.fail(err)
		}
		resp = control.Response{OK: true, Message: "подключаюсь", Status: h.status()}
	} else {
		if err := h.ensureParams(req.Profile); err != nil {
			return h.fail(err)
		}
		if resp = h.appControl(req); !resp.OK {
			return resp
		}
	}
	last, _ := h.app.orch.LastParams()
	h.setDesired(service.Desired{Connected: true, Profile: last.Profile})
	return resp
}

func (h *ServiceHost) startWithParams(raw json.RawMessage) error {
	var p ConnectParams
	if err := decodeStrict(raw, &p); err != nil {
		return err
	}
	if err := h.unmaskParams(&p); err != nil {
		return err
	}
	if err := validateParams(&p); err != nil {
		return err
	}
	if err := h.app.ensureDNSLock(5 * time.Second); err != nil {
		return err
	}
	h.refreshSecrets(p) // до запуска: лог сессии уже может содержать новые хеши
	return h.failover.Start(p)
}

// unmaskParams возвращает сохранённые секреты на место меток.
func (h *ServiceHost) unmaskParams(p *ConnectParams) error {
	var stored ProfileData
	if service.ValidProfileName(p.Profile) == nil {
		if prof, err := loadProfile(p.Profile); err == nil {
			stored = *prof
		}
	}
	var err error
	if p.Password, err = service.Unmask(p.Password, stored.Password); err != nil {
		return err
	}
	if p.Hashes, err = service.UnmaskHashes(p.Hashes, stored.Hashes); err != nil {
		return err
	}
	p.PHashes, err = service.UnmaskHashes(p.PHashes, stored.Hashes)
	return err
}

func (h *ServiceHost) disconnect(quit bool) control.Response {
	h.cancelRestore()
	h.connectMu.Lock()
	defer h.connectMu.Unlock()
	// Просьбу запоминаем и при таймауте: снятие продолжается, а поднимать
	// туннель снова пользователь не просил.
	last, _ := h.app.orch.LastParams()
	h.setDesired(service.Desired{Profile: last.Profile, UserStopped: true})
	resp := h.appControl(control.Request{Cmd: control.CmdStop})
	if resp.OK && quit {
		resp.Message = "туннель отключён, служба продолжает работать"
	}
	return resp
}

func (h *ServiceHost) setDesired(d service.Desired) {
	if err := h.cfg.Layout.SaveDesired(d); err != nil {
		log.Printf("[SVC] Не удалось запомнить состояние туннеля: %v", err)
	}
}

// ─── Профили и настройки ───

func (h *ServiceHost) profiles() control.Response {
	all, err := h.app.store.ListProfiles()
	if err != nil {
		return h.fail(err)
	}
	out := make(map[string]json.RawMessage, len(all))
	for name, p := range all {
		raw, err := json.Marshal(p)
		if err != nil {
			return h.fail(err)
		}
		if out[name], err = service.RedactProfile(raw); err != nil {
			return h.fail(err)
		}
	}
	return dataResponse(out)
}

func (h *ServiceHost) saveProfile(req control.Request) control.Response {
	if err := service.ValidProfileName(req.Profile); err != nil {
		return h.fail(err)
	}
	if len(req.Params) == 0 {
		return h.fail(errors.New("нет данных профиля"))
	}
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	stored, err := os.ReadFile(profilePath(req.Profile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return h.fail(err)
	}
	merged, err := service.MergeProfile(stored, req.Params)
	if err != nil {
		return h.fail(err)
	}
	var p ProfileData
	if err := decodeStrict(merged, &p); err != nil {
		return h.fail(err)
	}
	if err := validateProfile(&p); err != nil {
		return h.fail(err)
	}
	if err := h.app.store.SaveProfile(req.Profile, p); err != nil {
		return h.fail(err)
	}
	h.refreshSecrets()
	return control.Response{OK: true}
}

func (h *ServiceHost) deleteProfile(name string) control.Response {
	if err := service.ValidProfileName(name); err != nil {
		return h.fail(err)
	}
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	if err := h.app.store.DeleteProfile(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return h.fail(err)
	}
	return control.Response{OK: true}
}

// tunnelSettings — настройки, которые окно читает и меняет в службе. nil —
// не менять.
type tunnelSettings struct {
	VkAuthMode            *string `json:"vkAuthMode,omitempty"`
	ObfsMode              *string `json:"obfsMode,omitempty"`
	AccountWorkersPerHash *int    `json:"accountWorkersPerHash,omitempty"`
	// Selected — выбранный профиль (только чтение).
	Selected string `json:"selected,omitempty"`
}

func (h *ServiceHost) settings(raw json.RawMessage) control.Response {
	if len(raw) > 0 {
		var in tunnelSettings
		if err := decodeStrict(raw, &in); err != nil {
			return h.fail(err)
		}
		if in.VkAuthMode != nil {
			h.app.SetVkAuthMode(*in.VkAuthMode)
		}
		if in.AccountWorkersPerHash != nil {
			h.app.SetAccountWorkersPerHash(*in.AccountWorkersPerHash)
		}
		if in.ObfsMode != nil {
			if _, err := h.app.SetObfsMode(*in.ObfsMode); err != nil {
				return h.fail(err)
			}
		}
	}
	mode, obfs, n := h.app.GetVkAuthMode(), h.app.GetObfsMode(), h.app.GetAccountWorkersPerHash()
	return dataResponse(tunnelSettings{VkAuthMode: &mode, ObfsMode: &obfs, AccountWorkersPerHash: &n,
		Selected: h.app.GetLastSelectedProfile()})
}

func (h *ServiceHost) exclusions(raw json.RawMessage) control.Response {
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	if len(raw) > 0 {
		var domains []string
		if err := decodeStrict(raw, &domains); err != nil {
			return h.fail(err)
		}
		if err := validateDomains(domains); err != nil {
			return h.fail(err)
		}
		if err := h.app.SaveExcludeDomains(domains); err != nil {
			return h.fail(err)
		}
	}
	return dataResponse(h.app.GetExcludeDomains())
}

// failoverCommand показывает состояние переключения, а с параметрами — меняет
// список запасных серверов и разрешение на резервный носитель.
func (h *ServiceHost) failoverCommand(raw json.RawMessage) control.Response {
	if len(raw) > 0 {
		var in control.FailoverConfig
		if err := decodeStrict(raw, &in); err != nil {
			return h.fail(err)
		}
		h.profileMu.Lock()
		defer h.profileMu.Unlock()
		profiles := h.app.profileInfos()
		err := h.failover.configure(in, func(name string) (string, bool) {
			for _, p := range profiles {
				if strings.EqualFold(p.Name, name) {
					return p.Name, true
				}
			}
			return "", false
		})
		if err != nil {
			return h.fail(err)
		}
	}
	st := h.failover.FailoverStatus()
	st.FallbackError, st.Problem = h.redact(st.FallbackError), h.redact(st.Problem)
	if st.LastSwitch != nil {
		st.LastSwitch.Reason = h.redact(st.LastSwitch.Reason)
	}
	resp := dataResponse(st)
	if len(raw) > 0 && h.failover.IsRunning() {
		resp.Message = "сохранено, подействует со следующего подключения (wdtt reconnect)"
	}
	return resp
}

// ─── Логи ───

const (
	maxLogLines = 1000
	maxLogBytes = 1 << 20
)

func (h *ServiceHost) logs(n int) control.Response {
	if n <= 0 || n > maxLogLines {
		n = maxLogLines
	}
	dir := filepath.Join(configDir(), "logs")
	path := h.app.orch.Status().LogFile
	if path == "" {
		path = newestSessionLog(dir)
	}
	if path == "" {
		return control.Response{Error: "логов нет"}
	}
	f, err := openSessionLog(dir, path)
	if err != nil {
		return h.fail(err)
	}
	defer f.Close()
	lines, err := tailLines(f, n)
	if err != nil {
		return h.fail(err)
	}
	for i := range lines {
		lines[i] = h.redact(lines[i])
	}
	return dataResponse(control.LogTail{File: path, Lines: lines})
}

// openSessionLog открывает лог для клиента без прав: только обычный файл
// непосредственно в каталоге логов службы.
func openSessionLog(dir, path string) (*os.File, error) {
	name, err := filepath.Rel(dir, path)
	if err != nil || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, errors.New("лог вне каталога службы")
	}
	f, err := service.OpenInside(dir, name)
	if err != nil {
		return nil, fmt.Errorf("лог: %w", err)
	}
	return f, nil
}

func newestSessionLog(dir string) string {
	entries, _ := os.ReadDir(dir)
	best, bestAt := "", time.Time{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".log") || e.Name() == "crash.log" {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && fi.ModTime().After(bestAt) {
			best, bestAt = filepath.Join(dir, e.Name()), fi.ModTime()
		}
	}
	return best
}

// tailLines — последние n строк файла, но не больше maxLogBytes.
func tailLines(f *os.File, n int) ([]string, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	from := max(size-maxLogBytes, 0)
	b := make([]byte, size-from)
	read, err := f.ReadAt(b, from)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	text := strings.TrimRight(string(b[:read]), "\r\n")
	if text == "" {
		return []string{}, nil
	}
	lines := strings.Split(text, "\n")
	if from > 0 && len(lines) > 1 {
		lines = lines[1:] // первая строка обрезана
	}
	return lines[max(len(lines)-n, 0):], nil
}

// ─── Обновление ───

func (h *ServiceHost) updateStatus() control.Response {
	if h.cfg.Tx == nil {
		return control.Response{Error: "обновления в этом режиме недоступны"}
	}
	st, err := h.cfg.Tx.State()
	if err != nil {
		return h.fail(err)
	}
	out := &control.UpdateState{Current: appVersion, Active: st.Active, Previous: st.Previous, Pending: st.Pending, LastResult: st.LastResult}
	if st.Pending != "" {
		out.Deadline = st.CommitDeadline.Format(time.RFC3339)
	}
	for v := range st.QuarantinedVersions {
		out.Quarantined = append(out.Quarantined, v)
	}
	if h.updateMu.TryLock() {
		h.updateMu.Unlock()
	} else {
		out.Busy = true
	}
	return control.Response{OK: true, SvcUpdate: out}
}

// applyUpdate скачивает и проверяет релиз, раскладывает его рядом с текущей
// версией и передаёт супервизору. Откуда брать релиз, решает служба: клиент
// без прав может только попросить обновиться.
func (h *ServiceHost) applyUpdate(req control.Request) control.Response {
	if h.cfg.Tx == nil || h.cfg.RequestRestart == nil {
		return control.Response{Error: "обновления в этом режиме недоступны"}
	}
	if !h.updateMu.TryLock() {
		return control.Response{Error: "обновление уже выполняется"}
	}
	handedOver := false
	defer func() {
		if !handedOver {
			h.updateMu.Unlock()
		}
	}()
	version, info, err := h.stageUpdate(req)
	if err != nil {
		h.app.setUpdateStatus(UpdateStatus{State: "error", Version: info.Version, Error: err.Error()})
		return h.fail(err)
	}
	if version == "" {
		h.app.setUpdateStatus(UpdateStatus{State: "idle"})
		return control.Response{OK: true, Message: fmt.Sprintf("у вас актуальная версия (%s)", appVersion),
			Update: &control.UpdateResult{CurrentVersion: appVersion}}
	}
	h.app.setUpdateStatus(UpdateStatus{State: "applying", Version: version, URL: info.URL, Body: info.Body,
		Prerelease: info.Prerelease, Progress: 100, Staged: true})
	handedOver = true
	go func() {
		defer h.updateMu.Unlock()
		time.Sleep(200 * time.Millisecond) // ответ успевает уйти
		if err := h.handOver(version); err != nil {
			log.Printf("[Update] Переход на %s отложен: %v", version, err)
			h.app.setUpdateStatus(UpdateStatus{State: "error", Version: version, Error: err.Error()})
		}
	}()
	return control.Response{OK: true, Message: fmt.Sprintf("обновление %s загружено и проверено — перезапуск службы…", version),
		Update: &control.UpdateResult{Available: true, CurrentVersion: appVersion, LatestVersion: version,
			Prerelease: info.Prerelease, Staged: true, Applying: true, URL: info.URL}}
}

// stageUpdate возвращает версию, готовую к запуску; "" — обновлений нет.
func (h *ServiceHost) stageUpdate(req control.Request) (string, updater.ReleaseInfo, error) {
	ctx, cancel := context.WithTimeout(h.lifeCtx, 5*time.Minute)
	defer cancel()
	tx, cfg := h.cfg.Tx, h.app.updaterConfig()
	st, err := tx.State()
	if err != nil {
		return "", updater.ReleaseInfo{}, err
	}
	if st.Pending != "" {
		return "", updater.ReleaseInfo{}, errors.New("новая версия ещё проверяется — повторите через минуту")
	}
	info, err := updater.CheckRelease(ctx, cfg, appVersion, req.Prerelease)
	if err != nil {
		return "", info, fmt.Errorf("не удалось проверить обновления: %w", err)
	}
	if !info.Available {
		return "", info, nil
	}
	if reason, bad := st.QuarantinedVersions[info.Version]; bad {
		if !req.Force {
			return "", info, fmt.Errorf("версия %s уже не запустилась (%s) и была отменена; повторить: wdtt update apply --force", info.Version, reason)
		}
		if err := tx.ClearQuarantine(info.Version); err != nil {
			return "", info, err
		}
	}
	// Служба всегда берёт релиз заново: подпись удостоверяет архив, а с файлами
	// его связывает только распаковка в этом же вызове, не прошлый pending.json.
	cfg.SkipCache = true
	pending, err := updater.StageRelease(ctx, cfg, info, func(pct int) {
		h.app.setUpdateStatus(UpdateStatus{State: "downloading", Version: info.Version, URL: info.URL, Body: info.Body,
			Prerelease: info.Prerelease, Progress: pct})
	})
	if errors.Is(err, updater.ErrSignatureInvalid) {
		return "", info, fmt.Errorf("подпись версии %s неверна — установка отклонена: %w", info.Version, err)
	}
	if err != nil {
		return "", info, fmt.Errorf("загрузка обновления: %w", err)
	}
	err = tx.StageUpdate(cfg, pending)
	updater.ClearPending(cfg, info.Version)
	if errors.Is(err, updater.ErrUnsigned) {
		return "", info, fmt.Errorf("версия %s не подписана — установка отклонена: %w", info.Version, err)
	}
	if err != nil {
		return "", info, fmt.Errorf("проверка обновления: %w", err)
	}
	return info.Version, info, nil
}

// handOver снимает туннель и передаёт переключение супервизору.
func (h *ServiceHost) handOver(version string) error {
	h.connectMu.Lock()
	defer h.connectMu.Unlock()
	st := h.failover.Status()
	// Требуем туннель от новой версии, только если он работал у этой: без сети
	// не поднялся бы ни у какой, и исправный релиз попал бы в карантин.
	wasConnected := st.State == control.StateConnected
	want := h.cfg.Layout.LoadDesired()
	giveUp := func(err error) error {
		if want.Connected {
			h.restoreTunnel(want.Profile)
		}
		return err
	}
	if !h.failover.Stop() {
		return giveUp(errStopTimeout)
	}
	if err := h.cfg.Tx.BeginSwitch(version, wasConnected, st.Profile); err != nil {
		return giveUp(err)
	}
	h.ready.Store(false)
	h.cfg.RequestRestart()
	return nil
}
