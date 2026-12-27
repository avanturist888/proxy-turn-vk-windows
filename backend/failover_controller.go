package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wg-turn-client/core"
	"wg-turn-client/wdttcore/failover"
)

// Переключение серверов и носителей в службе. Пока не заданы ни запасные
// серверы, ни резервный носитель, подключением по-прежнему управляет
// Orchestrator; иначе решения принимает CarrierSupervisor, а Orchestrator
// только поднимает и снимает туннель на указанном сервере.

const (
	maxFailoverEntries = 16
	// carrierStartLimit — страховка: носители ограничивают запуск сами, а вход
	// пользователя в VK может занять минуты.
	carrierStartLimit = 6 * time.Minute
	carrierStopLimit  = 25 * time.Second
)

// failoverSettings — failover.json в каталоге службы.
type failoverSettings struct {
	Entries  []string `json:"entries,omitempty"`
	Fallback bool     `json:"fallback,omitempty"`
	// Что из этого добавил подписанный конфиг: следующий вправе это убрать, а
	// заданное вручную — нет.
	ManagedEntries  []string `json:"managed_entries,omitempty"`
	ManagedFallback bool     `json:"managed_fallback,omitempty"`
}

func failoverSettingsPath() string { return filepath.Join(configDir(), "failover.json") }

func loadFailoverSettings() failoverSettings {
	var s failoverSettings
	b, err := os.ReadFile(failoverSettingsPath())
	if err != nil {
		return s
	}
	if err := json.Unmarshal(b, &s); err != nil || validateFailoverEntries(s.Entries) != nil {
		log.Printf("[РЕЗЕРВ] Настройки переключения испорчены — не используются")
		return failoverSettings{}
	}
	return s
}

func saveFailoverSettings(s failoverSettings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return control.WriteFileAtomic(failoverSettingsPath(), b)
}

// chain — серверы по порядку, начиная с выбранного пользователем.
func (s failoverSettings) chain(selected string) []string {
	out := []string{selected}
	for _, e := range s.Entries {
		if !strings.EqualFold(e, selected) {
			out = append(out, e)
		}
	}
	return out
}

// failoverController — подключение службы: само по себе или с переключением.
// Заменяет Orchestrator в командах подключения, отключения и состояния.
type failoverController struct {
	orch *Orchestrator
	// lockDNS берёт право менять DNS перед подъёмом туннеля WDTT.
	lockDNS func() error
	olcrtc  *OlcRTCCarrier

	// Подменяются в тестах.
	newExitProbe func(iface string) func(context.Context) error
	network      func() string

	opMu sync.Mutex // один запуск или остановка за раз

	mu  sync.Mutex
	run *failoverRun // nil — переключатель не работает
}

// failoverRun — одно подключение под управлением переключателя.
type failoverRun struct {
	profile string
	sup     *failover.CarrierSupervisor
	vk      *VKTurnCarrier
	cancel  context.CancelFunc
	done    chan struct{}
	err     error // после done: чем закончился Run

	mu   sync.Mutex
	last *control.FailoverEvent
	why  error // причина последнего отказа
}

func newFailoverController(o *Orchestrator, lockDNS func() error, olcrtc *OlcRTCCarrier) *failoverController {
	return &failoverController{orch: o, lockDNS: lockDNS, olcrtc: olcrtc, newExitProbe: newExitProbe, network: core.PhysicalNetwork}
}

func (f *failoverController) current() *failoverRun {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.run
}

// plan решает, нужен ли переключатель для p; entries — серверы с выбранным
// первым.
func (f *failoverController) plan(p ConnectParams) (entries []string, fallback, managed bool) {
	s := loadFailoverSettings()
	for _, name := range s.chain(p.Profile) {
		if name != p.Profile {
			q := f.entryParams(p, name)
			if _, err := f.orch.resolveProfile(&q); err != nil {
				log.Printf("[РЕЗЕРВ] Запасной сервер %s пропущен: %v", name, err)
				continue
			}
		}
		entries = append(entries, name)
	}
	if s.Fallback {
		if err := f.olcrtc.Available(); err != nil {
			log.Printf("[РЕЗЕРВ] Резервный носитель недоступен: %v", err)
		} else {
			fallback = true
		}
	}
	return entries, fallback, len(entries) > 1 || fallback
}

// entryParams — параметры подключения base на сервере name.
func (f *failoverController) entryParams(base ConnectParams, name string) ConnectParams {
	if name == base.Profile {
		return withCurrentVkAuthMode(base)
	}
	return withCurrentVkAuthMode(manualParams(base, name))
}

// SwitchTo подключается к профилю name (пусто — к последнему) вместо текущего.
func (f *failoverController) SwitchTo(name string) error {
	p, err := f.orch.prepareSwitch(name)
	if err != nil {
		return err
	}
	return f.connect(p, true)
}

// Start подключается с параметрами p; поверх работающего подключения — ошибка.
func (f *failoverController) Start(p ConnectParams) error {
	if f.IsRunning() {
		return errors.New("already running")
	}
	if _, err := f.orch.resolveProfile(&p); err != nil {
		return err
	}
	return f.connect(p, false)
}

// ConnectPersistent — SwitchTo, который повторяет попытки, пока не выйдет.
func (f *failoverController) ConnectPersistent(name string) error {
	if f.IsRunning() {
		return errors.New("already running")
	}
	p, err := f.orch.prepareSwitch(name)
	if err == nil {
		if _, _, managed := f.plan(p); managed {
			return f.connect(p, false)
		}
	}
	// Без переключателя (или если файл временно недоступен) попытки повторяет
	// сам Orchestrator.
	f.opMu.Lock()
	defer f.opMu.Unlock()
	if err := f.Cleanup(); err != nil {
		return err
	}
	return f.orch.ConnectPersistent(name)
}

func (f *failoverController) connect(p ConnectParams, replace bool) error {
	f.opMu.Lock()
	defer f.opMu.Unlock()
	entries, fallback, managed := f.plan(p)
	if f.current() != nil {
		if !f.stopRun() {
			return errStopTimeout
		}
	}
	if err := f.Cleanup(); err != nil {
		return err
	}
	if !managed {
		if replace {
			return f.orch.switchWith(p)
		}
		return f.orch.Start(p)
	}
	if !f.orch.Stop() {
		return errStopTimeout
	}
	run, err := f.newRun(p, entries, fallback)
	if err != nil {
		return err
	}
	f.orch.rememberParams(p)
	f.orch.managed.Store(true)
	f.mu.Lock()
	f.run = run
	f.mu.Unlock()
	log.Printf("[РЕЗЕРВ] Подключение: серверы %s, резервный носитель: %t", strings.Join(entries, ", "), fallback)
	f.orch.announceProfile(p)
	return nil
}

func (f *failoverController) newRun(p ConnectParams, entries []string, fallback bool) (*failoverRun, error) {
	iface := p.WGInterface
	if iface == "" {
		iface = "WDTT"
	}
	reserve := f.olcrtc
	if !fallback {
		reserve = nil
	}
	return startFailoverRun(p.Profile, vkCarrierDeps{
		Entries: entries,
		Activate: func(ctx context.Context, name string) error {
			if err := f.lockDNS(); err != nil {
				return err
			}
			// Без резерва окно стоит подождать: ядро само повторит запрос.
			return f.orch.activate(ctx, f.entryParams(p, name), fallback && !f.olcrtc.Broken())
		},
		Deactivate: f.orch.Stop, AwaitingUser: f.orch.awaitingUser, Received: f.orch.received,
		ExitProbe: f.newExitProbe(iface),
		Ping:      func(ctx context.Context, name string) error { return f.orch.pingEntry(ctx, f.entryParams(p, name)) },
	}, reserve, f.network)
}

// startFailoverRun запускает переключатель: серверы VK и, если задан, резервный
// носитель reserve.
func startFailoverRun(profile string, deps vkCarrierDeps, reserve *OlcRTCCarrier, network func() string) (*failoverRun, error) {
	ctx, cancel := context.WithCancel(context.Background())
	run := &failoverRun{profile: profile, cancel: cancel, done: make(chan struct{})}
	monitor := &networkMonitor{current: network}
	monitor.check()
	deps.HasFallback, deps.Network, deps.OnEvent = reserve != nil, monitor, run.onEvent
	if reserve != nil {
		reserve.setBroken(false) // прошлое подключение не в счёт
		deps.FallbackBroken = reserve.Broken
	}
	run.vk = newVKTurnCarrier(deps)
	carriers := []failover.Carrier{run.vk}
	if reserve != nil {
		carriers = append(carriers, reserve)
	}
	sup, err := failover.NewCarrierSupervisor(failover.SupervisorConfig{
		Carriers: carriers, NetworkUp: monitor.Up, OnEvent: run.onEvent,
		StartTimeout: carrierStartLimit, StopTimeout: carrierStopLimit,
		ProbePrimaryInterval: vkReturnInterval,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	run.sup = sup
	go monitor.run(ctx)
	go func() { defer close(run.done); run.err = sup.Run(ctx) }()
	return run, nil
}

// onEvent пишет события серверов и носителей в лог и помнит последний переход.
func (r *failoverRun) onEvent(ev failover.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch ev.Kind {
	case failover.EventSwitched:
		log.Printf("[РЕЗЕРВ] Связь через %s", ev.To)
		if ev.To == control.CarrierVK {
			return // о сервере уже сообщила цепочка
		}
		r.last = &control.FailoverEvent{At: ev.At.Format(time.RFC3339), From: ev.From, To: ev.To}
		if r.why != nil {
			r.last.Reason = r.why.Error()
		}
		r.why = nil
	case failover.EventFailed:
		r.why = ev.Err
		log.Printf("[РЕЗЕРВ] Не работает %s: %v", ev.From, ev.Err)
	case failover.EventStuck:
		log.Printf("[РЕЗЕРВ] %s ещё не снят, жду: %v", ev.From, ev.Err)
	case failover.EventExhausted:
		log.Printf("[РЕЗЕРВ] Не работает ничего из доступного: %v", ev.Err)
	case failover.EventRecovered:
		log.Printf("[РЕЗЕРВ] Связь восстановилась")
	}
}

// lastSwitch — последний переход; nil — его ещё не было.
func (r *failoverRun) lastSwitch() *control.FailoverEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		return nil
	}
	last := *r.last
	return &last
}

// Stop полностью снимает подключение, каким бы носителем оно ни держалось.
func (f *failoverController) Stop() bool {
	// Прерываем до очереди: запуск или прошлая остановка могут быть долгими.
	if run := f.current(); run != nil {
		run.cancel()
	}
	f.opMu.Lock()
	defer f.opMu.Unlock()
	if f.current() != nil {
		return f.stopRun()
	}
	if !f.orch.Stop() {
		return false
	}
	if err := f.Cleanup(); err != nil {
		log.Printf("[РЕЗЕРВ] %v", err)
		return false
	}
	return true
}

// stopRun останавливает переключатель; false — носитель ещё снимается, и до
// его снятия ничего нового не запускается. Вызывать под opMu.
func (f *failoverController) stopRun() bool {
	run := f.current()
	run.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), carrierStopLimit)
	defer cancel()
	select {
	case <-run.done:
	case <-ctx.Done():
		return false
	}
	if !errors.Is(run.err, context.Canceled) || run.sup.Snapshot().Stuck {
		// Остановка не подтвердилась — пробуем ещё раз сами в оставшееся время.
		if err := errors.Join(run.vk.Stop(ctx), f.olcrtc.Stop(ctx)); err != nil {
			log.Printf("[РЕЗЕРВ] Подключение снято не полностью: %v", err)
			return false
		}
	}
	f.mu.Lock()
	f.run = nil
	f.mu.Unlock()
	f.orch.managed.Store(false)
	f.orch.emitDisconnected()
	return true
}

// errReserveLeft — резервный носитель, оставшийся от прошлого запуска, ещё не
// снят: второй TUN поверх него поднимать нельзя.
var errReserveLeft = errors.New("резервный носитель от прошлого запуска ещё не снят")

// Cleanup убирает резервный носитель, оставшийся от упавшей службы. Пока это не
// удалось, ничего не подключается: проверка стоит перед каждым запуском, а если
// убирать нечего, ничего не делает.
func (f *failoverController) Cleanup() error {
	ctx, cancel := context.WithTimeout(context.Background(), carrierStopLimit)
	defer cancel()
	if err := f.olcrtc.Stop(ctx); err != nil {
		return fmt.Errorf("%w: %w", errReserveLeft, err)
	}
	return nil
}

// IsRunning — подключены или пытаемся.
func (f *failoverController) IsRunning() bool { return f.current() != nil || f.orch.IsRunning() }

// Status — состояние подключения с учётом носителя.
func (f *failoverController) Status() control.Status {
	st := f.orch.Status()
	run := f.current()
	if run == nil {
		return st
	}
	snap := run.sup.Snapshot()
	st.Carrier = snap.Active
	if st.Profile == "" {
		st.Profile = run.profile
	}
	switch {
	case snap.Active == control.CarrierOlcRTC:
		st.State = control.StateConnected
		st.UpSince = snap.Since.Format(time.RFC3339)
		if snap.Fails > 0 || snap.Exhausted {
			st.State = control.StateStalled
		}
	case st.State == control.StateDisconnected:
		st.State = control.StateReconnecting
	}
	return st
}

// FailoverStatus — ответ команды failover.
func (f *failoverController) FailoverStatus() control.FailoverStatus {
	s := loadFailoverSettings()
	out := control.FailoverStatus{Entries: append([]string{}, s.Entries...), Fallback: s.Fallback}
	if err := f.olcrtc.Available(); err != nil {
		out.FallbackError = err.Error()
	}
	run := f.current()
	if run == nil {
		st := f.orch.Status()
		out.Healthy = st.State == control.StateConnected
		if st.State != control.StateDisconnected {
			out.Carrier, out.Entry = control.CarrierVK, st.Profile
		}
		return out
	}
	snap := run.sup.Snapshot()
	out.Running, out.Carrier, out.Entry = true, snap.Active, run.vk.ActiveEntry()
	for _, c := range snap.Carriers {
		if !c.Active {
			continue
		}
		problem := c.LastError
		if problem == nil && c.Name == control.CarrierVK {
			problem = run.vk.currentProblem()
		}
		if problem != nil {
			out.Problem = problem.Error()
		}
	}
	out.Healthy = snap.Active != "" && !snap.Exhausted && !snap.Stuck && out.Problem == ""
	out.LastSwitch = run.lastSwitch()
	return out
}

// configure меняет настройки переключения; они действуют со следующего
// подключения. find возвращает имя сохранённого профиля.
func (f *failoverController) configure(in control.FailoverConfig, find func(string) (string, bool)) error {
	s := loadFailoverSettings()
	if in.Entries != nil {
		if err := validateFailoverEntries(*in.Entries); err != nil {
			return err
		}
		entries := make([]string, len(*in.Entries))
		for i, e := range *in.Entries {
			name, ok := find(e)
			if !ok {
				return fmt.Errorf("нет сервера «%s»", e)
			}
			entries[i] = name
		}
		s.Entries = entries
		s.ManagedEntries = slices.DeleteFunc(s.ManagedEntries, func(e string) bool { return !containsName(entries, e) })
	}
	if in.Fallback != nil {
		if *in.Fallback {
			if err := f.olcrtc.Available(); err != nil {
				return err
			}
		}
		s.Fallback, s.ManagedFallback = *in.Fallback, false
	}
	return saveFailoverSettings(s)
}

// setManaged заменяет то, что добавил прошлый подписанный конфиг, на серверы
// entries и разрешение fallback; заданное вручную остаётся. Повтор ничего не
// меняет. Список может превысить maxFailoverEntries: сохранять такой нельзя.
func (s *failoverSettings) setManaged(entries []string, fallback bool) {
	manual := slices.DeleteFunc(slices.Clone(s.Entries), func(e string) bool { return containsName(s.ManagedEntries, e) })
	manualFallback := s.Fallback && !s.ManagedFallback

	s.Entries = slices.Clone(entries)
	s.ManagedEntries = slices.DeleteFunc(slices.Clone(entries), func(e string) bool { return containsName(manual, e) })
	for _, e := range manual { // добавленные вручную — в конце списка
		if !containsName(s.Entries, e) {
			s.Entries = append(s.Entries, e)
		}
	}
	s.Fallback = manualFallback || fallback
	s.ManagedFallback = fallback && !manualFallback
}

// containsName: имена профилей — это имена файлов, регистр в них не различается.
func containsName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(o string) bool { return strings.EqualFold(o, name) })
}

// validateFailoverEntries проверяет список запасных серверов.
func validateFailoverEntries(entries []string) error {
	if len(entries) > maxFailoverEntries {
		return errors.New("слишком много запасных серверов")
	}
	for i, e := range entries {
		if err := service.ValidProfileName(e); err != nil {
			return err
		}
		if containsName(entries[:i], e) {
			return fmt.Errorf("сервер «%s» указан дважды", e)
		}
	}
	return nil
}
