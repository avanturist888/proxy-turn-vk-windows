package backend

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"wdtt-desktop/control"
	"wg-turn-client/wdttcore/failover"
)

// Сроки VK-носителя. Запасные серверы должны успеть попробоваться раньше, чем
// связь уйдёт на резервный носитель. Переход с работавшего туннеля укладывается
// в 20 с: до 11 с без выхода в интернет плюс снятие одного туннеля и подъём
// другого. Первому подключению нужно больше: см. vkQuickStartBudget.
const (
	vkProbeInterval = 2 * time.Second
	vkRetryInterval = 500 * time.Millisecond
	vkProbeTimeout  = 2 * time.Second
	vkFailThreshold = 2
	// vkEntryMinStay — сколько работать на сервере до возврата на более
	// предпочтительный и начальная пауза отказавшего.
	vkEntryMinStay = 2 * time.Minute
	// vkOutageBudget — сколько запасные серверы могут пробоваться без выхода в
	// интернет, прежде чем носитель признает отказ.
	vkOutageBudget = 11 * time.Second
	// vkSwitchTimeout — срок подключения к серверу при работающем приложении,
	// vkColdTimeout — при первом подключении (креды VK ещё не получены),
	// vkStartBudget — на все серверы при первом подключении.
	vkSwitchTimeout = 8 * time.Second
	vkColdTimeout   = 30 * time.Second
	vkStartBudget   = 45 * time.Second
	// Если есть куда уйти, первое подключение укладывается в vkQuickStartBudget:
	// вместе со снятием уже поднятого туннеля (1–2 с) и подъёмом резервного
	// носителя (около 7 с) — меньше 30 с. Короче нельзя: креды через окно
	// аккаунта, подъём адаптера и первые секунды, пока Windows применяет
	// маршруты, занимают у исправного сервера до 12 с.
	// vkQuickEntryTime — доля каждого следующего сервера: креды VK общие, их
	// получает первый, поэтому ему достаётся всё остальное.
	vkQuickStartBudget = 20 * time.Second
	vkQuickEntryTime   = 5 * time.Second
	// Возврат с резервного носителя на сервер, который только что ответил на
	// проверки: спешить незачем, а подъём туннеля в Windows занимает до 10 с.
	// vkReturnEntryTimeout — срок этого сервера, остаток — остальным.
	vkReturnStartBudget  = 25 * time.Second
	vkReturnEntryTimeout = 20 * time.Second
	// vkPingTimeout — предел фоновой проверки сервера.
	vkPingTimeout = 20 * time.Second
	// vkReturnInterval — как часто проверять VK, работая через резервный
	// носитель.
	vkReturnInterval = time.Minute
	// vkPingFresh — сколько ждёт своего вызова ответ, который пришёл после
	// срока проверки: до следующей проверки он должен дожить.
	vkPingFresh = vkReturnInterval + 15*time.Second
	// minProofBytes — столько принятых данных между проверками тоже
	// доказывают, что выход есть: на забитом канале проверка может опоздать.
	minProofBytes = 64 << 10
)

// vkCarrierDeps — туннель, которым управляет носитель.
type vkCarrierDeps struct {
	// Entries — имена профилей; первый выбран пользователем.
	Entries []string
	// HasFallback — есть куда уйти, если не работает ни один сервер.
	HasFallback bool
	// FallbackBroken — туда уже пробовали, и не вышло (nil — нет).
	FallbackBroken func() bool

	// Activate подключается к серверу вместо текущего; Deactivate полностью
	// снимает туннель (false — не успел).
	Activate   func(ctx context.Context, profile string) error
	Deactivate func() bool
	// AwaitingUser — перед пользователем открыто окно (вход VK, капча): пока он
	// отвечает, срок подключения стоит.
	AwaitingUser func() bool
	ExitProbe    func(ctx context.Context) error
	// Ping проверяет сервер, не поднимая туннель.
	Ping func(ctx context.Context, profile string) error
	// Received — принято байт текущей сессией.
	Received func() int64
	Network  *networkMonitor
	OnEvent  func(failover.Event)
}

// VKTurnCarrier держит туннель через звонки VK на одном из нескольких серверов.
type VKTurnCarrier struct {
	deps   vkCarrierDeps
	prober entryProber

	mu       sync.Mutex
	chain    *failover.EntryChain // nil — остановлен
	cancel   context.CancelFunc
	done     chan struct{}
	starting bool
	quick    bool // первое подключение ограничено: есть рабочий запасной путь
	verified bool // quick-подключение идёт к серверу, который ответил на Probe
	lastGood time.Time
	received int64
	// probeIdx — сервер, который проверяет Probe остановленного носителя;
	// все до него проверку только что не прошли.
	probeIdx int
	// probeVerified — последняя проверка сервера probeIdx успешна. Действует на
	// ближайший Start.
	probeVerified bool
}

func newVKTurnCarrier(deps vkCarrierDeps) *VKTurnCarrier {
	return &VKTurnCarrier{deps: deps, prober: entryProber{ping: deps.Ping}}
}

func (*VKTurnCarrier) Name() string  { return control.CarrierVK }
func (*VKTurnCarrier) Priority() int { return 0 }

// Start возвращается, когда какой-то из серверов выпускает в интернет.
func (c *VKTurnCarrier) Start(ctx context.Context) error {
	specs := make([]failover.EntrySpec, len(c.deps.Entries))
	for i, name := range c.deps.Entries {
		specs[i] = failover.EntrySpec{ID: name, Name: name, Priority: i}
	}
	chain, err := failover.NewEntryChain(failover.ChainConfig{
		Entries: specs, Activate: c.activate, ExitProbe: c.exitProbe,
		EntryProbe: func(ctx context.Context, e failover.EntrySpec) error { return c.prober.probe(ctx, e.ID) },
		NetworkUp:  c.deps.Network.Up,
		OnEvent:    c.deps.OnEvent,

		FailThreshold: vkFailThreshold, ProbeInterval: vkProbeInterval, RetryInterval: vkRetryInterval,
		ProbeTimeout: vkProbeTimeout, MinStay: vkEntryMinStay,
	})
	if err != nil {
		return err
	}
	// Цепочку останавливает только Stop: ctx ограничивает лишь запуск.
	chainCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	// Если запасной путь сам не поднялся, спешить некуда: медленному VK нужно
	// дать подключиться.
	quick := c.deps.HasFallback && (c.deps.FallbackBroken == nil || !c.deps.FallbackBroken())
	c.mu.Lock()
	verified := quick && c.probeVerified
	c.chain, c.cancel, c.done, c.starting = chain, cancel, done, true
	c.quick, c.verified, c.probeVerified = quick, verified, false
	c.mu.Unlock()
	budget := vkStartBudget
	switch {
	case verified:
		budget = vkReturnStartBudget
	case quick:
		budget = vkQuickStartBudget
	}
	go func() { defer close(done); _ = chain.Run(chainCtx) }()

	startCtx, stopClock := withPausableTimeout(ctx, budget, c.deps.AwaitingUser)
	defer stopClock()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		if chain.Snapshot().Active != "" {
			c.mu.Lock()
			c.starting = false
			c.mu.Unlock()
			return nil
		}
		if err := chain.Err(); err != nil {
			return chainError(chain)
		}
		select {
		case <-t.C:
		case <-startCtx.Done():
			return fmt.Errorf("ни один сервер не подключился: %w", context.Cause(startCtx))
		}
	}
}

// chainError — отказ цепочки вместе с причиной последнего сервера.
func chainError(chain *failover.EntryChain) error {
	for _, e := range chain.Snapshot().Entries {
		if e.LastError != nil {
			return fmt.Errorf("%w (%s: %w)", failover.ErrChainExhausted, e.Entry.ID, e.LastError)
		}
	}
	return failover.ErrChainExhausted
}

// Stop снимает туннель и возвращает маршруты и DNS.
func (c *VKTurnCarrier) Stop(ctx context.Context) error {
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.chain, c.probeIdx, c.probeVerified = nil, 0, false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
		select {
		case <-done: // прерванная активация разошлась и ничего не поднимет
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !c.deps.Deactivate() {
		return errStopTimeout
	}
	return nil
}

// startLimit — срок сервера с номером idx при первом подключении. Вызывать под mu.
func (c *VKTurnCarrier) startLimit(idx int) time.Duration {
	first := idx == c.probeIdx // первый из пробуемых
	switch {
	case !c.quick:
		return vkColdTimeout
	case c.verified && first:
		return vkReturnEntryTimeout
	case c.verified:
		return vkReturnStartBudget - vkReturnEntryTimeout
	case first:
		return max(vkQuickEntryTime, vkQuickStartBudget-vkQuickEntryTime*time.Duration(len(c.deps.Entries)-1-idx))
	}
	return vkQuickEntryTime
}

// activate подключается к серверу e и убеждается, что через него есть интернет.
func (c *VKTurnCarrier) activate(ctx context.Context, e failover.EntrySpec) error {
	c.mu.Lock()
	starting, knownBad := c.starting, c.starting && e.Priority < c.probeIdx
	limit := c.startLimit(e.Priority)
	c.mu.Unlock()
	if knownBad {
		return errors.New("сервер не ответил на недавнюю проверку")
	}
	if starting {
		var stop func()
		ctx, stop = withPausableTimeout(ctx, limit, c.deps.AwaitingUser)
		defer stop()
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, vkSwitchTimeout)
		defer cancel()
	}
	if err := c.deps.Activate(ctx, e.ID); err != nil {
		return err
	}
	// Если срок выйдет, поднятый туннель остаётся: его снимет подключение к
	// следующему серверу или Stop, без которого другой носитель не запускается.
	var err error
	for ctx.Err() == nil {
		probeCtx, cancel := context.WithTimeout(ctx, vkProbeTimeout)
		err = c.deps.ExitProbe(probeCtx)
		cancel()
		if err == nil && ctx.Err() == nil {
			c.markGood()
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(vkRetryInterval):
		}
	}
	return fmt.Errorf("туннель поднят, но выхода в интернет нет: %w", errors.Join(ctx.Err(), err))
}

func (c *VKTurnCarrier) markGood() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastGood = time.Now()
	c.received = c.deps.Received()
}

func (c *VKTurnCarrier) exitProbe(ctx context.Context) error {
	// Свой срок короче срока цепочки: иначе она не примет и доказательство по
	// принятым данным.
	probeCtx, cancel := context.WithTimeout(ctx, vkProbeTimeout-200*time.Millisecond)
	defer cancel()
	err := c.deps.ExitProbe(probeCtx)
	c.mu.Lock()
	got := c.deps.Received() - c.received
	c.mu.Unlock()
	if err != nil && got < minProofBytes {
		return err
	}
	c.markGood()
	return nil
}

// Probe: у работающего — то, что показали проверки цепочки; у остановленного —
// ответит ли сервер. Между вызовами проверяется один и тот же сервер, пока он
// отвечает или проверка ещё идёт.
func (c *VKTurnCarrier) Probe(ctx context.Context) error {
	c.mu.Lock()
	running, idx := c.chain != nil, c.probeIdx
	c.mu.Unlock()
	if running {
		return c.Health().Err
	}
	// Серверы, чья прошлая проверка уже после срока закончилась отказом.
	for range c.deps.Entries {
		if !c.prober.takeFailure(c.deps.Entries[idx]) {
			break
		}
		idx = c.nextProbeIdx()
	}
	err := c.prober.probe(ctx, c.deps.Entries[idx])
	c.mu.Lock()
	c.probeVerified = err == nil
	c.mu.Unlock()
	if err != nil && !errors.Is(err, errPingPending) {
		c.nextProbeIdx()
	}
	return err
}

func (c *VKTurnCarrier) nextProbeIdx() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probeIdx = (c.probeIdx + 1) % len(c.deps.Entries)
	return c.probeIdx
}

// Health: отказ — когда серверы кончились или, если есть куда уйти, их перебор
// затянулся.
func (c *VKTurnCarrier) Health() failover.CarrierHealth {
	c.mu.Lock()
	chain, good := c.chain, c.lastGood
	c.mu.Unlock()
	if chain == nil {
		return failover.CarrierHealth{}
	}
	if chain.Err() != nil {
		return failover.CarrierHealth{Failed: true, Err: chainError(chain)}
	}
	// Пока сети не было, серверы ни при чём.
	if since := c.deps.Network.SettledAt(); since.After(good) {
		good = since
	}
	if down := time.Since(good); c.deps.HasFallback && down >= vkOutageBudget {
		return failover.CarrierHealth{Failed: true, Err: fmt.Errorf("нет выхода в интернет уже %s", down.Round(time.Second))}
	}
	return failover.CarrierHealth{}
}

// ActiveEntry — сервер, через который идёт туннель.
func (c *VKTurnCarrier) ActiveEntry() string {
	c.mu.Lock()
	chain := c.chain
	c.mu.Unlock()
	if chain == nil {
		return ""
	}
	return chain.Snapshot().Active
}

// entryProber проверяет серверы в фоне. Срок вызывающего короче проверки: она
// доводится до конца, а ответ, которого не дождались, получает следующий вызов.
type entryProber struct {
	ping func(ctx context.Context, profile string) error

	mu    sync.Mutex
	calls map[string]*probeCall // идущие и те, чей ответ ещё не забрали
}

type probeCall struct {
	done chan struct{}
	err  error     // после done
	at   time.Time // после done
}

var errPingPending = errors.New("сервер ещё не ответил")

func (c *probeCall) finished() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// start запускает проверку name. Вызывать под mu.
func (p *entryProber) start(ctx context.Context, name string) *probeCall {
	call := &probeCall{done: make(chan struct{})}
	if p.calls == nil {
		p.calls = map[string]*probeCall{}
	}
	p.calls[name] = call
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vkPingTimeout)
		defer cancel()
		call.err = p.ping(ctx, name)
		call.at = time.Now()
		close(call.done)
	}()
	return call
}

// takeFailure забирает опоздавший отказ сервера name, если он есть.
func (p *entryProber) takeFailure(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	call := p.calls[name]
	if call == nil || !call.finished() || call.err == nil {
		return false
	}
	delete(p.calls, name)
	return time.Since(call.at) <= vkPingFresh
}

func (p *entryProber) probe(ctx context.Context, name string) error {
	p.mu.Lock()
	call := p.calls[name]
	if call != nil && call.finished() {
		// Каждый ответ засчитывается один раз; следующая проверка идёт сразу,
		// чтобы успеть к следующему вызову.
		late := call.err == nil && time.Since(call.at) <= vkPingFresh
		call = p.start(ctx, name)
		if late {
			p.mu.Unlock()
			return nil
		}
	}
	if call == nil {
		call = p.start(ctx, name)
	}
	p.mu.Unlock()
	select {
	case <-call.done:
		p.mu.Lock()
		if p.calls[name] == call {
			delete(p.calls, name)
		}
		p.mu.Unlock()
		return call.err
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", errPingPending, ctx.Err())
	}
}

// withPausableTimeout — context.WithTimeout, часы которого стоят, пока paused.
func withPausableTimeout(parent context.Context, d time.Duration, paused func() bool) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	go func() {
		const step = 100 * time.Millisecond
		t := time.NewTicker(step)
		defer t.Stop()
		for left := d; left > 0; {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !paused() {
					left -= step
				}
			}
		}
		cancel(context.DeadlineExceeded)
	}()
	return ctx, func() { cancel(context.Canceled) }
}

// networkMonitor следит за физической сетью компьютера. После её появления,
// смены или пробуждения из сна туннелю даётся время переподключиться самому.
type networkMonitor struct {
	current func() string // метка сети; пусто — сети нет

	mu      sync.Mutex
	id      string
	seen    bool
	checked time.Time
	settled time.Time // раньше этого времени о серверах не судим
}

const (
	networkCheckInterval = time.Second
	networkSettle        = 8 * time.Second
	// sleepGap — проверка опоздала настолько, что компьютер явно спал.
	sleepGap = 15 * time.Second
)

func (m *networkMonitor) run(ctx context.Context) {
	t := time.NewTicker(networkCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.check()
		}
	}
}

func (m *networkMonitor) check() {
	id := m.current()
	now := time.Now().Round(0) // по часам на стене: монотонные во сне могут стоять
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen && id != "" && (id != m.id || now.Sub(m.checked) > sleepGap) {
		m.settled = now.Add(networkSettle)
	}
	m.id, m.seen, m.checked = id, true, now
}

// Up — сеть есть и туннель успел к ней привыкнуть.
func (m *networkMonitor) Up() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.id != "" && !time.Now().Before(m.settled)
}

// SettledAt — когда сеть последний раз появилась или сменилась.
func (m *networkMonitor) SettledAt() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settled
}

// currentProblem — почему активный сервер сейчас под вопросом; nil — работает.
func (c *VKTurnCarrier) currentProblem() error {
	c.mu.Lock()
	chain := c.chain
	c.mu.Unlock()
	if chain == nil {
		return nil
	}
	for _, e := range chain.Snapshot().Entries {
		if e.Active {
			return e.LastError
		}
	}
	return nil
}
