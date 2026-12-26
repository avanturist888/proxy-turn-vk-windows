// Package core — туннель под Windows: общее ядро wdttcore/transport плюс всё,
// чем система отличается от других платформ, — адаптер Wintun, маршруты,
// DNS, порталы гостевых сетей.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wg-turn-client/wdttcore/transport"
)

const (
	// dtlsHandshakeTimeout — сколько ждать рукопожатия через один relay.
	dtlsHandshakeTimeout = 8 * time.Second
	defaultWGInterface   = "WDTT"
)

// Config — все параметры запуска (соответствует старым флагам main()).
type Config struct {
	PeerAddr              string   // -peer
	Password              string   // -password (WRAP key derives from this)
	Hashes                []string // -vk (уже распарсенные ParseHashes)
	Listen                string   // -listen, default "127.0.0.1:9000"
	TurnHost              string   // -turn
	TurnPort              string   // -port
	DeviceID              string   // -device-id
	Workers               int      // -n
	AccountWorkersPerHash int      // потоков на ссылку в режиме аккаунта (0 = текущая настройка, по умолчанию 8, макс 10)
	CaptchaMode           string   // -captcha-mode: auto/wv/rjs
	VkAuthMode            string   // -vk-auth: teams/anonymous/account
	Fingerprint           string   // -fingerprint: chrome/safari/...
	ClientIDs             string   // -client-ids
	WGInterface           string   // -wg-interface, default "WDTT"
	AutoWG                bool     // -windows-wg
	DNSUpstream           []string // -dns (если пусто — дефолт 8.8.8.8,1.1.1.1)
	NoDNSProxy            bool     // -no-dns-proxy
	WGConfigMTU           int      // MTU для патча конфига (0 = default 1280)
	ObfsMode              string   // "unified", "audio", or "video" RTP masking

	// ExcludeDomains — список паттернов доменов для исключения из туннеля.
	// Поддерживает wildcards (*.example.com). Гибридный режим: DNS-прокси
	// резолвит исключённые домены через оригинальный DNS + добавляет /32 маршруты.
	ExcludeDomains []string
}

// clientConfig — часть параметров, нужная общему ядру.
func (c Config) clientConfig() transport.ClientConfig {
	perHash := c.AccountWorkersPerHash
	if perHash <= 0 {
		perHash = GetAccountWorkersPerHash()
	}
	return transport.ClientConfig{
		Peer:                  c.PeerAddr,
		Password:              c.Password,
		DeviceID:              c.DeviceID,
		Hashes:                c.Hashes,
		VkAuthMode:            c.VkAuthMode,
		Workers:               c.Workers,
		AccountWorkersPerHash: perHash,
		ObfsMode:              c.ObfsMode,
		TurnHost:              c.TurnHost,
		TurnPort:              c.TurnPort,
		DTLSHandshakeTimeout:  dtlsHandshakeTimeout,
	}
}

// EventType — тип события от ядра.
type EventType string

const (
	EventState EventType = "state" // состояние (connecting/connected/disconnected/error)
	EventLog   EventType = "log"   // лог-сообщение
	EventEvent EventType = "event" // структурное событие (captcha_required, wg_config)
	EventError EventType = "error" // ошибка
)

// Event — событие от ядра к orchestrator/backend.
type Event struct {
	Type   EventType
	Status string // для state
	Level  string // для log: info/warn/error
	Msg    string // для log
	Name   string // для event
	Data   string // для event
}

// Core — одно подключение: после Stop для нового создаётся новый Core.
type Core struct {
	cfg    Config
	cancel context.CancelFunc
	client atomic.Pointer[transport.Client]
	events chan Event

	// eventsMu защищает закрытие events: emit() после close() = паника
	// "send on closed channel", а сообщать о событиях могут и горутины,
	// пережившие ядро (окно VK, captive-вотчер).
	eventsMu     sync.RWMutex
	eventsClosed bool

	once sync.Once
}

// activeClient — подключение, которому route guard сообщает о смене сети.
var activeClient atomic.Pointer[transport.Client]

func (c Config) withDefaults() Config {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:9000"
	}
	if c.DeviceID == "" {
		c.DeviceID = "unknown"
	}
	if c.WGInterface == "" {
		c.WGInterface = defaultWGInterface
	}
	if c.Workers <= 0 {
		c.Workers = 24
	}
	c.ObfsMode = NormalizeObfsMode(c.ObfsMode)
	return c
}

// New создаёт Core. После Start() можно дёргать Pause/Resume/SolveCaptcha.
func New(cfg Config) *Core {
	cfg = cfg.withDefaults()
	transport.SetCaptchaMode(cfg.CaptchaMode)
	if strings.TrimSpace(cfg.VkAuthMode) != "" {
		SetVkAuthMode(cfg.VkAuthMode)
	}
	if cfg.Fingerprint != "" {
		SetActiveFingerprint(cfg.Fingerprint)
	}
	if cfg.ClientIDs != "" {
		transport.SetActiveClientIds(cfg.ClientIDs)
	}
	return &Core{cfg: cfg, events: make(chan Event, 256)}
}

// Start запускает ядро. Возвращает канал событий (закрывается при завершении).
// ctx используется как родительский — если он отменится, ядро тоже остановится.
func (c *Core) Start(ctx context.Context) (<-chan Event, error) {
	if c.cfg.PeerAddr == "" {
		return nil, errors.New("PeerAddr is required")
	}
	setupGlobalResolver()

	ctx, c.cancel = context.WithCancel(ctx)
	cc := c.cfg.clientConfig()
	cc.OnConfig = func(conf transport.TunnelConfig) { c.applyConfig(ctx, conf) }
	client, err := transport.NewClient(ctx, cc)
	if err != nil {
		c.cancel()
		return nil, err
	}
	conn, err := listenLocal(c.cfg.Listen)
	if err != nil {
		c.cancel()
		return nil, err
	}
	c.client.Store(client)
	SetEmitEvent(c.emit)
	c.logConfig(conn.LocalAddr())

	c.emit(Event{Type: EventEvent, Name: "wrap_ready"})
	c.emit(Event{Type: EventState, Status: "starting"})
	c.emit(Event{Type: EventEvent, Name: "pipeline_start"})

	if c.cfg.AutoWG {
		// Вотчер живёт на уровне приложения, а не этой WG-сессии:
		// он продолжает работать до получения конфига и между reconnect'ами.
		startCaptiveWatch(c.cfg.WGInterface, func() bool { return client.Stats().ActiveConnections > 0 })
	}
	activeClient.Store(client)

	// Снятие начинается сразу по отмене, не дожидаясь, пока разойдутся воркеры.
	stopTeardown := context.AfterFunc(ctx, TeardownWindowsWireGuard)
	go func() {
		defer c.closeEvents()
		defer c.cancel()
		err := client.Run(ctx, conn)
		stopTeardown()
		activeClient.CompareAndSwap(client, nil)
		_ = conn.Close()
		// Воркеры могли закончиться сами, а подъём — начаться уже после отмены:
		// к этому месту новых подъёмов этой сессии быть не может.
		TeardownWindowsWireGuard()
		if errors.Is(err, transport.ErrWorkersStopped) {
			log.Printf("[CORE] Подключение завершилось: %v", err)
		}
		c.emit(Event{Type: EventState, Status: "stopped"})
		log.Println("[CORE] все воркеры завершены")
	}()
	return c.events, nil
}

// listenLocal открывает локальный сокет WireGuard. Прежний процесс мог ещё не
// отпустить порт — ждём его, а затем берём любой свободный.
func listenLocal(addr string) (net.PacketConn, error) {
	for i := 1; i <= 5; i++ {
		conn, err := net.ListenPacket("udp", addr)
		if err == nil {
			return conn, nil
		}
		log.Printf("[CORE] Порт %s занят, жду... (%d/5)", addr, i)
		time.Sleep(time.Second)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen fallback: %w", err)
	}
	log.Printf("[CORE] Fallback на динамический порт: %s (запрошено %s)", conn.LocalAddr(), addr)
	return conn, nil
}

func (c *Core) logConfig(local net.Addr) {
	log.Printf("[CORE] Слушаю: %s | Пир: %s | Device ID: %s", local, c.cfg.PeerAddr, c.cfg.DeviceID)
	log.Printf("[CORE] VK Creds: %s | TLS: %s fingerprint | Captcha: %s | Obfs: %s",
		transport.ActiveClientIds(), getActiveFingerprint(), c.cfg.CaptchaMode, c.cfg.ObfsMode)
	if !c.cfg.AutoWG {
		return
	}
	if c.cfg.NoDNSProxy {
		log.Printf("[CORE] Windows WG: ON (iface=%s), DNS-прокси: OFF (системный DNS)", c.cfg.WGInterface)
	} else {
		log.Printf("[CORE] Windows WG: ON (iface=%s), DNS-прокси: ON → %v", c.cfg.WGInterface, c.cfg.dnsUpstream())
	}
}

func (c Config) dnsUpstream() []string {
	if !c.NoDNSProxy && len(c.DNSUpstream) == 0 {
		return []string{"8.8.8.8", "1.1.1.1"}
	}
	return c.DNSUpstream
}

// setupWireGuardFn подменяется в тестах, чтобы не создавать адаптер.
var setupWireGuardFn = SetupWindowsWireGuard

// applyConfig поднимает адаптер, когда сервер выдал конфиг WireGuard.
func (c *Core) applyConfig(ctx context.Context, conf transport.TunnelConfig) {
	if ctx.Err() != nil || conf.WireGuard == "" {
		return
	}
	wgConf := patchWGConfig(conf.WireGuard, c.cfg.WGConfigMTU)
	redacted := redactWGConfig(wgConf)
	log.Println("╔══════════════ WireGuard Конфиг ══════════════╗")
	for _, line := range strings.Split(redacted, "\n") {
		log.Printf("║ %-44s ║", line)
	}
	log.Println("╚══════════════════════════════════════════════╝")
	c.emit(Event{Type: EventEvent, Name: "wg_config", Data: redacted})
	if !c.cfg.AutoWG {
		return
	}
	if err := setupWireGuardFn(wgConf, c.cfg.WGInterface, c.cfg.dnsUpstream(), c.cfg.ExcludeDomains); err != nil {
		log.Printf("[CORE] WG setup error: %v", err)
		c.emit(Event{Type: EventError, Msg: err.Error()})
		return
	}
	if ctx.Err() != nil {
		return // сессию уже остановили: снятие идёт следом
	}
	log.Printf("[CORE] WG %s поднят", c.cfg.WGInterface)
	c.emit(Event{Type: EventEvent, Name: "wg_up", Data: c.cfg.WGInterface})
	c.emit(Event{Type: EventState, Status: "connected"})
}

// Stop останавливает ядро.
func (c *Core) Stop() {
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		SetEmitEvent(nil)
		SetCaptchaHandler(nil)
	})
}

// Pause приостанавливает запуск воркеров (doze-mode).
func (c *Core) Pause() { c.setPaused(true) }

// Resume возобновляет воркеров.
func (c *Core) Resume() { c.setPaused(false) }

func (c *Core) setPaused(paused bool) {
	if client := c.client.Load(); client != nil {
		client.SetPaused(paused)
	}
}

// SolveCaptcha передаёт токен капчи в ядро (через общий CaptchaResultChan).
func (c *Core) SolveCaptcha(token string) {
	drainCaptchaResult()
	CaptchaResultChan <- token
}

// Snapshot — снимок текущей статистики для UI.
type Snapshot = transport.Snapshot

// Stats возвращает текущий снимок; до Start() — нули.
func (c *Core) Stats() Snapshot {
	if client := c.client.Load(); client != nil {
		return client.Stats()
	}
	return Snapshot{}
}

// PingEntry проверяет сервер полным подключением через один relay, не поднимая
// туннель. Сокеты к TURN идут через физическую сеть, даже если трафиком сейчас
// владеет другой туннель, а окна входа и капчи не открываются.
func PingEntry(ctx context.Context, cfg Config) (time.Duration, error) {
	client, err := transport.NewClient(ctx, cfg.withDefaults().clientConfig())
	if err != nil {
		return 0, err
	}
	physicalDials.Add(1)
	defer physicalDials.Add(-1)
	return client.Ping(WithoutInteraction(ctx))
}

// closeEvents закрывает канал событий ровно один раз и блокирует дальнейшие emit.
func (c *Core) closeEvents() {
	c.eventsMu.Lock()
	defer c.eventsMu.Unlock()
	if c.eventsClosed {
		return
	}
	c.eventsClosed = true
	close(c.events)
}

func (c *Core) emit(ev Event) {
	c.eventsMu.RLock()
	defer c.eventsMu.RUnlock()
	if c.eventsClosed {
		return
	}
	select {
	case c.events <- ev:
	default:
		if ev.Type != EventLog {
			// Drain one stale entry to make room for important event
			select {
			case <-c.events:
			default:
			}
			select {
			case c.events <- ev:
			default:
			}
		}
	}
}
