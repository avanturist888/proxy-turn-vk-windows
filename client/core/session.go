package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

const (
	workerSendBuf      = 128
	sessionReadTimeout = 30 * time.Minute // долгий простой не должен убивать сессию
	sessionWriteTimeout = 3 * time.Second // зависшая запись не должна держать Writer полчаса
	readBufSize        = 1600
	socketBufSize      = 625 * 1024
	keepaliveByte      = 0xFF // DTLS-level keepalive marker
	// keepaliveMinSize/keepaliveSizeSpan: переменная длина 25..44 байта
	// совместима со старым сервером (игнорирует 0xFF любой длины) и включает
	// ответный pong (1 байт 0xFF) на сервере ≥ v1.5.1 (игнорирующем n < 2).
	keepaliveMinSize  = 25
	keepaliveSizeSpan = 20 // rand.IntN(20) → итоговая длина 25..44 байта
	// dtlsHandshakeTimeout — через relay здоровый хендшейк занимает ~0.1–0.3 с
	// (с запасом на ретрансмиты DTLS на лоссовых сетях — несколько секунд).
	// Бывает, что путь между конкретной аллокацией и сервером мёртв
	// (частичная потеря маршрута между сетью VK и хостером: пропадает часть
	// потоков по 5-tuple), и тогда ответа не будет никогда — выгоднее быстро
	// бросить аллокацию и взять новую с другим relay-портом.
	dtlsHandshakeTimeout = 8 * time.Second

	// deadRelayFastRetries — сколько таймаутов хендшейка подряд воркер
	// повторяет почти без паузы (новая аллокация → другой путь). Дальше —
	// обычный exponential backoff: если сервер реально недоступен или пароль
	// неверный, не долбим VK аллокациями.
	deadRelayFastRetries = 6

	// sessionDeadAfter — если за это время на ушедший через сессию пакет не
	// пришло НИ ОДНОГО ответного (ни данных, ни pong), сессия считается
	// мёртвой и закрывается, чтобы воркер переподключился (новый TURN
	// allocate + DTLS). Простой без трафика смертью не считается —
	// см. liveness.go.
	//
	// Без этого после обрыва сети / смены Wi-Fi / сна ноутбука сессия висела
	// «живой» до sessionReadTimeout (30 минут): UDP-запись в никуда не
	// возвращает ошибку, а TURN-аллокация после смены NAT-маппинга мертва.
	// Диспетчер продолжал раскидывать пакеты по зомби-воркерам → туннель
	// не работал, хотя UI показывал «подключено».
	sessionDeadAfter = 45 * time.Second

	// configRequestAttempts — сколько раз одна сессия пробует GETCONF, прежде
	// чем отдать право запроса другому воркеру.
	configRequestAttempts = 3
)

// isHandshakeTimeout — сессия упала на таймауте DTLS-хендшейка (TURN и
// креды при этом в порядке).
func isHandshakeTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "wrap_auth_timeout") ||
		(strings.Contains(s, "dtls хендшейк") && (strings.Contains(s, "deadline") || strings.Contains(s, "timeout")))
}

// Handshake semaphore: limit to 3 concurrent DTLS handshakes
var handshakeSem = make(chan struct{}, 3)

// NullLoggerFactory подавляет логи pion
type NullLoggerFactory struct{}

func (n *NullLoggerFactory) NewLogger(_ string) logging.LeveledLogger { return &NullLogger{} }

type NullLogger struct{}

func (n *NullLogger) Trace(_ string)                    {}
func (n *NullLogger) Tracef(_ string, _ ...interface{}) {}
func (n *NullLogger) Debug(_ string)                    {}
func (n *NullLogger) Debugf(_ string, _ ...interface{}) {}
func (n *NullLogger) Info(_ string)                     {}
func (n *NullLogger) Infof(_ string, _ ...interface{})  {}
func (n *NullLogger) Warn(_ string)                     {}
func (n *NullLogger) Warnf(_ string, _ ...interface{})  {}
func (n *NullLogger) Error(_ string)                    {}
func (n *NullLogger) Errorf(_ string, _ ...interface{}) {}

// connectedUDPConn — обёртка для connected UDP socket → PacketConn
type connectedUDPConn struct{ *net.UDPConn }

func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func RunSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	sessionID int,
	creds *Credentials,
	deviceID, password string,
	stats *Stats,
	onConfigAttempt func(delivered bool),
) (bool, error) {
	configDelivered := false
	// Сообщаем группе результат запроса конфига ровно один раз — либо сразу
	// после попытки, либо (если до попытки не дошло) при выходе из сессии.
	// Раньше флаг «запрос в полёте» сбрасывался только после смерти сессии,
	// т.е. неудачный GETCONF первого воркера блокировал получение конфига
	// на всё время жизни этой сессии (до 30 минут) — туннель «висел» на
	// этапе WG.
	configReported := false
	reportConfig := func() {
		if configReported || !getConfig || onConfigAttempt == nil {
			return
		}
		configReported = true
		onConfigAttempt(configDelivered)
	}
	defer reportConfig()

	if len(creds.TurnURLs) == 0 {
		return false, fmt.Errorf("нет TURN URL в учетных данных")
	}

	var (
		turnErr     error
		tc          *turn.Client
		relay       net.PacketConn
		turnConn    net.PacketConn
		turnUDP     *net.UDPConn
		turnAddress string
	)

	// Load-balance: начинаем с URL по индексу (sessionID % len), далее по кругу.
	// С 2 TURN-URL и 9 воркерами ~5 идут на [0], 4 на [1] — агрегатный BW ×2.
	// Если первый URL упал — fallback по цепочке до рабочего.
	startIdx := 0
	if len(creds.TurnURLs) > 0 {
		startIdx = sessionID % len(creds.TurnURLs)
	}
	for i := 0; i < len(creds.TurnURLs); i++ {
		selectedURL := creds.TurnURLs[(startIdx+i)%len(creds.TurnURLs)]
		urlhost, urlport, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(selectedURL, "turn:"), "turns:"))
		if err != nil {
			turnErr = err
			continue
		}
		if tp.Host != "" {
			urlhost = tp.Host
		}
		if tp.Port != "" {
			urlport = tp.Port
		}
		turnAddress = net.JoinHostPort(urlhost, urlport)

		resolved, err := net.ResolveUDPAddr("udp", turnAddress)
		if err != nil {
			turnErr = err
			continue
		}
		c, err := net.DialUDP("udp", nil, resolved)
		if err != nil {
			turnErr = err
			continue
		}
		_ = c.SetReadBuffer(socketBufSize)
		_ = c.SetWriteBuffer(socketBufSize)
		turnConn = &connectedUDPConn{c}

		log.Printf("[СЕССИЯ #%d] TURN UDP (%s)", sessionID, turnAddress)

		var addrFamily turn.RequestedAddressFamily
		if peer.IP.To4() != nil {
			addrFamily = turn.RequestedAddressFamilyIPv4
		} else {
			addrFamily = turn.RequestedAddressFamilyIPv6
		}

		tc, err = turn.NewClient(&turn.ClientConfig{
			STUNServerAddr:         turnAddress,
			TURNServerAddr:         turnAddress,
			Conn:                   turnConn,
			Username:               creds.User,
			Password:               creds.Pass,
			RequestedAddressFamily: addrFamily,
			LoggerFactory:          &NullLoggerFactory{},
		})
		if err != nil {
			_ = c.Close()
			turnErr = err
			continue
		}

		if err = tc.Listen(); err != nil {
			tc.Close()
			_ = c.Close()
			turnErr = err
			continue
		}

		relay, err = tc.Allocate()
		if err != nil {
			tc.Close()
			_ = c.Close()
			if isAuthError(err) {
				handleAuthError(creds.CacheStreamID, creds.User, creds.Pass)
			}
			errStr := err.Error()
			if strings.Contains(errStr, "Quota") || strings.Contains(errStr, "486") {
				return false, fmt.Errorf("TURN квота: %w", err)
			}
			turnErr = err
			continue
		}

		turnUDP = c
		break
	}

	if relay == nil {
		if turnErr == nil {
			return false, fmt.Errorf("TURN Allocate: no TURN urls available")
		}
		return false, fmt.Errorf("TURN connection failed: %w", turnErr)
	}
	// turn.Client.Close() и relay.Close() не закрывают переданный Conn —
	// без этого каждый реконнект сессии оставлял висеть UDP-сокет и
	// горутину tc.Listen(). Defer'ы выполняются в обратном порядке, так что
	// сокет закроется последним, после отправки Refresh(0) из relay.Close().
	defer func() { _ = turnUDP.Close() }()
	defer relay.Close()
	defer tc.Close()

	// Reset error count on successful allocation (only if cache still holds this snapshot).
	resetAuthErrorCount(creds.CacheStreamID, creds.User, creds.Pass)

	log.Printf("[СЕССИЯ #%d] Relay: %s", sessionID, relay.LocalAddr())
			emitEvent(Event{Type: EventEvent, Name: "turn_allocated", Data: fmt.Sprintf("session=%d", sessionID)})

	// Initialize obfs config per session before allocating relay/pipe resources.
	useWrap := len(tp.WrapKey) == wrapKeyLen
	var obfsCfg *ObfsConfig
	var obfsWriteState *ObfsState
	if useWrap {
		obfsCfg = NewObfsConfig(tp.ObfsMode)
		obfsWriteState = NewObfsState()
		obfsWriteState.OfferExtension()
	}

	// Pipe для DTLS ↔ TURN relay
	pipeA, pipeB := connutil.AsyncPacketPipe()

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	// Keepalive goroutine (TURN binding request)
	var sessionWg sync.WaitGroup
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				// Pion SendBindingRequest иногда возвращает spurious errors при
				// кратковременной блокировке UDP. Игнорируем — следующий тик
				// повторит. Не убиваем сессию из-за флапа.
				_, _ = tc.SendBindingRequest()
			}
		}
	}()

	// Relay ↔ Pipe proxy (with RTP obfuscation)
	var relayWg sync.WaitGroup
	relayWg.Add(2)

	stopRelay := context.AfterFunc(sessCtx, func() {
		_ = relay.SetDeadline(time.Now())
		_ = pipeA.SetDeadline(time.Now())
	})
	defer stopRelay()

	// relay → pipeA (UNWRAP: strip RTP header + decrypt + replay check + ext/dual negotiation)
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		// Max incoming: RTP header+ext (24) + AEAD tag (16) + padding (up to 60).
		readBufLen := readBufSize + 128
		buf := make([]byte, readBufLen)
		plain := make([]byte, readBufSize)
		var replay replayWindow
		for {
			n, _, readErr := relay.ReadFrom(buf)
			if readErr != nil {
				if sessCtx.Err() == nil {
					log.Printf("[ВОРКЕР #%d] Ошибка relay.ReadFrom(): %v", sessionID, readErr)
				}
				return
			}
			payload := buf[:n]
			if useWrap {
				m, dualActivated, accept, wrapErr := obfsReceivePacket(tp.WrapKey, payload, plain, &replay, obfsCfg, obfsWriteState)
				if wrapErr != nil {
					log.Printf("[СЕССИЯ #%d] OBFS unwrap: %v (n=%d)", sessionID, wrapErr, n)
					continue
				}
				if !accept {
					continue
				}
				if dualActivated {
					log.Printf("[СЕССИЯ #%d] RTP: голос и видео идут отдельными потоками", sessionID)
				}
				payload = plain[:m]
			}
			if _, writeErr := pipeA.WriteTo(payload, peer); writeErr != nil {
				return
			}
		}
	}()

	// pipeA → relay (WRAP: add RTP header + encrypt)
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		b := make([]byte, readBufSize)
		for {
			n, _, readErr := pipeA.ReadFrom(b)
			if readErr != nil {
				return
			}
			out := b[:n]
			if useWrap {
				if obfsCfg != nil && obfsWriteState != nil {
					wrapped, wrapErr := obfsWrapPacket(tp.WrapKey, out, obfsCfg, obfsWriteState)
					if wrapErr != nil {
						log.Printf("[СЕССИЯ #%d] OBFS wrap: %v", sessionID, wrapErr)
						return
					}
					out = wrapped
				}
			}
			if _, writeErr := relay.WriteTo(out, peer); writeErr != nil {
				if sessCtx.Err() == nil {
					log.Printf("[ВОРКЕР #%d] Ошибка relay.WriteTo(): %v", sessionID, writeErr)
				}
				return
			}
		}
	}()

	// DTLS с поддержкой Connection ID (без SNI)
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return false, fmt.Errorf("генерация сертификата: %w", err)
	}

	// Acquire handshake semaphore
	select {
	case handshakeSem <- struct{}{}:
	case <-sessCtx.Done():
		return false, sessCtx.Err()
	}

	dtlsCfg := &dtls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true,
		ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
		CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		// No ServerName (SNI) — less detectable by DPI
	}

	dtlsConn, err := dtls.Client(pipeB, peer, dtlsCfg)
	if err != nil {
		<-handshakeSem
		return false, fmt.Errorf("DTLS клиент: %w", err)
	}
	defer dtlsConn.Close()

	hctx, hcancel := context.WithTimeout(sessCtx, dtlsHandshakeTimeout)
	log.Printf("[ВОРКЕР #%d] [DTLS] Рукопожатие (Handshake)...", sessionID)
	err = dtlsConn.HandshakeContext(hctx)
	hcancel()
	<-handshakeSem // RELEASE SEMAPHORE IMMEDIATELY AFTER HANDSHAKE

	if err != nil {
		if useWrap {
			errStr := strings.ToLower(err.Error())
			if strings.Contains(errStr, "deadline") || strings.Contains(errStr, "timeout") {
				log.Printf("[ВОРКЕР #%d] [DTLS] Таймаут хендшейка (%v) с WRAP, пароль/WRAP не подтверждён", sessionID, dtlsHandshakeTimeout)
									emitEvent(Event{Type: EventEvent, Name: "wrap_auth_timeout", Data: fmt.Sprintf("worker=%d", sessionID)})
				return false, fmt.Errorf("WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён")
			}
		}
					emitEvent(Event{Type: EventEvent, Name: "dtls_error", Data: fmt.Sprintf("worker=%d error=%s", sessionID, err.Error())})
		return false, fmt.Errorf("DTLS хендшейк: %w", err)
	}
	log.Printf("[ВОРКЕР #%d] [DTLS] Соединение установлено ✓", sessionID)
			emitEvent(Event{Type: EventEvent, Name: "dtls_ok", Data: fmt.Sprintf("worker=%d", sessionID)})

	// Emit ready event once the first worker completes DTLS handshake.
			emitEvent(Event{Type: EventEvent, Name: "ready", Data: fmt.Sprintf("worker=%d", sessionID)})

	atomic.AddInt32(&stats.ActiveConnections, 1)
	defer atomic.AddInt32(&stats.ActiveConnections, -1)

	// Запрос конфига (несколько попыток внутри одной сессии: потеря одного
	// UDP-пакета не должна стоить нам целой сессии).
	if getConfig && configCh != nil {
		for attempt := 1; attempt <= configRequestAttempts; attempt++ {
			conf, confErr := RequestConfig(dtlsConn, localPort, deviceID, password)
			if confErr != nil {
				errStr := confErr.Error()
				if strings.Contains(errStr, "FATAL_AUTH") {
					return false, confErr
				}
				log.Printf("[ВОРКЕР #%d] Ошибка конфига (попытка %d/%d): %v", sessionID, attempt, configRequestAttempts, confErr)
			} else if conf != "" {
				select {
				case configCh <- conf:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] Конфиг получен", sessionID)
				default:
					configDelivered = true
					log.Printf("[ВОРКЕР #%d] Конфиг уже был доставлен другим воркером", sessionID)
				}
				break
			} else {
				log.Printf("[ВОРКЕР #%d] Сервер ещё не выдал WireGuard-конфиг (попытка %d/%d)", sessionID, attempt, configRequestAttempts)
			}
			if attempt < configRequestAttempts {
				select {
				case <-time.After(2 * time.Second):
				case <-sessCtx.Done():
					return false, sessCtx.Err()
				}
			}
		}
		reportConfig()
		if !configDelivered {
			log.Printf("[ВОРКЕР #%d] Конфиг не получен, право запроса передано другим воркерам", sessionID)
		}
	}
	// Соединение без удачного GETCONF авторизуется отдельно: новый сервер
	// иначе его закрывает. Если GETCONF дошёл, а ответ потерялся, лишний AUTH
	// сервер отдаст WireGuard, и тот его отбросит.
	if !configDelivered {
		if authErr := SendAuth(dtlsConn, deviceID, password); authErr != nil {
			return false, authErr
		}
	}

	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)
	sessionAuthMode := tp.VkAuthMode
	if strings.TrimSpace(sessionAuthMode) == "" {
		sessionAuthMode = GetVkAuthMode()
	} else {
		sessionAuthMode = normalizeVkAuthMode(sessionAuthMode)
	}
	if sessionAuthMode == vkAuthModeTeams {
		confirmTeamsStored(getCacheID(creds.CacheStreamID), creds.User, creds.Pass)
	}
	emitEvent(Event{Type: EventEvent, Name: "worker_ready", Data: fmt.Sprintf("worker=%d", sessionID)})

	// Регистрация в диспетчере
	slot := &WorkerSlot{
		ID:     sessionID,
		SendCh: make(chan []byte, workerSendBuf),
		PrioCh: make(chan []byte, prioBuf),
	}
	d.Register(slot)
	var unregisterOnce sync.Once
	unregister := func() {
		unregisterOnce.Do(func() {
			d.Unregister(slot)
		})
	}
	defer unregister()

	// Proxy DTLS ↔ Dispatcher
	var proxyWg sync.WaitGroup
	proxyWg.Add(3) // +1 for keepalive goroutine

	stopDTLS := context.AfterFunc(sessCtx, func() {
		_ = dtlsConn.SetDeadline(time.Now())
	})
	defer stopDTLS()

	// live — проверка живости потока: на сервере ≥ v1.5.1 по pong (15 с),
	// на старом сервере без pong — fallback по безответным данным (45 с).
	live := newLivenessShared(time.Now(), tp.pongSeen)

	// Keepalive + liveness: пакеты 25..44 Б не пишутся напрямую в dtlsConn
	// (исключаем гонку SetWriteDeadline/Write), а ставятся в slot.PrioCh и
	// уходят через единственную Writer-горутину.
	go func() {
		defer proxyWg.Done()
		t := time.NewTicker(livenessTick)
		defer t.Stop()
		planner := newLivenessPlanner(live, time.Now(), sessionDeadAfter)
		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-t.C:
				st := planner.step(now)
				if st.dead {
					log.Printf("[ВОРКЕР #%d] Нет ответа от сервера %.0fs — сессия мертва, переподключаемся", sessionID, st.silent.Seconds())
					emitEvent(Event{Type: EventEvent, Name: "session_dead", Data: fmt.Sprintf("worker=%d silent=%.0fs", sessionID, st.silent.Seconds())})
					unregister()
					sessCancel()
					return
				}
				if !st.sendKeepalive {
					continue
				}
				pkt := buildKeepalivePacket(deviceID)
				select {
				case slot.PrioCh <- pkt:
				default:
					putPktBuf(pkt)
				}
			}
		}
	}()

	// Writer: dispatcher → DTLS (единственный писатель в dtlsConn; PrioCh
	// обслуживается первым, чтобы ACK и keepalive не стояли за chunk'ом данных).
	go func() {
		defer proxyWg.Done()
		defer drainWorkerSlot(slot)
		defer sessCancel()
		defer unregister()
		runSessionWriter(sessCtx, dtlsConn, slot, live, sessionID)
	}()

	// Reader: DTLS → dispatcher
	go func() {
		defer proxyWg.Done()
		defer unregister()
		defer sessCancel()
		for {
			pkt := getPktBuf(2048)
			_ = dtlsConn.SetReadDeadline(time.Now().Add(sessionReadTimeout))
			n, readErr := dtlsConn.Read(pkt)
			if readErr != nil {
				putPktBuf(pkt)
				if sessCtx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				log.Printf("[ВОРКЕР #%d] Ошибка Reader: %v", sessionID, readErr)
				return
			}

			// Ответ сервера на keepalive (0xFF pong): включает активную
			// проверку живости для всех воркеров этого запуска.
			if n == 1 && pkt[0] == keepaliveByte {
				live.receivedPong(time.Now())
				putPktBuf(pkt)
				continue
			}

			live.received(time.Now())

			// Отказ на AUTH: сервер следом закроет соединение.
			if reason, denied := deniedReason(pkt[:n]); denied {
				putPktBuf(pkt)
				log.Printf("[ВОРКЕР #%d] Сервер отказал в авторизации: %s", sessionID, reason)
				emitEvent(Event{Type: EventEvent, Name: "auth_denied", Data: fmt.Sprintf("worker=%d reason=%s", sessionID, reason)})
				return
			}

			pkt = pkt[:n]
			select {
			case d.ReturnCh <- pkt:
			case <-sessCtx.Done():
				putPktBuf(pkt)
				return
			}
		}
	}()

	proxyWg.Wait()
	unregister()
	sessCancel()
	relayWg.Wait()
	sessionWg.Wait()
	_ = pipeA.Close()
	_ = pipeB.Close()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)
	return configDelivered, nil
}

// buildKeepalivePacket формирует keepalive-кадр длиной 25..44 байта:
// 0xFF + 16 байт deviceID + добивка 0xFF. Буфер берётся из pktPool и
// освобождается в Writer (или сразу при переполнении PrioCh).
func buildKeepalivePacket(deviceID string) []byte {
	size := keepaliveMinSize + rand.IntN(keepaliveSizeSpan)
	pkt := getPktBuf(size)
	pkt[0] = keepaliveByte
	clear(pkt[1:17])
	copy(pkt[1:17], deviceID)
	for i := 17; i < size; i++ {
		pkt[i] = keepaliveByte
	}
	return pkt
}

func drainWorkerSlot(slot *WorkerSlot) {
	if slot == nil {
		return
	}
	for {
		select {
		case p := <-slot.PrioCh:
			putPktBuf(p)
		default:
			goto drainSend
		}
	}
drainSend:
	for {
		select {
		case p := <-slot.SendCh:
			putPktBuf(p)
		default:
			return
		}
	}
}

func runSessionWriter(ctx context.Context, conn net.Conn, slot *WorkerSlot, live *liveness, sessionID int) {
	for {
		var pkt []byte
		var ok bool
		select {
		case pkt, ok = <-slot.PrioCh:
		default:
			select {
			case <-ctx.Done():
				return
			case pkt, ok = <-slot.PrioCh:
			case pkt, ok = <-slot.SendCh:
			}
		}
		if !ok {
			return
		}
		if ctx.Err() != nil {
			putPktBuf(pkt)
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(sessionWriteTimeout))
		_, writeErr := conn.Write(pkt)
		if writeErr == nil && live != nil {
			live.sent(pkt, time.Now())
		}
		putPktBuf(pkt)
		if writeErr != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
			return
		}
	}
}

