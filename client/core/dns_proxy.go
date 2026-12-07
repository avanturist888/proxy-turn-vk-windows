package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// dnsProxy — локальный DNS-прокси, слушающий на 127.0.0.1:53 (UDP, и
// best-effort на [::1]:53).
// Пересылает запросы на upstream DNS-серверы через WireGuard-туннель.
//
// Зачем: в РФ (и других странах с белыми списками) провайдер может
// перехватывать DNS-запросы и отказывать в резолве заблокированных доменов
// (YouTube, Google и т.д.). С локальным прокси приложения резолвят через
// localhost — провайдер физически не может вмешаться в трафик между
// локальными процессами. Upstream-ы (8.8.8.8, 1.1.1.1 и т.д.) доступны
// через туннель, поэтому обходят любые IP-блокировки.
//
// sourceIP — опциональный IP-адрес (например, 10.66.0.32 от WireGuard-интерфейса),
// который используется как source IP для исходящих DNS-запросов к upstream.
// Это гарантирует, что пакеты идут через туннель (default route 0.0.0.0/0 → WDTT),
// а не через локальный Ethernet напрямую (где 8.8.8.8 заблокирован ISP).
type dnsUpstreamConfig struct {
	servers  []string
	sourceIP string
	captive  bool
}

type dnsProxy struct {
	listener  net.PacketConn
	listener6 net.PacketConn
	upstream  []string
	sourceIP  string
	timeout   time.Duration

	mu              sync.Mutex
	running         bool
	captiveUpstream func() (active bool, servers []string, sourceIP string)
	captiveMode     bool

	queries   atomic.Uint64
	forwards  atomic.Uint64
	responses atomic.Uint64
	failures  atomic.Uint64

	// onExcludedDomain вызывается для DNS-запросов к исключённым доменам
	// (перед отправкой на upstream через туннель). Должен вернуть список
	// резолвнутых IP — excluder добавит /32 маршруты для них.
	onExcludedDomain func(hostname string) []net.IP
	// isExcludedDomain — матчит ли домен исключения (в т.ч. когда
	// onExcludedDomain не смог его зарезолвить). Таким доменам синтетический
	// IPv4 не выдаётся: их трафик должен идти мимо туннеля.
	isExcludedDomain func(hostname string) bool
}

// newDNSProxy создаёт прокси с заданным режимом (UDP) и upstream-ами.
// Если upstream пуст — подставляются Google (8.8.8.8) и Cloudflare (1.1.1.1).
// sourceIP — IP-адрес WireGuard-интерфейса для форсирования маршрута
// исходящих DNS через туннель; пустая строка = OS сама выберет source.
func newDNSProxy(upstream []string, sourceIP string) *dnsProxy {
	if len(upstream) == 0 {
		upstream = []string{"8.8.8.8", "1.1.1.1"}
	}
	return &dnsProxy{
		upstream: upstream,
		sourceIP: sourceIP,
		// Таймаут 10s: DNS-запросы идут через TURN-туннель (2× round-trip),
		// при перегрузке relay-ов RTT может достигать 1-2s. 5s было слишком мало.
		timeout: 10 * time.Second,
	}
}

// SetExcludedDomainHandler устанавливает callback, вызываемый для DNS-запросов
// к исключённым доменам (до отправки на upstream). Используется для добавления
// /32 маршрутов через оригинальный шлюз.
func (p *dnsProxy) SetExcludedDomainHandler(fn func(hostname string) []net.IP) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onExcludedDomain = fn
}

// SetExcludedDomainMatcher задаёт проверку «домен в исключениях».
func (p *dnsProxy) SetExcludedDomainMatcher(fn func(hostname string) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.isExcludedDomain = fn
}

// SetCaptiveUpstreamHandler задаёт источник атомарного snapshot'а сетевого DNS.
// Пока captive-вотчер видит неподтверждённую сеть и мёртвый туннель, прокси
// использует DNS физической сети вместо заведомо неработающего туннеля.
func (p *dnsProxy) SetCaptiveUpstreamHandler(fn func() (active bool, servers []string, sourceIP string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.captiveUpstream = fn
}

// selectUpstream выбирает upstream на один DNS-запрос. Callback вызывается без
// p.mu: вотчер защищает snapshot собственным mutex'ом. Список копируется и здесь,
// чтобы дальнейшие изменения источника не затронули уже выполняемый запрос.
func (p *dnsProxy) selectUpstream() dnsUpstreamConfig {
	p.mu.Lock()
	cfg := dnsUpstreamConfig{
		servers:  append([]string(nil), p.upstream...),
		sourceIP: p.sourceIP,
	}
	callback := p.captiveUpstream
	p.mu.Unlock()

	if callback != nil {
		active, servers, sourceIP := callback()
		if active {
			cfg = dnsUpstreamConfig{
				servers:  sanitizeDNSServers(servers, ""),
				sourceIP: sourceIP,
				captive:  true,
			}
		}
	}

	p.mu.Lock()
	if p.captiveMode != cfg.captive {
		p.captiveMode = cfg.captive
		if cfg.captive {
			log.Printf("[DNS] Upstream переключён на DNS физической сети: servers=%v sourceIP=%s", cfg.servers, cfg.sourceIP)
		} else {
			log.Printf("[DNS] Upstream возвращён к туннелю: servers=%v sourceIP=%s", cfg.servers, cfg.sourceIP)
		}
	}
	p.mu.Unlock()
	return cfg
}

// Start запускает прокси на 127.0.0.1:53 (udp4 — специфичнее wildcard
// 0.0.0.0:53 системных служб вроде Windows ICS) и best-effort на [::1]:53
// (udp6). Если 127.0.0.1:53 занят — возвращает ошибку.
func (p *dnsProxy) Start() error {
	return p.startOn("127.0.0.1:53", "[::1]:53")
}

func (p *dnsProxy) startOn(addr4, addr6 string) error {
	if addr4 == "" {
		return fmt.Errorf("empty IPv4 listen address")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return nil
	}
	ln4, err := net.ListenPacket("udp4", addr4)
	if err != nil {
		return err
	}
	var ln6 net.PacketConn
	if addr6 != "" {
		if l6, err6 := net.ListenPacket("udp6", addr6); err6 != nil {
			log.Printf("[DNS] IPv6 loopback %s недоступен (%v) — работаю только на %s", addr6, err6, ln4.LocalAddr())
		} else {
			ln6 = l6
		}
	}
	p.listener = ln4
	p.listener6 = ln6
	p.running = true
	go p.serveConn(ln4)
	if ln6 != nil {
		go p.serveConn(ln6)
	}
	listenDesc := ln4.LocalAddr().String()
	if ln6 != nil {
		listenDesc += ", " + ln6.LocalAddr().String()
	}
	if p.sourceIP != "" {
		log.Printf("[DNS] Локальный прокси запущен на %s (UDP), upstream: %v, sourceIP: %s", listenDesc, p.upstream, p.sourceIP)
	} else {
		log.Printf("[DNS] Локальный прокси запущен на %s (UDP), upstream: %v", listenDesc, p.upstream)
	}
	return nil
}

// Stop останавливает прокси. Безопасно вызывать многократно.
// Удерживает p.mu до закрытия обоих сокетов, чтобы одновременный Start() на том
// же порту не словил WSAEADDRINUSE в окне между сбросом running и Close().
// В конце печатает финальную статистику.
func (p *dnsProxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return
	}
	if p.listener != nil {
		_ = p.listener.Close()
		p.listener = nil
	}
	if p.listener6 != nil {
		_ = p.listener6.Close()
		p.listener6 = nil
	}
	p.running = false
	log.Printf("[DNS] Локальный прокси остановлен. Статистика: queries=%d forwards=%d responses=%d failures=%d",
		p.queries.Load(), p.forwards.Load(), p.responses.Load(), p.failures.Load())
}

// serve — обёртка для тестов, задающих p.listener напрямую.
func (p *dnsProxy) serve() {
	p.mu.Lock()
	ln := p.listener
	p.mu.Unlock()
	if ln != nil {
		p.serveConn(ln)
	}
}

// serveConn — основной цикл чтения сокета. На каждый запрос запускает
// handleQueryOn в горутине, чтобы медленные upstream-ы не блокировали быстрые.
// recover() защищает от паник (например, если ReadFrom вернёт неожиданный err).
func (p *dnsProxy) serveConn(conn net.PacketConn) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[DNS] serve() panic: %v", r)
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		p.queries.Add(1)
		// Копия: buf переиспользуется следующим ReadFrom, а handleQueryOn
		// работает параллельно.
		go p.handleQueryOn(conn, append([]byte(nil), buf[:n]...), addr)
	}
}

// handleQuery параллельно опрашивает все upstream-ы и возвращает первый
// успешный ответ. Это критично для ситуаций, когда туннель/TURN-релей
// теряет часть UDP-пакетов: вместо ожидания каждого upstream-а по очереди
// (5s × N = 5-10s) мы ждём только 5s и берём самый быстрый ответ.
//
// Если все upstream-ы не ответили — запрос тихо отбрасывается (клиент
// получит таймаут на своей стороне). На каждый запрос пишем лог с
// qid (transaction ID из DNS-заголовка) для отладки.
//
// Для исключённых доменов (wildcard-паттерны) вызывается onExcludedDomain
// callback: excluder резолвит поддомен через upstream DNS (через туннель),
// добавляет /32 маршрут через оригинальный шлюз, и возвращает IP.
// Мы строим DNS-ответ из этих IP, чтобы клиент получил ответ сразу —
// последующий трафик пойдёт через /32 маршрут (мимо туннеля).
func (p *dnsProxy) handleQuery(query []byte, clientAddr net.Addr) {
	p.mu.Lock()
	ln := p.listener
	p.mu.Unlock()
	p.handleQueryOn(ln, query, clientAddr)
}

func (p *dnsProxy) handleQueryOn(listener net.PacketConn, query []byte, clientAddr net.Addr) {
	qid := uint16(0)
	if len(query) >= 2 {
		qid = uint16(query[0])<<8 | uint16(query[1])
	}

	// Проверяем, матчит ли домен wildcard-паттерн (или любой другой).
	// Для точных паттернов excluder уже пререзолвил домен при Start() —
	// /32 маршруты добавлены, можно просто форвардить запрос как обычно.
	p.mu.Lock()
	handler := p.onExcludedDomain
	matcher := p.isExcludedDomain
	p.mu.Unlock()

	// Ответ строим сами только на A и AAAA. Остальные типы (HTTPS, MX,
	// TXT…) уходят к upstream как обычно: подставить в них A-записи —
	// значит отдать клиенту ответ не того типа.
	qtype, _ := dnsQueryType(query)
	if handler != nil && (qtype == dnsTypeA || qtype == dnsTypeAAAA) {
		if domain := extractDNSQueryDomain(query); domain != "" {
			ips := handler(domain)
			if len(ips) > 0 {
				// Домен матчит исключение (wildcard) и зарезолвлен — строим
				// ответ вручную из полученных IP, чтобы клиент получил
				// ответ сразу. /32 маршрут уже добавлен excluder-ом.
				// На AAAA — пустой ответ без ошибки: обход идёт только
				// маршрутами IPv4, и клиент возьмёт адрес из A.
				var resp []byte
				if qtype == dnsTypeA {
					resp = buildDNSResponseWithA(query, ips)
				} else {
					resp = buildDNSResponseWithA(query, nil)
				}
				if resp != nil {
					p.responses.Add(1)
					if listener != nil {
						listener.WriteTo(resp, clientAddr)
					}
					return
				}
			}
		}
	}

	upstream := p.selectUpstream()

	// Туннель WDTT — только IPv4: настоящие AAAA-записи либо ломают
	// резолверы без IPv6-маршрута (например, MSYS2/Git Bash curl рядом с
	// fake-IP 198.18.0.0/15), либо ведут к утечке IPv6 мимо туннеля.
	// В обычном режиме для неисключённых доменов отвечаем пустым NOERROR
	// (NODATA); в captive-режиме и для исключённых доменов не мешаем.
	if !upstream.captive && isStandardINQuery(query, dnsTypeAAAA) {
		if domain := extractDNSQueryDomain(query); domain != "" && (matcher == nil || !matcher(domain)) {
			if resp := buildDNSResponseWithA(query, nil); resp != nil {
				p.responses.Add(1)
				if listener != nil {
					listener.WriteTo(resp, clientAddr)
				}
				return
			}
		}
	}

	fakeDomain := fakeACandidate(query, qtype, upstream.captive, matcher)

	type result struct {
		server string
		resp   []byte
		err    error
	}
	// Буферизованный канал: даже если мы уже вернули ответ, фоновые
	// горутины смогут отправить свой результат и завершиться.
	ch := make(chan result, len(upstream.servers))

	for _, server := range upstream.servers {
		p.forwards.Add(1)
		go func(server string) {
			resp, err := p.forwardDNS(query, server, upstream.sourceIP, upstream.captive)
			ch <- result{server, resp, err}
		}(server)
	}

	pending := len(upstream.servers)
	timeoutCh := time.After(p.timeout)
	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				if fakeDomain != "" && isDNSNoData(r.resp) {
					if fake := p.ipv6OnlyFakeA(query, fakeDomain, r.server, upstream.sourceIP); fake != nil {
						r.resp = fake
					}
				}
				p.responses.Add(1)
				if listener != nil {
					if _, werr := listener.WriteTo(r.resp, clientAddr); werr != nil && !errors.Is(werr, net.ErrClosed) {
						log.Printf("[DNS] qid=0x%04x ответ %d байт от %s, но WriteTo %s ошибка: %v", qid, len(r.resp), r.server, clientAddr, werr)
					}
				}
				return
			}
			log.Printf("[DNS] qid=0x%04x upstream=%s ошибка: %v", qid, r.server, r.err)
		case <-timeoutCh:
			log.Printf("[DNS] qid=0x%04x общий таймаут %v (осталось %d upstream-ов в полёте)", qid, p.timeout, pending)
			p.failures.Add(1)
			return
		}
	}
	p.failures.Add(1)
}

// forward отправляет DNS-запрос через обычный (туннельный) upstream.
func (p *dnsProxy) forward(query []byte, server string) ([]byte, error) {
	return p.forwardDNS(query, server, p.sourceIP, false)
}

// forwardDNS отправляет DNS-запрос на один upstream UDP-сервер и ждёт ответ.
// В обычном режиме sourceIP — адрес WG; при неготовности интерфейса сохранён
// прежний fallback на автоматический выбор. В captive-режиме sourceIP обязателен
// и fallback запрещён: запрос либо привязан к физическому интерфейсу, либо падает.
func (p *dnsProxy) forwardDNS(query []byte, server, sourceIP string, captive bool) ([]byte, error) {
	return p.forwardDNSTimeout(query, server, sourceIP, captive, p.timeout)
}

func (p *dnsProxy) forwardDNSTimeout(query []byte, server, sourceIP string, captive bool, timeout time.Duration) ([]byte, error) {
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53") // обычный случай: адрес без порта
	}
	rAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	var upstream *net.UDPConn
	if sourceIP != "" {
		source := net.ParseIP(sourceIP)
		if source == nil {
			return nil, fmt.Errorf("invalid source IP %q", sourceIP)
		}
		lAddr := &net.UDPAddr{IP: source, Port: 0}
		upstream, err = net.DialUDP("udp", lAddr, rAddr)
		if err != nil && !captive {
			// WDTT-интерфейс мог быть ещё не готов при первом запросе после старта.
			upstream, err = net.DialUDP("udp", nil, rAddr)
		}
	} else if captive {
		return nil, fmt.Errorf("captive: нет source IP физического интерфейса")
	} else {
		upstream, err = net.DialUDP("udp", nil, rAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", server, err)
	}
	defer upstream.Close()

	upstream.SetDeadline(time.Now().Add(timeout))
	if _, err := upstream.Write(query); err != nil {
		return nil, fmt.Errorf("write %s: %w", server, err)
	}

	resp := make([]byte, 4096)
	n, err := upstream.Read(resp)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", server, err)
	}
	return resp[:n], nil
}

// extractDNSQueryDomain извлекает доменное имя из DNS-запроса (QNAME).
// Поддерживает стандартный формат с length-prefixed labels.
// Возвращает пустую строку при ошибке парсинга.
func extractDNSQueryDomain(query []byte) string {
	if len(query) < 13 {
		return ""
	}
	// Header = 12 bytes, QNAME начинается с offset 12.
	offset := 12
	var labels []string
	visited := 0
	for offset < len(query) {
		l := int(query[offset])
		if l == 0 {
			break
		}
		if l&0xC0 != 0 {
			// Compression pointer — не ожидаем в query, но защищаемся.
			return ""
		}
		offset++
		if offset+l > len(query) {
			return ""
		}
		labels = append(labels, string(query[offset:offset+l]))
		offset += l
		visited++
		if visited > 64 {
			return "" // защита от слишком длинных имён
		}
	}
	return strings.Join(labels, ".")
}

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
)

// dnsQueryType возвращает QTYPE первого вопроса запроса.
func dnsQueryType(query []byte) (uint16, bool) {
	off := 12
	for off < len(query) {
		l := int(query[off])
		if l == 0 {
			off++
			if off+2 > len(query) {
				return 0, false
			}
			return uint16(query[off])<<8 | uint16(query[off+1]), true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// Домены только с IPv6. Туннель несёт IPv4, поэтому на A-запрос к такому
// домену upstream отвечает NOERROR без записей, и приложения, которые не
// пробуют AAAA (или у которых нет IPv6-маршрута), не могут подключиться.
// Прокси отвечает на такой A-запрос детерминированным адресом из
// 198.18.0.0/15 (RFC 2544, не маршрутизируется в интернете): трафик к нему
// уходит в туннель по маршруту по умолчанию.
const (
	fakeIPv4TTL          = 60 // с
	fakeIPv4ProbeTimeout = 3 * time.Second
)

// fakeACandidate — домен, которому можно выдать синтетический IPv4, или "".
// Только A-запрос через туннель (не captive: там DNS физической сети и
// туннель мёртв) и только домен вне исключений (его трафик идёт мимо
// туннеля, синтетический адрес увёл бы его в туннель).
func fakeACandidate(query []byte, qtype uint16, captive bool, excluded func(string) bool) string {
	if qtype != dnsTypeA || captive {
		return ""
	}
	d := extractDNSQueryDomain(query)
	if d == "" || (excluded != nil && excluded(d)) {
		return ""
	}
	return d
}

// ipv6OnlyFakeA спрашивает у того же upstream AAAA для домена и, если у него
// есть настоящая AAAA-запись, возвращает A-ответ с синтетическим IPv4.
// Иначе (NXDOMAIN, нет AAAA, только CNAME, ошибка, таймаут) — nil, и клиент
// получает исходный ответ upstream.
func (p *dnsProxy) ipv6OnlyFakeA(query []byte, domain, server, sourceIP string) []byte {
	off, ok := dnsQTypeOffset(query)
	if !ok {
		return nil
	}
	aaaa := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(aaaa[off:], dnsTypeAAAA)
	timeout := p.timeout
	if timeout > fakeIPv4ProbeTimeout {
		timeout = fakeIPv4ProbeTimeout
	}
	resp, err := p.forwardDNSTimeout(aaaa, server, sourceIP, false, timeout)
	if err != nil || !hasRecordOfType(resp, dnsTypeAAAA) {
		return nil
	}
	ip := fakeIPv4ForDomain(domain)
	log.Printf("[DNS] %s: только IPv6 — отвечаю синтетическим IPv4 %s", domain, ip)
	return buildDNSResponseWithATTL(query, []net.IP{ip}, fakeIPv4TTL)
}

// fakeIPv4ForDomain — адрес из 198.18.0.0/15 по FNV-1a имени домена;
// последний октет 1..254.
func fakeIPv4ForDomain(domain string) net.IP {
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(strings.TrimSuffix(domain, "."))))
	const perSecond = 256 * 254
	n := h.Sum32() % (2 * perSecond)
	rem := n % perSecond
	return net.IPv4(198, byte(18+n/perSecond), byte(rem/254), byte(rem%254+1)).To4()
}

// isDNSNoData — успешный (NOERROR), не обрезанный (TC=0) ответ без
// A-записей в Answer. CNAME-цепочка без A тоже NODATA для A-запроса.
func isDNSNoData(resp []byte) bool {
	if len(resp) < 12 || resp[2]&0x80 == 0 || resp[2]&0x02 != 0 || resp[3]&0x0F != 0 {
		return false
	}
	return !hasRecordOfType(resp, dnsTypeA)
}

// hasRecordOfType — успешный ответ, в Answer которого есть настоящая запись
// типа typ (класс IN, 4 байта для A, 16 для AAAA), а не только CNAME.
func hasRecordOfType(resp []byte, typ uint16) bool {
	want := 4
	if typ == dnsTypeAAAA {
		want = 16
	}
	if len(resp) < 12 || resp[2]&0x80 == 0 || resp[3]&0x0F != 0 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		if off = skipDNSName(resp, off); off < 0 || off+4 > len(resp) {
			return false
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off = skipDNSName(resp, off); off < 0 || off+10 > len(resp) {
			return false
		}
		rt := binary.BigEndian.Uint16(resp[off:])
		class := binary.BigEndian.Uint16(resp[off+2:])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8:]))
		off += 10
		if off+rdlen > len(resp) {
			return false
		}
		if rt == typ && class == 1 && rdlen == want {
			return true
		}
		off += rdlen
	}
	return false
}

// dnsQTypeOffset — смещение QTYPE первого вопроса запроса.
func dnsQTypeOffset(query []byte) (int, bool) {
	if len(query) < 13 {
		return 0, false
	}
	off := skipDNSName(query, 12)
	if off < 0 || off+2 > len(query) {
		return 0, false
	}
	return off, true
}

// isStandardINQuery проверяет, что query — стандартный DNS-запрос (QR=0,
// Opcode=0, ровно один вопрос класса IN с типом wantType).
func isStandardINQuery(query []byte, wantType uint16) bool {
	if len(query) < 17 || query[2]&0xF8 != 0 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return false
	}
	off, ok := dnsQTypeOffset(query)
	if !ok || off+4 > len(query) {
		return false
	}
	return binary.BigEndian.Uint16(query[off:off+2]) == wantType &&
		binary.BigEndian.Uint16(query[off+2:off+4]) == 1
}

// buildDNSResponseWithA собирает минимальный DNS-ответ с A-записями
// на основе исходного запроса. Используется для исключённых доменов,
// резолвленных через оригинальный DNS — чтобы клиент получил ответ сразу,
// без обращения к upstream через туннель.
//
// Копирует ID из запроса, выставляет флаги QR=1 (response), RD=1, RA=1,
// RCODE=0. QDCOUNT=1 (echo question), ANCOUNT — число IPv4-адресов.
// Без IPv4-адресов — ответ без записей (NODATA), как на AAAA.
func buildDNSResponseWithA(query []byte, ips []net.IP) []byte {
	return buildDNSResponseWithATTL(query, ips, 300)
}

func buildDNSResponseWithATTL(query []byte, ips []net.IP, ttl uint32) []byte {
	if len(query) < 13 {
		return nil
	}
	var v4s []net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			v4s = append(v4s, v4)
		}
	}

	// Header: 12 bytes
	resp := make([]byte, 12, 64+len(v4s)*16)
	// ID — копия из запроса
	resp[0] = query[0]
	resp[1] = query[1]
	// Flags: QR=1, RD из запроса, RA=1, RCODE=0
	resp[2] = 0x80 | (query[2] & 0x01)
	resp[3] = 0x80
	// QDCOUNT = 1
	resp[4] = 0x00
	resp[5] = 0x01
	// ANCOUNT = N
	ancount := uint16(len(v4s))
	resp[6] = byte(ancount >> 8)
	resp[7] = byte(ancount & 0xFF)
	// NSCOUNT, ARCOUNT = 0
	resp[8] = 0x00
	resp[9] = 0x00
	resp[10] = 0x00
	resp[11] = 0x00

	// Question Section: копируем QNAME + QTYPE + QCLASS из запроса.
	qEnd := 12
	for qEnd < len(query) {
		l := int(query[qEnd])
		if l == 0 {
			qEnd++ // включая нулевой терминатор
			break
		}
		if l&0xC0 != 0 {
			return nil
		}
		qEnd += 1 + l
	}
	if qEnd+4 > len(query) {
		return nil
	}
	resp = append(resp, query[12:qEnd+4]...)

	// Answer Section: по одной A-записи на каждый IPv4.
	for _, v4 := range v4s {
		// NAME: pointer на QNAME в offset 12 → 0xC00C
		resp = append(resp, 0xC0, 0x0C)
		// TYPE = A (1)
		resp = append(resp, 0x00, 0x01)
		// CLASS = IN (1)
		resp = append(resp, 0x00, 0x01)
		// TTL
		resp = binary.BigEndian.AppendUint32(resp, ttl)
		// RDLENGTH = 4
		resp = append(resp, 0x00, 0x04)
		// RDATA = IPv4 address
		resp = append(resp, v4...)
	}

	return resp
}
