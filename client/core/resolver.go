package core

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// publicDNSServers — fallback-резолверы на случай, когда системный DNS
// молчит (перехват/фильтрация провайдером). Пробуются ТОЛЬКО если системный
// сервер не ответил, и с реальной проверкой ответа (см. dnsServerResponds).
var publicDNSServers = []string{
	"77.88.8.8:53",      // Яндекс
	"77.88.8.1:53",      // Яндекс резерв
	"8.8.8.8:53",        // Google
	"1.1.1.1:53",        // Cloudflare
	"9.9.9.9:53",        // Quad9
	"208.67.222.222:53", // OpenDNS
}

// dnsGoodMu/dnsGoodServer кэширует последний DNS-сервер, который реально ответил,
// чтобы не перебирать весь список на каждый lookup.
var (
	dnsGoodMu     sync.Mutex
	dnsGoodServer string
)

func cachedGoodDNS() string {
	dnsGoodMu.Lock()
	defer dnsGoodMu.Unlock()
	return dnsGoodServer
}

func setCachedGoodDNS(server string) {
	dnsGoodMu.Lock()
	dnsGoodServer = server
	dnsGoodMu.Unlock()
}

// setupGlobalResolver подменяет net.DefaultResolver так, чтобы на этапе
// bootstrap (до поднятия туннеля) DNS резолвился надёжно.
//
// Порядок кандидатов: кэшированный рабочий DNS → системный DNS → публичные fallback.
// Каждый сервер проверяется настоящим DNS-запросом с коротким дедлайном.
// Сначала весь список по UDP, затем по TCP (UDP/53 может быть заблокирован).
func setupGlobalResolver() {
	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			candidates := make([]string, 0, len(publicDNSServers)+2)
			seen := make(map[string]struct{})
			add := func(s string) {
				if s == "" {
					return
				}
				if _, ok := seen[s]; ok {
					return
				}
				seen[s] = struct{}{}
				candidates = append(candidates, s)
			}

			add(cachedGoodDNS())
			add(address)
			for _, s := range publicDNSServers {
				add(s)
			}

			var lastErr error
			// Пас 1 — UDP (основной транспорт DNS), пас 2 — TCP (fallback,
			// если UDP/53 фильтруется).
			for _, netw := range []string{"udp", "tcp"} {
				for _, srv := range candidates {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					if !dnsServerResponds(ctx, dialer, netw, srv) {
						lastErr = fmt.Errorf("DNS probe failed for %s/%s", netw, srv)
						continue
					}
					conn, err := dialer.DialContext(ctx, netw, srv)
					if err != nil {
						lastErr = err
						continue
					}
					setCachedGoodDNS(srv)
					return conn, nil
				}
			}

			if lastErr == nil {
				lastErr = fmt.Errorf("no DNS server responded (%d candidates)", len(candidates))
			}
			return nil, lastErr
		},
	}
}

// dnsServerResponds проверяет, что DNS-сервер по адресу server отвечает на
// запросы по указанному транспорту (udp/tcp). Шлёт минимальный A-запрос для
// api.vk.me и ждёт валидный ответ с коротким дедлайном. Для UDP создание
// сокета само по себе ничего не значит, поэтому обязательна отправка пакета.
func dnsServerResponds(ctx context.Context, dialer *net.Dialer, network, server string) bool {
	const probeTimeout = 900 * time.Millisecond
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	conn, err := dialer.DialContext(probeCtx, network, server)
	if err != nil {
		return false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(probeTimeout))

	query := buildDNSProbeQuery("api.vk.me")
	if network == "tcp" {
		// DNS over TCP: сообщение предваряется 2-байтовым префиксом длины.
		framed := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
		if _, err := conn.Write(framed); err != nil {
			return false
		}
	} else if _, err := conn.Write(query); err != nil {
		return false
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return false
	}

	// Проверяем, что это настоящий DNS-ответ: QR=1 и RCODE=0.
	// Биты: [2] = QR(1) | OPCODE(4) | AA(1) | TC(1) | RD(1)
	//       [3] = RA(1) | Z(3)      | RCODE(4)
	return buf[2]&0x80 != 0 && buf[3]&0x0F == 0
}

// buildDNSProbeQuery собирает минимальный DNS-запрос типа A для указанного имени.
func buildDNSProbeQuery(name string) []byte {
	q := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // flags: RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		q = append(q, byte(len(label)))
		q = append(q, []byte(label)...)
	}
	q = append(q, 0x00)       // конец QNAME
	q = append(q, 0x00, 0x01) // QTYPE = A
	q = append(q, 0x00, 0x01) // QCLASS = IN
	return q
}
