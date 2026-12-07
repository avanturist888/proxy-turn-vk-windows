package core

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func dnsQuery(name string, qtype uint16) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			q = append(q, byte(i-start))
			q = append(q, name[start:i]...)
			start = i + 1
		}
	}
	q = append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return q
}

// answerTypes разбирает ответ и возвращает QTYPE вопроса и типы записей ответа.
func answerTypes(t *testing.T, resp []byte) (uint16, []uint16) {
	t.Helper()
	if len(resp) < 12 || resp[2]&0x80 == 0 || resp[3]&0x0F != 0 {
		t.Fatalf("не ответ или RCODE≠0: % x", resp)
	}
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	qtype, ok := dnsQueryType(resp)
	if !ok {
		t.Fatalf("не разобран вопрос: % x", resp)
	}
	off := 12
	for resp[off] != 0 {
		off += 1 + int(resp[off])
	}
	off += 5
	var types []uint16
	for i := 0; i < an; i++ {
		if off+12 > len(resp) {
			t.Fatalf("ANCOUNT=%d, а записей меньше: % x", an, resp)
		}
		types = append(types, binary.BigEndian.Uint16(resp[off+2:off+4]))
		rdlen := int(binary.BigEndian.Uint16(resp[off+10 : off+12]))
		off += 12 + rdlen
	}
	if off != len(resp) {
		t.Fatalf("лишние байты после ответа: %d из %d", off, len(resp))
	}
	return qtype, types
}

func TestDNSProxyCaptiveUpstreamSelection(t *testing.T) {
	p := newDNSProxy([]string{"8.8.8.8", "1.1.1.1"}, "10.66.0.2")
	active := true
	networkServers := []string{"192.0.2.53", "127.0.0.1", "2001:db8::53"}
	p.SetCaptiveUpstreamHandler(func() (bool, []string, string) {
		return active, networkServers, "192.0.2.10"
	})

	cfg := p.selectUpstream()
	if !cfg.captive || cfg.sourceIP != "192.0.2.10" || len(cfg.servers) != 1 || cfg.servers[0] != "192.0.2.53" {
		t.Fatalf("captive config = %+v", cfg)
	}
	cfg.servers[0] = "198.51.100.53"
	if again := p.selectUpstream(); again.servers[0] != "192.0.2.53" {
		t.Fatalf("proxy retained caller's DNS slice: %v", again.servers)
	}

	active = false
	cfg = p.selectUpstream()
	if cfg.captive || cfg.sourceIP != "10.66.0.2" || len(cfg.servers) != 2 || cfg.servers[0] != "8.8.8.8" {
		t.Fatalf("normal config after captive = %+v", cfg)
	}
}

func TestDNSProxyCaptiveRequiresPhysicalSource(t *testing.T) {
	p := newDNSProxy([]string{"192.0.2.53"}, "10.66.0.2")
	query := dnsQuery("portal.example.com", dnsTypeA)
	if _, err := p.forwardDNS(query, "192.0.2.53", "", true); err == nil {
		t.Fatal("captive DNS without physical source IP was not rejected")
	}
	if _, err := p.forwardDNS(query, "192.0.2.53", "not-an-ip", true); err == nil {
		t.Fatal("captive DNS with invalid source IP was not rejected")
	}
}

func TestBuildDNSResponseCountsOnlyIPv4(t *testing.T) {
	q := dnsQuery("rasp.yandex.ru", dnsTypeA)
	resp := buildDNSResponseWithA(q, []net.IP{net.ParseIP("87.250.250.158"), net.ParseIP("2a02:6b8::2:242")})
	qt, types := answerTypes(t, resp)
	if qt != dnsTypeA || len(types) != 1 || types[0] != dnsTypeA {
		t.Fatalf("qtype=%d answers=%v, нужен один A", qt, types)
	}
}

// Прокси с исключённым доменом: ответ берём из сокета клиента.
func excludedProxyAnswer(t *testing.T, qtype uint16, calls *atomic.Int32) []byte {
	t.Helper()
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	p := newDNSProxy([]string{"192.0.2.1"}, "") // TEST-NET: пересылка не ответит
	p.timeout = 300 * time.Millisecond
	p.listener = ln
	p.SetExcludedDomainHandler(func(string) []net.IP {
		calls.Add(1)
		return []net.IP{net.ParseIP("77.88.44.242")}
	})
	p.handleQuery(dnsQuery("ya.ru", qtype), client.LocalAddr())

	buf := make([]byte, 1500)
	client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestExcludedDomainA(t *testing.T) {
	var calls atomic.Int32
	resp := excludedProxyAnswer(t, dnsTypeA, &calls)
	if resp == nil {
		t.Fatal("нет ответа на A")
	}
	qt, types := answerTypes(t, resp)
	if qt != dnsTypeA || len(types) != 1 || types[0] != dnsTypeA {
		t.Fatalf("qtype=%d answers=%v", qt, types)
	}
}

// На AAAA исключённого домена раньше приходили A-записи — строгие
// резолверы (например, curl из Git Bash) отбрасывали ответ целиком.
func TestExcludedDomainAAAAIsNoData(t *testing.T) {
	var calls atomic.Int32
	resp := excludedProxyAnswer(t, dnsTypeAAAA, &calls)
	if resp == nil {
		t.Fatal("нет ответа на AAAA")
	}
	qt, types := answerTypes(t, resp)
	if qt != dnsTypeAAAA || len(types) != 0 {
		t.Fatalf("qtype=%d answers=%v, нужен пустой ответ", qt, types)
	}
}

// Прочие типы (HTTPS=65) не подменяются — уходят к upstream.
func TestExcludedDomainOtherTypesForwarded(t *testing.T) {
	var calls atomic.Int32
	if resp := excludedProxyAnswer(t, 65, &calls); resp != nil {
		t.Fatalf("прокси сам ответил на HTTPS: % x", resp)
	}
	if calls.Load() != 0 {
		t.Fatal("обработчик исключений вызван для HTTPS")
	}
}

func roundTripUDPQuery(t *testing.T, network, addr, domain string, qtype uint16) []byte {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatalf("dial %s %s: %v", network, addr, err)
	}
	defer c.Close()
	if _, err := c.Write(dnsQuery(domain, qtype)); err != nil {
		t.Fatalf("write %s %s: %v", network, addr, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read %s %s (%s): %v", network, addr, domain, err)
	}
	return buf[:n]
}

func ipv6LoopbackAvailable(port int) bool {
	c, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", port))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// На Windows wildcard-слушатель 0.0.0.0:port (например, служба ICS) перехватывает
// локальные IPv4-запросы у dual-stack [::]:port. Явная привязка udp4 127.0.0.1:port
// должна подниматься поверх 0.0.0.0:port и забирать все запросы на 127.0.0.1.
func TestDNSProxyStartBindsLoopbackOverWildcard(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("wildcard 0.0.0.0 + specific 127.0.0.1 coexistence is Windows-specific")
	}

	wildcard, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen wildcard: %v", err)
	}
	defer wildcard.Close()
	port := wildcard.LocalAddr().(*net.UDPAddr).Port

	var wildcardHits atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, rerr := wildcard.ReadFrom(buf); rerr != nil {
				return
			}
			wildcardHits.Add(1)
		}
	}()

	hasIPv6Port := ipv6LoopbackAvailable(port)
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)
	if err := p.startOn(fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("[::1]:%d", port)); err != nil {
		t.Fatalf("startOn 127.0.0.1:%d alongside 0.0.0.0:%d failed: %v", port, port, err)
	}
	defer p.Stop()

	p.mu.Lock()
	lnAddr := p.listener.LocalAddr().(*net.UDPAddr)
	ln6 := p.listener6
	p.mu.Unlock()
	if !lnAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) || lnAddr.Port != port {
		t.Fatalf("listener bound %v, want 127.0.0.1:%d", lnAddr, port)
	}
	if hasIPv6Port {
		if ln6 == nil {
			t.Fatalf("[::1]:%d was free, but listener6 is nil", port)
		}
		ln6Addr := ln6.LocalAddr().(*net.UDPAddr)
		if !ln6Addr.IP.Equal(net.IPv6loopback) || ln6Addr.Port != port {
			t.Fatalf("listener6 bound %v, want [::1]:%d", ln6Addr, port)
		}
		respV6 := roundTripUDPQuery(t, "udp6", ln6Addr.String(), "dual.example.test", dnsTypeA)
		_, ipV6, _ := firstA(t, respV6)
		if !ipV6.Equal(net.IPv4(192, 0, 2, 10)) {
			t.Fatalf("udp6 dual A = %v, want 192.0.2.10", ipV6)
		}
	}

	respDual := roundTripUDPQuery(t, "udp4", lnAddr.String(), "dual.example.test", dnsTypeA)
	_, ipDual, _ := firstA(t, respDual)
	if !ipDual.Equal(net.IPv4(192, 0, 2, 10)) {
		t.Fatalf("dual A = %v, want 192.0.2.10", ipDual)
	}

	respV6Only := roundTripUDPQuery(t, "udp4", lnAddr.String(), "ipv6only.example.test", dnsTypeA)
	_, ipFake, _ := firstA(t, respV6Only)
	if ipFake == nil || !fakeNet.Contains(ipFake) {
		t.Fatalf("ipv6only A = %v, want address in %v", ipFake, fakeNet)
	}

	if hits := wildcardHits.Load(); hits != 0 {
		t.Fatalf("wildcard 0.0.0.0 listener intercepted %d packets intended for 127.0.0.1", hits)
	}

	// Stop идемпотентен и освобождает оба сокета для повторной привязки.
	p.Stop()
	p.Stop()
	rebound, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("127.0.0.1:%d still held after Stop: %v", port, err)
	}
	_ = rebound.Close()
	if hasIPv6Port {
		rebound6, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", port))
		if err != nil {
			t.Fatalf("[::1]:%d still held after Stop: %v", port, err)
		}
		_ = rebound6.Close()
	}
}

func TestDNSProxyStartIPv6BestEffortAndErrors(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())

	t.Run("serves_ipv4_and_optional_ipv6", func(t *testing.T) {
		hasIPv6 := ipv6LoopbackAvailable(0)
		p := newTestProxy(u)
		if err := p.startOn("127.0.0.1:0", "[::1]:0"); err != nil {
			t.Fatalf("startOn failed: %v", err)
		}
		defer p.Stop()

		// Повторный startOn при запущенном прокси — no-op.
		if err := p.startOn("127.0.0.1:0", "[::1]:0"); err != nil {
			t.Fatalf("second startOn failed: %v", err)
		}

		p.mu.Lock()
		addr4 := p.listener.LocalAddr().String()
		var addr6 string
		if p.listener6 != nil {
			addr6 = p.listener6.LocalAddr().String()
		}
		p.mu.Unlock()

		_, ip4, _ := firstA(t, roundTripUDPQuery(t, "udp4", addr4, "dual.example.test", dnsTypeA))
		if !ip4.Equal(net.IPv4(192, 0, 2, 10)) {
			t.Fatalf("udp4 answer = %v, want 192.0.2.10", ip4)
		}
		if hasIPv6 {
			if addr6 == "" {
				t.Fatal("IPv6 loopback [::1] is available, but listener6 is nil")
			}
			_, ip6, _ := firstA(t, roundTripUDPQuery(t, "udp6", addr6, "dual.example.test", dnsTypeA))
			if !ip6.Equal(net.IPv4(192, 0, 2, 10)) {
				t.Fatalf("udp6 answer = %v, want 192.0.2.10", ip6)
			}
		}

		p.Stop()
		p.mu.Lock()
		stillOpen := p.running || p.listener != nil || p.listener6 != nil
		p.mu.Unlock()
		if stillOpen {
			t.Fatal("Stop did not clear running/listener state")
		}
		rebound4, err := net.ListenPacket("udp4", addr4)
		if err != nil {
			t.Fatalf("IPv4 %s still held after Stop: %v", addr4, err)
		}
		_ = rebound4.Close()
		if addr6 != "" {
			rebound6, err := net.ListenPacket("udp6", addr6)
			if err != nil {
				t.Fatalf("IPv6 %s still held after Stop: %v", addr6, err)
			}
			_ = rebound6.Close()
		}
	})

	t.Run("concurrent_stop_and_start_same_port", func(t *testing.T) {
		p := newTestProxy(u)
		// Выделяем свободные порты для IPv4 и IPv6.
		probe4, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("probe4: %v", err)
		}
		addr4 := probe4.LocalAddr().String()
		_ = probe4.Close()

		var addr6 string
		if probe6, err6 := net.ListenPacket("udp6", "[::1]:0"); err6 == nil {
			addr6 = probe6.LocalAddr().String()
			_ = probe6.Close()
		}

		defer p.Stop()
		for i := 0; i < 20; i++ {
			if err := p.startOn(addr4, addr6); err != nil {
				t.Fatalf("iter %d initial startOn: %v", i, err)
			}
			var wg sync.WaitGroup
			var startErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				p.Stop()
			}()
			go func() {
				defer wg.Done()
				startErr = p.startOn(addr4, addr6)
			}()
			wg.Wait()
			if startErr != nil {
				t.Fatalf("iter %d concurrent startOn failed: %v", i, startErr)
			}
			p.mu.Lock()
			running := p.running
			has6 := p.listener6 != nil
			p.mu.Unlock()
			if running && addr6 != "" && !has6 {
				t.Fatalf("iter %d concurrent startOn lost IPv6 listener %s", i, addr6)
			}
			p.Stop()
		}
	})

	t.Run("ipv6_busy_still_starts_ipv4", func(t *testing.T) {
		busy6, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		defer busy6.Close()

		p := newTestProxy(u)
		if err := p.startOn("127.0.0.1:0", busy6.LocalAddr().String()); err != nil {
			t.Fatalf("startOn should tolerate busy IPv6 loopback: %v", err)
		}
		defer p.Stop()

		p.mu.Lock()
		addr4 := p.listener.LocalAddr().String()
		has6 := p.listener6 != nil
		p.mu.Unlock()
		if has6 {
			t.Fatal("expected nil IPv6 listener when [::1] port is busy")
		}
		_, ip4, _ := firstA(t, roundTripUDPQuery(t, "udp4", addr4, "dual.example.test", dnsTypeA))
		if !ip4.Equal(net.IPv4(192, 0, 2, 10)) {
			t.Fatalf("udp4 answer = %v, want 192.0.2.10", ip4)
		}
	})

	t.Run("ipv4_busy_fails_without_leaking_ipv6", func(t *testing.T) {
		busy4, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy 127.0.0.1: %v", err)
		}
		defer busy4.Close()

		p := newTestProxy(u)
		if err := p.startOn(busy4.LocalAddr().String(), "[::1]:0"); err == nil {
			p.Stop()
			t.Fatal("startOn succeeded despite busy 127.0.0.1 port")
		}
		p.mu.Lock()
		leaked := p.running || p.listener != nil || p.listener6 != nil
		p.mu.Unlock()
		if leaked {
			t.Fatal("failed startOn left running/listener state set")
		}
	})

	t.Run("empty_ipv4_rejected", func(t *testing.T) {
		p := newTestProxy(u)
		if err := p.startOn("", "[::1]:0"); err == nil {
			p.Stop()
			t.Fatal("startOn accepted empty IPv4 address")
		}
	})
}
