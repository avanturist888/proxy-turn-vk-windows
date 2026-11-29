package core

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// fakeUpstream — DNS-сервер на 127.0.0.1 с ответами по таблице
// «домен → тип → rcode и записи»; считает AAAA-запросы.
type fakeRR struct {
	typ   uint16
	rdata []byte
}

type fakeAnswer struct {
	rcode byte
	rrs   []fakeRR
}

type fakeUpstream struct {
	conn net.PacketConn
	aaaa atomic.Int32
}

func startFakeUpstream(t *testing.T, table map[string]map[uint16]fakeAnswer) *fakeUpstream {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpstream{conn: conn}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			qtype, _ := dnsQueryType(q)
			if qtype == dnsTypeAAAA {
				u.aaaa.Add(1)
			}
			ans := table[extractDNSQueryDomain(q)][qtype]
			off, ok := dnsQTypeOffset(q)
			if !ok {
				continue
			}
			resp := []byte{q[0], q[1], 0x81, 0x80 | ans.rcode, 0, 1, 0, byte(len(ans.rrs)), 0, 0, 0, 0}
			resp = append(resp, q[12:off+4]...)
			for _, rr := range ans.rrs {
				resp = append(resp, 0xC0, 0x0C, byte(rr.typ>>8), byte(rr.typ), 0, 1, 0, 0, 0, 30, 0, byte(len(rr.rdata)))
				resp = append(resp, rr.rdata...)
			}
			conn.WriteTo(resp, addr)
		}
	}()
	return u
}

// proxyAnswer прогоняет запрос через handleQuery и возвращает ответ клиенту.
func proxyAnswer(t *testing.T, p *dnsProxy, name string, qtype uint16) []byte {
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
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()
	p.handleQuery(dnsQuery(name, qtype), client.LocalAddr())
	buf := make([]byte, 1500)
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("%s: нет ответа: %v", name, err)
	}
	return buf[:n]
}

// firstA — rcode, адрес и TTL первой записи ответа, если это A (иначе nil).
func firstA(t *testing.T, resp []byte) (byte, net.IP, uint32) {
	t.Helper()
	if len(resp) < 12 {
		t.Fatalf("короткий ответ: % x", resp)
	}
	rcode := resp[3] & 0x0F
	if binary.BigEndian.Uint16(resp[6:8]) == 0 {
		return rcode, nil, 0
	}
	off := skipDNSName(resp, skipDNSName(resp, 12)+4)
	if off < 0 || off+14 > len(resp) || binary.BigEndian.Uint16(resp[off:]) != dnsTypeA {
		return rcode, nil, 0
	}
	return rcode, net.IP(resp[off+10 : off+14]), binary.BigEndian.Uint32(resp[off+4:])
}

var fakeNet = &net.IPNet{IP: net.IPv4(198, 18, 0, 0), Mask: net.CIDRMask(15, 32)}

func ipv6OnlyTable() map[string]map[uint16]fakeAnswer {
	v6 := net.ParseIP("2001:db8::1").To16()
	return map[string]map[uint16]fakeAnswer{
		"ipv6only.example.test":  {dnsTypeA: {}, dnsTypeAAAA: {rrs: []fakeRR{{dnsTypeAAAA, v6}}}},
		"ipv6only2.example.test": {dnsTypeA: {}, dnsTypeAAAA: {rrs: []fakeRR{{dnsTypeAAAA, v6}}}},
		"dual.example.test":      {dnsTypeA: {rrs: []fakeRR{{dnsTypeA, []byte{192, 0, 2, 10}}}}, dnsTypeAAAA: {rrs: []fakeRR{{dnsTypeAAAA, v6}}}},
		"nx.example.test":        {dnsTypeA: {rcode: 3}, dnsTypeAAAA: {rcode: 3}},
		"empty.example.test":     {dnsTypeA: {}, dnsTypeAAAA: {}},
		"cname.example.test":     {dnsTypeA: {}, dnsTypeAAAA: {rrs: []fakeRR{{5, []byte{0xC0, 0x0C}}}}},
		// IPv6-only за CNAME: на A — NOERROR с одним CNAME, на AAAA — CNAME + AAAA.
		"cname6.example.test": {
			dnsTypeA:    {rrs: []fakeRR{{5, []byte{0xC0, 0x0C}}}},
			dnsTypeAAAA: {rrs: []fakeRR{{5, []byte{0xC0, 0x0C}}, {dnsTypeAAAA, v6}}},
		},
	}
}

func newTestProxy(u *fakeUpstream) *dnsProxy {
	p := newDNSProxy([]string{u.conn.LocalAddr().String()}, "")
	p.timeout = 2 * time.Second
	return p
}

func TestIPv6OnlyDomainGetsFakeIPv4(t *testing.T) {
	p := newTestProxy(startFakeUpstream(t, ipv6OnlyTable()))

	rcode, ip1, ttl := firstA(t, proxyAnswer(t, p, "ipv6only.example.test", dnsTypeA))
	if rcode != 0 || ip1 == nil || !fakeNet.Contains(ip1) {
		t.Fatalf("rcode=%d ip=%v, нужен адрес из %v", rcode, ip1, fakeNet)
	}
	if ttl != fakeIPv4TTL {
		t.Fatalf("TTL=%d, нужен %d", ttl, fakeIPv4TTL)
	}
	_, again, _ := firstA(t, proxyAnswer(t, p, "ipv6only.example.test", dnsTypeA))
	if !again.Equal(ip1) {
		t.Fatalf("тот же домен — другой адрес: %v и %v", ip1, again)
	}
	_, ip2, _ := firstA(t, proxyAnswer(t, p, "ipv6only2.example.test", dnsTypeA))
	if ip2 == nil || !fakeNet.Contains(ip2) || ip2.Equal(ip1) {
		t.Fatalf("разные домены: %v и %v", ip1, ip2)
	}
}

func TestIPv6OnlyBehindCNAMEGetsFakeIPv4(t *testing.T) {
	p := newTestProxy(startFakeUpstream(t, ipv6OnlyTable()))
	resp := proxyAnswer(t, p, "cname6.example.test", dnsTypeA)
	if !hasRecordOfType(resp, dnsTypeA) {
		t.Fatalf("нет A-записи в ответе: % x", resp)
	}
	rcode, ip, _ := firstA(t, resp)
	if rcode != 0 || ip == nil || !fakeNet.Contains(ip) {
		t.Fatalf("rcode=%d ip=%v, нужен адрес из %v", rcode, ip, fakeNet)
	}
}

// Параллельные запросы через настоящий цикл serve(): у каждого ответа свой
// TXID и свой домен (буфер приёма не должен делиться между запросами).
func TestServeConcurrentQueries(t *testing.T) {
	const n = 32
	table := map[string]map[uint16]fakeAnswer{}
	for i := 0; i < n; i++ {
		table[fmt.Sprintf("h%d.example.test", i)] = map[uint16]fakeAnswer{
			dnsTypeA: {rrs: []fakeRR{{dnsTypeA, []byte{192, 0, 2, byte(i + 1)}}}},
		}
	}
	p := newTestProxy(startFakeUpstream(t, table))
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.listener = ln
	p.running = true
	p.mu.Unlock()
	go p.serve()
	t.Cleanup(p.Stop)

	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			c, err := net.Dial("udp", ln.LocalAddr().String())
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			q := dnsQuery(fmt.Sprintf("h%d.example.test", i), dnsTypeA)
			binary.BigEndian.PutUint16(q, uint16(0x1000+i))
			if _, err := c.Write(q); err != nil {
				errs <- err
				return
			}
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 1500)
			m, err := c.Read(buf)
			if err != nil {
				errs <- fmt.Errorf("h%d: нет ответа: %v", i, err)
				return
			}
			resp := buf[:m]
			if len(resp) < 12 {
				errs <- fmt.Errorf("h%d: короткий ответ % x", i, resp)
				return
			}
			_, ip, _ := firstA(t, resp)
			switch {
			case binary.BigEndian.Uint16(resp) != uint16(0x1000+i):
				errs <- fmt.Errorf("h%d: чужой TXID %#x", i, binary.BigEndian.Uint16(resp))
			case extractDNSQueryDomain(resp) != fmt.Sprintf("h%d.example.test", i):
				errs <- fmt.Errorf("h%d: чужой вопрос %q", i, extractDNSQueryDomain(resp))
			case !ip.Equal(net.IPv4(192, 0, 2, byte(i+1))):
				errs <- fmt.Errorf("h%d: чужой адрес %v", i, ip)
			default:
				errs <- nil
			}
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestIPv4DomainNotTouched(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)
	_, ip, ttl := firstA(t, proxyAnswer(t, p, "dual.example.test", dnsTypeA))
	if !ip.Equal(net.IPv4(192, 0, 2, 10)) || ttl != 30 {
		t.Fatalf("ip=%v ttl=%d, нужен исходный ответ upstream", ip, ttl)
	}
	if n := u.aaaa.Load(); n != 0 {
		t.Fatalf("AAAA спрошен %d раз для домена с A", n)
	}
}

func TestTunnelSuppressesAAAA(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)

	for _, name := range []string{"ipv6only.example.test", "dual.example.test"} {
		resp := proxyAnswer(t, p, name, dnsTypeAAAA)
		qt, types := answerTypes(t, resp)
		if qt != dnsTypeAAAA || len(types) != 0 {
			t.Fatalf("%s: qtype=%d answers=%v, нужен пустой NOERROR на AAAA", name, qt, types)
		}
	}
	if n := u.aaaa.Load(); n != 0 {
		t.Fatalf("клиентский AAAA не должен уходить к upstream через IPv4-only туннель (было %d)", n)
	}

	// Бит RD сохраняется; нестандартный QCLASS (CH=3) и QDCOUNT!=1 не подменяются.
	qRD0 := dnsQuery("ipv6only.example.test", dnsTypeAAAA)
	qRD0[2] = 0x00
	if !isStandardINQuery(qRD0, dnsTypeAAAA) {
		t.Fatal("RD=0 IN AAAA должен считаться стандартным запросом")
	}
	if resp := buildDNSResponseWithA(qRD0, nil); resp == nil || resp[2]&0x01 != 0 {
		t.Fatalf("RD=0 не сохранился в ответе: % x", resp)
	}
	qCH := dnsQuery("ipv6only.example.test", dnsTypeAAAA)
	qCH[len(qCH)-1] = 3 // QCLASS=CH
	if isStandardINQuery(qCH, dnsTypeAAAA) {
		t.Fatal("QCLASS=CH не должен подавляться")
	}
	qTwo := dnsQuery("ipv6only.example.test", dnsTypeAAAA)
	qTwo[5] = 2 // QDCOUNT=2
	if isStandardINQuery(qTwo, dnsTypeAAAA) {
		t.Fatal("QDCOUNT=2 не должен подавляться")
	}
}

func TestNoFakeIPWithoutRealAAAA(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)
	for name, want := range map[string]byte{"nx.example.test": 3, "empty.example.test": 0, "cname.example.test": 0} {
		rcode, ip, _ := firstA(t, proxyAnswer(t, p, name, dnsTypeA))
		if rcode != want || ip != nil {
			t.Errorf("%s: rcode=%d ip=%v, нужен исходный ответ (rcode=%d, без A)", name, rcode, ip, want)
		}
	}
	// На NXDOMAIN AAAA не спрашиваем; empty и cname — по одному разу.
	if n := u.aaaa.Load(); n != 2 {
		t.Errorf("AAAA-запросов %d, нужно 2", n)
	}
}

func TestExcludedDomainNoFakeIP(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)
	// Исключение не нашло A-адресов — запрос уходит к upstream как обычно.
	p.SetExcludedDomainHandler(func(string) []net.IP { return nil })
	p.SetExcludedDomainMatcher(func(h string) bool { return h == "ipv6only.example.test" })
	rcode, ip, _ := firstA(t, proxyAnswer(t, p, "ipv6only.example.test", dnsTypeA))
	if rcode != 0 || ip != nil {
		t.Fatalf("исключённый домен получил адрес %v", ip)
	}
	if n := u.aaaa.Load(); n != 0 {
		t.Fatalf("AAAA спрошен %d раз для исключённого домена при A-запросе", n)
	}
	// Исключённый IPv6-only домен без A-адресов сохраняет реальный AAAA.
	respAAAA := proxyAnswer(t, p, "ipv6only.example.test", dnsTypeAAAA)
	if !hasRecordOfType(respAAAA, dnsTypeAAAA) {
		t.Fatalf("исключённый IPv6-only домен потерял AAAA: % x", respAAAA)
	}
	if n := u.aaaa.Load(); n != 1 {
		t.Fatalf("AAAA для исключённого домена должен уйти к upstream (было %d)", n)
	}
}

// Captive-режим: upstream — DNS физической сети (туннель мёртв), синтетики
// нет. Через handleQuery это не проверить — sanitizeDNSServers отбрасывает
// loopback-адрес тестового upstream, — поэтому проверяем само решение.
func TestFakeACandidate(t *testing.T) {
	q := dnsQuery("ipv6only.example.test", dnsTypeA)
	if d := fakeACandidate(q, dnsTypeA, false, nil); d != "ipv6only.example.test" {
		t.Fatalf("обычный A-запрос: %q", d)
	}
	if d := fakeACandidate(q, dnsTypeA, true, nil); d != "" {
		t.Fatalf("captive-режим дал кандидата %q", d)
	}
	if d := fakeACandidate(dnsQuery("ipv6only.example.test", dnsTypeAAAA), dnsTypeAAAA, false, nil); d != "" {
		t.Fatalf("AAAA-запрос дал кандидата %q", d)
	}
	if d := fakeACandidate(q, dnsTypeA, false, func(string) bool { return true }); d != "" {
		t.Fatalf("исключённый домен дал кандидата %q", d)
	}
}

func TestFakeIPv4ForDomainRange(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		ip := fakeIPv4ForDomain(fmt.Sprintf("host%d.example.test", i))
		if !fakeNet.Contains(ip) || ip[3] == 0 || ip[3] == 255 {
			t.Fatalf("адрес вне диапазона: %v", ip)
		}
		seen[ip.String()] = true
	}
	if len(seen) < 1950 {
		t.Fatalf("слишком много совпадений: %d уникальных из 2000", len(seen))
	}
	if !fakeIPv4ForDomain("x.example.test.").Equal(fakeIPv4ForDomain("X.Example.Test")) {
		t.Fatal("имя не нормализуется")
	}
}

// Matcher из паттернов настроек работает и без excluder'а (нет шлюза).
func TestExcludedDomainMatcherWithoutExcluder(t *testing.T) {
	u := startFakeUpstream(t, ipv6OnlyTable())
	p := newTestProxy(u)
	p.SetExcludedDomainMatcher(excludedDomainMatcher([]string{" *.Example.Test "}))
	if _, ip, _ := firstA(t, proxyAnswer(t, p, "ipv6only.example.test", dnsTypeA)); ip != nil {
		t.Fatalf("исключённый домен получил адрес %v", ip)
	}
	if n := u.aaaa.Load(); n != 0 {
		t.Fatalf("AAAA спрошен %d раз для исключённого домена", n)
	}
	if excludedDomainMatcher(nil) != nil {
		t.Fatal("без исключений matcher должен быть nil")
	}
}
