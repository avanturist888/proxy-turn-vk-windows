package core

import (
	"net"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestValidateExcludeDomain(t *testing.T) {
	valid := []string{
		"example.com",
		"*.example.com",
		"vrdesktop.net",
		"*.vrdesktop.net",
		"sub.domain.co.uk",
		"localhost",
		"a-b.example-1.org",
		"xn--80ajghjj9b.xn--p1ai",
	}
	for _, d := range valid {
		if err := ValidateExcludeDomain(d); err != nil {
			t.Errorf("ValidateExcludeDomain(%q) = %v, want nil", d, err)
		}
	}

	invalid := []string{
		"",
		`c:\programdata\agunlocker\ag_dns.exe`,
		`foo\bar.com`,
		"example.com/path",
		"https://example.com",
		"example.com:443",
		"c:example.com",
		"[::1]",
		"40.89.161.236",
		"127.0.0.1",
		"*.com",
		"*.",
		"*.*.example.com",
		"foo.*.example.com",
		"exa mple.com",
		"example.com\n",
		".example.com",
		"example.com.",
		"a..example.com",
		"-bad.example.com",
		"bad-.example.com",
		"example.com?q=1",
		"user@example.com",
		"notadomain",
	}
	for _, d := range invalid {
		if err := ValidateExcludeDomain(d); err == nil {
			t.Errorf("ValidateExcludeDomain(%q) = nil, want error", d)
		}
	}
}

func TestNewDomainExcluderSkipsInvalidPatterns(t *testing.T) {
	de := newDomainExcluder(
		[]string{
			"vrdesktop.net",
			`C:\ProgramData\AgUnlocker\ag_dns.exe`,
			"*.vrdesktop.net",
			"40.89.161.236",
			"bad:8080",
		},
		"192.168.1.1", "Wi-Fi", []string{"8.8.8.8"}, "",
	)
	want := []string{"vrdesktop.net", "*.vrdesktop.net"}
	if !reflect.DeepEqual(de.patterns, want) {
		t.Fatalf("patterns = %v, want %v", de.patterns, want)
	}
}

// routeOps записывает операции с маршрутами вместо живой таблицы.
type routeOps struct {
	mu      sync.Mutex
	added   []string // «CIDR via шлюз»
	batches [][]string
}

func stubRouteOps(t *testing.T) *routeOps {
	t.Helper()
	origAdd, origDelete := routeAddFn, routeDeleteBatchFn
	t.Cleanup(func() { routeAddFn, routeDeleteBatchFn = origAdd, origDelete })
	r := &routeOps{}
	routeAddFn = func(cidr, gateway string) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.added = append(r.added, cidr+" via "+gateway)
		return true
	}
	routeDeleteBatchFn = func(cidrs []string) {
		cidrs = append([]string(nil), cidrs...)
		sort.Strings(cidrs)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.batches = append(r.batches, cidrs)
	}
	return r
}

func stubResolve(t *testing.T, fn func(domain string) []net.IP) {
	t.Helper()
	orig := resolveDomainAFn
	t.Cleanup(func() { resolveDomainAFn = orig })
	resolveDomainAFn = func(domain, _, _ string) ([]net.IP, error) { return fn(domain), nil }
}

func TestDomainExcluderStopDeletesInOneBatch(t *testing.T) {
	r := stubRouteOps(t)
	stubResolve(t, func(string) []net.IP {
		return []net.IP{net.IPv4(198, 51, 100, 1), net.IPv4(198, 51, 100, 2)}
	})
	de := newDomainExcluder([]string{"*.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
	de.Start()
	if ips := de.HandleExcludedDNS("a.example.com"); len(ips) != 2 {
		t.Fatalf("ips = %v", ips)
	}
	de.Stop()
	de.Stop() // повторный вызов безвреден

	// Запоздавшие вызовы после Stop маршрутов не добавляют.
	if ips := de.HandleExcludedDNS("b.example.com"); ips != nil {
		t.Errorf("после Stop вернулись %v", ips)
	}
	de.SetGateway("192.0.2.2", "test2")

	if want := []string{"198.51.100.1/32 via 192.0.2.1", "198.51.100.2/32 via 192.0.2.1"}; !reflect.DeepEqual(r.added, want) {
		t.Errorf("added = %v, want %v", r.added, want)
	}
	if want := [][]string{{"198.51.100.1/32", "198.51.100.2/32"}}; !reflect.DeepEqual(r.batches, want) {
		t.Errorf("batches = %v, want %v", r.batches, want)
	}
}

// Резолв начался до Stop, а закончился после: маршрут не добавляется.
func TestDomainExcluderStopDuringResolve(t *testing.T) {
	r := stubRouteOps(t)
	resolving, release := make(chan struct{}), make(chan struct{})
	stubResolve(t, func(string) []net.IP {
		close(resolving)
		<-release
		return []net.IP{net.IPv4(198, 51, 100, 1)}
	})
	de := newDomainExcluder([]string{"*.example.com"}, "192.0.2.1", "test", []string{"192.0.2.53"}, "")
	de.Start()
	got := make(chan []net.IP, 1)
	go func() { got <- de.HandleExcludedDNS("a.example.com") }()
	<-resolving
	de.Stop()
	close(release)
	select {
	case ips := <-got:
		if ips != nil {
			t.Errorf("ips = %v, want nil", ips)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HandleExcludedDNS завис")
	}
	if len(r.added) != 0 {
		t.Errorf("после Stop добавлены маршруты %v", r.added)
	}
}

func TestDomainExcluderSetGatewayMovesInOneBatch(t *testing.T) {
	r := stubRouteOps(t)
	de := newDomainExcluder([]string{"*.example.com"}, "192.0.2.1", "test", nil, "")
	de.routeToPattern["198.51.100.1"] = "*.example.com"
	de.routeToPattern["198.51.100.2"] = "*.example.com"
	de.SetGateway("192.0.2.2", "test2")
	sort.Strings(r.added)
	if want := []string{"198.51.100.1/32 via 192.0.2.2", "198.51.100.2/32 via 192.0.2.2"}; !reflect.DeepEqual(r.added, want) {
		t.Errorf("added = %v, want %v", r.added, want)
	}
	if want := [][]string{{"198.51.100.1/32", "198.51.100.2/32"}}; !reflect.DeepEqual(r.batches, want) {
		t.Errorf("batches = %v, want %v", r.batches, want)
	}
}
