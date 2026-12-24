package core

import (
	"net"
	"testing"
)

func TestExcludeCIDRsValidAndNoPublicDNS(t *testing.T) {
	if len(vkExcludeCIDRs) == 0 {
		t.Fatal("vkExcludeCIDRs must not be empty")
	}

	nets := make([]*net.IPNet, 0, len(vkExcludeCIDRs))
	for _, raw := range vkExcludeCIDRs {
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			t.Fatalf("invalid CIDR %q in vkExcludeCIDRs: %v", raw, err)
		}
		nets = append(nets, ipNet)
	}

	publicDNSIPs := []string{
		"1.1.1.1",
		"1.0.0.1",
		"8.8.8.8",
		"8.8.4.4",
		"77.88.8.8",
		"77.88.8.1",
		"9.9.9.9",
		"213.180.193.1",
	}

	for _, rawIP := range publicDNSIPs {
		ip := net.ParseIP(rawIP)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", rawIP)
		}
		for _, ipNet := range nets {
			if ipNet.Contains(ip) {
				t.Errorf("public DNS IP %s must not be excluded by vkExcludeCIDRs entry %s", rawIP, ipNet.String())
			}
		}
	}

	// VK Teams API (u.myteam.vmailru.net) and OK Calls (calls.okcdn.ru) must be excluded
	// so credential refreshes go direct even while WireGuard is active. TURN relays
	// must be covered too: it is the fallback when a per-IP /32 route is missing.
	for _, wantDirect := range []string{
		"178.237.20.123", "155.212.204.12",
		"193.203.43.4", "193.203.43.22", "91.231.135.95",
	} {
		ip := net.ParseIP(wantDirect)
		matched := false
		for _, ipNet := range nets {
			if ipNet.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("expected %s to be covered by vkExcludeCIDRs", wantDirect)
		}
	}
}

func TestExcludeRoutesRemovedInOneBatch(t *testing.T) {
	r := stubRouteOps(t)
	applyExcludeRoutes("192.0.2.1", "test")
	removeExcludeRoutes()
	removeExcludeRoutes() // удалять больше нечего
	if len(r.added) != len(vkExcludeCIDRs) {
		t.Errorf("добавлено %d, want %d", len(r.added), len(vkExcludeCIDRs))
	}
	if len(r.batches) != 1 || len(r.batches[0]) != len(vkExcludeCIDRs) {
		t.Errorf("batches = %v", r.batches)
	}
}
