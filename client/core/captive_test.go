package core

// Tests of the captive portal watcher's pure logic: response classification,
// extracting the portal host from Location, filtering DNS servers.
// Unit tests — network functions are not called.

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyCaptiveProbe(t *testing.T) {
	const ncsi = "Microsoft Connect Test"
	cases := []struct {
		name     string
		status   int
		body     string
		location string
		marker   string
		verdict  captiveVerdict
		portal   string
	}{
		{"ncsi ok", 200, ncsi, "", ncsi, captiveOpen, ""},
		{"ncsi hijacked", 200, "<html>login</html>", "", ncsi, captivePortal, ""},
		{"ncsi 500", 500, "", "", ncsi, captiveUnknown, ""},
		{"204 ok", 204, "", "", "", captiveOpen, ""},
		{"204 hijacked", 200, "<html>wifi</html>", "", "", captivePortal, ""},
		{"204 wrong for ncsi", 204, "", "", ncsi, captiveUnknown, ""},
		{"redirect to portal", 302, "", "https://portal.example.com/auth?x=1", ncsi, captivePortal, "portal.example.com"},
		{"redirect with port", 302, "", "http://wifi.example.com:8080/login", "", captivePortal, "wifi.example.com"},
		{"redirect garbage", 302, "", "not a url", "", captivePortal, ""},
		{"redirect no scheme", 302, "", "//portal.example.com/", "", captivePortal, ""},
		{"redirect ip", 302, "", "http://10.20.30.40/portal", "", captivePortal, ""},
		{"temp redirect", 307, "", "https://auth.example.net/start", "", captivePortal, "auth.example.net"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, host := classifyCaptiveProbe(tc.status, []byte(tc.body), tc.location, tc.marker)
			if v != tc.verdict || host != tc.portal {
				t.Fatalf("classify(%d, %q, %q, %q) = (%v, %q), want (%v, %q)",
					tc.status, tc.body, tc.location, tc.marker, v, host, tc.verdict, tc.portal)
			}
		})
	}
}

func TestExtractPortalHost(t *testing.T) {
	cases := []struct {
		location string
		want     string
	}{
		{"https://portal.example.com/auth?a=b&mac=aa", "portal.example.com"},
		{"HTTP://Portal.Example.COM:8080/login", "portal.example.com"},
		{"http://portal.example.com./x", "portal.example.com"},
		{"http://10.20.30.40/portal", ""},
		{"ftp://portal.example.com/", ""},
		{"//portal.example.com/", ""},
		{"", ""},
		{"   ", ""},
		{"http://singlelabel/", ""},
		{"http://a..b.example.com/", ""},
		{"https://" + strings.Repeat("a", 250) + ".com/", ""},
	}
	for _, tc := range cases {
		if got := extractPortalHost(tc.location); got != tc.want {
			t.Fatalf("extractPortalHost(%q) = %q, want %q", tc.location, got, tc.want)
		}
	}
}

func TestValidCaptiveHost(t *testing.T) {
	valid := []string{"portal.example.com", "wifi-new.example.com", "a.b.c.example.com", "192.168.76.example"}
	for _, h := range valid {
		if !validCaptiveHost(h) {
			t.Fatalf("validCaptiveHost(%q) = false, want true", h)
		}
	}
	invalid := []string{
		"", "portal", "portal.example.com.", "a..b.com", "Portal.example.com",
		"10.20.30.40", "host_name.example.com", "portal.example.com/path",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 64) + ".com",
	}
	for _, h := range invalid {
		if validCaptiveHost(h) {
			t.Fatalf("validCaptiveHost(%q) = true, want false", h)
		}
	}
}

func TestSanitizeDNSServers(t *testing.T) {
	orig := []string{"127.0.0.1", "10.0.0.1", "8.8.8.8", "not-an-ip", "fe80::1"}
	got := sanitizeDNSServers(orig, "192.168.1.1")
	if len(got) != 2 || got[0] != "10.0.0.1" || got[1] != "8.8.8.8" {
		t.Fatalf("sanitizeDNSServers = %v, want [10.0.0.1 8.8.8.8]", got)
	}
	if got := sanitizeDNSServers([]string{"127.0.0.1"}, "192.168.1.1"); len(got) != 1 || got[0] != "192.168.1.1" {
		t.Fatalf("sanitizeDNSServers = %v, want [192.168.1.1] (gateway fallback)", got)
	}
	if got := sanitizeDNSServers(nil, ""); len(got) != 0 {
		t.Fatalf("sanitizeDNSServers(nil, \"\") = %v, want empty", got)
	}
}

func TestCaptiveEntryURL(t *testing.T) {
	cases := []struct {
		url, host, want string
	}{
		{"https://portal.example.com/guest/s/x?ap=aa", "portal.example.com", "https://portal.example.com/guest/s/x?ap=aa"},
		{"  https://portal.example.com/login?a=b  ", "portal.example.com", "https://portal.example.com/login?a=b"},
		{"http://wifi.example.com:8080/login", "wifi.example.com", "http://wifi.example.com:8080/login"},
		{"", "portal.example.com", "https://portal.example.com/"},
		{"   ", "portal.example.com", "https://portal.example.com/"},
		{"garbage not a url", "portal.example.com", "https://portal.example.com/"},
		{"ftp://files.example.com/x", "portal.example.com", "https://portal.example.com/"},
		{"", "", "http://www.msftconnecttest.com/redirect"},
	}
	for _, tc := range cases {
		if got := captiveEntryURL(tc.url, tc.host); got != tc.want {
			t.Fatalf("captiveEntryURL(%q, %q) = %q, want %q", tc.url, tc.host, got, tc.want)
		}
	}
}

func TestCaptiveListContains(t *testing.T) {
	list := []string{"192.0.2.1", "192.0.2.123"}
	if !captiveListContains(list, "192.0.2.123") || captiveListContains(list, "8.8.8.8") || captiveListContains(nil, "192.0.2.4") {
		t.Fatal("captiveListContains is inconsistent")
	}
}

func TestCaptiveProbeTargetsInit(t *testing.T) {
	if len(captiveProbeTargets) == 0 {
		t.Fatal("no probe targets")
	}
	for _, tgt := range captiveProbeTargets {
		if tgt.host == "" || !validCaptiveHost(tgt.host) {
			t.Fatalf("probe target %q: bad host %q", tgt.url, tgt.host)
		}
	}
}

func TestCaptiveNRPTNeeded(t *testing.T) {
	const host = "portal.example.com"
	const resolver = "192.0.2.53"
	cases := []struct {
		name string
		env  captiveResolutionEnv
		want bool
	}{
		{
			name: "global NRPT rule does not suppress exact entry rule",
			env: captiveResolutionEnv{nrptRules: []captiveNRPTRule{
				{namespace: ".", servers: []string{"127.0.0.1"}},
			}},
			want: true,
		},
		{
			name: "suffix NRPT rule does not suppress exact entry rule",
			env: captiveResolutionEnv{nrptRules: []captiveNRPTRule{
				{namespace: "example.com", servers: []string{"192.0.2.1"}},
			}},
			want: true,
		},
		{
			name: "no NRPT rules at all",
			env:  captiveResolutionEnv{},
			want: true,
		},
		{
			name: "identical rule is only a duplicate",
			env: captiveResolutionEnv{nrptRules: []captiveNRPTRule{
				{namespace: host, servers: []string{resolver}},
			}},
			want: false,
		},
		{
			name: "changed resolver replaces exact rule",
			env: captiveResolutionEnv{nrptRules: []captiveNRPTRule{
				{namespace: host, servers: []string{"192.0.2.54"}},
			}},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := captiveNRPTNeeded(host, resolver, tc.env); got != tc.want {
				t.Fatalf("captiveNRPTNeeded() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseInterfaceDNSConfig(t *testing.T) {
	cfg, err := parseInterfaceDNSConfig([]byte(`{"source":"dhcp","servers":["192.0.2.1","198.51.100.1","203.0.113.1"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.source != "dhcp" || len(cfg.servers) != 3 || cfg.servers[0] != "192.0.2.1" {
		t.Fatalf("DHCP config = %+v, want source=dhcp and all three servers", cfg)
	}
	cfg, err = parseInterfaceDNSConfig([]byte(`{"source":"static","servers":["192.0.2.10"]}`))
	if err != nil || cfg.source != "static" || len(cfg.servers) != 1 {
		t.Fatalf("static config = %+v, err=%v", cfg, err)
	}
	cfg, err = parseInterfaceDNSConfig([]byte(`{"source":"dhcp","servers":[]}`))
	if err != nil || cfg.source != "dhcp" || len(cfg.servers) != 0 {
		t.Fatalf("empty DHCP config = %+v, err=%v", cfg, err)
	}
	if _, err := parseInterfaceDNSConfig([]byte(`{"source":"other","servers":[]}`)); err == nil {
		t.Fatal("unknown DNS source accepted")
	}
}

func TestCaptiveUnknownRetry(t *testing.T) {
	if delay, ok := captiveUnknownRetry(1); !ok || delay != 5*time.Second {
		t.Fatalf("attempt 1 = %v, %v; want 5s, true", delay, ok)
	}
	if delay, ok := captiveUnknownRetry(2); !ok || delay != 10*time.Second {
		t.Fatalf("attempt 2 = %v, %v; want 10s, true", delay, ok)
	}
	if delay, ok := captiveUnknownRetry(3); ok || delay != 0 {
		t.Fatalf("attempt 3 = %v, %v; want final pause", delay, ok)
	}
}

func TestCaptiveUnknownDoesNotSetLastProbeOrCrossGeneration(t *testing.T) {
	cw := &captiveWatcher{
		gw:         "192.0.2.1",
		iface:      "test0",
		generation: 7,
		stopCh:     make(chan struct{}),
	}
	cw.recordUnknown(cw.gw, cw.iface, 7)
	if !cw.lastProbe.IsZero() || cw.unknownTry != 1 || cw.probePaused {
		t.Fatalf("first unknown state: lastProbe=%v attempts=%d paused=%v", cw.lastProbe, cw.unknownTry, cw.probePaused)
	}
	cw.generation++
	cw.recordUnknown(cw.gw, cw.iface, 7)
	if cw.unknownTry != 1 {
		t.Fatalf("stale verdict changed attempts to %d", cw.unknownTry)
	}
}

func TestCaptiveUnknownDoesNotWeakenWhitelist(t *testing.T) {
	for _, tc := range []struct {
		kind captivePortalKind
		want captivePortalKind
	}{
		{captivePortalRedirect, captivePortalSilent},
		{captivePortalWhitelist, captivePortalWhitelist},
	} {
		cw := &captiveWatcher{
			gw: "192.0.2.1", iface: "test0", generation: 1,
			active: true, portalKind: tc.kind, stopCh: make(chan struct{}),
		}
		cw.recordUnknown(cw.gw, cw.iface, 1)
		if cw.portalKind != tc.want {
			t.Fatalf("unknown after kind %v = %v, want %v", tc.kind, cw.portalKind, tc.want)
		}
	}
}

func TestAggregateCaptiveResults(t *testing.T) {
	ncsi := captiveProbeResult{verdict: captiveOpen}
	confirmOK := captiveProbeResult{confirm: true, verdict: captiveOpen}
	confirmBlocked := captiveProbeResult{confirm: true, verdict: captiveUnknown}
	redirect := captiveProbeResult{verdict: captivePortal, host: "portal.example.com",
		location: "https://portal.example.com/guest/s/x?ap=aa"}
	hijack := captiveProbeResult{confirm: true, verdict: captivePortal, host: "auth.example.net",
		location: "https://auth.example.net/login"}
	hijackNoURL := captiveProbeResult{verdict: captivePortal}

	cases := []struct {
		name           string
		results        []captiveProbeResult
		want           captiveVerdict
		wantHost       string
		wantPortalPort bool // location должен дойти до агрегатора
	}{
		{"whitelist: NCSI ok, control host silent", []captiveProbeResult{ncsi, confirmBlocked}, captivePortal, "", false},
		{"truly open: both ok", []captiveProbeResult{ncsi, confirmOK}, captiveOpen, "", false},
		{"redirect on NCSI host wins with URL", []captiveProbeResult{redirect, confirmOK}, captivePortal, "portal.example.com", true},
		{"redirect on control host", []captiveProbeResult{ncsi, hijack}, captivePortal, "auth.example.net", true},
		{"later URL beats earlier URL-less hijack", []captiveProbeResult{hijackNoURL, redirect}, captivePortal, "portal.example.com", true},
		{"control ok alone is open", []captiveProbeResult{confirmOK}, captiveOpen, "", false},
		{"any-of confirm: first silent, second ok", []captiveProbeResult{
			{confirm: true, verdict: captiveUnknown},
			confirmOK,
			ncsi,
		}, captiveOpen, "", false},
		{"both confirm hosts silent", []captiveProbeResult{ncsi,
			{confirm: true, verdict: captiveUnknown},
			{confirm: true, verdict: captiveUnknown},
		}, captivePortal, "", false},
		{"all silent", []captiveProbeResult{confirmBlocked, {verdict: captiveUnknown}}, captiveUnknown, "", false},
		{"no results", nil, captiveUnknown, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, host, loc := aggregateCaptiveResults(tc.results)
			if v != tc.want {
				t.Fatalf("verdict = %v, want %v", v, tc.want)
			}
			if host != tc.wantHost {
				t.Fatalf("host = %q, want %q", host, tc.wantHost)
			}
			if tc.wantPortalPort && loc == "" {
				t.Fatalf("portal location lost in aggregation")
			}
			if !tc.wantPortalPort && loc != "" {
				t.Fatalf("unexpected location %q", loc)
			}
		})
	}
}

func TestCaptiveWhitelistStreakRequiresTwoVerdicts(t *testing.T) {
	streak := 0
	if kind := resolvePortalKind(captivePortalWhitelist, &streak); kind != captivePortalSilent || streak != 1 {
		t.Fatalf("first whitelist verdict = %v streak=%d, want silent/1", kind, streak)
	}
	if kind := resolvePortalKind(captivePortalWhitelist, &streak); kind != captivePortalWhitelist || streak != 2 {
		t.Fatalf("second whitelist verdict = %v streak=%d, want whitelist/2", kind, streak)
	}
	// Перебитый другим вердиктом счётчик сбрасывается.
	if kind := resolvePortalKind(captivePortalRedirect, &streak); kind != captivePortalRedirect || streak != 0 {
		t.Fatalf("redirect verdict = %v streak=%d, want redirect/0", kind, streak)
	}
	if kind := resolvePortalKind(captivePortalWhitelist, &streak); kind != captivePortalSilent || streak != 1 {
		t.Fatalf("whitelist after reset = %v streak=%d, want silent/1", kind, streak)
	}
}

func TestCaptiveWhitelistAliveKeepsStateButRestoresProxy(t *testing.T) {
	cw := &captiveWatcher{active: true, portalKind: captivePortalWhitelist, aliveTrusted: true}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("first trusted alive in whitelist = %v, want wait", action)
	}
	action := cw.observeTunnelLocked(true)
	if action != captiveTunnelWhitelistAlive {
		t.Fatalf("second trusted alive in whitelist = %v, want whitelistAlive", action)
	}
	if !cw.active || cw.portalKind != captivePortalWhitelist || cw.probePaused {
		t.Fatalf("whitelistAlive must keep portal state for the open probe: active=%v kind=%v paused=%v",
			cw.active, cw.portalKind, cw.probePaused)
	}
	// Контроль: тот же сценарий без whitelist даёт finishOpen.
	cw2 := &captiveWatcher{active: true, portalKind: captivePortalSilent, aliveTrusted: true}
	if action := cw2.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("first alive non-whitelist = %v, want wait", action)
	}
	if action := cw2.observeTunnelLocked(true); action != captiveTunnelFinishOpen {
		t.Fatalf("second alive non-whitelist = %v, want finishOpen", action)
	}
}

func TestCaptiveDNSUpstreamIncompleteSnapshot(t *testing.T) {
	cw := &captiveWatcher{gw: "192.0.2.1", iface: "eth", dnsServers: []string{"192.0.2.53"}, sourceIP: "192.0.2.10"}
	active, _, _ := cw.captiveDNSUpstream()
	if !active {
		t.Fatal("complete snapshot should activate captive upstream")
	}
	cw.dnsServers = nil
	active, _, _ = cw.captiveDNSUpstream()
	if active {
		t.Fatal("empty servers snapshot must not activate captive upstream")
	}
	cw.dnsServers = []string{"192.0.2.53"}
	cw.sourceIP = ""
	active, _, _ = cw.captiveDNSUpstream()
	if active {
		t.Fatal("empty sourceIP snapshot must not activate captive upstream")
	}
}

func TestCaptiveShouldAutoLaunch(t *testing.T) {
	if captiveShouldAutoLaunch(captivePortalRedirect, "https://portal.example.com/x?ap=1") != true {
		t.Fatal("redirect with URL must launch")
	}
	if captiveShouldAutoLaunch(captivePortalSilent, "") != true {
		t.Fatal("silent fallback must launch (interception page catch)")
	}
	if captiveShouldAutoLaunch(captivePortalWhitelist, "") != false {
		t.Fatal("whitelist without URL must not launch (fallback leads to open internet)")
	}
	if captiveShouldAutoLaunch(captivePortalWhitelist, "  ") != false {
		t.Fatal("whitespace-only URL counts as absent")
	}
	if captiveShouldAutoLaunch(captivePortalWhitelist, "https://portal.example.com/") != true {
		t.Fatal("whitelist with revealed URL must launch")
	}
}

func TestCaptiveFinishOpenRequiresTwoConsecutiveAliveTicks(t *testing.T) {
	cw := &captiveWatcher{probePaused: true}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("first alive action = %v, want wait", action)
	}
	if action := cw.observeTunnelLocked(false); action != captiveTunnelContinue {
		t.Fatalf("dead tick action = %v, want continue", action)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("alive after reset action = %v, want wait", action)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelFinishOpen {
		t.Fatalf("second consecutive alive action = %v, want finishOpen", action)
	}
	if cw.aliveTicks != 0 || cw.deadTicks != 0 {
		t.Fatalf("finishOpen left streaks alive=%d dead=%d", cw.aliveTicks, cw.deadTicks)
	}
}

func TestCaptiveStaleLivenessNotTrustedUntilDeadTick(t *testing.T) {
	// Живые тики сразу после смены сети — возможно, хвост сессий прежней сети;
	// они не дают finishOpen, пока живость не подтверждена мёртвым тиком.
	cw := &captiveWatcher{probePaused: true}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("alive before any dead tick = %v, want wait (untrusted)", action)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("second alive still untrusted = %v, want wait", action)
	}
	if cw.aliveTicks != 0 {
		t.Fatalf("untrusted alive ticks leaked into streak: %d", cw.aliveTicks)
	}
	if action := cw.observeTunnelLocked(false); action != captiveTunnelContinue {
		t.Fatalf("dead tick = %v, want continue", action)
	}
	if !cw.aliveTrusted {
		t.Fatal("dead tick did not establish liveness trust")
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("first trusted alive = %v, want wait", action)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelFinishOpen {
		t.Fatalf("second trusted alive = %v, want finishOpen", action)
	}
}

func TestCaptiveNetworkChangeResetsLivenessTrust(t *testing.T) {
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "eth", aliveTrusted: true,
		portalKind: captivePortalWhitelist,
		dnsServers: []string{"192.0.2.53"}, sourceIP: "192.0.2.10",
	}
	cw.changeNetwork("192.0.2.9", "eth", false)
	if cw.aliveTrusted {
		t.Fatal("network change did not reset liveness trust")
	}
	if cw.portalKind != captivePortalSilent || cw.dnsServers != nil || cw.sourceIP != "" {
		t.Fatalf("network change left portal/DNS state: kind=%v servers=%v source=%q", cw.portalKind, cw.dnsServers, cw.sourceIP)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("alive after network change = %v, want wait (stale workers)", action)
	}
}

func TestCaptiveOpenNetworkRecapturesAfterThreeDeadTicks(t *testing.T) {
	cw := &captiveWatcher{
		openKnown:   true,
		probePaused: true,
		nextProbe:   time.Now().Add(time.Hour),
		unknownTry:  2,
	}
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if action := cw.observeTunnelLocked(false); action != captiveTunnelMaintainOpen {
			t.Fatalf("dead tick %d action = %v, want maintainOpen", tick, action)
		}
		if !cw.openKnown || !cw.probePaused {
			t.Fatalf("dead tick %d reopened state too early", tick)
		}
	}
	if action := cw.observeTunnelLocked(false); action != captiveTunnelRecapture {
		t.Fatalf("third dead tick action = %v, want recapture", action)
	}
	if cw.openKnown || cw.probePaused || !cw.nextProbe.IsZero() || cw.unknownTry != 0 {
		t.Fatalf("recapture state = open=%v paused=%v next=%v attempts=%d",
			cw.openKnown, cw.probePaused, cw.nextProbe, cw.unknownTry)
	}
	if cw.deadTicks != 0 {
		t.Fatalf("recapture left dead streak %d", cw.deadTicks)
	}

	// Reopened state still requires two live ticks before finishOpen.
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
		t.Fatalf("first alive after recapture = %v, want wait", action)
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelFinishOpen {
		t.Fatalf("second alive after recapture = %v, want finishOpen", action)
	}
}

func TestCaptiveOpenDeadStreakResetsOnAliveTick(t *testing.T) {
	cw := &captiveWatcher{openKnown: true, probePaused: true}
	cw.observeTunnelLocked(false)
	cw.observeTunnelLocked(false)
	if action := cw.observeTunnelLocked(true); action != captiveTunnelMaintainOpen {
		t.Fatalf("alive tick action = %v, want maintainOpen", action)
	}
	if cw.deadTicks != 0 {
		t.Fatalf("alive tick did not reset dead streak: %d", cw.deadTicks)
	}
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if action := cw.observeTunnelLocked(false); action != captiveTunnelMaintainOpen {
			t.Fatalf("new dead streak tick %d action = %v", tick, action)
		}
	}
	if action := cw.observeTunnelLocked(false); action != captiveTunnelRecapture {
		t.Fatalf("new third dead tick action = %v, want recapture", action)
	}
}

func TestLoopbackOnlyDNSCaptureRejected(t *testing.T) {
	for _, cfg := range []interfaceDNSConfig{
		{source: "static", servers: []string{"127.0.0.1"}},
		{source: "dhcp", servers: []string{"::1"}},
	} {
		if !loopbackOnlyDNS(cfg) {
			t.Fatalf("loopbackOnlyDNS(%+v) = false", cfg)
		}
	}
	for _, cfg := range []interfaceDNSConfig{
		{source: "static", servers: []string{"192.0.2.53"}},
		{source: "static", servers: []string{"127.0.0.1", "192.0.2.53"}},
		{source: "dhcp", servers: nil},
	} {
		if loopbackOnlyDNS(cfg) {
			t.Fatalf("loopbackOnlyDNS(%+v) = true", cfg)
		}
	}
}

func TestCaptivePortalLaunchRejectsStaleGeneration(t *testing.T) {
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "test0", generation: 4,
		active: true, stopCh: make(chan struct{}),
	}
	if !cw.portalLaunchCurrent(cw.gw, cw.iface, 4) {
		t.Fatal("current portal launch rejected")
	}
	if cw.portalLaunchCurrent(cw.gw, cw.iface, 3) {
		t.Fatal("stale portal launch accepted")
	}
	cw.active = false
	if cw.portalLaunchCurrent(cw.gw, cw.iface, 4) {
		t.Fatal("inactive portal launch accepted")
	}
}

func TestCaptivePortalKindFromResults(t *testing.T) {
	ncsi := captiveProbeResult{verdict: captiveOpen}
	confirmSilent := captiveProbeResult{confirm: true, verdict: captiveUnknown}
	redirect := captiveProbeResult{verdict: captivePortal, location: "https://portal.example.com/login"}
	hijackWithoutURL := captiveProbeResult{verdict: captivePortal}

	cases := []struct {
		name    string
		verdict captiveVerdict
		results []captiveProbeResult
		want    captivePortalKind
	}{
		{"whitelist", captivePortal, []captiveProbeResult{ncsi, confirmSilent}, captivePortalWhitelist},
		{"redirect", captivePortal, []captiveProbeResult{redirect}, captivePortalRedirect},
		{"hijack is still an answered portal", captivePortal, []captiveProbeResult{hijackWithoutURL}, captivePortalRedirect},
		{"silent", captiveUnknown, nil, captivePortalSilent},
		{"open", captiveOpen, []captiveProbeResult{ncsi}, captivePortalSilent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := captivePortalKindFromResults(tc.verdict, tc.results); got != tc.want {
				t.Fatalf("kind = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCaptiveWhitelistDoesNotExitOnLiveTunnel(t *testing.T) {
	cw := &captiveWatcher{
		active: true, portalKind: captivePortalWhitelist, aliveTrusted: true,
	}
	// Первый тик — ожидание; второй возвращает whitelistAlive: портал сохранён
	// (openKnown не взводится), но tick обязан вернуть DNS в туннель.
	for tick := 1; tick < captiveOpenAliveTicks; tick++ {
		if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
			t.Fatalf("whitelist alive tick %d action = %v, want wait", tick, action)
		}
	}
	if action := cw.observeTunnelLocked(true); action != captiveTunnelWhitelistAlive {
		t.Fatalf("whitelist alive tick %d action = %v, want whitelistAlive", captiveOpenAliveTicks, action)
	}
	if !cw.active || cw.openKnown {
		t.Fatalf("live tunnel cleared whitelist: active=%v open=%v", cw.active, cw.openKnown)
	}
}

func TestCaptiveRedirectAndSilentExitOnLiveTunnel(t *testing.T) {
	for _, kind := range []captivePortalKind{captivePortalRedirect, captivePortalSilent} {
		cw := &captiveWatcher{active: true, portalKind: kind, aliveTrusted: true}
		if action := cw.observeTunnelLocked(true); action != captiveTunnelWait {
			t.Fatalf("kind %v first alive action = %v, want wait", kind, action)
		}
		if action := cw.observeTunnelLocked(true); action != captiveTunnelFinishOpen {
			t.Fatalf("kind %v second alive action = %v, want finishOpen", kind, action)
		}
	}
}

func TestCaptiveDNSUpstreamSnapshot(t *testing.T) {
	alive := false
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "test0",
		dnsServers: []string{"192.0.2.53"}, sourceIP: "192.0.2.10",
		tunnelAlive: func() bool { return alive },
		stopCh:      make(chan struct{}),
	}
	active, servers, sourceIP := cw.captiveDNSUpstream()
	if !active || sourceIP != "192.0.2.10" || len(servers) != 1 || servers[0] != "192.0.2.53" {
		t.Fatalf("dead unknown snapshot = active=%v servers=%v source=%q", active, servers, sourceIP)
	}
	servers[0] = "198.51.100.53"
	_, servers, _ = cw.captiveDNSUpstream()
	if servers[0] != "192.0.2.53" {
		t.Fatalf("snapshot shares DNS slice: %v", servers)
	}

	alive = true
	if active, _, _ := cw.captiveDNSUpstream(); active {
		t.Fatal("network DNS remained active with a live tunnel")
	}
	alive = false
	cw.openKnown = true
	if active, _, _ := cw.captiveDNSUpstream(); active {
		t.Fatal("network DNS remained active on an open network")
	}
}

func TestNormalizeCaptiveEntryURL(t *testing.T) {
	if got, ok := normalizeCaptiveEntryURL("  https://portal.example.com/login?a=b  "); !ok || got != "https://portal.example.com/login?a=b" {
		t.Fatalf("valid URL = %q, %v", got, ok)
	}
	for _, raw := range []string{
		"", "ftp://portal.example.com/", "//portal.example.com/login",
		"http://portal.example.com/\r\nURL=http://evil.example.com/",
	} {
		if got, ok := normalizeCaptiveEntryURL(raw); ok {
			t.Fatalf("invalid URL %q accepted as %q", raw, got)
		}
	}
}

func TestStopCaptiveWatcherDoesNotWaitForInflightProbe(t *testing.T) {
	cw := &captiveWatcher{
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}), // deliberately never closed: probe is still in flight
		routes:    make(map[string]string),
		nrptRules: make(map[string]string),
	}
	captiveMu.Lock()
	previous := activeCaptive
	activeCaptive = cw
	captiveMu.Unlock()
	defer func() {
		captiveMu.Lock()
		activeCaptive = previous
		captiveMu.Unlock()
	}()

	returned := make(chan struct{})
	go func() {
		StopCaptiveWatcher()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("StopCaptiveWatcher waited for doneCh")
	}
	select {
	case <-cw.stopCh:
	default:
		t.Fatal("watcher stop channel was not closed")
	}
	if current := currentCaptiveWatcher(); current != nil {
		t.Fatalf("watcher still registered: %p", current)
	}
}

func TestCaptiveWhitelistRequiresConfirmationBeforeEntering(t *testing.T) {
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "test0", generation: 1,
		openKnown: true, openWaitingTunnel: true, probePaused: true,
		stopCh: make(chan struct{}),
	}
	t0 := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)

	// Первое подозрение на whitelist-портал (напр. разовый сбой DNS confirm-хоста)
	// не включает captive-режим, а ставит перепроверку через captiveUnknownRetryBase.
	enter, resolved, streak := cw.decidePortalTransitionLocked(captivePortalWhitelist, t0)
	if enter || resolved != captivePortalSilent || streak != 1 {
		t.Fatalf("1st whitelist suspect = (enter=%v, resolved=%v, streak=%d), want (false, silent, 1)", enter, resolved, streak)
	}
	if cw.active || cw.openKnown || cw.openWaitingTunnel || cw.probePaused || !cw.nextProbe.Equal(t0.Add(captiveUnknownRetryBase)) {
		t.Fatalf("unexpected state after 1st suspect: active=%v open=%v waiting=%v paused=%v next=%v",
			cw.active, cw.openKnown, cw.openWaitingTunnel, cw.probePaused, cw.nextProbe)
	}

	// Второе подряд попадание подтверждает whitelist-портал и разрешает вход.
	enter, resolved, streak = cw.decidePortalTransitionLocked(captivePortalWhitelist, t0.Add(captiveUnknownRetryBase))
	if !enter || resolved != captivePortalWhitelist || streak != 2 {
		t.Fatalf("2nd whitelist suspect = (enter=%v, resolved=%v, streak=%d), want (true, whitelist, 2)", enter, resolved, streak)
	}

	// Прямой перехват/редирект входит в captive-режим сразу с первого раза и сбрасывает streak.
	cw2 := &captiveWatcher{whitelistStreak: 1, stopCh: make(chan struct{})}
	enter, resolved, streak = cw2.decidePortalTransitionLocked(captivePortalRedirect, t0)
	if !enter || resolved != captivePortalRedirect || streak != 0 {
		t.Fatalf("redirect transition = (enter=%v, resolved=%v, streak=%d), want (true, redirect, 0)", enter, resolved, streak)
	}
}

func TestCaptiveOpenWaitingTunnelUsesCalmThresholdWithoutDNSOverride(t *testing.T) {
	cw := &captiveWatcher{
		openKnown:         true,
		openWaitingTunnel: true,
		probePaused:       true,
		stopCh:            make(chan struct{}),
	}
	// Пока туннель ещё не поднимался и DNS сети не подменён на 127.0.0.1,
	// ждём captiveOpenWaitingDeadTicks (60 с), а не 3 тика (9 с).
	for tick := 1; tick < captiveOpenWaitingDeadTicks; tick++ {
		if action := cw.observeTunnelWithDNSLocked(false, false); action != captiveTunnelMaintainOpen {
			t.Fatalf("waiting dead tick %d = %v, want maintainOpen", tick, action)
		}
	}
	if action := cw.observeTunnelWithDNSLocked(false, false); action != captiveTunnelRecapture {
		t.Fatalf("waiting dead tick %d = %v, want recapture", captiveOpenWaitingDeadTicks, action)
	}
	if cw.openKnown || cw.openWaitingTunnel {
		t.Fatalf("recapture left open=%v waiting=%v", cw.openKnown, cw.openWaitingTunnel)
	}

	// Если DNS уже подменён на локальный прокси — быстрый recapture за 3 тика.
	cw2 := &captiveWatcher{
		openKnown:         true,
		openWaitingTunnel: true,
		probePaused:       true,
		stopCh:            make(chan struct{}),
	}
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if action := cw2.observeTunnelWithDNSLocked(false, true); action != captiveTunnelMaintainOpen {
			t.Fatalf("dnsOverridden dead tick %d = %v, want maintainOpen", tick, action)
		}
	}
	if action := cw2.observeTunnelWithDNSLocked(false, true); action != captiveTunnelRecapture {
		t.Fatalf("dnsOverridden dead tick %d = %v, want recapture", captiveOpenDeadTicks, action)
	}

	// Как только туннель хоть раз стал живым, режим ожидания снимается и
	// последующее падение снова ловится за 3 тика.
	cw3 := &captiveWatcher{
		openKnown:         true,
		openWaitingTunnel: true,
		aliveTrusted:      true,
		probePaused:       true,
		stopCh:            make(chan struct{}),
	}
	if action := cw3.observeTunnelWithDNSLocked(true, false); action != captiveTunnelMaintainOpen {
		t.Fatalf("alive tick = %v, want maintainOpen", action)
	}
	if cw3.openWaitingTunnel {
		t.Fatal("alive tick must clear openWaitingTunnel")
	}
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if action := cw3.observeTunnelWithDNSLocked(false, false); action != captiveTunnelMaintainOpen {
			t.Fatalf("post-alive dead tick %d = %v, want maintainOpen", tick, action)
		}
	}
	if action := cw3.observeTunnelWithDNSLocked(false, false); action != captiveTunnelRecapture {
		t.Fatalf("post-alive dead tick %d = %v, want recapture", captiveOpenDeadTicks, action)
	}
}

func TestCaptiveRemoveProbeRoutesRejectsStaleGeneration(t *testing.T) {
	prevDel := captiveRouteDeleteViaFn
	t.Cleanup(func() { captiveRouteDeleteViaFn = prevDel })
	var deleted []string
	captiveRouteDeleteViaFn = func(cidr, gw string) {
		deleted = append(deleted, cidr+" via "+gw)
	}

	cw := &captiveWatcher{
		generation: 2,
		routes:     map[string]string{"198.51.100.1": "192.0.2.2"},
		stopCh:     make(chan struct{}),
	}
	// Старая эпоха не должна удалять маршруты новой эпохи.
	cw.removeProbeRoutes(map[string]struct{}{}, 1)
	if _, ok := cw.routes["198.51.100.1"]; !ok || len(deleted) != 0 {
		t.Fatalf("stale generation deleted route of newer generation: routes=%v deleted=%v", cw.routes, deleted)
	}
	cw.removeProbeRoutes(map[string]struct{}{}, 2)
	if len(cw.routes) != 0 || len(deleted) != 1 || deleted[0] != "198.51.100.1/32 via 192.0.2.2" {
		t.Fatalf("current generation did not remove probe route via recorded gw: routes=%v deleted=%v", cw.routes, deleted)
	}
}

func TestCaptiveTickKeepsWhitelistConfirmationProbeWhenTunnelAlive(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "test0", generation: 1,
		aliveTrusted: true,
		stopCh:       make(chan struct{}),
	}

	// 1. Первая whitelist-проба откладывает вход и назначает повтор через 5 с.
	enter, _, streak := cw.decidePortalTransitionLocked(captivePortalWhitelist, t0)
	if enter || streak != 1 {
		t.Fatalf("1st whitelist = (enter=%v, streak=%d), want (false, 1)", enter, streak)
	}

	// 2. За время ожидания воркеры ожили на 2 доверенных тика: tickDecisionLocked
	// не должен вызывать finishOpen и сбрасывать whitelistStreak.
	act1, probe1 := cw.tickDecisionLocked(true, false, t0.Add(1*time.Second))
	if act1 != captiveTunnelWait || probe1 {
		t.Fatalf("live tick 1 = (action=%v, probe=%v), want (wait, false)", act1, probe1)
	}
	act2, probe2 := cw.tickDecisionLocked(true, false, t0.Add(3*time.Second))
	if act2 != captiveTunnelWhitelistAlive || probe2 {
		t.Fatalf("live tick 2 = (action=%v, probe=%v), want (whitelistAlive, false)", act2, probe2)
	}
	if cw.openKnown || cw.probePaused || cw.whitelistStreak != 1 {
		t.Fatalf("live ticks cancelled whitelist confirmation: open=%v paused=%v streak=%d",
			cw.openKnown, cw.probePaused, cw.whitelistStreak)
	}

	// 3. Когда наступает t0+5s при живых воркерах, запланированная проба
	// обязательно запускается (и на 1-м, и на 2-м тике — в частности при whitelistAlive).
	act3, probe3 := cw.tickDecisionLocked(true, false, t0.Add(captiveUnknownRetryBase))
	if act3 != captiveTunnelWait || !probe3 {
		t.Fatalf("due live tick 3 = (action=%v, probe=%v), want (wait, true)", act3, probe3)
	}
	// Если due совпал прямо с 2-м живым тиком (captiveTunnelWhitelistAlive) —
	// runProbe всё равно обязан быть true.
	act4, probe4 := cw.tickDecisionLocked(true, false, t0.Add(captiveUnknownRetryBase+time.Second))
	if act4 != captiveTunnelWhitelistAlive || !probe4 {
		t.Fatalf("due live tick 4 = (action=%v, probe=%v), want (whitelistAlive, true)", act4, probe4)
	}

	// 4. Вторая whitelist-проба подтверждает sticky whitelist-портал.
	enter2, resolved2, streak2 := cw.decidePortalTransitionLocked(captivePortalWhitelist, t0.Add(captiveUnknownRetryBase+time.Second))
	if !enter2 || resolved2 != captivePortalWhitelist || streak2 != 2 {
		t.Fatalf("2nd whitelist = (enter=%v, resolved=%v, streak=%d), want (true, whitelist, 2)", enter2, resolved2, streak2)
	}
}

func TestCaptiveEverAlivePreservesFastRecaptureAfterOpenProbe(t *testing.T) {
	alive := true
	cw := &captiveWatcher{
		gw: "192.0.2.1", iface: "test0", generation: 1,
		openKnown:    true,
		aliveTrusted: true,
		probePaused:  true,
		tunnelAlive:  func() bool { return alive },
		stopCh:       make(chan struct{}),
		routes:       make(map[string]string),
		nrptRules:    make(map[string]string),
	}

	// 1. Туннель был жив на этой сети → everAlive=true.
	if act := cw.observeTunnelWithDNSLocked(true, false); act != captiveTunnelMaintainOpen {
		t.Fatalf("live tick = %v, want maintainOpen", act)
	}
	if !cw.everAlive {
		t.Fatal("trusted live tick must set everAlive")
	}

	// 2. Туннель упал → через 3 тика recapture.
	alive = false
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if act := cw.observeTunnelWithDNSLocked(false, false); act != captiveTunnelMaintainOpen {
			t.Fatalf("dead tick %d = %v, want maintainOpen", tick, act)
		}
	}
	if act := cw.observeTunnelWithDNSLocked(false, false); act != captiveTunnelRecapture {
		t.Fatalf("3rd dead tick = %v, want recapture", act)
	}

	// 3. HTTP-проба подтвердила open при всё ещё мёртвых воркерах:
	// everAlive сохранён, поэтому openWaitingTunnel остаётся false.
	cw.finishOpen(cw.gw, cw.iface, cw.generation, true, "успешный зонд")
	if !cw.openKnown || cw.openWaitingTunnel || !cw.everAlive {
		t.Fatalf("after open probe on formerly-live network: open=%v waiting=%v everAlive=%v",
			cw.openKnown, cw.openWaitingTunnel, cw.everAlive)
	}

	// 4. При физическом DNS (dnsOverridden=false) следующая перепроверка снова за 3 тика (9 с).
	for tick := 1; tick < captiveOpenDeadTicks; tick++ {
		if act := cw.observeTunnelWithDNSLocked(false, false); act != captiveTunnelMaintainOpen {
			t.Fatalf("post-probe dead tick %d = %v, want maintainOpen", tick, act)
		}
	}
	if act := cw.observeTunnelWithDNSLocked(false, false); act != captiveTunnelRecapture {
		t.Fatalf("post-probe 3rd dead tick = %v, want recapture (9s)", act)
	}

	// 5. Смена сети сбрасывает everAlive — на новой сети снова действует спокойное окно 60 с.
	cw.changeNetwork("192.0.2.9", "test0", false)
	if cw.everAlive {
		t.Fatal("changeNetwork must reset everAlive")
	}
	cw.finishOpen(cw.gw, cw.iface, cw.generation, true, "успешный зонд")
	if !cw.openWaitingTunnel {
		t.Fatal("fresh network open probe before tunnel alive must set openWaitingTunnel")
	}
}

func TestCaptiveRouteCleanupSerializedWithConcurrentAdd(t *testing.T) {
	prevAdd := captiveRouteAddFn
	prevDel := captiveRouteDeleteViaFn
	prevFlush := flushSystemDNSCacheFn
	t.Cleanup(func() {
		captiveRouteAddFn = prevAdd
		captiveRouteDeleteViaFn = prevDel
		flushSystemDNSCacheFn = prevFlush
	})
	flushSystemDNSCacheFn = func() {}

	const targetIP = "198.51.100.7"
	const targetCIDR = targetIP + "/32"

	// Subtest 1: removeProbeRoutes (gen 1) paused mid-delete vs concurrent
	// changeNetwork + addAllowRoute (gen 2, same IP, new gateway).
	t.Run("removeProbeRoutes_vs_new_epoch_add", func(t *testing.T) {
		var mu sync.Mutex
		installed := map[string]string{targetCIDR: "192.0.2.1"}
		var ops []string
		delEntered := make(chan struct{}, 1)
		delRelease := make(chan struct{})

		captiveRouteAddFn = func(cidr, gw string) bool {
			mu.Lock()
			installed[cidr] = gw
			ops = append(ops, "add:"+cidr+"@"+gw)
			mu.Unlock()
			return true
		}
		captiveRouteDeleteViaFn = func(cidr, gw string) {
			select {
			case delEntered <- struct{}{}:
			default:
			}
			<-delRelease
			mu.Lock()
			if installed[cidr] == gw {
				delete(installed, cidr)
			}
			ops = append(ops, "del:"+cidr+"@"+gw)
			mu.Unlock()
		}

		cw := &captiveWatcher{
			gw: "192.0.2.1", iface: "eth0", generation: 1,
			routes:    map[string]string{targetIP: "192.0.2.1"},
			nrptRules: make(map[string]string),
			stopCh:    make(chan struct{}),
		}

		remDone := make(chan struct{})
		go func() {
			cw.removeProbeRoutes(map[string]struct{}{}, 1)
			close(remDone)
		}()
		select {
		case <-delEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("removeProbeRoutes did not enter delete")
		}

		// Пока removeProbeRoutes держит старое удаление, приходит смена сети и
		// добавление того же IP на новом шлюзе — они обязаны дождаться конца del.
		changeDone := make(chan struct{})
		go func() {
			cw.changeNetwork("192.0.2.2", "eth1", false)
			cw.addAllowRoute(targetIP, "192.0.2.2", 2)
			close(changeDone)
		}()
		// Даём changeNetwork дойти до captiveRouteOpMu.
		time.Sleep(25 * time.Millisecond)
		close(delRelease)

		<-remDone
		<-changeDone

		mu.Lock()
		gotGW := installed[targetCIDR]
		gotOps := append([]string(nil), ops...)
		mu.Unlock()
		if gotGW != "192.0.2.2" {
			t.Fatalf("new epoch route lost: installed[%s]=%q ops=%v", targetCIDR, gotGW, gotOps)
		}
		if len(gotOps) != 2 || gotOps[0] != "del:"+targetCIDR+"@192.0.2.1" || gotOps[1] != "add:"+targetCIDR+"@192.0.2.2" {
			t.Fatalf("unexpected op order: %v", gotOps)
		}
	})

	// Subtest 2: old watcher clearAllow paused mid-delete vs new watcher addAllowRoute
	// for the SAME IP and SAME gateway.
	t.Run("clearAllow_vs_restarted_watcher_same_gw", func(t *testing.T) {
		var mu sync.Mutex
		installed := map[string]string{targetCIDR: "192.0.2.1"}
		var ops []string
		delEntered := make(chan struct{}, 1)
		delRelease := make(chan struct{})

		captiveRouteAddFn = func(cidr, gw string) bool {
			mu.Lock()
			installed[cidr] = gw
			ops = append(ops, "add:"+cidr+"@"+gw)
			mu.Unlock()
			return true
		}
		captiveRouteDeleteViaFn = func(cidr, gw string) {
			select {
			case delEntered <- struct{}{}:
			default:
			}
			<-delRelease
			mu.Lock()
			if installed[cidr] == gw {
				delete(installed, cidr)
			}
			ops = append(ops, "del:"+cidr+"@"+gw)
			mu.Unlock()
		}

		oldCW := &captiveWatcher{
			gw: "192.0.2.1", iface: "eth0", generation: 1,
			routes:    map[string]string{targetIP: "192.0.2.1"},
			nrptRules: make(map[string]string),
			stopCh:    make(chan struct{}),
		}
		newCW := &captiveWatcher{
			gw: "192.0.2.1", iface: "eth0", generation: 1,
			routes:    make(map[string]string),
			nrptRules: make(map[string]string),
			stopCh:    make(chan struct{}),
		}

		clearDone := make(chan struct{})
		go func() {
			oldCW.clearAllow()
			close(clearDone)
		}()
		select {
		case <-delEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("clearAllow did not enter delete")
		}

		addDone := make(chan struct{})
		go func() {
			newCW.addAllowRoute(targetIP, "192.0.2.1", 1)
			close(addDone)
		}()
		time.Sleep(25 * time.Millisecond)
		close(delRelease)

		<-clearDone
		<-addDone

		mu.Lock()
		gotGW := installed[targetCIDR]
		gotOps := append([]string(nil), ops...)
		mu.Unlock()
		if gotGW != "192.0.2.1" {
			t.Fatalf("new watcher route deleted by delayed old clearAllow: installed=%q ops=%v", gotGW, gotOps)
		}
		if len(gotOps) != 2 || gotOps[0] != "del:"+targetCIDR+"@192.0.2.1" || gotOps[1] != "add:"+targetCIDR+"@192.0.2.1" {
			t.Fatalf("unexpected op order: %v", gotOps)
		}
	})

	// Subtest 3: addAllowRoute paused mid-add when watcher is stopped — stale rollback
	// deletes via exact old gateway before a new watcher can add the same IP.
	t.Run("stale_add_rollback_serialized", func(t *testing.T) {
		var mu sync.Mutex
		installed := map[string]string{}
		var ops []string
		addEntered := make(chan struct{}, 1)
		addRelease := make(chan struct{})
		var firstAdd atomic.Bool

		captiveRouteAddFn = func(cidr, gw string) bool {
			if firstAdd.CompareAndSwap(false, true) {
				addEntered <- struct{}{}
				<-addRelease
			}
			mu.Lock()
			installed[cidr] = gw
			ops = append(ops, "add:"+cidr+"@"+gw)
			mu.Unlock()
			return true
		}
		captiveRouteDeleteViaFn = func(cidr, gw string) {
			mu.Lock()
			if installed[cidr] == gw {
				delete(installed, cidr)
			}
			ops = append(ops, "del:"+cidr+"@"+gw)
			mu.Unlock()
		}

		oldCW := &captiveWatcher{
			gw: "192.0.2.1", iface: "eth0", generation: 1,
			routes:    make(map[string]string),
			nrptRules: make(map[string]string),
			stopCh:    make(chan struct{}),
		}
		newCW := &captiveWatcher{
			gw: "192.0.2.2", iface: "eth1", generation: 1,
			routes:    make(map[string]string),
			nrptRules: make(map[string]string),
			stopCh:    make(chan struct{}),
		}

		oldAddDone := make(chan bool, 1)
		go func() {
			oldAddDone <- oldCW.addAllowRoute(targetIP, "192.0.2.1", 1)
		}()
		select {
		case <-addEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("old addAllowRoute did not start")
		}

		// Пока old add в полёте, старый вотчер останавливается, а новый сразу добавляет тот же IP.
		oldCW.mu.Lock()
		close(oldCW.stopCh)
		oldCW.mu.Unlock()

		newAddDone := make(chan bool, 1)
		go func() {
			newAddDone <- newCW.addAllowRoute(targetIP, "192.0.2.2", 1)
		}()
		time.Sleep(25 * time.Millisecond)
		close(addRelease)

		if ok := <-oldAddDone; ok {
			t.Fatal("stopped watcher addAllowRoute must return false and roll back")
		}
		if ok := <-newAddDone; !ok {
			t.Fatal("new watcher addAllowRoute must succeed")
		}

		mu.Lock()
		gotGW := installed[targetCIDR]
		gotOps := append([]string(nil), ops...)
		mu.Unlock()
		if gotGW != "192.0.2.2" {
			t.Fatalf("new watcher route lost after stale rollback: installed=%q ops=%v", gotGW, gotOps)
		}
		want := []string{
			"add:" + targetCIDR + "@192.0.2.1",
			"del:" + targetCIDR + "@192.0.2.1",
			"add:" + targetCIDR + "@192.0.2.2",
		}
		if len(gotOps) != len(want) || gotOps[0] != want[0] || gotOps[1] != want[1] || gotOps[2] != want[2] {
			t.Fatalf("unexpected op order: got %v, want %v", gotOps, want)
		}
	})
}

func TestResolveDomainANonZeroIDAndUDPRetry(t *testing.T) {
	// 1. Первую датаграмму теряем, перед правильным ответом подкидываем чужой ID —
	// второй запрос должен вернуть 192.0.2.42 с ненулевым Transaction ID.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var seen atomic.Int32
	var zeroID atomic.Bool
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			id := binary.BigEndian.Uint16(buf[:2])
			if id == 0 {
				zeroID.Store(true)
			}
			if seen.Add(1) == 1 {
				// Имитируем потерю первого UDP-пакета.
				continue
			}
			// Сначала пакет с чужим ID, затем корректный ответ с matching ID.
			wrong := makeFakeDNSAResponse(buf[:n], id^0xFFFF, [4]byte{198, 51, 100, 99})
			_, _ = pc.WriteTo(wrong, addr)
			good := makeFakeDNSAResponse(buf[:n], id, [4]byte{192, 0, 2, 42})
			_, _ = pc.WriteTo(good, addr)
		}
	}()

	ips, err := resolveDomainAAddr(context.Background(), "probe.example", pc.LocalAddr().String(), "", 2, 120*time.Millisecond)
	if err != nil {
		t.Fatalf("resolveDomainAAddr failed after UDP retry: %v", err)
	}
	if zeroID.Load() {
		t.Fatal("DNS query used Transaction ID 0")
	}
	if seen.Load() != 2 {
		t.Fatalf("expected 2 UDP queries (1 retry), got %d", seen.Load())
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.42" {
		t.Fatalf("unexpected IPs: %v", ips)
	}

	// 2. NXDOMAIN не ретраится.
	pcNX, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pcNX.Close()
	var nxSeen atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pcNX.ReadFrom(buf)
			if err != nil {
				return
			}
			nxSeen.Add(1)
			resp := append([]byte(nil), buf[:n]...)
			resp[2] = 0x81
			resp[3] = 0x83 // RCODE=3 (NXDOMAIN)
			_, _ = pcNX.WriteTo(resp, addr)
		}
	}()
	if _, err := resolveDomainAAddr(context.Background(), "missing.example", pcNX.LocalAddr().String(), "", 2, 120*time.Millisecond); err == nil {
		t.Fatal("expected NXDOMAIN error")
	}
	if nxSeen.Load() != 1 {
		t.Fatalf("NXDOMAIN must not be retried, got %d queries", nxSeen.Load())
	}
}

func makeFakeDNSAResponse(query []byte, id uint16, ip [4]byte) []byte {
	resp := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(resp[0:2], id)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[6:8], 1)
	// Answer: pointer to offset 12 (0xC00C), TYPE=A, CLASS=IN, TTL=60, RDLENGTH=4, IP
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, ip[0], ip[1], ip[2], ip[3])
	return resp
}
