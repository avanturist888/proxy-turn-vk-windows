//go:build windows

package core

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// dnsBackupRec simulates the host for the DNS rollback code: the backup lives
// in a temp dir, adapters exist only in the current map, and every netsh /
// PowerShell / port / adapter-list hook is replaced, so no live adapter,
// %ProgramData% or process is touched. DNS writes fail the test unless
// setAllowed is true.
type dnsBackupRec struct {
	mu         sync.Mutex
	current    map[string]interfaceDNSConfig // adapter → DNS it reports now
	restored   []string
	set        []string
	restoreErr map[string]error
	setErr     error
	setAllowed bool
	onSet      func(iface string)
	adapters   []string
	portBusy   bool
}

func dnsBackupTestEnv(t *testing.T) *dnsBackupRec {
	t.Helper()
	oldPath, oldRestore, oldSet, oldGet := dnsBackupPath, restoreInterfaceDNSFn, setInterfaceDNSFn, getInterfaceDNSConfigFn
	oldList, oldBusy, oldSettle := listPhysicalAdaptersFn, localDNSPortBusyFn, dhcpSettleDelay
	dnsConfigMu.Lock()
	oldShutdown := dnsShuttingDown
	dnsShuttingDown = false
	dnsConfigMu.Unlock()
	dnsProxyMu.Lock()
	oldOrig, oldActive, oldProxy := originalDNSByIf, dnsOverrideActiveByIf, globalDNSProxy
	originalDNSByIf = make(map[string]interfaceDNSConfig)
	dnsOverrideActiveByIf = make(map[string]bool)
	globalDNSProxy = nil
	dnsProxyMu.Unlock()

	dir := t.TempDir()
	dnsBackupPath = filepath.Join(dir, "dns_backup.json")
	dhcpSettleDelay = 0
	rec := &dnsBackupRec{current: map[string]interfaceDNSConfig{}, restoreErr: map[string]error{}}
	restoreInterfaceDNSFn = func(iface string, cfg interfaceDNSConfig) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if err := rec.restoreErr[iface]; err != nil {
			return err
		}
		rec.restored = append(rec.restored, iface)
		rec.current[iface] = cfg
		return nil
	}
	setInterfaceDNSFn = func(iface string, servers []string) error {
		if rec.onSet != nil {
			rec.onSet(iface)
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if !rec.setAllowed {
			t.Errorf("unexpected DNS change on %s: %v", iface, servers)
		}
		if rec.setErr != nil {
			return rec.setErr
		}
		rec.set = append(rec.set, iface)
		rec.current[iface] = interfaceDNSConfig{source: "static", servers: append([]string(nil), servers...)}
		return nil
	}
	getInterfaceDNSConfigFn = func(iface string) (interfaceDNSConfig, error) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		cfg, ok := rec.current[iface]
		if !ok {
			return interfaceDNSConfig{}, errors.New("no such adapter: " + iface)
		}
		return cfg, nil
	}
	listPhysicalAdaptersFn = func() ([]string, error) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return append([]string(nil), rec.adapters...), nil
	}
	localDNSPortBusyFn = func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.portBusy
	}
	t.Cleanup(func() {
		dnsBackupPath, restoreInterfaceDNSFn, setInterfaceDNSFn, getInterfaceDNSConfigFn = oldPath, oldRestore, oldSet, oldGet
		listPhysicalAdaptersFn, localDNSPortBusyFn, dhcpSettleDelay = oldList, oldBusy, oldSettle
		dnsConfigMu.Lock()
		dnsShuttingDown = oldShutdown
		dnsConfigMu.Unlock()
		dnsProxyMu.Lock()
		originalDNSByIf, dnsOverrideActiveByIf, globalDNSProxy = oldOrig, oldActive, oldProxy
		dnsProxyMu.Unlock()
	})
	if !strings.HasPrefix(dnsBackupPath, dir) {
		t.Fatalf("backup path is not isolated: %s", dnsBackupPath)
	}
	return rec
}

func (r *dnsBackupRec) restoredIfaces() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.restored...)
}

func (r *dnsBackupRec) setCurrent(iface string, cfg interfaceDNSConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current[iface] = cfg
}

func mustLoadDNSBackup(t *testing.T) map[string]dnsBackupRecord {
	t.Helper()
	m, err := loadDNSBackup()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func backupFileExists() bool {
	_, err := os.Stat(dnsBackupPath)
	return err == nil
}

var (
	loopback  = []string{"127.0.0.1"}
	loopCfg   = interfaceDNSConfig{source: "static", servers: loopback}
	dhcpWiFi  = interfaceDNSConfig{source: "dhcp", servers: []string{"192.0.2.1"}}
	staticEth = interfaceDNSConfig{source: "static", servers: []string{"192.0.2.53", "198.51.100.53"}}
)

func TestDNSBackupSaveLoadRemove(t *testing.T) {
	dnsBackupTestEnv(t)
	if err := saveDNSBackupEntry("Wi-Fi", dhcpWiFi, loopback); err != nil {
		t.Fatal(err)
	}
	if err := saveDNSBackupEntry("Ethernet", staticEth, []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]dnsBackupRecord{
		"Wi-Fi":    {orig: dhcpWiFi, applied: loopback},
		"Ethernet": {orig: staticEth, applied: []string{"192.0.2.1"}},
	}
	if got := mustLoadDNSBackup(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("loaded %+v, want %+v", got, want)
	}

	for _, bad := range []interfaceDNSConfig{
		{source: "static", servers: loopback},
		{source: "dhcp", servers: loopback},
		{source: "static", servers: nil},
		{source: "other"},
		{source: "static", servers: []string{"not-an-ip"}},
	} {
		if err := saveDNSBackupEntry("Wi-Fi", bad, loopback); err == nil {
			t.Fatalf("saved invalid original %+v", bad)
		}
	}
	if err := saveDNSBackupEntry("Wi-Fi", dhcpWiFi, nil); err == nil {
		t.Fatal("saved an entry without applied servers")
	}
	if got := mustLoadDNSBackup(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("invalid save changed the backup: %+v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(dnsBackupPath), "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	if err := removeDNSBackupEntry("Wi-Fi"); err != nil {
		t.Fatal(err)
	}
	if got := mustLoadDNSBackup(t); !reflect.DeepEqual(got, map[string]dnsBackupRecord{"Ethernet": want["Ethernet"]}) {
		t.Fatalf("after remove: %+v", got)
	}
	if err := removeDNSBackupEntry("Ethernet"); err != nil {
		t.Fatal(err)
	}
	if backupFileExists() {
		t.Fatal("empty backup file was not removed")
	}
	if err := removeDNSBackupEntry("Ethernet"); err != nil {
		t.Fatalf("remove from missing file: %v", err)
	}
}

func TestOverrideBacksUpOriginalBeforeLoopback(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	originalDNSByIf["Wi-Fi"] = dhcpWiFi
	rec.setAllowed = true
	rec.onSet = func(iface string) {
		got, ok := mustLoadDNSBackup(t)[iface]
		if want := (dnsBackupRecord{orig: dhcpWiFi, applied: loopback}); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("backup at override time = %+v (present=%v), want %+v", got, ok, want)
		}
	}
	if !overrideInterfaceDNS("Wi-Fi") {
		t.Fatal("override failed")
	}
	if !dnsOverrideActive("Wi-Fi") {
		t.Fatal("override flag not set")
	}
}

// Without a durable backup the persistent override must not be applied.
func TestOverrideSkippedWhenBackupFails(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	originalDNSByIf["Wi-Fi"] = dhcpWiFi
	// The backup "file" is a directory: every write fails.
	if err := os.Mkdir(dnsBackupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if overrideInterfaceDNS("Wi-Fi") {
		t.Fatal("override reported success without a backup")
	}
	if dnsOverrideActive("Wi-Fi") || len(rec.set) != 0 {
		t.Fatalf("DNS changed without a backup: set=%v", rec.set)
	}
}

func TestRecaptureBacksUpOnlyGatewayOverride(t *testing.T) {
	rec := dnsBackupTestEnv(t)

	// Adapter already has network DNS: nothing is written, no backup entry.
	rec.setCurrent("Wi-Fi", dhcpWiFi)
	recaptureInterfaceDNS("Wi-Fi", "192.0.2.1")
	if backupFileExists() || len(rec.set) != 0 {
		t.Fatalf("backup or DNS change without an override: set=%v", rec.set)
	}
	if !reflect.DeepEqual(originalDNSByIf["Wi-Fi"], dhcpWiFi) {
		t.Fatalf("captured %+v", originalDNSByIf["Wi-Fi"])
	}

	// Empty DHCP answer: the gateway resolver is backed up before it is set.
	empty := interfaceDNSConfig{source: "dhcp"}
	rec.setCurrent("Ethernet", empty)
	rec.setAllowed = true
	rec.onSet = func(iface string) {
		got, ok := mustLoadDNSBackup(t)[iface]
		if want := (dnsBackupRecord{orig: empty, applied: []string{"198.51.100.1"}}); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("backup at gateway override = %+v (present=%v), want %+v", got, ok, want)
		}
	}
	recaptureInterfaceDNS("Ethernet", "198.51.100.1")
	if !reflect.DeepEqual(rec.set, []string{"Ethernet"}) {
		t.Fatalf("set %v", rec.set)
	}

	// A failed backup skips the gateway override.
	rec.onSet = nil
	rec.setCurrent("LAN", empty)
	if err := os.Remove(dnsBackupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dnsBackupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	recaptureInterfaceDNS("LAN", "203.0.113.1")
	if !reflect.DeepEqual(rec.set, []string{"Ethernet"}) {
		t.Fatalf("gateway override applied without a backup: %v", rec.set)
	}
}

func TestRestoreDNSOnShutdown(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	eth := interfaceDNSConfig{source: "static", servers: []string{"192.0.2.53"}}
	for iface, cfg := range map[string]interfaceDNSConfig{"Wi-Fi": dhcpWiFi, "Ethernet": eth} {
		originalDNSByIf[iface] = cfg
		dnsOverrideActiveByIf[iface] = true
		rec.setCurrent(iface, loopCfg)
		if err := saveDNSBackupEntry(iface, cfg, loopback); err != nil {
			t.Fatal(err)
		}
	}
	globalDNSProxy = newDNSProxy([]string{"192.0.2.53"}, "")

	RestoreDNSOnShutdown()

	if got := rec.restoredIfaces(); !reflect.DeepEqual(got, []string{"Ethernet", "Wi-Fi"}) {
		t.Fatalf("restored %v", got)
	}
	if len(originalDNSByIf) != 0 || len(dnsOverrideActiveByIf) != 0 || globalDNSProxy != nil {
		t.Fatalf("state not cleared: orig=%v active=%v proxy=%v", originalDNSByIf, dnsOverrideActiveByIf, globalDNSProxy)
	}
	if backupFileExists() {
		t.Fatal("backup file left after successful restore")
	}

	// Nothing may change adapter DNS after shutdown started. All hooks are
	// stubs, so even a regressed guard cannot reach the host.
	restoredBefore := len(rec.restoredIfaces())
	originalDNSByIf["Wi-Fi"] = dhcpWiFi
	if overrideInterfaceDNS("Wi-Fi") {
		t.Fatal("override applied after shutdown")
	}
	globalDNSProxy = newDNSProxy([]string{"192.0.2.53"}, "")
	cw := &captiveWatcher{gw: "192.0.2.1", iface: "Wi-Fi"}
	cw.applyDNSOverride("192.0.2.1", "Wi-Fi", 0, "test")
	if dnsOverrideActive("Wi-Fi") {
		t.Fatal("captive watcher re-applied the override after shutdown")
	}
	recaptureInterfaceDNSForCaptive("Wi-Fi", "192.0.2.1")
	if !reflect.DeepEqual(originalDNSByIf["Wi-Fi"], dhcpWiFi) {
		t.Fatal("recapture ran after shutdown")
	}
	if backupFileExists() || len(rec.restoredIfaces()) != restoredBefore || len(rec.set) != 0 {
		t.Fatal("DNS or backup changed after shutdown")
	}

	// Idempotent: the second call restores only what is still pending.
	delete(originalDNSByIf, "Wi-Fi")
	RestoreDNSOnShutdown()
	if got := rec.restoredIfaces(); len(got) != 2 {
		t.Fatalf("second call restored again: %v", got)
	}
}

func TestRestoreDNSOnShutdownKeepsFailed(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	rec.restoreErr["Ethernet"] = errors.New("access denied")
	for _, iface := range []string{"Wi-Fi", "Ethernet"} {
		cfg := interfaceDNSConfig{source: "dhcp"}
		originalDNSByIf[iface] = cfg
		dnsOverrideActiveByIf[iface] = true
		if err := saveDNSBackupEntry(iface, cfg, loopback); err != nil {
			t.Fatal(err)
		}
	}
	RestoreDNSOnShutdown()
	if _, ok := originalDNSByIf["Ethernet"]; !ok {
		t.Fatal("failed interface dropped from memory")
	}
	if _, ok := originalDNSByIf["Wi-Fi"]; ok {
		t.Fatal("restored interface kept in memory")
	}
	got := mustLoadDNSBackup(t)
	if _, ok := got["Ethernet"]; !ok || len(got) != 1 {
		t.Fatalf("backup after partial failure: %+v", got)
	}
}

func TestRestoreStaleDNSBackup(t *testing.T) {
	rec := dnsBackupTestEnv(t)

	// Missing and empty files are not an error and change nothing.
	if _, err := RestoreStaleDNSBackup(); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if err := os.WriteFile(dnsBackupPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStaleDNSBackup(); err != nil {
		t.Fatalf("empty file: %v", err)
	}
	if backupFileExists() || len(rec.restoredIfaces()) != 0 {
		t.Fatal("empty backup not cleaned up or restore called")
	}

	// A corrupt file is reported and kept.
	if err := os.WriteFile(dnsBackupPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStaleDNSBackup(); err == nil || !backupFileExists() {
		t.Fatalf("corrupt file: err=%v exists=%v", err, backupFileExists())
	}

	// A loopback original is never restored; failed entries stay; an adapter
	// the operator already repaired is left alone and its entry dropped; a
	// legacy entry without "applied" is restored only over loopback.
	raw := `{"interfaces":{
		"Wi-Fi":{"source":"dhcp","applied":["127.0.0.1"]},
		"Ethernet":{"source":"static","servers":["192.0.2.53"],"applied":["127.0.0.1"]},
		"Loop":{"source":"static","servers":["127.0.0.1"],"applied":["127.0.0.1"]},
		"Repaired":{"source":"dhcp","applied":["127.0.0.1"]},
		"Gateway":{"source":"dhcp","applied":["198.51.100.1"]},
		"Legacy":{"source":"dhcp"},
		"LegacyRepaired":{"source":"dhcp"}}}`
	if err := os.WriteFile(dnsBackupPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"Wi-Fi", "Ethernet", "Loop", "Legacy"} {
		rec.setCurrent(iface, loopCfg)
	}
	rec.setCurrent("Repaired", interfaceDNSConfig{source: "static", servers: []string{"203.0.113.53"}})
	rec.setCurrent("Gateway", interfaceDNSConfig{source: "static", servers: []string{"198.51.100.1"}})
	rec.setCurrent("LegacyRepaired", dhcpWiFi)
	rec.restoreErr["Ethernet"] = errors.New("netsh failed")
	restored, err := RestoreStaleDNSBackup()
	if err == nil || !strings.Contains(err.Error(), "Ethernet") {
		t.Fatalf("error = %v, want Ethernet failure", err)
	}
	if want := []string{"Gateway", "Legacy", "Wi-Fi"}; !reflect.DeepEqual(restored, want) || !reflect.DeepEqual(rec.restoredIfaces(), want) {
		t.Fatalf("restored %v (hook %v), want %v", restored, rec.restoredIfaces(), want)
	}
	if got := rec.current["Repaired"]; !reflect.DeepEqual(got.servers, []string{"203.0.113.53"}) {
		t.Fatalf("repaired adapter overwritten: %+v", got)
	}
	want := map[string]dnsBackupRecord{"Ethernet": {orig: interfaceDNSConfig{source: "static", servers: []string{"192.0.2.53"}}, applied: loopback}}
	if got := mustLoadDNSBackup(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("backup after partial restore: %+v", got)
	}

	// Retry succeeds and removes the file.
	delete(rec.restoreErr, "Ethernet")
	if _, err := RestoreStaleDNSBackup(); err != nil {
		t.Fatal(err)
	}
	if backupFileExists() {
		t.Fatal("backup file left after full restore")
	}
}

// An adapter owned by a live session of this process is not "stale".
func TestRestoreStaleDNSBackupSkipsLiveSession(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	originalDNSByIf["Wi-Fi"] = dhcpWiFi
	rec.setCurrent("Wi-Fi", loopCfg)
	if err := saveDNSBackupEntry("Wi-Fi", dhcpWiFi, loopback); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStaleDNSBackupWithFallback(); err != nil {
		t.Fatal(err)
	}
	if len(rec.restoredIfaces()) != 0 || !backupFileExists() {
		t.Fatalf("live session reverted: %v", rec.restoredIfaces())
	}
}

func TestRestoreStaleDNSBackupWithFallback(t *testing.T) {
	t.Run("backup present: no fallback", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.adapters = []string{"Wi-Fi", "Ethernet"}
		rec.setCurrent("Wi-Fi", loopCfg)
		rec.setCurrent("Ethernet", loopCfg)
		if err := saveDNSBackupEntry("Wi-Fi", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		restored, err := RestoreStaleDNSBackupWithFallback()
		if err != nil || !reflect.DeepEqual(restored, []string{"Wi-Fi"}) {
			t.Fatalf("restored %v, err %v", restored, err)
		}
		if got := rec.current["Wi-Fi"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("Wi-Fi = %+v, want backup original", got)
		}
		if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, loopCfg) {
			t.Fatalf("fallback ran although a backup existed: Ethernet = %+v", got)
		}
	})

	t.Run("no backup: loopback adapters back to DHCP", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.adapters = []string{"Ethernet", "Wi-Fi", "Static", "Gone"}
		rec.setCurrent("Ethernet", loopCfg)
		rec.setCurrent("Wi-Fi", loopCfg)
		rec.setCurrent("Static", staticEth)
		rec.restoreErr["Wi-Fi"] = errors.New("netsh failed")
		restored, err := RestoreStaleDNSBackupWithFallback()
		if !reflect.DeepEqual(restored, []string{"Ethernet"}) {
			t.Fatalf("restored %v", restored)
		}
		if err == nil || !strings.Contains(err.Error(), "Wi-Fi") || !strings.Contains(err.Error(), "Gone") {
			t.Fatalf("error = %v, want Wi-Fi and Gone failures", err)
		}
		if got := rec.current["Ethernet"]; got.source != "dhcp" {
			t.Fatalf("Ethernet = %+v, want DHCP", got)
		}
		if got := rec.current["Static"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("non-loopback adapter changed: %+v", got)
		}
	})

	t.Run("no backup, :53 bound: nothing changes", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.adapters = []string{"Wi-Fi"}
		rec.setCurrent("Wi-Fi", loopCfg)
		rec.portBusy = true
		restored, err := RestoreStaleDNSBackupWithFallback()
		if err != nil || len(restored) != 0 || len(rec.restoredIfaces()) != 0 {
			t.Fatalf("restored %v, err %v", restored, err)
		}
	})

	t.Run("no backup: non-127.0.0.1 loopback untouched", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.adapters = []string{"Wi-Fi"}
		altLoop := interfaceDNSConfig{source: "static", servers: []string{"127.0.0.2"}}
		rec.setCurrent("Wi-Fi", altLoop)
		restored, err := RestoreStaleDNSBackupWithFallback()
		if err != nil || len(restored) != 0 || !reflect.DeepEqual(rec.current["Wi-Fi"], altLoop) {
			t.Fatalf("127.0.0.2 modified: restored=%v err=%v cur=%+v", restored, err, rec.current["Wi-Fi"])
		}
	})
}

func TestOverrideRefusedWithoutValidOriginal(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	rec.setAllowed = true
	rec.setCurrent("Wi-Fi", interfaceDNSConfig{source: "static", servers: nil})
	if overrideInterfaceDNS("Wi-Fi") {
		t.Fatal("override succeeded despite empty static original")
	}
	if len(rec.set) != 0 || backupFileExists() {
		t.Fatalf("unexpected set=%v backup=%v", rec.set, backupFileExists())
	}
}

func TestGatewayToLoopbackFailurePreservesGatewayRecovery(t *testing.T) {
	rec := dnsBackupTestEnv(t)
	rec.setAllowed = true
	gwCfg := interfaceDNSConfig{source: "static", servers: []string{"192.0.2.1"}}
	if err := saveDNSBackupEntry("Wi-Fi", dhcpWiFi, []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	originalDNSByIf["Wi-Fi"] = dhcpWiFi
	rec.setCurrent("Wi-Fi", gwCfg)
	rec.setErr = errors.New("netsh failed")

	if overrideInterfaceDNS("Wi-Fi") {
		t.Fatal("expected override to fail")
	}
	// Simulate restart: in-memory state gone, adapter still on gateway.
	delete(originalDNSByIf, "Wi-Fi")
	restored, err := RestoreStaleDNSBackup()
	if err != nil || !reflect.DeepEqual(restored, []string{"Wi-Fi"}) {
		t.Fatalf("gateway override lost after failed transition: restored=%v err=%v", restored, err)
	}
	if got := rec.current["Wi-Fi"]; got.source != "dhcp" {
		t.Fatalf("Wi-Fi = %+v, want DHCP", got)
	}
}

func TestPartialStaticRestoreCompletedOnRetry(t *testing.T) {
	t.Run("operator edit before restore is not overwritten", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		// Operator manually removed the second server before any restore ran.
		manual := interfaceDNSConfig{source: "static", servers: []string{staticEth.servers[0]}}
		rec.setCurrent("Ethernet", manual)
		restored, err := RestoreStaleDNSBackup()
		if err != nil || len(restored) != 0 || !reflect.DeepEqual(rec.current["Ethernet"], manual) {
			t.Fatalf("operator edit overwritten: restored=%v err=%v cur=%+v", restored, err, rec.current["Ethernet"])
		}
	})

	for _, tc := range []struct {
		name   string
		legacy bool
	}{
		{"modern entry", false},
		{"legacy entry without applied", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := dnsBackupTestEnv(t)
			if tc.legacy {
				raw := `{"interfaces":{"Ethernet":{"source":"static","servers":["192.0.2.53","198.51.100.53"]}}}`
				if err := os.WriteFile(dnsBackupPath, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
				t.Fatal(err)
			}
			rec.setCurrent("Ethernet", loopCfg)
			// First restore writes only server 1 and fails before server 2.
			oldRestore := restoreInterfaceDNSFn
			restoreInterfaceDNSFn = func(iface string, orig interfaceDNSConfig) error {
				rec.setCurrent(iface, interfaceDNSConfig{source: "static", servers: []string{orig.servers[0]}})
				return errors.New("add second server failed")
			}
			if _, err := RestoreStaleDNSBackup(); err == nil {
				t.Fatal("expected first restore to fail")
			}
			restoreInterfaceDNSFn = oldRestore

			// Retry completes the full [1.1.1.1, 8.8.8.8] restore.
			restored, err := RestoreStaleDNSBackup()
			if err != nil || !reflect.DeepEqual(restored, []string{"Ethernet"}) {
				t.Fatalf("partial static restore not retried: restored=%v err=%v", restored, err)
			}
			if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
				t.Fatalf("Ethernet = %+v, want full %+v", got, staticEth)
			}
		})
	}

	t.Run("recapture + connect after partial restore preserves full original", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.setAllowed = true
		if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		rec.setCurrent("Ethernet", loopCfg)
		oldRestore := restoreInterfaceDNSFn
		restoreInterfaceDNSFn = func(iface string, orig interfaceDNSConfig) error {
			rec.setCurrent(iface, interfaceDNSConfig{source: "static", servers: []string{orig.servers[0]}})
			return errors.New("add second server failed")
		}
		_, _ = RestoreStaleDNSBackup()
		restoreInterfaceDNSFn = oldRestore

		// Production connect sequence: recaptureInterfaceDNS then overrideInterfaceDNS.
		recaptureInterfaceDNS("Ethernet", "")
		if got := originalDNSByIf["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("recapture truncated original: %+v, want %+v", got, staticEth)
		}
		if !overrideInterfaceDNS("Ethernet") {
			t.Fatal("override failed")
		}
		if got := originalDNSByIf["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("in-memory original truncated: %+v, want %+v", got, staticEth)
		}
		delete(originalDNSByIf, "Ethernet")
		restored, err := RestoreStaleDNSBackup()
		if err != nil || !reflect.DeepEqual(restored, []string{"Ethernet"}) {
			t.Fatalf("restore after reconnect failed: restored=%v err=%v", restored, err)
		}
		if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("Ethernet = %+v, want full %+v", got, staticEth)
		}
	})

	t.Run("partial shutdown restore is retried on startup", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		originalDNSByIf["Ethernet"] = staticEth
		rec.setCurrent("Ethernet", loopCfg)
		if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		oldRestore := restoreInterfaceDNSFn
		restoreInterfaceDNSFn = func(iface string, orig interfaceDNSConfig) error {
			rec.setCurrent(iface, interfaceDNSConfig{source: "static", servers: []string{orig.servers[0]}})
			return errors.New("add second server failed")
		}
		RestoreDNSOnShutdown()
		restoreInterfaceDNSFn = oldRestore

		// Next startup: in-memory state gone, shutdown flag reset.
		dnsConfigMu.Lock()
		dnsShuttingDown = false
		dnsConfigMu.Unlock()
		delete(originalDNSByIf, "Ethernet")

		restored, err := RestoreStaleDNSBackup()
		if err != nil || !reflect.DeepEqual(restored, []string{"Ethernet"}) {
			t.Fatalf("partial shutdown restore lost on startup: restored=%v err=%v", restored, err)
		}
		if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("Ethernet = %+v, want full %+v", got, staticEth)
		}
	})

	t.Run("failed reconnect after partial restore keeps restoring marker", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		rec.setAllowed = true
		if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		rec.setCurrent("Ethernet", loopCfg)
		oldRestore := restoreInterfaceDNSFn
		restoreInterfaceDNSFn = func(iface string, orig interfaceDNSConfig) error {
			rec.setCurrent(iface, interfaceDNSConfig{source: "static", servers: []string{orig.servers[0]}})
			return errors.New("add second server failed")
		}
		_, _ = RestoreStaleDNSBackup()
		restoreInterfaceDNSFn = oldRestore

		rec.setErr = errors.New("netsh failed")
		recaptureInterfaceDNS("Ethernet", "")
		if overrideInterfaceDNS("Ethernet") {
			t.Fatal("expected override to fail")
		}
		// Simulate process exit after failed reconnect; adapter still has [A].
		delete(originalDNSByIf, "Ethernet")
		restored, err := RestoreStaleDNSBackup()
		if err != nil || !reflect.DeepEqual(restored, []string{"Ethernet"}) {
			t.Fatalf("backup discarded after failed reconnect: restored=%v err=%v", restored, err)
		}
		if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("Ethernet = %+v, want full %+v", got, staticEth)
		}
	})

	t.Run("partial captive static recapture is retried on startup", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		originalDNSByIf["Ethernet"] = staticEth
		dnsOverrideActiveByIf["Ethernet"] = true
		rec.setCurrent("Ethernet", loopCfg)
		if err := saveDNSBackupEntry("Ethernet", staticEth, loopback); err != nil {
			t.Fatal(err)
		}
		oldRestore := restoreInterfaceDNSFn
		restoreInterfaceDNSFn = func(iface string, orig interfaceDNSConfig) error {
			rec.setCurrent(iface, interfaceDNSConfig{source: "static", servers: []string{orig.servers[0]}})
			return errors.New("add second server failed")
		}
		recaptureInterfaceDNSForCaptive("Ethernet", "")
		restoreInterfaceDNSFn = oldRestore

		// Simulate process exit after partial captive restore.
		delete(originalDNSByIf, "Ethernet")
		restored, err := RestoreStaleDNSBackup()
		if err != nil || !reflect.DeepEqual(restored, []string{"Ethernet"}) {
			t.Fatalf("partial captive recapture lost on startup: restored=%v err=%v", restored, err)
		}
		if got := rec.current["Ethernet"]; !reflect.DeepEqual(got, staticEth) {
			t.Fatalf("Ethernet = %+v, want full %+v", got, staticEth)
		}
	})

	t.Run("shutdown skips unchanged static and aborts when backup unwritable", func(t *testing.T) {
		rec := dnsBackupTestEnv(t)
		originalDNSByIf["Ethernet"] = staticEth
		rec.setCurrent("Ethernet", staticEth)
		RestoreDNSOnShutdown()
		if len(rec.restoredIfaces()) != 0 {
			t.Fatalf("unchanged static adapter should not be rewritten: %v", rec.restoredIfaces())
		}

		// Now with loopback active and unwritable backup path: must not call netsh.
		dnsConfigMu.Lock()
		dnsShuttingDown = false
		dnsConfigMu.Unlock()
		originalDNSByIf["Ethernet"] = staticEth
		rec.setCurrent("Ethernet", loopCfg)
		if err := os.Mkdir(dnsBackupPath, 0o700); err != nil {
			t.Fatal(err)
		}
		RestoreDNSOnShutdown()
		if len(rec.restoredIfaces()) != 0 {
			t.Fatalf("restore ran despite unwritable backup: %v", rec.restoredIfaces())
		}
	})
}

func TestVirtualAdapterFilter(t *testing.T) {
	for _, s := range []string{
		"WDTT Wintun Userspace Tunnel", "Tailscale Tailscale Tunnel", "vEthernet (WSL) Hyper-V Virtual Ethernet Adapter",
		"Ethernet 3 Check Point Virtual Network Adapter For Endpoint VPN Client", "wg-turn WireGuard Tunnel",
	} {
		if !virtualAdapter(s) {
			t.Errorf("%q not treated as virtual", s)
		}
	}
	for _, s := range []string{"Wi-Fi Intel(R) Wi-Fi 6 AX201 160MHz", "Ethernet Realtek PCIe GbE Family Controller"} {
		if virtualAdapter(s) {
			t.Errorf("%q treated as virtual", s)
		}
	}
}
