//go:build windows

package core

// Crash-safe rollback of the DNS override.
//
// The 127.0.0.1 override is written by netsh into the persistent adapter
// configuration, while the captured original DNS lives in memory. If the
// process dies before teardown (OS shutdown, update reboot, crash), the
// adapters would keep the loopback resolver forever. Therefore every captured
// original is mirrored to a small JSON file before the override is applied
// (no backup, no override), together with the servers that were written, and
// an entry is removed only after its rollback succeeded. On the next start (or
// via `wdtt restore-dns`) the remaining entries are restored, but only on
// adapters that still carry the written servers: a configuration changed by
// the operator in the meantime is newer and is left alone.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dnsBackupPath is the backup location; tests replace it with a temp file.
var dnsBackupPath = defaultDNSBackupPath()

// Hooks for netsh/PowerShell and host probes; tests replace them so no live
// adapter, port or process is touched.
var (
	restoreInterfaceDNSFn   = restoreInterfaceDNS
	setInterfaceDNSFn       = setInterfaceDNS
	getInterfaceDNSConfigFn = getInterfaceDNSConfig
	listPhysicalAdaptersFn  = listPhysicalIPv4Adapters
	localDNSPortBusyFn      = localDNSPortBusy
	dhcpSettleDelay         = time.Second // the stack applies a DHCP lease asynchronously
)

// dnsShuttingDown is set by RestoreDNSOnShutdown and forbids any further DNS
// change on physical adapters. Guarded by dnsConfigMu.
var dnsShuttingDown bool

// dnsBackupMu serializes read-modify-write of the backup file.
var dnsBackupMu sync.Mutex

func defaultDNSBackupPath() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "WDTT", "dns_backup.json")
}

// dnsBackupRecord is one adapter's original DNS and the servers WDTT wrote
// over it. An empty applied list comes from a legacy file and means 127.0.0.1.
// prevApplied preserves an earlier WDTT override while transitioning (e.g.
// captive gateway -> 127.0.0.1) so a failed or interrupted write still rolls back.
// restoring marks a multi-server static restore that has started so a partial
// failure (server 1 written, server 2 failed) is retried instead of discarded.
type dnsBackupRecord struct {
	orig        interfaceDNSConfig
	applied     []string
	prevApplied []string
	restoring   bool
}

type dnsBackupEntry struct {
	Source      string   `json:"source"`
	Servers     []string `json:"servers,omitempty"`
	Applied     []string `json:"applied,omitempty"`
	PrevApplied []string `json:"prev_applied,omitempty"`
	Restoring   bool     `json:"restoring,omitempty"`
}

type dnsBackupFile struct {
	Interfaces map[string]dnsBackupEntry `json:"interfaces"`
}

// loadDNSBackup returns the saved records; a missing file is an empty set.
func loadDNSBackup() (map[string]dnsBackupRecord, error) {
	data, err := os.ReadFile(dnsBackupPath)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]dnsBackupRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]dnsBackupRecord{}
	if len(strings.TrimSpace(string(data))) == 0 {
		return out, nil
	}
	var f dnsBackupFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", dnsBackupPath, err)
	}
	for iface, e := range f.Interfaces {
		out[iface] = dnsBackupRecord{
			orig:        interfaceDNSConfig{source: e.Source, servers: append([]string(nil), e.Servers...)},
			applied:     append([]string(nil), e.Applied...),
			prevApplied: append([]string(nil), e.PrevApplied...),
			restoring:   e.Restoring,
		}
	}
	return out, nil
}

// writeDNSBackup atomically replaces the backup; an empty set removes the file.
func writeDNSBackup(m map[string]dnsBackupRecord) error {
	if len(m) == 0 {
		if err := os.Remove(dnsBackupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	f := dnsBackupFile{Interfaces: make(map[string]dnsBackupEntry, len(m))}
	for iface, r := range m {
		f.Interfaces[iface] = dnsBackupEntry{
			Source:      r.orig.source,
			Servers:     r.orig.servers,
			Applied:     r.applied,
			PrevApplied: r.prevApplied,
			Restoring:   r.restoring,
		}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(dnsBackupPath)
	if err := ensureDNSBackupDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "dns_backup.*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, dnsBackupPath)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// ensureDNSBackupDir creates the backup directory writable only by SYSTEM and
// administrators (the file is consumed by an elevated process). An existing
// directory is used as is.
func ensureDNSBackupDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return nil
}

// validBackupDNS reports whether cfg is a restorable original DNS config.
// Loopback-only (our own override) is never a valid original.
func validBackupDNS(cfg interfaceDNSConfig) bool {
	if loopbackOnlyDNS(cfg) {
		return false
	}
	switch cfg.source {
	case "dhcp":
	case "static":
		if len(cfg.servers) == 0 {
			return false
		}
	default:
		return false
	}
	for _, s := range cfg.servers {
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil {
			return false
		}
	}
	return true
}

func sameServers(a, b []string) bool {
	return strings.Join(a, ",") == strings.Join(b, ",")
}

// saveDNSBackupEntry durably records the original DNS of iface and the servers
// about to be written over it. It must succeed before the adapter is changed.
func saveDNSBackupEntry(iface string, cfg interfaceDNSConfig, applied []string) error {
	if iface == "" || !validBackupDNS(cfg) {
		return fmt.Errorf("DNS %v (source=%s) не годится как оригинал для %q", cfg.servers, cfg.source, iface)
	}
	if len(applied) == 0 {
		return fmt.Errorf("не указан записываемый DNS для %q", iface)
	}
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	m, err := loadDNSBackup()
	if err != nil {
		return err
	}
	var prevApplied []string
	var prevRestoring bool
	if prev, ok := m[iface]; ok {
		prevRestoring = prev.restoring
		if prev.restoring && isPartialStaticPrefix(cfg, prev.orig) {
			// A prior multi-server static restore failed mid-way and left a
			// prefix on the adapter; keep the full original list instead of
			// replacing it with the truncated capture.
			cfg = prev.orig
		}
		if prev.orig.source == cfg.source &&
			sameServers(prev.orig.servers, cfg.servers) &&
			sameServers(prev.applied, applied) &&
			len(prev.prevApplied) == 0 && !prev.restoring {
			return nil
		}
		if len(prev.applied) > 0 && !sameServers(prev.applied, applied) {
			prevApplied = append([]string(nil), prev.applied...)
		} else if len(prev.prevApplied) > 0 {
			prevApplied = append([]string(nil), prev.prevApplied...)
		}
	}
	m[iface] = dnsBackupRecord{
		orig:        interfaceDNSConfig{source: cfg.source, servers: append([]string(nil), cfg.servers...)},
		applied:     append([]string(nil), applied...),
		prevApplied: prevApplied,
		restoring:   prevRestoring,
	}
	return writeDNSBackup(m)
}

// markDNSBackupRestoring durably persists restoring=true before a multi-server
// static restore starts so a partial failure is retried on startup instead of
// discarded as an operator edit. Returns an error if the marker cannot be saved.
func markDNSBackupRestoring(iface string, orig interfaceDNSConfig) error {
	if orig.source != "static" || len(orig.servers) <= 1 {
		return nil
	}
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	m, err := loadDNSBackup()
	if err != nil {
		return err
	}
	if r, ok := m[iface]; ok {
		if r.restoring {
			return nil
		}
		r.restoring = true
		m[iface] = r
		return writeDNSBackup(m)
	}
	if !validBackupDNS(orig) {
		return fmt.Errorf("DNS %v (source=%s) не годится как оригинал для %q", orig.servers, orig.source, iface)
	}
	m[iface] = dnsBackupRecord{
		orig:      interfaceDNSConfig{source: orig.source, servers: append([]string(nil), orig.servers...)},
		restoring: true,
	}
	return writeDNSBackup(m)
}

// restoreInterfaceDNSChecked skips rewriting an adapter that already carries
// the full original static list, and for multi-server static restores requires
// a durable restoring=true marker before invoking netsh.
func restoreInterfaceDNSChecked(iface string, orig interfaceDNSConfig) error {
	if orig.source == "static" && len(orig.servers) > 1 {
		if cur, err := getInterfaceDNSConfigFn(iface); err == nil &&
			cur.source == "static" && sameServers(cur.servers, orig.servers) {
			return nil
		}
		if err := markDNSBackupRestoring(iface, orig); err != nil {
			return fmt.Errorf("резервная копия перед откатом %s: %w", iface, err)
		}
	}
	return restoreInterfaceDNSFn(iface, orig)
}

// pendingBackupOriginal returns the full saved static original if iface has an
// unfinished multi-server restore whose partial prefix matches captured.
func pendingBackupOriginal(iface string, captured interfaceDNSConfig) interfaceDNSConfig {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	m, err := loadDNSBackup()
	if err != nil {
		return captured
	}
	if prev, ok := m[iface]; ok && prev.restoring && isPartialStaticPrefix(captured, prev.orig) {
		return prev.orig
	}
	return captured
}

// confirmDNSBackupApplied clears prevApplied and restoring after the new override succeeded.
func confirmDNSBackupApplied(iface string, applied []string) {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	m, err := loadDNSBackup()
	if err != nil {
		return
	}
	r, ok := m[iface]
	if !ok || (len(r.prevApplied) == 0 && !r.restoring) || !sameServers(r.applied, applied) {
		return
	}
	r.prevApplied = nil
	r.restoring = false
	m[iface] = r
	_ = writeDNSBackup(m)
}

// removeDNSBackupEntry drops iface after its original DNS was restored.
func removeDNSBackupEntry(iface string) error {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	m, err := loadDNSBackup()
	if err != nil {
		return err
	}
	if _, ok := m[iface]; !ok {
		return nil
	}
	delete(m, iface)
	return writeDNSBackup(m)
}

func dropDNSBackup(iface string) {
	if err := removeDNSBackupEntry(iface); err != nil {
		log.Printf("[DNS] Не удалось убрать резервную копию DNS %s: %v", iface, err)
	}
}

// RestoreDNSOnShutdown synchronously returns every overridden adapter to its
// original DNS and forbids further overrides. It is meant for the OS session
// end, where the process may be killed before the regular tunnel teardown.
// Safe to call repeatedly; failed adapters stay in memory and in the backup.
func RestoreDNSOnShutdown() {
	dnsConfigMu.Lock()
	defer dnsConfigMu.Unlock()
	dnsShuttingDown = true

	dnsProxyMu.Lock()
	pending := make(map[string]interfaceDNSConfig, len(originalDNSByIf))
	for iface, cfg := range originalDNSByIf {
		pending[iface] = cfg
	}
	dnsProxyMu.Unlock()

	for _, iface := range sortedKeys(pending) {
		if err := restoreInterfaceDNSChecked(iface, pending[iface]); err != nil {
			log.Printf("[DNS] Завершение сеанса: не удалось вернуть DNS %s: %v", iface, err)
			continue
		}
		dnsProxyMu.Lock()
		delete(originalDNSByIf, iface)
		delete(dnsOverrideActiveByIf, iface)
		dnsProxyMu.Unlock()
		dropDNSBackup(iface)
		log.Printf("[DNS] Завершение сеанса: DNS %s возвращён (%v, source=%s)", iface, pending[iface].servers, pending[iface].source)
	}

	dnsProxyMu.Lock()
	if globalDNSProxy != nil {
		globalDNSProxy.Stop()
		globalDNSProxy = nil
	}
	dnsProxyMu.Unlock()
}

// RestoreStaleDNSBackup restores adapters left with the override by a process
// that did not finish its teardown. It returns the restored adapters. Entries
// whose adapter no longer carries the written servers are dropped without
// touching the adapter; failed entries stay for the next attempt and are
// reported in the returned error. Adapters owned by a session of this process
// are skipped. The caller must hold the cross-process DNS lock.
func RestoreStaleDNSBackup() ([]string, error) {
	dnsConfigMu.Lock()
	defer dnsConfigMu.Unlock()
	restored, _, err := restoreStaleDNSBackupLocked()
	return restored, err
}

// RestoreStaleDNSBackupWithFallback is RestoreStaleDNSBackup for an explicit
// operator request. Without a backup (written by an older version, or lost) it
// resets to DHCP every active physical adapter whose DNS is loopback-only,
// unless something listens on 127.0.0.1:53 — then the loopback resolver is
// assumed to be intentional and nothing is changed.
func RestoreStaleDNSBackupWithFallback() ([]string, error) {
	dnsConfigMu.Lock()
	defer dnsConfigMu.Unlock()
	restored, hadBackup, err := restoreStaleDNSBackupLocked()
	if hadBackup || err != nil {
		return restored, err
	}
	return restoreLoopbackAdaptersLocked()
}

// restoreStaleDNSBackupLocked requires dnsConfigMu. hadBackup reports whether
// the backup file held any entry.
func restoreStaleDNSBackupLocked() (restored []string, hadBackup bool, err error) {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()

	m, err := loadDNSBackup()
	if err != nil {
		return nil, false, err
	}
	hadBackup = len(m) > 0
	var errs []error
	for _, iface := range sortedKeys(m) {
		r := m[iface]
		if !validBackupDNS(r.orig) {
			log.Printf("[DNS] Резервная копия DNS %s некорректна (%v, source=%s) — пропущена", iface, r.orig.servers, r.orig.source)
			delete(m, iface)
			continue
		}
		if ownedBySession(iface) {
			continue // подмену держит сессия этого процесса — откатит она
		}
		cur, err := getInterfaceDNSConfigFn(iface)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			continue
		}
		if !stillOverridden(cur, r) {
			log.Printf("[DNS] DNS %s уже изменён (%v, source=%s) — резервная копия устарела, адаптер не трогаю", iface, cur.servers, cur.source)
			delete(m, iface)
			continue
		}
		if r.orig.source == "static" && len(r.orig.servers) > 1 && !r.restoring {
			r.restoring = true
			m[iface] = r
			if err := writeDNSBackup(m); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", iface, err))
				continue
			}
		}
		if err := restoreInterfaceDNSFn(iface, r.orig); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			continue
		}
		log.Printf("[DNS] DNS %s восстановлен из резервной копии (%v, source=%s)", iface, r.orig.servers, r.orig.source)
		restored = append(restored, iface)
		delete(m, iface)
	}
	if err := writeDNSBackup(m); err != nil {
		errs = append(errs, err)
	}
	return restored, hadBackup, errors.Join(errs...)
}

// isWDTTLoopbackDNS matches the exact static 127.0.0.1 override written by WDTT
// (not arbitrary loopback resolvers such as 127.0.0.2).
func isWDTTLoopbackDNS(cfg interfaceDNSConfig) bool {
	return len(cfg.servers) == 1 && cfg.servers[0] == "127.0.0.1"
}

// isPartialStaticPrefix reports whether cur is a strict non-empty prefix of a
// multi-server static original (left when netsh set succeeded and a later add failed).
func isPartialStaticPrefix(cur, orig interfaceDNSConfig) bool {
	return orig.source == "static" && cur.source == "static" &&
		len(cur.servers) >= 1 && len(cur.servers) < len(orig.servers) &&
		sameServers(cur.servers, orig.servers[:len(cur.servers)])
}

// stillOverridden reports whether cur is still what WDTT wrote (or a partial
// multi-server static list left by a previously started restore attempt).
func stillOverridden(cur interfaceDNSConfig, r dnsBackupRecord) bool {
	if r.restoring && isPartialStaticPrefix(cur, r.orig) {
		return true
	}
	if len(r.applied) == 0 {
		return isWDTTLoopbackDNS(cur)
	}
	if sameServers(cur.servers, r.applied) {
		return true
	}
	if len(r.prevApplied) > 0 && sameServers(cur.servers, r.prevApplied) {
		return true
	}
	return false
}

func ownedBySession(iface string) bool {
	dnsProxyMu.Lock()
	defer dnsProxyMu.Unlock()
	_, ok := originalDNSByIf[iface]
	return ok
}

// restoreLoopbackAdaptersLocked is the no-backup fallback; requires dnsConfigMu.
func restoreLoopbackAdaptersLocked() ([]string, error) {
	if localDNSPortBusyFn() {
		log.Printf("[DNS] 127.0.0.1:53 занят — локальный resolver работает, адаптеры не трогаю")
		return nil, nil
	}
	ifaces, err := listPhysicalAdaptersFn()
	if err != nil {
		return nil, fmt.Errorf("список адаптеров: %w", err)
	}
	var restored []string
	var errs []error
	for _, iface := range ifaces {
		if ownedBySession(iface) {
			continue
		}
		cur, err := getInterfaceDNSConfigFn(iface)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			continue
		}
		if !isWDTTLoopbackDNS(cur) {
			continue
		}
		if err := restoreInterfaceDNSFn(iface, interfaceDNSConfig{source: "dhcp"}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", iface, err))
			continue
		}
		log.Printf("[DNS] DNS %s: loopback без резервной копии → DHCP", iface)
		restored = append(restored, iface)
	}
	return restored, errors.Join(errs...)
}

// localDNSPortBusy reports whether something already listens on
// 127.0.0.1:53/udp. Any bind failure counts as busy (the safe answer).
func localDNSPortBusy() bool {
	c, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}

// listPhysicalIPv4Adapters returns the aliases of active Ethernet and Wi-Fi
// adapters with an IPv4 address. Tunnel, loopback and virtual adapters are
// excluded: their DNS is not ours to reset.
func listPhysicalIPv4Adapters() ([]string, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 * 1024)
	var buf []byte
	for attempt := 0; ; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || attempt >= 3 {
			return nil, err
		}
	}
	var out []string
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.FirstUnicastAddress == nil {
			continue
		}
		if a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && a.IfType != windows.IF_TYPE_IEEE80211 {
			continue
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		if name == "" || virtualAdapter(name+" "+windows.UTF16PtrToString(a.Description)) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func virtualAdapter(nameAndDescription string) bool {
	s := strings.ToLower(nameAndDescription)
	for _, k := range []string{"virtual", "wintun", "wireguard", "wdtt", "wg-turn", "tailscale", "check point", "loopback", "vpn", "tap-"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
