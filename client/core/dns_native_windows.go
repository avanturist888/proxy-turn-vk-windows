//go:build windows

package core

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Native Win32 DNS configuration via iphlpapi.dll (SetInterfaceDnsSettings) and
// in-process adapter/registry reads. Avoiding netsh.exe / powershell.exe child
// processes is critical during WM_ENDSESSION: Windows rejects new child process
// initialization during shutdown with STATUS_DLL_INIT_FAILED (0xc0000142).

const (
	dnsInterfaceSettingsVersion1 = 0x0001
	dnsSettingNameServer         = 0x0002
)

// dnsInterfaceSettings mirrors DNS_INTERFACE_SETTINGS from Windows SDK netioapi.h.
type dnsInterfaceSettings struct {
	Version             uint32
	Flags               uint64
	Domain              *uint16
	NameServer          *uint16
	SearchList          *uint16
	RegistrationEnabled uint32
	RegisterAdapterName uint32
	EnableLLMNR         uint32
	QueryAdapterName    uint32
	ProfileNameServer   *uint16
}

var (
	errNativeDNSUnsupported = errors.New("native Windows DNS API unsupported")

	iphlpapiDNS                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceAliasToLuid = iphlpapiDNS.NewProc("ConvertInterfaceAliasToLuid")
	procConvertInterfaceLuidToGuid  = iphlpapiDNS.NewProc("ConvertInterfaceLuidToGuid")
	procSetInterfaceDnsSettings     = iphlpapiDNS.NewProc("SetInterfaceDnsSettings")

	dnsapiDLL                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = dnsapiDLL.NewProc("DnsFlushResolverCache")

	// Test hooks for verifying dispatch/fallback and registry/adapter error paths
	// without touching live adapters.
	setInterfaceDNSNativeFn       = setInterfaceDNSNative
	getInterfaceDNSConfigNativeFn = getInterfaceDNSConfigNative
	setInterfaceDNSNetshFn        = setInterfaceDNSNetsh
	restoreInterfaceDNSNetshFn    = restoreInterfaceDNSNetsh
	getInterfaceDNSConfigPSFn     = getInterfaceDNSConfigPS

	interfaceLUIDAndGUIDByAliasFn     = interfaceLUIDAndGUIDByAlias
	readInterfaceRegistryNameServerFn = readInterfaceRegistryNameServer
	readAdapterIPv4DNSServersFn       = readAdapterIPv4DNSServers
	callSetInterfaceDnsSettingsFn     = callSetInterfaceDnsSettings
	flushDNSResolverCacheFn           = flushDNSResolverCache
)

// classifyProcFindError wraps proc.Find() errors in errNativeDNSUnsupported
// only when the DLL or export is genuinely absent (ERROR_MOD_NOT_FOUND /
// ERROR_PROC_NOT_FOUND). Other load errors (e.g. ERROR_ACCESS_DENIED) are
// returned as real errors so callers do not silently fall back to child processes.
func classifyProcFindError(name string, err error) error {
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == windows.ERROR_PROC_NOT_FOUND || errno == windows.ERROR_MOD_NOT_FOUND) {
		return fmt.Errorf("%w: %s: %v", errNativeDNSUnsupported, name, err)
	}
	var dllErr *windows.DLLError
	if errors.As(err, &dllErr) && (dllErr.Err == windows.ERROR_PROC_NOT_FOUND || dllErr.Err == windows.ERROR_MOD_NOT_FOUND) {
		return fmt.Errorf("%w: %s: %v", errNativeDNSUnsupported, name, err)
	}
	return fmt.Errorf("load %s: %w", name, err)
}

func findNativeDNSProc(proc *windows.LazyProc) error {
	return classifyProcFindError(proc.Name, proc.Find())
}

func interfaceLUIDAndGUIDByAlias(iface string) (uint64, windows.GUID, error) {
	if iface == "" {
		return 0, windows.GUID{}, fmt.Errorf("empty interface alias")
	}
	if err := findNativeDNSProc(procConvertInterfaceAliasToLuid); err != nil {
		return 0, windows.GUID{}, err
	}
	if err := findNativeDNSProc(procConvertInterfaceLuidToGuid); err != nil {
		return 0, windows.GUID{}, err
	}
	aliasUTF16, err := windows.UTF16FromString(iface)
	if err != nil {
		return 0, windows.GUID{}, fmt.Errorf("encode interface alias %q: %w", iface, err)
	}
	var luid uint64
	r1, _, _ := procConvertInterfaceAliasToLuid.Call(
		uintptr(unsafe.Pointer(&aliasUTF16[0])),
		uintptr(unsafe.Pointer(&luid)),
	)
	runtime.KeepAlive(aliasUTF16)
	if r1 != 0 {
		return 0, windows.GUID{}, fmt.Errorf("ConvertInterfaceAliasToLuid %q: %w", iface, windows.Errno(r1))
	}
	var guid windows.GUID
	r1, _, _ = procConvertInterfaceLuidToGuid.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&guid)),
	)
	runtime.KeepAlive(luid)
	if r1 != 0 {
		return 0, windows.GUID{}, fmt.Errorf("ConvertInterfaceLuidToGuid %q: %w", iface, windows.Errno(r1))
	}
	return luid, guid, nil
}

func normalizeIPv4Servers(servers []string) ([]string, error) {
	clean := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		ip := net.ParseIP(s)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("invalid IPv4 DNS server %q", raw)
		}
		v4 := ip.To4().String()
		if _, dup := seen[v4]; dup {
			continue
		}
		seen[v4] = struct{}{}
		clean = append(clean, v4)
	}
	return clean, nil
}

// buildDNSInterfaceSettings builds DNS_INTERFACE_SETTINGS that update only the
// IPv4 NameServer. The returned buffer backs settings.NameServer and must be
// kept alive until SetInterfaceDnsSettings returns.
//
// For "dhcp" NameServer points to an empty string L"": with
// DNS_SETTING_NAMESERVER set, Windows 10 (builds 19041-19045) rejects a NULL
// NameServer with ERROR_INVALID_PARAMETER, while an empty string clears the
// static override on both Windows 10 and Windows 11.
func buildDNSInterfaceSettings(iface string, cfg interfaceDNSConfig) (dnsInterfaceSettings, []uint16, error) {
	var nameServerBuf []uint16
	switch cfg.source {
	case "dhcp":
		nameServerBuf = []uint16{0}
	case "static":
		if len(cfg.servers) == 0 {
			return dnsInterfaceSettings{}, nil, fmt.Errorf("static DNS list for %q is empty", iface)
		}
		clean, err := normalizeIPv4Servers(cfg.servers)
		if err != nil {
			return dnsInterfaceSettings{}, nil, err
		}
		nameServerBuf, err = windows.UTF16FromString(strings.Join(clean, ","))
		if err != nil {
			return dnsInterfaceSettings{}, nil, fmt.Errorf("encode DNS servers for %q: %w", iface, err)
		}
	default:
		return dnsInterfaceSettings{}, nil, fmt.Errorf("unknown DNS source %q", cfg.source)
	}
	settings := dnsInterfaceSettings{
		Version:    dnsInterfaceSettingsVersion1,
		Flags:      dnsSettingNameServer,
		NameServer: &nameServerBuf[0],
	}
	return settings, nameServerBuf, nil
}

// callSetInterfaceDnsSettings invokes iphlpapi.dll!SetInterfaceDnsSettings and
// returns its Win32 error code (0 on success).
func callSetInterfaceDnsSettings(guid *windows.GUID, settings *dnsInterfaceSettings) uintptr {
	// On Windows amd64, a 16-byte GUID passed by value in C is passed via a
	// hidden pointer in RCX; Settings is passed in RDX.
	r1, _, _ := procSetInterfaceDnsSettings.Call(
		uintptr(unsafe.Pointer(guid)),
		uintptr(unsafe.Pointer(settings)),
	)
	return r1
}

// setInterfaceDNSNative updates an interface's IPv4 DNS settings in-process
// via iphlpapi.dll!SetInterfaceDnsSettings (Windows 10 build 19041+ / Win11, amd64).
func setInterfaceDNSNative(iface string, cfg interfaceDNSConfig) error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("%w: arch %s", errNativeDNSUnsupported, runtime.GOARCH)
	}
	if err := findNativeDNSProc(procSetInterfaceDnsSettings); err != nil {
		return err
	}

	settings, nameServerBuf, err := buildDNSInterfaceSettings(iface, cfg)
	if err != nil {
		return err
	}

	_, guid, err := interfaceLUIDAndGUIDByAliasFn(iface)
	if err != nil {
		return err
	}

	r1 := callSetInterfaceDnsSettingsFn(&guid, &settings)
	runtime.KeepAlive(guid)
	runtime.KeepAlive(settings)
	runtime.KeepAlive(nameServerBuf)
	if r1 != 0 {
		return fmt.Errorf("SetInterfaceDnsSettings %q (source=%s): %w", iface, cfg.source, windows.Errno(r1))
	}
	flushDNSResolverCacheFn()
	return nil
}

func flushDNSResolverCache() {
	if err := procDnsFlushResolverCache.Find(); err == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}

// getInterfaceDNSConfigNative reads an interface's effective IPv4 DNS servers
// and static-vs-DHCP source in-process without spawning powershell.exe.
// Any ambiguous state (registry read failure, missing interface key, adapter
// absent from IPv4 adapter table) returns an error so backup entries are kept
// for retry rather than misclassified as DHCP or stale.
func getInterfaceDNSConfigNative(iface string) (interfaceDNSConfig, error) {
	luid, guid, err := interfaceLUIDAndGUIDByAliasFn(iface)
	if err != nil {
		return interfaceDNSConfig{}, err
	}
	guidStr := guid.String()

	regNameServer, err := readInterfaceRegistryNameServerFn(guidStr)
	if err != nil {
		return interfaceDNSConfig{}, fmt.Errorf("read registry NameServer for %q (%s): %w", iface, guidStr, err)
	}
	source := "dhcp"
	if strings.TrimSpace(regNameServer) != "" {
		source = "static"
	}

	servers, found, err := readAdapterIPv4DNSServersFn(luid, guidStr)
	if err != nil {
		return interfaceDNSConfig{}, err
	}
	if !found {
		return interfaceDNSConfig{}, fmt.Errorf("adapter %q (%s) not found in IPv4 adapter table", iface, guidStr)
	}
	if len(servers) == 0 && source == "static" {
		servers = parseRegistryNameServerList(regNameServer)
		if len(servers) == 0 {
			return interfaceDNSConfig{}, fmt.Errorf("static NameServer %q for %q (%s) has no valid IPv4 addresses", regNameServer, iface, guidStr)
		}
	}
	return interfaceDNSConfig{
		source:  source,
		servers: servers,
	}, nil
}

// readInterfaceRegistryNameServer reads Tcpip\Parameters\Interfaces\{GUID}\NameServer.
// A missing NameServer value on an existing interface key means DHCP ("", nil).
// Any other error (missing interface key, access denied, unexpected registry type)
// is returned so callers never mistake a read failure for DHCP.
func readInterfaceRegistryNameServer(guidStr string) (string, error) {
	path := `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + guidStr
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	val, _, err := k.GetStringValue("NameServer")
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return val, nil
}

func parseRegistryNameServerList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	out := make([]string, 0, len(fields))
	seen := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		ip := net.ParseIP(strings.TrimSpace(f))
		if ip == nil || ip.To4() == nil {
			continue
		}
		v4 := ip.To4().String()
		if _, dup := seen[v4]; dup {
			continue
		}
		seen[v4] = struct{}{}
		out = append(out, v4)
	}
	return out
}

func readAdapterIPv4DNSServers(luid uint64, guidStr string) ([]string, bool, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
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
			return nil, false, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
	}
	var out []string
	seen := make(map[string]struct{})
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.Luid != luid && !strings.EqualFold(windows.BytePtrToString(a.AdapterName), guidStr) {
			continue
		}
		for dns := a.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if dns.Address.Sockaddr == nil {
				continue
			}
			sa, err := dns.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			sa4, ok := sa.(*syscall.SockaddrInet4)
			if !ok {
				continue
			}
			v4 := net.IP(sa4.Addr[:]).String()
			if _, dup := seen[v4]; dup {
				continue
			}
			seen[v4] = struct{}{}
			out = append(out, v4)
		}
		return out, true, nil
	}
	return nil, false, nil
}
