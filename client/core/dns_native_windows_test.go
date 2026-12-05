//go:build windows

package core

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestDNSInterfaceSettingsLayout(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("layout check is for windows/amd64")
	}
	var s dnsInterfaceSettings
	if got := unsafe.Sizeof(s); got != 64 {
		t.Fatalf("sizeof(dnsInterfaceSettings) = %d, want 64", got)
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Version", unsafe.Offsetof(s.Version), 0},
		{"Flags", unsafe.Offsetof(s.Flags), 8},
		{"Domain", unsafe.Offsetof(s.Domain), 16},
		{"NameServer", unsafe.Offsetof(s.NameServer), 24},
		{"SearchList", unsafe.Offsetof(s.SearchList), 32},
		{"RegistrationEnabled", unsafe.Offsetof(s.RegistrationEnabled), 40},
		{"RegisterAdapterName", unsafe.Offsetof(s.RegisterAdapterName), 44},
		{"EnableLLMNR", unsafe.Offsetof(s.EnableLLMNR), 48},
		{"QueryAdapterName", unsafe.Offsetof(s.QueryAdapterName), 52},
		{"ProfileNameServer", unsafe.Offsetof(s.ProfileNameServer), 56},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("offsetof(%s) = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestNormalizeIPv4Servers(t *testing.T) {
	got, err := normalizeIPv4Servers([]string{" 8.8.8.8 ", "1.1.1.1", "8.8.8.8"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"8.8.8.8", "1.1.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := normalizeIPv4Servers([]string{"2001:4860:4860::8888"}); err == nil {
		t.Fatal("expected IPv6 address to be rejected")
	}
	if _, err := normalizeIPv4Servers([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected invalid address to be rejected")
	}
}

func TestParseRegistryNameServerList(t *testing.T) {
	got := parseRegistryNameServerList("8.8.8.8, 1.1.1.1; 8.8.8.8  9.9.9.9 bad-entry ::1")
	want := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := parseRegistryNameServerList("   "); len(got) != 0 {
		t.Fatalf("empty input gave %v", got)
	}
}

func TestClassifyProcFindError(t *testing.T) {
	if err := classifyProcFindError("SetInterfaceDnsSettings", nil); err != nil {
		t.Fatalf("nil error gave %v", err)
	}
	for _, errno := range []windows.Errno{windows.ERROR_PROC_NOT_FOUND, windows.ERROR_MOD_NOT_FOUND} {
		err := classifyProcFindError("SetInterfaceDnsSettings", &windows.DLLError{
			Err: errno, ObjName: "iphlpapi.dll", Msg: "not found",
		})
		if !errors.Is(err, errNativeDNSUnsupported) {
			t.Fatalf("errno %d: expected errNativeDNSUnsupported, got %v", errno, err)
		}
	}
	for _, errno := range []windows.Errno{windows.ERROR_ACCESS_DENIED, windows.ERROR_NOT_ENOUGH_MEMORY} {
		err := classifyProcFindError("SetInterfaceDnsSettings", &windows.DLLError{
			Err: errno, ObjName: "iphlpapi.dll", Msg: "load failed",
		})
		if err == nil || errors.Is(err, errNativeDNSUnsupported) {
			t.Fatalf("errno %d: must not map to errNativeDNSUnsupported, got %v", errno, err)
		}
	}
}

func TestGetInterfaceDNSConfigNativeErrorHandling(t *testing.T) {
	origLUID := interfaceLUIDAndGUIDByAliasFn
	origReg := readInterfaceRegistryNameServerFn
	origAdapter := readAdapterIPv4DNSServersFn
	t.Cleanup(func() {
		interfaceLUIDAndGUIDByAliasFn = origLUID
		readInterfaceRegistryNameServerFn = origReg
		readAdapterIPv4DNSServersFn = origAdapter
	})

	testGUID := windows.GUID{Data1: 0x12345678}
	interfaceLUIDAndGUIDByAliasFn = func(string) (uint64, windows.GUID, error) {
		return 42, testGUID, nil
	}

	t.Run("registry read error does not misclassify static DNS as dhcp", func(t *testing.T) {
		readInterfaceRegistryNameServerFn = func(string) (string, error) {
			return "", windows.ERROR_ACCESS_DENIED
		}
		readAdapterIPv4DNSServersFn = func(uint64, string) ([]string, bool, error) {
			return []string{"8.8.8.8", "1.1.1.1"}, true, nil
		}
		if _, err := getInterfaceDNSConfigNative("Ethernet"); err == nil {
			t.Fatal("expected error when registry read fails, got nil")
		}
	})

	t.Run("adapter missing from GetAdaptersAddresses returns error", func(t *testing.T) {
		readInterfaceRegistryNameServerFn = func(string) (string, error) {
			return "", nil
		}
		readAdapterIPv4DNSServersFn = func(uint64, string) ([]string, bool, error) {
			return nil, false, nil
		}
		if _, err := getInterfaceDNSConfigNative("Wi-Fi"); err == nil {
			t.Fatal("expected error when adapter is absent from IPv4 adapter table")
		}
	})

	t.Run("static adapter with empty adapter DNS falls back to registry IPv4 list", func(t *testing.T) {
		readInterfaceRegistryNameServerFn = func(string) (string, error) {
			return "8.8.8.8,1.1.1.1", nil
		}
		readAdapterIPv4DNSServersFn = func(uint64, string) ([]string, bool, error) {
			return nil, true, nil
		}
		got, err := getInterfaceDNSConfigNative("Wi-Fi")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := interfaceDNSConfig{source: "static", servers: []string{"8.8.8.8", "1.1.1.1"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("static adapter with unparseable NameServer returns error", func(t *testing.T) {
		readInterfaceRegistryNameServerFn = func(string) (string, error) {
			return "not-an-ip", nil
		}
		readAdapterIPv4DNSServersFn = func(uint64, string) ([]string, bool, error) {
			return nil, true, nil
		}
		if _, err := getInterfaceDNSConfigNative("Wi-Fi"); err == nil {
			t.Fatal("expected error for static NameServer without valid IPv4")
		}
	})

	t.Run("missing registry NameServer on existing adapter is valid dhcp", func(t *testing.T) {
		readInterfaceRegistryNameServerFn = func(string) (string, error) {
			return "", nil
		}
		readAdapterIPv4DNSServersFn = func(uint64, string) ([]string, bool, error) {
			return []string{"192.168.1.1"}, true, nil
		}
		got, err := getInterfaceDNSConfigNative("Wi-Fi")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := interfaceDNSConfig{source: "dhcp", servers: []string{"192.168.1.1"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})
}

func TestDNSNativeDispatchAndFallback(t *testing.T) {
	origSetNative := setInterfaceDNSNativeFn
	origGetNative := getInterfaceDNSConfigNativeFn
	origSetNetsh := setInterfaceDNSNetshFn
	origRestoreNetsh := restoreInterfaceDNSNetshFn
	origGetPS := getInterfaceDNSConfigPSFn
	t.Cleanup(func() {
		setInterfaceDNSNativeFn = origSetNative
		getInterfaceDNSConfigNativeFn = origGetNative
		setInterfaceDNSNetshFn = origSetNetsh
		restoreInterfaceDNSNetshFn = origRestoreNetsh
		getInterfaceDNSConfigPSFn = origGetPS
	})

	t.Run("restoreInterfaceDNS uses native without calling netsh", func(t *testing.T) {
		var nativeCalls, netshCalls int
		setInterfaceDNSNativeFn = func(iface string, cfg interfaceDNSConfig) error {
			nativeCalls++
			if iface != "Wi-Fi" || cfg.source != "dhcp" {
				t.Fatalf("unexpected args: iface=%q cfg=%+v", iface, cfg)
			}
			return nil
		}
		restoreInterfaceDNSNetshFn = func(string, interfaceDNSConfig) error {
			netshCalls++
			return nil
		}
		if err := restoreInterfaceDNS("Wi-Fi", interfaceDNSConfig{source: "dhcp"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if nativeCalls != 1 || netshCalls != 0 {
			t.Fatalf("nativeCalls=%d netshCalls=%d, want 1/0", nativeCalls, netshCalls)
		}
	})

	t.Run("restoreInterfaceDNS falls back to netsh only when API unsupported", func(t *testing.T) {
		var netshCalls int
		setInterfaceDNSNativeFn = func(string, interfaceDNSConfig) error {
			return fmt.Errorf("%w: old windows", errNativeDNSUnsupported)
		}
		restoreInterfaceDNSNetshFn = func(iface string, orig interfaceDNSConfig) error {
			netshCalls++
			return nil
		}
		if err := restoreInterfaceDNS("Wi-Fi", interfaceDNSConfig{source: "dhcp"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if netshCalls != 1 {
			t.Fatalf("netshCalls=%d, want 1", netshCalls)
		}
	})

	t.Run("restoreInterfaceDNS does not spawn netsh on real native error", func(t *testing.T) {
		var netshCalls int
		wantErr := errors.New("access denied")
		setInterfaceDNSNativeFn = func(string, interfaceDNSConfig) error {
			return wantErr
		}
		restoreInterfaceDNSNetshFn = func(string, interfaceDNSConfig) error {
			netshCalls++
			return nil
		}
		err := restoreInterfaceDNS("Wi-Fi", interfaceDNSConfig{source: "dhcp"})
		if !errors.Is(err, wantErr) {
			t.Fatalf("err=%v, want %v", err, wantErr)
		}
		if netshCalls != 0 {
			t.Fatalf("netsh must not be invoked on real API error, got %d calls", netshCalls)
		}
	})

	t.Run("setInterfaceDNS uses native and falls back only when unsupported", func(t *testing.T) {
		var netshCalls int
		setInterfaceDNSNativeFn = func(iface string, cfg interfaceDNSConfig) error {
			if cfg.source != "static" || !reflect.DeepEqual(cfg.servers, []string{"127.0.0.1"}) {
				t.Fatalf("unexpected cfg: %+v", cfg)
			}
			return nil
		}
		setInterfaceDNSNetshFn = func(string, []string) error {
			netshCalls++
			return nil
		}
		if err := setInterfaceDNS("Wi-Fi", []string{"127.0.0.1"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if netshCalls != 0 {
			t.Fatalf("netshCalls=%d, want 0", netshCalls)
		}

		setInterfaceDNSNativeFn = func(string, interfaceDNSConfig) error {
			return errNativeDNSUnsupported
		}
		if err := setInterfaceDNS("Wi-Fi", []string{"127.0.0.1"}); err != nil {
			t.Fatalf("fallback error: %v", err)
		}
		if netshCalls != 1 {
			t.Fatalf("netshCalls=%d, want 1", netshCalls)
		}
	})

	t.Run("getInterfaceDNSConfig uses native and falls back only when unsupported", func(t *testing.T) {
		var psCalls int
		want := interfaceDNSConfig{source: "dhcp", servers: []string{"192.168.1.1"}}
		getInterfaceDNSConfigNativeFn = func(string) (interfaceDNSConfig, error) {
			return want, nil
		}
		getInterfaceDNSConfigPSFn = func(string) (interfaceDNSConfig, error) {
			psCalls++
			return interfaceDNSConfig{}, nil
		}
		got, err := getInterfaceDNSConfig("Wi-Fi")
		if err != nil || !reflect.DeepEqual(got, want) || psCalls != 0 {
			t.Fatalf("got=%+v err=%v psCalls=%d", got, err, psCalls)
		}

		getInterfaceDNSConfigNativeFn = func(string) (interfaceDNSConfig, error) {
			return interfaceDNSConfig{}, errNativeDNSUnsupported
		}
		getInterfaceDNSConfigPSFn = func(string) (interfaceDNSConfig, error) {
			psCalls++
			return want, nil
		}
		got, err = getInterfaceDNSConfig("Wi-Fi")
		if err != nil || !reflect.DeepEqual(got, want) || psCalls != 1 {
			t.Fatalf("fallback got=%+v err=%v psCalls=%d", got, err, psCalls)
		}
	})
}

func TestGetInterfaceDNSConfigNativeMatchesLiveAdapters(t *testing.T) {
	adapters, err := listPhysicalIPv4Adapters()
	if err != nil {
		t.Skipf("listPhysicalIPv4Adapters: %v", err)
	}
	if len(adapters) == 0 {
		t.Skip("no active physical IPv4 adapters")
	}
	for _, iface := range adapters {
		cfg, err := getInterfaceDNSConfigNative(iface)
		if err != nil {
			t.Fatalf("getInterfaceDNSConfigNative(%q): %v", iface, err)
		}
		if cfg.source != "dhcp" && cfg.source != "static" {
			t.Fatalf("unexpected source %q for %q", cfg.source, iface)
		}
	}
}

// TestLiveSetInterfaceDnsSettings exercises real Win32 SetInterfaceDnsSettings
// against an explicitly opted-in non-active adapter (WDTT_LIVE_DNS_TEST_IFACE).
// Skipped unless the env var is set.
func TestLiveSetInterfaceDnsSettings(t *testing.T) {
	iface := os.Getenv("WDTT_LIVE_DNS_TEST_IFACE")
	if iface == "" {
		t.Skip("set WDTT_LIVE_DNS_TEST_IFACE to run live Win32 SetInterfaceDnsSettings check")
	}

	origPS, err := getInterfaceDNSConfigPS(iface)
	if err != nil {
		t.Fatalf("initial getInterfaceDNSConfigPS(%q): %v", iface, err)
	}
	origNative, err := getInterfaceDNSConfigNative(iface)
	if err != nil {
		t.Fatalf("initial getInterfaceDNSConfigNative(%q): %v", iface, err)
	}
	t.Logf("initial PS=%+v Native=%+v", origPS, origNative)
	if origPS.source != origNative.source {
		t.Fatalf("initial source mismatch: PS=%q Native=%q", origPS.source, origNative.source)
	}

	t.Cleanup(func() {
		if err := setInterfaceDNSNative(iface, origPS); err != nil {
			t.Errorf("cleanup restore failed: %v", err)
		}
	})

	// 1. Static single server (127.0.0.1)
	if err := setInterfaceDNSNative(iface, interfaceDNSConfig{source: "static", servers: []string{"127.0.0.1"}}); err != nil {
		t.Fatalf("set static 127.0.0.1: %v", err)
	}
	gotPS, err := getInterfaceDNSConfigPS(iface)
	if err != nil {
		t.Fatalf("PS after static 127.0.0.1: %v", err)
	}
	gotNative, err := getInterfaceDNSConfigNative(iface)
	if err != nil {
		t.Fatalf("Native after static 127.0.0.1: %v", err)
	}
	t.Logf("after 127.0.0.1: PS=%+v Native=%+v", gotPS, gotNative)
	if gotPS.source != "static" || !reflect.DeepEqual(gotPS.servers, []string{"127.0.0.1"}) {
		t.Fatalf("PS after static 127.0.0.1 = %+v, want static [127.0.0.1]", gotPS)
	}
	if !reflect.DeepEqual(gotNative, gotPS) {
		t.Fatalf("Native %+v != PS %+v after static 127.0.0.1", gotNative, gotPS)
	}

	// 2. Atomic multi-server static (8.8.8.8, 1.1.1.1)
	wantMulti := []string{"8.8.8.8", "1.1.1.1"}
	if err := setInterfaceDNSNative(iface, interfaceDNSConfig{source: "static", servers: wantMulti}); err != nil {
		t.Fatalf("set static multi: %v", err)
	}
	gotPS, err = getInterfaceDNSConfigPS(iface)
	if err != nil {
		t.Fatalf("PS after multi: %v", err)
	}
	gotNative, err = getInterfaceDNSConfigNative(iface)
	if err != nil {
		t.Fatalf("Native after multi: %v", err)
	}
	t.Logf("after multi: PS=%+v Native=%+v", gotPS, gotNative)
	if gotPS.source != "static" || !reflect.DeepEqual(gotPS.servers, wantMulti) {
		t.Fatalf("PS after multi = %+v, want static %v", gotPS, wantMulti)
	}
	if !reflect.DeepEqual(gotNative, gotPS) {
		t.Fatalf("Native %+v != PS %+v after multi", gotNative, gotPS)
	}

	// 3. Revert to DHCP
	if err := setInterfaceDNSNative(iface, interfaceDNSConfig{source: "dhcp"}); err != nil {
		t.Fatalf("revert to dhcp: %v", err)
	}
	gotPS, err = getInterfaceDNSConfigPS(iface)
	if err != nil {
		t.Fatalf("PS after dhcp: %v", err)
	}
	gotNative, err = getInterfaceDNSConfigNative(iface)
	if err != nil {
		t.Fatalf("Native after dhcp: %v", err)
	}
	t.Logf("after dhcp: PS=%+v Native=%+v", gotPS, gotNative)
	if gotPS.source != "dhcp" || gotNative.source != "dhcp" {
		t.Fatalf("after dhcp: PS=%+v Native=%+v, want source=dhcp", gotPS, gotNative)
	}
}
