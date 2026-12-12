//go:build windows

package core

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestSetWindowsInterfaceMTU(t *testing.T) {
	tests := []struct {
		name      string
		iface     string
		mtu       int
		wantCalls [][]string
	}{
		{
			name:  "default 1280 sets ipv4 and ipv6 to 1280",
			iface: "WDTT",
			mtu:   1280,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT", "mtu=1280", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT", "mtu=1280", "store=active"},
			},
		},
		{
			name:  "higher mtu applies identically to ipv4 and ipv6",
			iface: "WDTT",
			mtu:   1420,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT", "mtu=1420", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT", "mtu=1420", "store=active"},
			},
		},
		{
			name:  "sub-1280 ipv4 floors ipv6 at 1280",
			iface: "WDTT",
			mtu:   1200,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT", "mtu=1200", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT", "mtu=1280", "store=active"},
			},
		},
		{
			name:  "minimum ipv4 boundary 576 floors ipv6 at 1280",
			iface: "WDTT",
			mtu:   576,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT", "mtu=576", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT", "mtu=1280", "store=active"},
			},
		},
		{
			name:  "maximum boundary 65535",
			iface: "WDTT",
			mtu:   65535,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT", "mtu=65535", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT", "mtu=65535", "store=active"},
			},
		},
		{
			name:  "interface name with spaces is preserved",
			iface: "WDTT 2",
			mtu:   1280,
			wantCalls: [][]string{
				{"interface", "ipv4", "set", "subinterface", "interface=WDTT 2", "mtu=1280", "store=active"},
				{"interface", "ipv6", "set", "subinterface", "interface=WDTT 2", "mtu=1280", "store=active"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := runNetshFn
			t.Cleanup(func() { runNetshFn = orig })

			var calls [][]string
			runNetshFn = func(args ...string) error {
				cp := append([]string(nil), args...)
				calls = append(calls, cp)
				return nil
			}

			if err := setWindowsInterfaceMTU(tc.iface, tc.mtu); err != nil {
				t.Fatalf("setWindowsInterfaceMTU(%q, %d) unexpected error: %v", tc.iface, tc.mtu, err)
			}
			if !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Fatalf("netsh calls mismatch:\ngot:  %#v\nwant: %#v", calls, tc.wantCalls)
			}
		})
	}
}

func TestSetWindowsInterfaceMTUValidation(t *testing.T) {
	tests := []struct {
		name  string
		iface string
		mtu   int
	}{
		{"empty interface", "", 1280},
		{"whitespace interface", "   ", 1280},
		{"zero mtu", "WDTT", 0},
		{"negative mtu", "WDTT", -1},
		{"below ipv4 min", "WDTT", 575},
		{"above max", "WDTT", 65536},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := runNetshFn
			t.Cleanup(func() { runNetshFn = orig })

			called := false
			runNetshFn = func(args ...string) error {
				called = true
				return nil
			}

			if err := setWindowsInterfaceMTU(tc.iface, tc.mtu); err == nil {
				t.Fatalf("expected error for iface=%q mtu=%d, got nil", tc.iface, tc.mtu)
			}
			if called {
				t.Fatalf("expected no netsh call on invalid input iface=%q mtu=%d", tc.iface, tc.mtu)
			}
		})
	}
}

func TestSetWindowsInterfaceMTUErrorHandling(t *testing.T) {
	t.Run("ipv4 failure aborts before ipv6", func(t *testing.T) {
		orig := runNetshFn
		t.Cleanup(func() { runNetshFn = orig })

		wantErr := errors.New("access denied")
		var calls [][]string
		runNetshFn = func(args ...string) error {
			calls = append(calls, append([]string(nil), args...))
			return wantErr
		}

		err := setWindowsInterfaceMTU("WDTT", 1280)
		if !errors.Is(err, wantErr) {
			t.Fatalf("expected wrapped %v, got %v", wantErr, err)
		}
		if len(calls) != 1 || calls[0][1] != "ipv4" {
			t.Fatalf("expected single ipv4 call before abort, got %#v", calls)
		}
	})

	t.Run("ipv6 failure is non-fatal when ipv4 succeeds", func(t *testing.T) {
		orig := runNetshFn
		t.Cleanup(func() { runNetshFn = orig })

		var calls [][]string
		runNetshFn = func(args ...string) error {
			calls = append(calls, append([]string(nil), args...))
			if len(args) > 1 && args[1] == "ipv6" {
				return errors.New("ipv6 disabled")
			}
			return nil
		}

		if err := setWindowsInterfaceMTU("WDTT", 1280); err != nil {
			t.Fatalf("expected nil when only ipv6 fails, got %v", err)
		}
		if len(calls) != 2 || calls[0][1] != "ipv4" || calls[1][1] != "ipv6" {
			t.Fatalf("expected ipv4 then ipv6 calls, got %#v", calls)
		}
	})

	t.Run("invalid MTU error mentions valid bounds", func(t *testing.T) {
		err := setWindowsInterfaceMTU("WDTT", 100)
		if err == nil || !strings.Contains(err.Error(), "576") || !strings.Contains(err.Error(), "65535") {
			t.Fatalf("expected valid MTU range in error, got %v", err)
		}
	})
}
