//go:build windows

package core

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSetWindowsInterfaceMetric(t *testing.T) {
	netsh, resolve, read := runNetshFn, interfaceLUIDAndGUIDByAliasFn, getIPInterfaceEntryFn
	t.Cleanup(func() {
		runNetshFn, interfaceLUIDAndGUIDByAliasFn, getIPInterfaceEntryFn = netsh, resolve, read
	})

	const iface = "Test Tunnel 2"
	const luid = 0x123456789
	wantArgs := []string{"interface", "ipv4", "set", "interface", "interface=" + iface, "metric=1", "store=active"}
	for _, tc := range []struct {
		name      string
		metric    uint32
		automatic uint8
		failAt    string
		mismatch  string
	}{
		{name: "manual", metric: 1},
		{name: "silent no-op", metric: 5, automatic: 1, mismatch: "got 5 (automatic=true)"},
		{name: "automatic with matching value", metric: 1, automatic: 1, mismatch: "automatic=true"},
		{name: "wrong manual value", metric: 5, mismatch: "got 5 (automatic=false)"},
		{name: "netsh failed", failAt: "set"},
		{name: "alias missing", failAt: "resolve"},
		{name: "read failed", failAt: "read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			step := func(name string) error {
				calls = append(calls, name)
				if name == tc.failAt {
					return windows.ERROR_ACCESS_DENIED
				}
				return nil
			}
			runNetshFn = func(args ...string) error {
				if !slices.Equal(args, wantArgs) {
					t.Fatalf("netsh args = %q, want %q", args, wantArgs)
				}
				return step("set")
			}
			interfaceLUIDAndGUIDByAliasFn = func(alias string) (uint64, windows.GUID, error) {
				if alias != iface {
					t.Fatalf("resolved %q, want %q", alias, iface)
				}
				return luid, windows.GUID{}, step("resolve")
			}
			getIPInterfaceEntryFn = func(row *windows.MibIpInterfaceRow) error {
				if *row != (windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: luid}) {
					t.Fatalf("unexpected interface query: %+v", *row)
				}
				row.Metric, row.UseAutomaticMetric = tc.metric, tc.automatic
				return step("read")
			}

			err := setWindowsInterfaceMetric(iface, 1)
			wantCalls := []string{"set", "resolve", "read"}
			if tc.failAt != "" {
				wantCalls = wantCalls[:slices.Index(wantCalls, tc.failAt)+1]
				if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
					t.Fatalf("expected wrapped access denied, got %v", err)
				}
			} else if tc.mismatch != "" {
				if err == nil || !strings.Contains(err.Error(), tc.mismatch) {
					t.Fatalf("expected %q in error, got %v", tc.mismatch, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("calls = %v, want %v", calls, wantCalls)
			}
		})
	}
}
