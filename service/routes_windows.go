//go:build windows

package service

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procDeleteIpForwardEntry2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("DeleteIpForwardEntry2")

// Подменяются в тестах, чтобы не трогать живую таблицу маршрутов.
var (
	readRoutesFn     = readRoutes
	deleteRouteRowFn = deleteRouteRow
)

func readRoutes() ([]windows.MibIpForwardRow2, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return append([]windows.MibIpForwardRow2(nil), table.Rows()...), nil
}

func deleteRouteRow(row *windows.MibIpForwardRow2) error {
	if err := procDeleteIpForwardEntry2.Find(); err != nil {
		return err
	}
	r, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	runtime.KeepAlive(row)
	if r != 0 {
		return windows.Errno(r)
	}
	return nil
}

func sockaddrIPv4(sa *windows.RawSockaddrInet) netip.Addr {
	if sa.Family != windows.AF_INET {
		return netip.Addr{}
	}
	return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr)
}

// DeleteHostRoute удаляет статический маршрут /32 с точно этими адресом и
// шлюзом. false — такого маршрута нет (снят или исчез при перезагрузке).
func DeleteHostRoute(r HostRoute) (bool, error) {
	rows, err := readRoutesFn()
	if err != nil {
		return false, err
	}
	found := false
	for i := range rows {
		row := &rows[i]
		if row.Protocol != windows.MIB_IPPROTO_NETMGMT || row.DestinationPrefix.PrefixLength != 32 ||
			sockaddrIPv4(&row.DestinationPrefix.Prefix) != r.Dest || sockaddrIPv4(&row.NextHop) != r.Gateway {
			continue
		}
		err := deleteRouteRowFn(row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			continue
		}
		if err != nil {
			return found, err
		}
		found = true
	}
	return found, nil
}
