package core

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/windows"
)

// ipUnicastIf — опция IP_UNICAST_IF (ws2ipdef.h): исходящий адаптер сокета.
const ipUnicastIf = 0x1f

// setUnicastInterface отправляет пакеты IPv4-сокета через адаптер index, минуя
// маршруты остальных. Индекс передаётся в сетевом порядке байт.
func setUnicastInterface(fd uintptr, index uint32) error {
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], index)
	if err := windows.Setsockopt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, &v[0], int32(len(v))); err != nil {
		return fmt.Errorf("привязка сокета к адаптеру %d: %w", index, err)
	}
	return nil
}
