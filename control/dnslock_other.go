//go:build !windows

package control

import (
	"errors"
	"time"
)

// ErrDNSLockBusy — мьютекс DNS держит другой процесс WDTT.
var ErrDNSLockBusy = errors.New("DNS адаптеров сейчас под управлением другого процесса WDTT")

// LockDNS — системный DNS подменяется только в Windows; блокировать нечего.
func LockDNS(time.Duration) (func(), error) { return func() {}, nil }
