//go:build !windows

package service

import "errors"

// DeleteHostRoute есть только в Windows.
func DeleteHostRoute(HostRoute) (bool, error) {
	return false, errors.New("удаление маршрутов поддерживается только в Windows")
}
