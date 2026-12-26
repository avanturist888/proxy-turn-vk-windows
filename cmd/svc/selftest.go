//go:build windows

package main

import (
	"fmt"
	"os"
	"time"

	"wdtt-desktop/backend"
	"wdtt-desktop/control"
	"wdtt-desktop/service"
)

// selfTest проверяет всё, что нужно службе до туннеля: каталог и права,
// настройки, состояние обновления, канал управления. Адаптер, маршруты, DNS и
// диспетчер служб не затрагиваются.
func selfTest(layout service.Layout) (any, error) {
	if err := layout.Secure(); err != nil {
		return nil, err
	}
	if _, err := layout.LoadOptions(); err != nil {
		return nil, err
	}
	tx := newTransaction(layout)
	st, err := tx.State()
	if err != nil {
		return nil, err
	}
	// Рабочая служба может быть запущена — её канал не занимаем.
	if os.Getenv("WDTT_PIPE") == "" {
		if err := os.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-selftest-%d`, os.Getpid())); err != nil {
			return nil, err
		}
	}
	host := backend.NewServiceHost(backend.ServiceHostConfig{Layout: layout, Slot: st.Active, Tx: tx})
	l, err := control.ListenWithOptions(control.ListenOptions{ServiceMode: true})
	if err != nil {
		return nil, fmt.Errorf("канал управления: %w", err)
	}
	defer l.Close()
	go control.Serve(l, host.Handle)
	info, err := control.PingService(5 * time.Second)
	if err != nil {
		return nil, fmt.Errorf("канал управления: %w", err)
	}
	resp, err := control.CallService(control.Request{Cmd: control.CmdProfiles}, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("профили: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("профили: %s", resp.Error)
	}
	return map[string]any{"version": info.Version, "active": st.Active, "dataDir": layout.Root, "isolated": layout.Isolated}, nil
}
