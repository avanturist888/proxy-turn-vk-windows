//go:build windows

package backend

import (
	"context"
	"sync"

	"github.com/lxn/win"
)

// VkAuthManager — общее состояние окна VK для привязок UI.
type VkAuthManager struct {
	mu         sync.Mutex
	ctx        context.Context // контекст Wails для событий в UI
	token      string
	windowHWND win.HWND // открытое окно VK (для CancelVkOAuth)
}

var vkAuth = &VkAuthManager{}

func (m *VkAuthManager) setAppCtx(ctx context.Context) {
	if ctx == nil {
		return
	}
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
}

func (m *VkAuthManager) appCtx() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ctx
}

func (m *VkAuthManager) setWindowHWND(hwnd win.HWND) {
	m.mu.Lock()
	m.windowHWND = hwnd
	m.mu.Unlock()
}

func (a *App) GetVkToken() string {
	vkAuth.mu.Lock()
	defer vkAuth.mu.Unlock()
	return vkAuth.token
}

// CancelVkOAuth закрывает окно VK, если оно открыто: ожидающий вход
// завершится с отменой.
func (a *App) CancelVkOAuth() {
	vkAuth.mu.Lock()
	hwnd := vkAuth.windowHWND
	vkAuth.token = ""
	vkAuth.mu.Unlock()

	if hwnd != 0 {
		win.PostMessage(hwnd, win.WM_CLOSE, 0, 0)
	}
	vkLogf("Окно VK закрыто по запросу")
}
