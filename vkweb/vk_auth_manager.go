//go:build windows

package vkweb

import (
	"context"
	"sync"

	"github.com/lxn/win"

	"wdtt-desktop/backend"
)

// turnCredsPayload — TURN-креды звонка из ответа VK.
type turnCredsPayload struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
}

// authManager — общее состояние окна VK для привязок UI.
type authManager struct {
	mu         sync.Mutex
	ctx        context.Context // контекст Wails для событий в UI
	windowHWND win.HWND        // открытое окно VK (для CancelLogin)
}

var vkAuth = &authManager{}

func (m *authManager) setAppCtx(ctx context.Context) {
	if ctx == nil {
		return
	}
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
}

func (m *authManager) appCtx() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ctx
}

func (m *authManager) setWindowHWND(hwnd win.HWND) {
	m.mu.Lock()
	m.windowHWND = hwnd
	m.mu.Unlock()
}

// UI — авторизация VK окнами WebView2 (backend.AuthUI).
type UI struct{}

var _ backend.AuthUI = UI{}

// SolveCaptcha — см. SolveCaptchaWebView.
func (UI) SolveCaptcha(mode, redirectURI, sessionToken string) (string, error) {
	return SolveCaptchaWebView(mode, redirectURI, sessionToken)
}

// FetchTurnCreds — см. FetchVkAccountTurnCreds.
func (UI) FetchTurnCreds(ctx, appCtx context.Context, hash string, onInteractive func()) (string, string, []string, error) {
	return FetchVkAccountTurnCreds(ctx, appCtx, hash, onInteractive)
}

// Login открывает видимое окно m.vk.com и ждёт входа пользователя.
func (UI) Login(ctx, appCtx context.Context) error {
	vkAuth.setAppCtx(appCtx)
	ctx, cancel := context.WithTimeout(ctx, vkLoginTimeout)
	defer cancel()
	if err := acquireVkWebView(ctx); err != nil {
		return err
	}
	defer releaseVkWebView()
	_, err := runVkWebViewSession(ctx, &vkWebSession{mode: vkModeLogin, startURL: vkLoginURL})
	if err != nil {
		vkLogf("Вход в VK не завершён: %v", err)
		return err
	}
	vkLogf("Вход в VK выполнен")
	return nil
}

// CancelLogin закрывает окно VK, если оно открыто: ожидающий вход
// завершится с отменой.
func (UI) CancelLogin() {
	vkAuth.mu.Lock()
	hwnd := vkAuth.windowHWND
	vkAuth.mu.Unlock()
	if hwnd != 0 {
		win.PostMessage(hwnd, win.WM_CLOSE, 0, 0)
	}
	vkLogf("Окно VK закрыто по запросу")
}
