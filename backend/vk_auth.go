package backend

import (
	"context"
	"log"
)

func (a *App) OpenVkLoginWindow() {
	ui.EventsEmit(a.ctx, "vk_open_login")
}

func (a *App) CloseVkLoginWindow() {
	ui.EventsEmit(a.ctx, "vk_close_login")
}

// GetVkToken оставлен для совместимости привязок: токен веб-версии наружу не
// отдаётся, вход хранится в профиле WebView2.
func (a *App) GetVkToken() string { return "" }

// VkLogin — явный вход в аккаунт VK (кнопка в настройках): видимое окно
// m.vk.com, закрывается само после входа. Результат — событие vk_login_done
// ("ok" или "").
func (a *App) VkLogin() error {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[VK Auth] PANIC: %v", r)
			}
		}()
		ctx := a.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		result := ""
		if err := currentAuthUI().Login(ctx, a.ctx); err == nil {
			result = "ok"
		}
		ui.EventsEmit(a.ctx, "vk_login_done", result)
	}()
	return nil
}

// CancelVkOAuth закрывает окно VK, если оно открыто: ожидающий вход
// завершится с отменой.
func (a *App) CancelVkOAuth() { currentAuthUI().CancelLogin() }
