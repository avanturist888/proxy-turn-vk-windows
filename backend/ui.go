package backend

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
)

// UI — всё, что backend просит у окна. Реализацию на Wails подключает
// main.go (пакет wailsui), служба — свой приёмник событий. Сам backend не
// импортирует ни Wails, ни WebView2, поэтому собирается и в cmd/svc.
type UI interface {
	EventsEmit(ctx context.Context, name string, data ...interface{})
	WindowShow(ctx context.Context)
	WindowHide(ctx context.Context)
	WindowUnminimise(ctx context.Context)
	Quit(ctx context.Context)
}

// AuthUI — интерактивная авторизация VK (окна WebView2 или, в службе, запрос
// к непривилегированному окну через канал управления).
type AuthUI interface {
	// SolveCaptcha возвращает success_token капчи.
	SolveCaptcha(mode, redirectURI, sessionToken string) (string, error)
	// FetchTurnCreds — TURN-креды звонка hash через аккаунт VK.
	// onInteractive вызывается один раз, если понадобился вход пользователя.
	FetchTurnCreds(ctx, appCtx context.Context, hash string, onInteractive func()) (user, pass string, urls []string, err error)
	// Login — явный вход в аккаунт VK; возвращается после входа или отмены.
	Login(ctx, appCtx context.Context) error
	// CancelLogin закрывает открытое окно входа.
	CancelLogin()
}

// ErrNoAuthUI — в этом процессе некому показать окно авторизации VK.
var ErrNoAuthUI = errors.New("окно авторизации VK недоступно в этом процессе")

type headlessUI struct{}

func (headlessUI) EventsEmit(context.Context, string, ...interface{}) {}
func (headlessUI) WindowShow(context.Context)                         {}
func (headlessUI) WindowHide(context.Context)                         {}
func (headlessUI) WindowUnminimise(context.Context)                   {}
func (headlessUI) Quit(context.Context)                               {}

type noAuthUI struct{}

func (noAuthUI) SolveCaptcha(string, string, string) (string, error) { return "", ErrNoAuthUI }
func (noAuthUI) FetchTurnCreds(context.Context, context.Context, string, func()) (string, string, []string, error) {
	return "", "", nil, ErrNoAuthUI
}
func (noAuthUI) Login(context.Context, context.Context) error { return ErrNoAuthUI }
func (noAuthUI) CancelLogin()                                 {}

// uiHolder — обёртка для atomic.Pointer: окно одно на процесс, но события
// идут из многих горутин.
type uiHolder struct{ UI }
type authHolder struct{ AuthUI }

var (
	uiPtr   atomic.Pointer[uiHolder]
	authPtr atomic.Pointer[authHolder]
)

func init() {
	SetUI(nil)
	SetAuthUI(nil)
}

// SetUI подключает окно; nil — без окна. Вызывается до запуска приложения.
func SetUI(u UI) {
	if u == nil {
		u = headlessUI{}
	}
	uiPtr.Store(&uiHolder{u})
}

// SetAuthUI подключает авторизацию VK; nil — недоступна.
func SetAuthUI(a AuthUI) {
	if a == nil {
		a = noAuthUI{}
	}
	authPtr.Store(&authHolder{a})
}

func currentAuthUI() AuthUI { return authPtr.Load().AuthUI }

// uiProxy — точка вызова окна из backend: ui.EventsEmit(…), ui.Quit(…).
type uiProxy struct{}

var ui uiProxy

func (uiProxy) EventsEmit(ctx context.Context, name string, data ...interface{}) {
	uiPtr.Load().EventsEmit(ctx, name, data...)
}
func (uiProxy) WindowShow(ctx context.Context)       { uiPtr.Load().WindowShow(ctx) }
func (uiProxy) WindowHide(ctx context.Context)       { uiPtr.Load().WindowHide(ctx) }
func (uiProxy) WindowUnminimise(ctx context.Context) { uiPtr.Load().WindowUnminimise(ctx) }
func (uiProxy) Quit(ctx context.Context)             { uiPtr.Load().Quit(ctx) }

// Для пакета vkweb (окна WebView2).

// ConfigDir — папка настроек этого процесса.
func ConfigDir() string { return configDir() }

// LocalDeviceID — постоянный ID этой установки.
func LocalDeviceID() string { return localDeviceID() }

// ShortHash — короткий необратимый идентификатор ссылки для логов.
func ShortHash(h string) string { return shortHash(h) }

// SessionLogActive — идёт ли сейчас лог в файл сессии (и тем самым в окно).
func SessionLogActive() bool {
	_, ok := log.Writer().(*wailsLogWriter)
	return ok
}

// AppVersion — версия сборки (см. appVersion).
func AppVersion() string { return appVersion }
