//go:build windows

package vkweb

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"github.com/wailsapp/go-webview2/pkg/edge"
	"github.com/wailsapp/go-webview2/webviewloader"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"wdtt-desktop/backend"
	"wg-turn-client/core"
)

// Окно VK (WebView2) нужно для режима «Аккаунт»: TURN-креды звонка выдаёт
// страница m.vk.com/call/join/<hash> залогиненному пользователю. Вход
// сохраняется в профиле WebView2 (backend.ConfigDir()/webview2), поэтому обычно креды
// приходят тихо, в скрытом окне. Окно показывается, только если VK просит
// войти или креды не пришли за vkSilentGrace.

const (
	vkCallJoinURL = "https://m.vk.com/call/join/"
	vkLoginURL    = "https://m.vk.com/"
	// vkSilentGrace — сколько ждём кредов в скрытом окне, прежде чем показать
	// его пользователю (страница звонка может ждать нажатия).
	vkSilentGrace = 12 * time.Second
	// vkLoginBounceGrace — задержка перед показом окна на адресе входа VK:
	// залогиненная сессия часто проходит короткий SSO-редирект
	// (m.vk.com → m.vk.ru → login.vk.ru → m.vk.ru/login → m.vk.ru/call/join/...),
	// и показывать окно ради него не нужно.
	vkLoginBounceGrace = 3 * time.Second
	// vkLoginTimeout — предел явного входа (кнопка «Войти в VK»).
	vkLoginTimeout = 10 * time.Minute
	vkWindowWidth  = 800
	vkWindowHeight = 700
	// vkScriptAddTimeout — предел ожидания регистрации перехватчика в WebView2
	// (обычно доли секунды).
	vkScriptAddTimeout = 10 * time.Second
)

// vkWebViewLock — одно окно VK за раз: общий профиль WebView2 и одна
// интерактивная сессия входа. Канал вместо sync.Mutex, чтобы ожидание
// уважало ctx (Отключить / Stop).
var vkWebViewLock = make(chan struct{}, 1)

func acquireVkWebView(ctx context.Context) error {
	select {
	case vkWebViewLock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseVkWebView() { <-vkWebViewLock }

// vkWindowPoll — как часто ожидающий очереди проверяет, видно ли занявшее её окно.
const vkWindowPoll = 200 * time.Millisecond

// acquireVkWebViewForCreds — acquireVkWebView для запроса кредов. Если очередь
// держит видимое окно (пользователь как раз входит в VK), запрос тоже ждёт
// пользователя — об этом сообщает onInteractive.
func acquireVkWebViewForCreds(ctx context.Context, onInteractive func()) error {
	t := time.NewTicker(vkWindowPoll)
	defer t.Stop()
	for {
		select {
		case vkWebViewLock <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if s := vkActiveSession.Load(); s != nil && s.visible.Load() {
				onInteractive()
			}
		}
	}
}

func vkLogf(format string, args ...interface{}) {
	msg := fmt.Sprintf("[VK Auth] "+format, args...)
	log.Printf("%s", msg)
	// Во время сессии log уже идёт в UI  — не дублируем.
	if backend.SessionLogActive() {
		return
	}
	if ctx := vkAuth.appCtx(); ctx != nil {
		wailsRuntime.EventsEmit(ctx, "log", "INFO", msg)
	}
}

// FetchVkAccountTurnCreds получает TURN-креды звонка hash через аккаунт VK.
// Сначала — HTTP API по сохранённой сессии (vk_api_join.go, доли секунды).
// Если VK ответил, что звонок мёртв, — сразу *core.CallUnavailableError, без
// окна. Иначе (нет сессии, протухла, сеть) — окно VK: тихий путь — скрытое
// окно с сохранённым входом; если нужен вход, вызывает onInteractive (один
// раз) и показывает окно. ctx отменяет ожидание и закрывает окно; закрытие
// окна пользователем — core.ErrVkAccountAuthCancelled.
func FetchVkAccountTurnCreds(ctx context.Context, appCtx context.Context, hash string, onInteractive func()) (user, pass string, urls []string, err error) {
	hash = strings.TrimSpace(hash)
	if hash == "" {
		return "", "", nil, fmt.Errorf("empty VK call hash")
	}
	if onInteractive == nil {
		onInteractive = func() {}
	}
	onInteractive = sync.OnceFunc(onInteractive)
	vkAuth.setAppCtx(appCtx)
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}

	started := time.Now()
	creds, apiErr := vkAPI.join(ctx, hash)
	if apiErr == nil {
		vkLogf("TURN-креды аккаунта получены через API за %d мс (ссылка %s, urls=%d)",
			time.Since(started).Milliseconds(), backend.ShortHash(hash), len(creds.URLs))
		return creds.User, creds.Pass, creds.URLs, nil
	}
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	var dead *core.CallUnavailableError
	if errors.As(apiErr, &dead) {
		vkLogf("Звонок недоступен (ссылка %s): %v", backend.ShortHash(hash), apiErr)
		return "", "", nil, apiErr
	}
	if !core.InteractionAllowed(ctx) {
		return "", "", nil, fmt.Errorf("%w: %v", core.ErrInteractionRequired, apiErr)
	}
	vkLogf("Вход через API не удался (%v) — открываю окно VK", apiErr)

	if err := acquireVkWebViewForCreds(ctx, onInteractive); err != nil {
		return "", "", nil, err
	}
	defer releaseVkWebView()

	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	// Пока ждали окно, другой воркер мог уже получить креды этого хеша.
	if u, p, cached, ok := core.GetInjectedTurnCreds(hash); ok {
		return u, p, cached, nil
	}

	s := &vkWebSession{
		mode:          vkModeTurn,
		startURL:      vkCallJoinURL + hash,
		onInteractive: onInteractive,
	}
	vkLogf("Получение TURN-кредов аккаунта (ссылка %s)", backend.ShortHash(hash))
	creds, err = runVkWebViewSession(ctx, s)
	if err != nil {
		vkLogf("Окно VK завершилось без кредов: %v", err)
		return "", "", nil, err
	}
	vkLogf("TURN-креды аккаунта получены (urls=%d)", len(creds.URLs))
	return creds.User, creds.Pass, creds.URLs, nil
}

type vkWindowMode int

const (
	vkModeTurn  vkWindowMode = iota // скрытое окно звонка, ждём turn_server
	vkModeLogin                     // видимое окно входа, ждём /feed
)

// vkWebSession — состояние одного окна VK. Живёт на своём STA-потоке; из
// других горутин трогаются только атомарные поля.
type vkWebSession struct {
	mode          vkWindowMode
	startURL      string
	onInteractive func()

	hwnd           win.HWND
	ctrl           atomic.Pointer[edge.ICoreWebView2Controller]
	closeRequested atomic.Bool // WM_CLOSE: пользователь закрыл окно или CancelVkOAuth
	visible        atomic.Bool // окно показано пользователю
	sizedOnce      bool

	navs        chan string           // адреса из NavigationStarting
	turn        chan turnCredsPayload // креды из перехватчика страницы
	callErr     chan error            // VK ответил странице, что звонок недоступен
	scriptAdded chan uintptr          // HRESULT регистрации перехватчика
	cookies     chan vkCookieResult   // ответ GetCookies (снятие сессии для API)
}

// vkActiveSession — открытое сейчас окно (не больше одного, см. vkWebViewLock):
// по нему оконная процедура находит сессию.
var vkActiveSession atomic.Pointer[vkWebSession]

// runVkWebViewSession запускает окно на отдельном OS-потоке с COM STA и
// ждёт результата. Поток не отпускается (LockOSThread без Unlock): после
// выхода горутины Go завершит его вместе с очередью сообщений и состоянием COM.
func runVkWebViewSession(ctx context.Context, s *vkWebSession) (turnCredsPayload, error) {
	type result struct {
		creds turnCredsPayload
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				select {
				case done <- result{err: fmt.Errorf("VK WebView panic: %v", r)}:
				default:
				}
			}
		}()
		runtime.LockOSThread()
		if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil {
			done <- result{err: fmt.Errorf("CoInitializeEx: %w", err)}
			return
		}
		defer windows.CoUninitialize()
		creds, err := s.run(ctx)
		done <- result{creds, err}
	}()
	r := <-done
	return r.creds, r.err
}

var vkClassCounter atomic.Int32

// run — окно и цикл сообщений сессии. Вызывается на STA-потоке.
func (s *vkWebSession) run(ctx context.Context) (turnCredsPayload, error) {
	var none turnCredsPayload
	s.navs = make(chan string, 32)
	s.turn = make(chan turnCredsPayload, 1)
	s.callErr = make(chan error, 1)
	s.scriptAdded = make(chan uintptr, 1)
	s.cookies = make(chan vkCookieResult, 1)

	hInst := win.GetModuleHandle(nil)
	className, _ := syscall.UTF16PtrFromString(fmt.Sprintf("WdttVkWin_%d", vkClassCounter.Add(1)))
	wc := win.WNDCLASSEX{
		CbSize:        uint32(unsafe.Sizeof(win.WNDCLASSEX{})),
		Style:         win.CS_HREDRAW | win.CS_VREDRAW,
		LpfnWndProc:   windows.NewCallback(vkWndProc),
		HInstance:     hInst,
		HCursor:       win.LoadCursor(0, win.MAKEINTRESOURCE(32512)),
		HbrBackground: win.HBRUSH(win.COLOR_WINDOW + 1),
		LpszClassName: className,
	}
	if atom := win.RegisterClassEx(&wc); atom == 0 {
		return none, fmt.Errorf("RegisterClassEx failed")
	}
	defer win.UnregisterClass(className)

	vkActiveSession.Store(s)
	defer vkActiveSession.CompareAndSwap(s, nil)

	// Окно создаётся скрытым (без WS_VISIBLE): тихий путь не мелькает.
	// WS_OVERLAPPEDWINDOW позволяет растягивать и разворачивать окно;
	// стартовый размер масштабируется по DPI монитора (PerMonitorV2).
	s.hwnd = win.CreateWindowEx(
		0, className,
		syscall.StringToUTF16Ptr("VK Авторизация"),
		win.WS_OVERLAPPEDWINDOW,
		win.CW_USEDEFAULT, win.CW_USEDEFAULT, vkWindowWidth, vkWindowHeight,
		0, 0, hInst, nil,
	)
	if s.hwnd == 0 {
		return none, fmt.Errorf("CreateWindowEx failed")
	}
	resizeAndCenterWindow(s.hwnd, vkWindowWidth, vkWindowHeight)
	s.sizedOnce = true
	defer win.DestroyWindow(s.hwnd)
	vkAuth.setWindowHWND(s.hwnd)
	defer vkAuth.setWindowHWND(0)

	chrome := edge.NewChromium()
	envErr := make(chan error, 1)
	chrome.SetErrorCallback(func(err error) {
		select {
		case envErr <- err:
		default:
		}
	})
	*(*uintptr)(unsafe.Pointer(chrome)) = uintptr(s.hwnd)
	// webview — наша ссылка на ICoreWebView2 (GetCoreWebView2), nil до неё.
	var webview *edge.ICoreWebView2
	// Порядок закрытия: ShuttingDown → Close контроллера → освобождение
	// нашей COM-ссылки webview → окно (DestroyWindow, defer выше).
	defer func() {
		s.ctrl.Store(nil)
		chrome.MessageCallback = nil
		chrome.ShuttingDown()
		if ctrl := chrome.GetController(); ctrl != nil {
			closeWebViewController(ctrl)
			ctrl.Release()
		}
		if webview != nil {
			webview.Release()
		}
		*(*uintptr)(unsafe.Pointer(chrome)) = 0
		chrome.SetErrorCallback(nil)
		// Обработчики событий, которые держал WebView2, — поля chrome.
		runtime.KeepAlive(chrome)
	}()

	if err := webviewloader.CreateCoreWebView2EnvironmentWithOptions(
		&vkEnvHandler{chrome: chrome, errCh: envErr},
		webviewloader.WithUserDataFolder(filepath.Join(backend.ConfigDir(), "webview2")),
	); err != nil {
		return none, fmt.Errorf("WebView2 environment: %w", err)
	}

	for chrome.GetController() == nil {
		if err := s.pump(ctx); err != nil {
			return none, err
		}
		select {
		case err := <-envErr:
			return none, fmt.Errorf("WebView2: %w", err)
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}

	ctrl := chrome.GetController()
	s.ctrl.Store(ctrl)
	wv, err := ctrl.GetCoreWebView2()
	if err != nil {
		return none, fmt.Errorf("GetCoreWebView2: %w", err)
	}
	webview = wv
	if settings, err := webview.GetSettings(); err == nil && settings != nil {
		settings.PutAreDevToolsEnabled(false)
		settings.PutAreDefaultContextMenusEnabled(false)
		settings.Release()
	}
	syncWebViewBounds(s.hwnd, ctrl)
	ctrl.PutIsVisible(true)

	addNavStarting(webview)

	if s.mode == vkModeTurn {
		chrome.MessageCallback = func(message string, _ *edge.ICoreWebView2, _ *edge.ICoreWebView2WebMessageReceivedEventArgs) {
			if creds, ok := parseTurnMessage(message); ok {
				select {
				case s.turn <- creds:
				default:
				}
				return
			}
			if callErr, ok := parseCallErrorMessage(message); ok {
				select {
				case s.callErr <- callErr:
				default:
				}
			}
		}
		// Перехватчик должен стоять до первой загрузки страницы звонка, иначе
		// ответ с turn_server может прийти раньше него: ждём подтверждения
		// регистрации и только потом Navigate.
		if err := s.addScriptAndWait(ctx, webview, interceptorScript); err != nil {
			return none, fmt.Errorf("inject interceptor: %w", err)
		}
	} else {
		s.show()
	}

	if err := webview.Navigate(s.startURL); err != nil {
		return none, fmt.Errorf("Navigate: %w", err)
	}

	winState := newVkTurnWindowState(time.Now())
	if s.mode == vkModeLogin {
		winState.shown = true
	}
	interactive := false
	showInteractive := func(why string) {
		if !interactive {
			interactive = true
			vkLogf("Нужен вход в VK (%s) — показываю окно", why)
			if s.onInteractive != nil {
				s.onInteractive()
			}
		}
		winState.shown = true
		s.show()
	}

	for {
		if err := s.pump(ctx); err != nil {
			return none, err
		}
		select {
		case creds := <-s.turn:
			// Вход в профиле окна рабочий — сохраняем сессию, чтобы
			// следующие креды брать через API, без окна.
			if err := s.saveSessionCookies(ctx, webview); err != nil {
				return none, err
			}
			return creds, nil
		case err := <-s.callErr:
			return none, err
		default:
		}
		for drained := false; !drained; {
			select {
			case uri := <-s.navs:
				if s.mode == vkModeLogin {
					if isVkLoggedIn(uri) {
						if err := s.saveSessionCookies(ctx, webview); err != nil {
							return none, err
						}
						return none, nil
					}
					continue
				}
				if winState.onNav(uri, time.Now()) == vkTurnNavHideAndRejoin {
					// Вход выполнен — прячем окно и возвращаемся к звонку.
					// Если звонок ждёт нажатия, окно покажется снова по vkSilentGrace.
					vkLogf("Вход в VK выполнен, открываю звонок")
					s.visible.Store(false)
					win.ShowWindow(s.hwnd, win.SW_HIDE)
					if err := webview.Navigate(s.startURL); err != nil {
						return none, fmt.Errorf("Navigate: %w", err)
					}
				}
			default:
				drained = true
			}
		}
		if s.mode == vkModeTurn {
			if why, show := winState.dueShowReason(time.Now()); show {
				showInteractive(why)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type vkTurnNavAction int

const (
	vkTurnNavNone vkTurnNavAction = iota
	vkTurnNavHideAndRejoin
)

// vkTurnWindowState — чистая логика видимости скрытого окна звонка (vkModeTurn):
// откладывает показ на адресах входа на vkLoginBounceGrace, чтобы короткий
// SSO-редирект до /call/join/... не вспыхивал окном, но гарантированно
// показывает окно, если страница остаётся на входе или креды не пришли за
// vkSilentGrace.
type vkTurnWindowState struct {
	shown              bool
	graceUntil         time.Time
	loginPendingAt     time.Time
	silentFeedRejoined bool
}

func newVkTurnWindowState(now time.Time) vkTurnWindowState {
	return vkTurnWindowState{
		graceUntil: now.Add(vkSilentGrace),
	}
}

func (st *vkTurnWindowState) onNav(uri string, now time.Time) vkTurnNavAction {
	if st.shown {
		if isVkLoggedIn(uri) {
			st.shown = false
			st.loginPendingAt = time.Time{}
			st.silentFeedRejoined = false
			st.graceUntil = now.Add(vkSilentGrace)
			return vkTurnNavHideAndRejoin
		}
		return vkTurnNavNone
	}
	switch {
	case isVkLoginURL(uri):
		if st.loginPendingAt.IsZero() {
			st.loginPendingAt = now.Add(vkLoginBounceGrace)
		}
	case isVkCallJoinURL(uri):
		st.loginPendingAt = time.Time{}
	case isVkLoggedIn(uri):
		// Быстрый автовход успел завершиться переходом на /feed внутри
		// vkLoginBounceGrace: возвращаемся к startURL в скрытом окне (не более
		// одного раза за скрытый цикл, чтобы редирект call→login→feed не зациклился).
		if !st.loginPendingAt.IsZero() && !st.silentFeedRejoined {
			st.loginPendingAt = time.Time{}
			st.silentFeedRejoined = true
			st.graceUntil = now.Add(vkSilentGrace)
			return vkTurnNavHideAndRejoin
		}
	}
	return vkTurnNavNone
}

func (st *vkTurnWindowState) dueShowReason(now time.Time) (string, bool) {
	if st.shown {
		return "", false
	}
	if !st.loginPendingAt.IsZero() && !now.Before(st.loginPendingAt) {
		st.shown = true
		st.loginPendingAt = time.Time{}
		return "страница входа", true
	}
	if now.After(st.graceUntil) {
		st.shown = true
		st.loginPendingAt = time.Time{}
		return "креды не пришли", true
	}
	return "", false
}

// addScriptAndWait регистрирует скрипт для каждой новой страницы и ждёт
// подтверждения WebView2 (регистрация асинхронная), продолжая обрабатывать
// сообщения окна: COM-колбэк приходит через очередь этого потока.
func (s *vkWebSession) addScriptAndWait(ctx context.Context, wv *edge.ICoreWebView2, script string) error {
	if err := addScriptToExecuteOnDocumentCreated(wv, script); err != nil {
		return err
	}
	deadline := time.Now().Add(vkScriptAddTimeout)
	for {
		if err := s.pump(ctx); err != nil {
			return err
		}
		select {
		case hr := <-s.scriptAdded:
			if int32(hr) < 0 {
				return fmt.Errorf("WebView2 rejected script: hr=0x%08x", uint32(hr))
			}
			return nil
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("WebView2 did not confirm script registration in %v", vkScriptAddTimeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// pump обрабатывает сообщения окна. Ошибка — пора закрываться: ctx отменён
// (Отключить, Stop, выход) или пользователь закрыл окно.
func (s *vkWebSession) pump(ctx context.Context) error {
	var msg win.MSG
	for win.PeekMessage(&msg, 0, 0, 0, win.PM_REMOVE) {
		win.TranslateMessage(&msg)
		win.DispatchMessage(&msg)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closeRequested.Load() {
		return core.ErrVkAccountAuthCancelled
	}
	return nil
}

func (s *vkWebSession) show() {
	s.visible.Store(true)
	if !s.sizedOnce {
		resizeAndCenterWindow(s.hwnd, vkWindowWidth, vkWindowHeight)
		s.sizedOnce = true
	} else {
		centerWindow(s.hwnd)
	}
	win.ShowWindow(s.hwnd, win.SW_SHOW)
	win.SetForegroundWindow(s.hwnd)
	syncWebViewBounds(s.hwnd, s.ctrl.Load())
}

// parseTurnMessage разбирает сообщение перехватчика {"turndata": base64(JSON)}.
func parseTurnMessage(message string) (turnCredsPayload, bool) {
	var pd struct {
		Turndata string `json:"turndata"`
	}
	if err := json.Unmarshal([]byte(message), &pd); err != nil || pd.Turndata == "" {
		return turnCredsPayload{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(pd.Turndata)
	if err != nil {
		return turnCredsPayload{}, false
	}
	var creds turnCredsPayload
	if err := json.Unmarshal(raw, &creds); err != nil {
		return turnCredsPayload{}, false
	}
	if creds.User == "" || creds.Pass == "" || len(creds.URLs) == 0 {
		return turnCredsPayload{}, false
	}
	return creds, true
}

// parseCallErrorMessage разбирает сообщение перехватчика
// {"callerror": {"code": 951, "msg": "..."}}: VK ответил странице, что звонок
// не найден или завершён. Такой хеш мёртв и в режиме аккаунта — ядро сразу
// переходит к следующему хешу (core.CallUnavailableError), не дожидаясь
// таймаута окна.
func parseCallErrorMessage(message string) (*core.CallUnavailableError, bool) {
	var pd struct {
		CallError *struct {
			Code int `json:"code"`
		} `json:"callerror"`
	}
	if err := json.Unmarshal([]byte(message), &pd); err != nil || pd.CallError == nil {
		return nil, false
	}
	if !isDeadCallCode(pd.CallError.Code) {
		return nil, false
	}
	return &core.CallUnavailableError{Code: pd.CallError.Code}, true
}

// isDeadCallCode — коды VK «звонок не найден / завершён»: 951, 954 и 9xxx,
// кроме 9005 (запрет анонимных звонков — не про конкретный хеш). Тот же
// набор проверяет interceptorScript.
func isDeadCallCode(code int) bool {
	return code == 951 || code == 954 || (code >= 9000 && code <= 9999 && code != 9005)
}

var (
	user32DpiDLL        = windows.NewLazySystemDLL("user32.dll")
	kernel32MemDLL      = windows.NewLazySystemDLL("kernel32.dll")
	procGetDpiWin       = user32DpiDLL.NewProc("GetDpiForWindow")
	procGetDpiSys       = user32DpiDLL.NewProc("GetDpiForSystem")
	procMonitorFromRect = user32DpiDLL.NewProc("MonitorFromRect")
	procRtlMoveMemory   = kernel32MemDLL.NewProc("RtlMoveMemory")
)

const wmDpiChanged = 0x02E0

func windowDPI(hwnd win.HWND) int32 {
	if hwnd != 0 && procGetDpiWin.Find() == nil {
		if d, _, _ := procGetDpiWin.Call(uintptr(hwnd)); d >= 96 {
			return int32(d)
		}
	}
	if procGetDpiSys.Find() == nil {
		if d, _, _ := procGetDpiSys.Call(); d >= 96 {
			return int32(d)
		}
	}
	return 96
}

func monitorWorkArea(hwnd win.HWND) win.RECT {
	if hm := win.MonitorFromWindow(hwnd, win.MONITOR_DEFAULTTONEAREST); hm != 0 {
		var mi win.MONITORINFO
		mi.CbSize = uint32(unsafe.Sizeof(mi))
		if win.GetMonitorInfo(hm, &mi) {
			return mi.RcWork
		}
	}
	return win.RECT{
		Right:  win.GetSystemMetrics(win.SM_CXSCREEN),
		Bottom: win.GetSystemMetrics(win.SM_CYSCREEN),
	}
}

// clampScaledWindowSize scales logical 96-DPI dimensions to the monitor's DPI
// and clamps to 90% of the monitor work area so WebView2 gets a full usable
// CSS viewport on 4K HiDPI displays without overflowing small screens.
func clampScaledWindowSize(logicalW, logicalH, dpi, workW, workH int32) (int32, int32) {
	if dpi < 96 {
		dpi = 96
	}
	w := logicalW * dpi / 96
	h := logicalH * dpi / 96
	if maxW := workW * 90 / 100; maxW > 0 && w > maxW {
		w = maxW
	}
	if maxH := workH * 90 / 100; maxH > 0 && h > maxH {
		h = maxH
	}
	if w < 320 {
		w = 320
	}
	if h < 240 {
		h = 240
	}
	return w, h
}

func resizeAndCenterWindow(hwnd win.HWND, logicalW, logicalH int32) {
	work := monitorWorkArea(hwnd)
	workW := work.Right - work.Left
	workH := work.Bottom - work.Top
	w, h := clampScaledWindowSize(logicalW, logicalH, windowDPI(hwnd), workW, workH)
	x := work.Left + (workW-w)/2
	y := work.Top + (workH-h)/2
	win.MoveWindow(hwnd, x, y, w, h, true)
}

func centerWindow(hwnd win.HWND) {
	var r win.RECT
	win.GetWindowRect(hwnd, &r)
	w := r.Right - r.Left
	h := r.Bottom - r.Top
	work := monitorWorkArea(hwnd)
	workW := work.Right - work.Left
	workH := work.Bottom - work.Top
	x := work.Left + (workW-w)/2
	y := work.Top + (workH-h)/2
	win.MoveWindow(hwnd, x, y, w, h, true)
}

func syncWebViewBounds(hwnd win.HWND, ctrl *edge.ICoreWebView2Controller) {
	if hwnd == 0 || ctrl == nil {
		return
	}
	var rc win.RECT
	win.GetClientRect(hwnd, &rc)
	if rc.Right > rc.Left && rc.Bottom > rc.Top {
		ctrl.PutBounds(edge.Rect{Left: 0, Top: 0, Right: rc.Right - rc.Left, Bottom: rc.Bottom - rc.Top})
	}
}

// clampRectToWorkArea keeps a WM_DPICHANGED suggested rect (preserving any
// user-chosen resize) inside the target monitor's work area.
func clampRectToWorkArea(r, work win.RECT) win.RECT {
	workW := work.Right - work.Left
	workH := work.Bottom - work.Top
	w := r.Right - r.Left
	h := r.Bottom - r.Top
	if workW > 0 && w > workW {
		w = workW
	}
	if workH > 0 && h > workH {
		h = workH
	}
	if w < 320 {
		w = 320
	}
	if h < 240 {
		h = 240
	}
	x, y := r.Left, r.Top
	if workW > 0 {
		if x+w > work.Right {
			x = work.Right - w
		}
		if x < work.Left {
			x = work.Left
		}
	}
	if workH > 0 {
		if y+h > work.Bottom {
			y = work.Bottom - h
		}
		if y < work.Top {
			y = work.Top
		}
	}
	return win.RECT{Left: x, Top: y, Right: x + w, Bottom: y + h}
}

func monitorWorkAreaForRect(r *win.RECT, fallbackHwnd win.HWND) win.RECT {
	if r != nil && procMonitorFromRect.Find() == nil {
		if hm, _, _ := procMonitorFromRect.Call(uintptr(unsafe.Pointer(r)), uintptr(win.MONITOR_DEFAULTTONEAREST)); hm != 0 {
			var mi win.MONITORINFO
			mi.CbSize = uint32(unsafe.Sizeof(mi))
			if win.GetMonitorInfo(win.HMONITOR(hm), &mi) {
				return mi.RcWork
			}
		}
	}
	return monitorWorkArea(fallbackHwnd)
}

func handleWebViewDpiChanged(hwnd win.HWND, wParam, lParam uintptr, logicalW, logicalH int32, ctrl *edge.ICoreWebView2Controller) {
	if lParam != 0 && procRtlMoveMemory.Find() == nil {
		var suggested win.RECT
		procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggested)), lParam, unsafe.Sizeof(suggested))
		clamped := clampRectToWorkArea(suggested, monitorWorkAreaForRect(&suggested, hwnd))
		win.SetWindowPos(hwnd, 0,
			clamped.Left, clamped.Top,
			clamped.Right-clamped.Left, clamped.Bottom-clamped.Top,
			win.SWP_NOZORDER|win.SWP_NOACTIVATE,
		)
		syncWebViewBounds(hwnd, ctrl)
		return
	}
	work := monitorWorkArea(hwnd)
	dpi := int32((wParam >> 16) & 0xffff)
	w, h := clampScaledWindowSize(logicalW, logicalH, dpi, work.Right-work.Left, work.Bottom-work.Top)
	win.SetWindowPos(hwnd, 0, 0, 0, w, h, win.SWP_NOMOVE|win.SWP_NOZORDER|win.SWP_NOACTIVATE)
	syncWebViewBounds(hwnd, ctrl)
}

func vkWndProc(hwnd win.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case win.WM_SIZE:
		if s := vkActiveSession.Load(); s != nil && s.hwnd == hwnd {
			syncWebViewBounds(hwnd, s.ctrl.Load())
		}
		return 0
	case wmDpiChanged:
		if s := vkActiveSession.Load(); s != nil && s.hwnd == hwnd {
			handleWebViewDpiChanged(hwnd, wParam, lParam, vkWindowWidth, vkWindowHeight, s.ctrl.Load())
		}
		return 0
	case win.WM_CLOSE:
		// Окно уничтожает цикл сессии после закрытия WebView2.
		if s := vkActiveSession.Load(); s != nil && s.hwnd == hwnd {
			s.closeRequested.Store(true)
		}
		return 0
	}
	return win.DefWindowProc(hwnd, msg, wParam, lParam)
}

const interceptorScript = `
(function() {
	if (window.__wdtt_turn_interceptor) return;
	window.__wdtt_turn_interceptor = true;

	function post(obj) {
		try {
			window.chrome.webview.postMessage(JSON.stringify(obj));
		} catch(e) {}
	}
	function tryEmitTurnServer(data) {
		if (!data) return;
		var ts = data.turn_server;
		if (!ts && data.response && data.response.turn_server) {
			ts = data.response.turn_server;
		}
		if (!ts || !ts.username || !ts.credential) return;
		var urls = ts.urls;
		if (typeof urls === 'string') urls = [urls];
		if (!urls || !urls.length) return;
		var payload = btoa(unescape(encodeURIComponent(JSON.stringify({u:ts.username, p:ts.credential, urls:urls}))));
		post({turndata: payload});
	}
	// Ответ API звонка с ошибкой «звонок не найден / завершён» (951, 954,
	// 9xxx кроме 9005): сообщаем приложению, чтобы оно не ждало кредов
	// мёртвой ссылки. Набор кодов совпадает с isDeadCallCode в Go.
	function isVKOrOKHost(host) {
		host = String(host || '').toLowerCase();
		return host === 'vk.com' || host.endsWith('.vk.com') ||
			host === 'vk.ru' || host.endsWith('.vk.ru') ||
			host === 'vk.me' || host.endsWith('.vk.me') ||
			host === 'okcdn.ru' || host.endsWith('.okcdn.ru') ||
			host === 'ok.ru' || host.endsWith('.ok.ru');
	}
	function isCallURL(raw) {
		try {
			var u = new URL(String(raw || ''), location.href);
			if (!isVKOrOKHost(u.hostname)) return false;
			var path = u.pathname.toLowerCase();
			if (path.indexOf('/method/calls.') === 0 ||
				path.indexOf('/method/messages.getcall') === 0 ||
				path.indexOf('/method/messages.getanonymcall') === 0 ||
				path.indexOf('/call/join') !== -1) {
				return true;
			}
			var method = (u.searchParams.get('method') || '').toLowerCase();
			return method.indexOf('vchat.') === 0 ||
				method.indexOf('calls.') === 0 ||
				method.indexOf('messages.getcall') === 0 ||
				method.indexOf('messages.getanonymcall') === 0;
		} catch(e) {
			return false;
		}
	}
	function tryEmitCallError(data) {
		var err = data && data.error;
		if (!err || typeof err !== 'object') return;
		var code = parseInt(err.error_code, 10);
		if (!(code === 951 || code === 954 || (code >= 9000 && code <= 9999 && code !== 9005))) return;
		post({callerror: {code: code, msg: String(err.error_msg || '')}});
	}
	function inspect(text, url) {
		if (typeof text !== 'string') return;
		var hasTurn = text.indexOf('turn_server') !== -1;
		var hasErr = text.indexOf('error_code') !== -1 && isCallURL(url);
		if (!hasTurn && !hasErr) return;
		var data;
		try { data = JSON.parse(text); } catch(e) { return; }
		if (hasTurn) tryEmitTurnServer(data);
		if (hasErr) tryEmitCallError(data);
	}

	var origFetch = window.fetch;
	window.fetch = async function() {
		var response = await origFetch.apply(this, arguments);
		try {
			var url = response.url;
			response.clone().text().then(function(text) { inspect(text, url); }, function(){});
		} catch(e) {}
		return response;
	};
	var origXHRSend = XMLHttpRequest.prototype.send;
	XMLHttpRequest.prototype.send = function() {
		var xhr = this;
		xhr.addEventListener('load', function() {
			try {
				if (xhr.responseType === '' || xhr.responseType === 'text') inspect(xhr.responseText, xhr.responseURL);
			} catch(e) {}
		});
		return origXHRSend.apply(this, arguments);
	};
	var origWS = window.WebSocket;
	window.WebSocket = function(url, protocols) {
		var ws = protocols ? new origWS(url, protocols) : new origWS(url);
		ws.addEventListener('message', function(event) { inspect(event.data, url); });
		return ws;
	};
	window.WebSocket.prototype = origWS.prototype;
	window.WebSocket.CONNECTING = origWS.CONNECTING;
	window.WebSocket.OPEN = origWS.OPEN;
	window.WebSocket.CLOSING = origWS.CLOSING;
	window.WebSocket.CLOSED = origWS.CLOSED;
})();
`

// ─── Env handler: передаёт созданное окружение в edge.Chromium ───

type vkEnvHandler struct {
	chrome *edge.Chromium
	errCh  chan<- error
}

func (h *vkEnvHandler) EnvironmentCompleted(errorCode webviewloader.HRESULT, createdEnvironment *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT {
	if errorCode != 0 || createdEnvironment == nil {
		select {
		case h.errCh <- fmt.Errorf("environment creation failed: hr=0x%08x", uint32(errorCode)):
		default:
		}
		return webviewloader.HRESULT(windows.S_OK)
	}
	// Тот же COM-объект в раскладке edge; Chromium сам делает AddRef.
	envEdge := (*edge.ICoreWebView2Environment)(unsafe.Pointer(createdEnvironment))
	h.chrome.EnvironmentCompleted(0, envEdge)
	return webviewloader.HRESULT(windows.S_OK)
}

// ─── ICoreWebView2Controller::Close через vtbl (в edge метода нет) ───

type rawControllerVtbl struct {
	_     [24]uintptr // IUnknown (3) + методы до Close (21)
	Close uintptr
}

type rawController struct {
	vtbl *rawControllerVtbl
}

func closeWebViewController(ctrl *edge.ICoreWebView2Controller) {
	rc := (*rawController)(unsafe.Pointer(ctrl))
	syscall.SyscallN(rc.vtbl.Close, uintptr(unsafe.Pointer(ctrl)))
}

// ─── AddNavigationStarting через vtbl ───

// rawWv2Vtbl — начало vtbl ICoreWebView2 (порядок — WebView2.h, он же
// iCoreWebView2Vtbl в go-webview2/pkg/edge).
type rawWv2Vtbl struct {
	_                                   [7]uintptr // IUnknown (3) + get_Settings … NavigateToString (4)
	AddNavStarting                      uintptr    // 7
	_                                   [19]uintptr
	AddScriptToExecuteOnDocumentCreated uintptr // 27
}

type rawWebView struct {
	vtbl *rawWv2Vtbl
}

type rawNavArgsVtbl struct {
	_          [3]uintptr
	GetUri_    uintptr
	_          uintptr
	_          uintptr
	_          uintptr
	_          uintptr
	PutCancel_ uintptr
}

type rawNavArgs struct {
	vtbl *rawNavArgsVtbl
}

type eventToken struct{ value int64 }

func addNavStarting(wv *edge.ICoreWebView2) {
	ov := (*rawWebView)(unsafe.Pointer(wv))
	var token eventToken
	hr, _, _ := syscall.SyscallN(
		ov.vtbl.AddNavStarting,
		uintptr(unsafe.Pointer(wv)),
		uintptr(unsafe.Pointer(&vkNavHandler)),
		uintptr(unsafe.Pointer(&token)),
	)
	if int32(hr) < 0 {
		vkLogf("AddNavigationStarting failed hr=0x%08x", uint32(hr))
	}
}

// addScriptToExecuteOnDocumentCreated — тот же вызов, что и в edge, но с
// нашим обработчиком завершения (тип обработчика в edge не экспортирован).
// Результат придёт в scriptAdded активной сессии.
func addScriptToExecuteOnDocumentCreated(wv *edge.ICoreWebView2, script string) error {
	js, err := windows.UTF16PtrFromString(script)
	if err != nil {
		return err
	}
	ov := (*rawWebView)(unsafe.Pointer(wv))
	hr, _, _ := syscall.SyscallN(
		ov.vtbl.AddScriptToExecuteOnDocumentCreated,
		uintptr(unsafe.Pointer(wv)),
		uintptr(unsafe.Pointer(js)),
		uintptr(unsafe.Pointer(&vkScriptAddedHandler)),
	)
	runtime.KeepAlive(js)
	if int32(hr) < 0 {
		return fmt.Errorf("AddScriptToExecuteOnDocumentCreated hr=0x%08x", uint32(hr))
	}
	return nil
}

type wv2IUnknownVtbl struct {
	QueryInterface uintptr
	AddRef         uintptr
	Release        uintptr
}

type navStartingHandlerVtbl struct {
	wv2IUnknownVtbl
	Invoke uintptr
}

// navStartingHandler — COM-обработчик NavigationStarting. Один статический
// объект на процесс (COM держит на него указатель, его нельзя отдавать GC);
// адрес передаётся открытой сейчас сессии (vkActiveSession).
type navStartingHandler struct {
	vtbl *navStartingHandlerVtbl
}

var vkNavHandler = navStartingHandler{vtbl: &navStartingHandlerFn}

var navStartingHandlerFn = navStartingHandlerVtbl{
	wv2IUnknownVtbl{
		windows.NewCallback(navStartingHandlerQI),
		windows.NewCallback(navStartingHandlerAddRef),
		windows.NewCallback(navStartingHandlerRelease),
	},
	windows.NewCallback(navStartingHandlerInvoke),
}

const (
	comSOK          uintptr = 0
	comENoInterface uintptr = 0x80004002
	comEPointer     uintptr = 0x80004003
)

var (
	// IID_IUnknown ({00000000-0000-0000-C000-000000000046}).
	iidIUnknown = windows.GUID{
		Data1: 0x00000000,
		Data2: 0x0000,
		Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	// IID_ICoreWebView2NavigationStartingEventHandler ({9ADBE429-F36D-432B-9DDC-F8881FBD76E3}).
	iidNavStartingEventHandler = windows.GUID{
		Data1: 0x9ADBE429,
		Data2: 0xF36D,
		Data3: 0x432B,
		Data4: [8]byte{0x9D, 0xDC, 0xF8, 0x88, 0x1F, 0xBD, 0x76, 0xE3},
	}
	// IID_ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler ({B99369F3-9B11-47B5-BC6F-8E7895FCEA17}).
	iidAddScriptCompletedHandler = windows.GUID{
		Data1: 0xB99369F3,
		Data2: 0x9B11,
		Data3: 0x47B5,
		Data4: [8]byte{0xBC, 0x6F, 0x8E, 0x78, 0x95, 0xFC, 0xEA, 0x17},
	}
)

// comQueryInterface проверяет IID для статических COM-обработчиков WebView2:
// подтверждает только IUnknown и собственный интерфейс обработчика.
func comQueryInterface(this uintptr, refiid *windows.GUID, object *uintptr, supported windows.GUID) uintptr {
	if object == nil {
		return comEPointer
	}
	if refiid == nil {
		*object = 0
		return comENoInterface
	}
	if *refiid == iidIUnknown || *refiid == supported {
		*object = this
		return comSOK
	}
	*object = 0
	return comENoInterface
}

func navStartingHandlerQI(this uintptr, refiid *windows.GUID, object *uintptr) uintptr {
	return comQueryInterface(this, refiid, object, iidNavStartingEventHandler)
}
func scriptAddedHandlerQI(this uintptr, refiid *windows.GUID, object *uintptr) uintptr {
	return comQueryInterface(this, refiid, object, iidAddScriptCompletedHandler)
}
func navStartingHandlerAddRef(this uintptr) uintptr  { return 1 }
func navStartingHandlerRelease(this uintptr) uintptr { return 1 }

// scriptAddedHandler — COM-обработчик завершения
// AddScriptToExecuteOnDocumentCreated. Статический, как vkNavHandler.
type scriptAddedHandler struct {
	vtbl *navStartingHandlerVtbl // та же раскладка: IUnknown + Invoke
}

var vkScriptAddedHandler = scriptAddedHandler{vtbl: &scriptAddedHandlerFn}

var scriptAddedHandlerFn = navStartingHandlerVtbl{
	wv2IUnknownVtbl{
		windows.NewCallback(scriptAddedHandlerQI),
		windows.NewCallback(navStartingHandlerAddRef),
		windows.NewCallback(navStartingHandlerRelease),
	},
	windows.NewCallback(scriptAddedHandlerInvoke),
}

// scriptAddedHandlerInvoke(this, HRESULT errorCode, LPCWSTR id): id
// принадлежит WebView2, освобождать его не нужно.
func scriptAddedHandlerInvoke(this, errorCode, id uintptr) uintptr {
	if s := vkActiveSession.Load(); s != nil && s.scriptAdded != nil {
		select {
		case s.scriptAdded <- errorCode:
		default:
		}
	}
	return 0
}

func navStartingHandlerInvoke(this, sender uintptr, args *rawNavArgs) uintptr {
	var uriP *uint16
	syscall.SyscallN(args.vtbl.GetUri_, uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(&uriP)))
	if uriP == nil {
		return 0
	}
	uri := windows.UTF16PtrToString(uriP)
	windows.CoTaskMemFree(unsafe.Pointer(uriP))
	// В лог — без query/fragment: там бывают токены.
	vkLogf("NavigationStarting: %s", vkURLForLog(uri))
	if s := vkActiveSession.Load(); s != nil {
		select {
		case s.navs <- uri:
		default:
		}
	}
	return 0
}
