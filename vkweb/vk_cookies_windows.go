//go:build windows

package vkweb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"

	"wdtt-desktop/backend"
	"wg-turn-client/core"
)

// Куки сессии VK для входа через API (vk_api_join.go). Снимаются из профиля
// WebView2 после успешного входа или получения кредов в окне VK и хранятся
// только зашифрованными DPAPI (текущий пользователь Windows) в
// backend.ConfigDir()/vk_cookies.dat. Значения кук не пишутся в лог.

const (
	vkCookiesFile = "vk_cookies.dat"
	// vkCookieTimeout — предел ответа WebView2 на GetCookies (обычно мгновенно).
	vkCookieTimeout = 5 * time.Second
)

var vkCookiesEntropy = []byte("wdtt-vk-cookies-v1")

// vkAPI — общий получатель кредов через API: куки из DPAPI-файла, device_id
// от ID установки и хеша.
var vkAPI = newVkAPIJoiner(
	func() (map[string]string, error) { return loadVkCookies(vkCookiesPath()) },
	func(hash string) string { return vkStableDeviceID(backend.LocalDeviceID(), hash) },
)

func vkCookiesPath() string { return filepath.Join(backend.ConfigDir(), vkCookiesFile) }

// ─── DPAPI ───

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("dpapi: empty input")
	}
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	entropy := windows.DataBlob{Size: uint32(len(vkCookiesEntropy)), Data: &vkCookiesEntropy[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func dpapiUnprotect(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("dpapi: empty input")
	}
	in := windows.DataBlob{Size: uint32(len(sealed)), Data: &sealed[0]}
	entropy := windows.DataBlob{Size: uint32(len(vkCookiesEntropy)), Data: &vkCookiesEntropy[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

// ─── Файл кук ───

// saveVkCookies шифрует карту «домен → заголовок Cookie» и атомарно
// заменяет файл (временный файл в той же папке + rename).
func saveVkCookies(path string, cookies map[string]string) error {
	plain, err := json.Marshal(cookies)
	if err != nil {
		return err
	}
	sealed, err := dpapiProtect(plain)
	clear(plain)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), vkCookiesFile+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // после rename файла уже нет — no-op
	if _, err := tmp.Write(sealed); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0o600)
	return os.Rename(tmpName, path)
}

// loadVkCookies — сохранённые куки; нет файла — errNoVkCookies.
func loadVkCookies(path string) (map[string]string, error) {
	sealed, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoVkCookies
	}
	if err != nil {
		return nil, err
	}
	plain, err := dpapiUnprotect(sealed)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var cookies map[string]string
	if err := json.Unmarshal(plain, &cookies); err != nil {
		return nil, fmt.Errorf("vk cookies: bad format")
	}
	return cookies, nil
}

// ─── Снятие кук из WebView2 ───

type vkCookieResult struct {
	header string
	err    error
}

// saveSessionCookies снимает куки сессии VK из профиля окна и сохраняет их
// для входа через API. Ошибка чтения/записи cookies не мешает основному
// результату окна, но отмена контекста или закрытие окна передаются наверх.
func (s *vkWebSession) saveSessionCookies(ctx context.Context, wv *edge.ICoreWebView2) error {
	return persistSessionCookies(
		ctx,
		func() bool { return s.closeRequested.Load() },
		func(c context.Context) (map[string]string, error) { return s.harvestCookies(c, wv) },
		func(cookies map[string]string) error { return saveVkCookies(vkCookiesPath(), cookies) },
		vkAPI.resetToken,
	)
}

func persistSessionCookies(
	ctx context.Context,
	isClosed func() bool,
	harvest func(context.Context) (map[string]string, error),
	save func(map[string]string) error,
	reset func(),
) error {
	cookies, err := harvest(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, core.ErrVkAccountAuthCancelled) || (isClosed != nil && isClosed()) {
			return core.ErrVkAccountAuthCancelled
		}
		vkLogf("Куки сессии VK не сняты: %v", err)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if isClosed != nil && isClosed() {
		return core.ErrVkAccountAuthCancelled
	}
	if len(cookies) == 0 {
		vkLogf("Куки сессии VK не найдены — вход через API недоступен")
		return nil
	}
	if err := save(cookies); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isClosed != nil && isClosed() {
			return core.ErrVkAccountAuthCancelled
		}
		vkLogf("Куки сессии VK не сохранены: %v", err)
		return nil
	}
	if reset != nil {
		reset()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if isClosed != nil && isClosed() {
		return core.ErrVkAccountAuthCancelled
	}
	vkLogf("Сессия VK сохранена для входа через API (доменов: %d)", len(cookies))
	return nil
}

// harvestCookies — заголовки Cookie для login.vk.ru и login.vk.com.
func (s *vkWebSession) harvestCookies(ctx context.Context, wv *edge.ICoreWebView2) (map[string]string, error) {
	wv2, err := wv.QueryInterface2()
	if err != nil {
		return nil, fmt.Errorf("ICoreWebView2_2: %w", err)
	}
	defer wv2.Release()
	mgr, err := wv2.GetCookieManager()
	if err != nil || mgr == nil {
		return nil, fmt.Errorf("cookie manager: %v", err)
	}
	defer mgr.Release()

	out := make(map[string]string)
	for _, domain := range vkCookieDomains {
		header, err := s.cookieHeader(ctx, mgr, "https://login."+domain+"/")
		if err != nil {
			return nil, err
		}
		if header != "" {
			out[domain] = header
		}
	}
	return out, nil
}

// cookieHeader — асинхронный ICoreWebView2CookieManager::GetCookies: ответ
// приходит через очередь сообщений этого потока, поэтому ждём с pump.
// (GetCookies в go-webview2 вызывает метод как синхронный — им пользоваться
// нельзя.)
func (s *vkWebSession) cookieHeader(ctx context.Context, mgr *edge.ICoreWebView2CookieManager, uri string) (string, error) {
	// Ответ прошлого вызова, пришедший после таймаута, не должен попасть сюда.
	select {
	case <-s.cookies:
	default:
	}
	u16, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return "", err
	}
	raw := (*rawCookieManager)(unsafe.Pointer(mgr))
	hr, _, _ := syscall.SyscallN(raw.vtbl.GetCookies,
		uintptr(unsafe.Pointer(mgr)),
		uintptr(unsafe.Pointer(u16)),
		uintptr(unsafe.Pointer(&vkGetCookiesHandler)),
	)
	runtime.KeepAlive(u16)
	if int32(hr) < 0 {
		return "", fmt.Errorf("GetCookies hr=0x%08x", uint32(hr))
	}
	deadline := time.Now().Add(vkCookieTimeout)
	for {
		if err := s.pump(ctx); err != nil {
			return "", err
		}
		select {
		case r := <-s.cookies:
			return r.header, r.err
		default:
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("GetCookies: no answer in %v", vkCookieTimeout)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ─── vtbl ───

// rawCookieManager — ICoreWebView2CookieManager: IUnknown (3), CreateCookie,
// CopyCookie, GetCookies (5).
type rawCookieManager struct {
	vtbl *struct {
		_          [5]uintptr
		GetCookies uintptr
	}
}

// rawCookieList — ICoreWebView2CookieList: IUnknown (3), get_Count,
// GetValueAtIndex.
type rawCookieList struct {
	vtbl *struct {
		_        [3]uintptr
		GetCount uintptr
		GetItem  uintptr
	}
}

// rawCookie — ICoreWebView2Cookie: IUnknown (3), get_Name, get_Value.
type rawCookie struct {
	vtbl *struct {
		_        [2]uintptr
		Release  uintptr
		GetName  uintptr
		GetValue uintptr
	}
}

// coString вызывает геттер строки COM и освобождает её (CoTaskMemFree).
func coString(fn, this uintptr) (string, bool) {
	var p *uint16
	hr, _, _ := syscall.SyscallN(fn, this, uintptr(unsafe.Pointer(&p)))
	if int32(hr) < 0 || p == nil {
		return "", false
	}
	s := windows.UTF16PtrToString(p)
	windows.CoTaskMemFree(unsafe.Pointer(p))
	return s, true
}

// cookieListHeader собирает «name=value; …» из ICoreWebView2CookieList.
func cookieListHeader(list *rawCookieList) (string, error) {
	var count uint32
	hr, _, _ := syscall.SyscallN(list.vtbl.GetCount, uintptr(unsafe.Pointer(list)), uintptr(unsafe.Pointer(&count)))
	if int32(hr) < 0 {
		return "", fmt.Errorf("cookie list count hr=0x%08x", uint32(hr))
	}
	pairs := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		var c *rawCookie
		hr, _, _ := syscall.SyscallN(list.vtbl.GetItem, uintptr(unsafe.Pointer(list)), uintptr(i), uintptr(unsafe.Pointer(&c)))
		if int32(hr) < 0 || c == nil {
			continue
		}
		name, okN := coString(c.vtbl.GetName, uintptr(unsafe.Pointer(c)))
		value, okV := coString(c.vtbl.GetValue, uintptr(unsafe.Pointer(c)))
		syscall.SyscallN(c.vtbl.Release, uintptr(unsafe.Pointer(c)))
		if okN && okV && name != "" {
			pairs = append(pairs, name+"="+value)
		}
	}
	return strings.Join(pairs, "; "), nil
}

// getCookiesHandler — COM-обработчик ICoreWebView2GetCookiesCompletedHandler.
// Статический, как vkNavHandler; результат уходит активной сессии.
type getCookiesHandler struct {
	vtbl *navStartingHandlerVtbl // та же раскладка: IUnknown + Invoke
}

var vkGetCookiesHandler = getCookiesHandler{vtbl: &getCookiesHandlerFn}

// iidGetCookiesCompletedHandler — IID_ICoreWebView2GetCookiesCompletedHandler
// ({5A4F5069-5C15-47C3-8646-F4DE1C116670}).
var iidGetCookiesCompletedHandler = windows.GUID{
	Data1: 0x5A4F5069,
	Data2: 0x5C15,
	Data3: 0x47C3,
	Data4: [8]byte{0x86, 0x46, 0xF4, 0xDE, 0x1C, 0x11, 0x66, 0x70},
}

func getCookiesHandlerQI(this uintptr, refiid *windows.GUID, object *uintptr) uintptr {
	return comQueryInterface(this, refiid, object, iidGetCookiesCompletedHandler)
}

var getCookiesHandlerFn = navStartingHandlerVtbl{
	wv2IUnknownVtbl{
		windows.NewCallback(getCookiesHandlerQI),
		windows.NewCallback(navStartingHandlerAddRef),
		windows.NewCallback(navStartingHandlerRelease),
	},
	windows.NewCallback(getCookiesHandlerInvoke),
}

// getCookiesHandlerInvoke(this, HRESULT result, ICoreWebView2CookieList* list):
// список принадлежит WebView2 и читается здесь же, без AddRef.
func getCookiesHandlerInvoke(this, errorCode uintptr, list *rawCookieList) uintptr {
	s := vkActiveSession.Load()
	if s == nil || s.cookies == nil {
		return 0
	}
	var r vkCookieResult
	switch {
	case int32(errorCode) < 0:
		r.err = fmt.Errorf("GetCookies completed hr=0x%08x", uint32(errorCode))
	case list != nil:
		r.header, r.err = cookieListHeader(list)
	}
	select {
	case s.cookies <- r:
	default:
	}
	return 0
}
