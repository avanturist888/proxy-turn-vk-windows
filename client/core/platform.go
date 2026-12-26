package core

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"wg-turn-client/wdttcore/transport"
)

// Хуки общего ядра ставятся один раз на процесс; то, что меняется от
// подключения к подключению, они берут из переменных пакета.
func init() { transport.SetPlatformHooks(platformHooks()) }

func platformHooks() transport.PlatformHooks {
	return transport.PlatformHooks{
		OnTurnIPs: excludeTurnIPs,
		DialUDP:   dialTurnUDP,
		CaptchaSolver: func(ctx context.Context, req transport.CaptchaRequest) (string, error) {
			return solveCaptcha(ctx, req.Mode, req.RedirectURI, req.SessionToken)
		},
		AccountCreds: requestAccountCreds,
		TokenStore:   tokenDir{},
		OnEvent: func(ev transport.Event) {
			emitEvent(Event{Type: EventEvent, Name: ev.Name, Data: ev.Data})
		},
	}
}

// excludeTurnIPs выводит TURN-серверы из-под туннеля. Маршруты стоят уже к
// возврату: ядро публикует креды воркерам только после него.
func excludeTurnIPs(ips []string) {
	for _, ip := range ips {
		AddTurnExcludeIP(ip)
	}
}

// physicalDials > 0 — идёт фоновая проверка (PingEntry): сокеты к TURN
// привязываются к физической сети, иначе проверка ушла бы через туннель
// резервного носителя и доказала бы не то.
var physicalDials atomic.Int32

func dialTurnUDP(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	if physicalDials.Load() > 0 {
		if _, iface := detectPhysicalGateway(defaultWGInterface); iface != "" {
			if err := bindToInterface(&d, iface); err != nil {
				return nil, err
			}
		}
	}
	return d.DialContext(ctx, "udp", address)
}

// bindToInterface направляет UDP-сокеты d через адаптер iface. Одного адреса
// мало: маршрут выбирается по таблице, и пока её половины 0.0.0.0/1 и
// 128.0.0.0/1 держит другой туннель, Windows отвергает чужой для него адрес.
func bindToInterface(d *net.Dialer, iface string) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("адаптер %s: %w", iface, err)
	}
	if ip := net.ParseIP(physicalInterfaceIPv4(iface)); ip != nil {
		d.LocalAddr = &net.UDPAddr{IP: ip}
	}
	d.Control = func(network, _ string, c syscall.RawConn) error {
		if network != "udp4" {
			return nil // исключения и туннели — только IPv4
		}
		var optErr error
		if err := c.Control(func(fd uintptr) { optErr = setUnicastInterface(fd, uint32(ifc.Index)) }); err != nil {
			return err
		}
		return optErr
	}
	return nil
}

var tokenDirValue atomic.Pointer[string]

// SetTokenDir задаёт приватную папку, где ядро хранит кэш кредов VK Teams и
// профиль браузера; пусто — только в памяти.
func SetTokenDir(dir string) { tokenDirValue.Store(&dir) }

type tokenDir struct{}

func (tokenDir) dir() transport.DirTokenStore {
	if p := tokenDirValue.Load(); p != nil {
		return transport.DirTokenStore(*p)
	}
	return ""
}

func (t tokenDir) Load(name string) ([]byte, error) {
	if d := t.dir(); d != "" {
		return d.Load(name)
	}
	return nil, os.ErrNotExist
}

func (t tokenDir) Save(name string, data []byte) error {
	if d := t.dir(); d != "" {
		return d.Save(name, data)
	}
	return nil
}

// networkChanged просит текущее подключение сразу переподключить сессии: их
// сокеты остались на прежней сети.
func networkChanged() {
	if c := activeClient.Load(); c != nil {
		c.NetworkChanged()
	}
}

// PhysicalNetwork — метка текущей физической сети (меняется вместе с ней) или
// пусто, если подключаться не через что. Сеть за порталом входа не годится: пока
// пользователь не вошёл, не заработает ни один способ связи.
func PhysicalNetwork() string {
	if cw := currentCaptiveWatcher(); cw != nil && cw.behindPortal() {
		return ""
	}
	gateway, iface := detectPhysicalGateway(defaultWGInterface)
	if gateway == "" {
		return ""
	}
	return gateway + "|" + iface
}
