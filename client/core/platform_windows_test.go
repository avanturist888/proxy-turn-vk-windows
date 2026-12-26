package core

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func loopbackInterface(t *testing.T) net.Interface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range all {
		if ifc.Flags&net.FlagLoopback != 0 && ifc.Flags&net.FlagUp != 0 {
			return ifc
		}
	}
	t.Skip("нет loopback-адаптера")
	return net.Interface{}
}

// Сокет фоновой проверки привязан к адаптеру, и данные через него проходят.
func TestBindToInterface(t *testing.T) {
	ifc := loopbackInterface(t)
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	d := net.Dialer{Timeout: 5 * time.Second}
	if err := bindToInterface(&d, ifc.Name); err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(t.Context(), "udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got [4]byte
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		n := int32(len(got))
		optErr = windows.Getsockopt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, &got[0], &n)
	}); err != nil || optErr != nil {
		t.Fatal(err, optErr)
	}
	// Задаётся индекс в сетевом порядке, а возвращает его система в порядке машины.
	if index := binary.LittleEndian.Uint32(got[:]); index != uint32(ifc.Index) {
		t.Fatalf("сокет привязан к адаптеру %d, нужен %d", index, ifc.Index)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	if n, _, err := server.ReadFrom(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
}

// Без адаптера проверка не уходит в чужой туннель, а проваливается.
func TestBindToInterfaceMissing(t *testing.T) {
	if err := bindToInterface(&net.Dialer{}, "нет такого адаптера"); err == nil {
		t.Fatal("несуществующий адаптер принят")
	}
	d := net.Dialer{}
	if err := bindToInterface(&d, loopbackInterface(t).Name); err != nil {
		t.Fatal(err)
	}
	s, err := windows.Socket(windows.AF_INET, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.Closesocket(s)
	if err := setUnicastInterface(uintptr(s), 0xfffffe); err == nil || !strings.Contains(err.Error(), "адаптеру") {
		t.Fatalf("несуществующий индекс: %v", err)
	}
}
