package backend

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// ExitProbeURLs отвечают 204 из-за границы: поднятый туннель может не
// пропускать трафик дальше первого сервера, а проверка сертификата не даёт
// ответить порталу или провайдеру.
var ExitProbeURLs = []string{
	"https://www.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
	"https://www.google.com/generate_204",
}

// exitProbeHedge — через сколько после предыдущего адреса пробовать следующий.
const exitProbeHedge = 400 * time.Millisecond

// newExitProbe — проверка выхода в интернет через адаптер iface. Соединения
// привязаны к его адресу: без адаптера проверка проваливается, а не уходит в
// физическую сеть. Удачное соединение переиспользуется, поэтому частая
// проверка стоит одного короткого запроса.
func newExitProbe(iface string) func(context.Context) error {
	tr := &http.Transport{
		IdleConnTimeout: time.Minute,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ip, err := interfaceIPv4(iface)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{
				LocalAddr: &net.TCPAddr{IP: ip},
				Resolver:  &net.Resolver{}, // системный, с учётом правил NRPT активного туннеля
			}
			return d.DialContext(ctx, "tcp4", addr)
		},
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context) error {
		err := probeURLs(ctx, client, ExitProbeURLs)
		if err != nil {
			tr.CloseIdleConnections() // соединение могло умереть вместе с прежним путём
		}
		return err
	}
}

// probeURLs: достаточно ответа любого адреса; следующий пробуется, если
// предыдущий отказал или медлит.
func probeURLs(ctx context.Context, client *http.Client, urls []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(urls))
	next := time.NewTimer(0)
	defer next.Stop()
	var last error
	for started, finished := 0, 0; finished < len(urls); {
		select {
		case <-next.C:
			go func(url string) { results <- probeURL(ctx, client, url) }(urls[started])
			if started++; started < len(urls) {
				next.Reset(exitProbeHedge)
			}
		case err := <-results:
			if err == nil {
				return nil
			}
			finished, last = finished+1, err
			if started < len(urls) {
				next.Reset(0)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return last
}

func probeURL(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return nil
}

func interfaceIPv4(name string) (net.IP, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("адаптер %s: %w", name, err)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP, nil
		}
	}
	return nil, fmt.Errorf("адаптер %s: нет адреса IPv4", name)
}

func adapterPresent(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}
