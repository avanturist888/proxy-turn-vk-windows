//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"wdtt-desktop/backend"
	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
)

// Команды супервизора в stdin рабочего процесса. Закрытие stdin (супервизора
// не стало) — то же, что stop: туннель не остаётся без присмотра.
const (
	cmdStop     = "stop"
	cmdShutdown = "shutdown"
)

// releaseAPIEnv подменяет адрес GitHub API — только в изолированном прогоне.
const releaseAPIEnv = "WDTT_RELEASE_API"

func runWorker(layout service.Layout, o options) int {
	if err := layout.Secure(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	restart := make(chan struct{}, 1)
	cfg := backend.ServiceHostConfig{
		Layout:  layout,
		Slot:    o.slot,
		Tx:      newTransaction(layout),
		Updater: updater.Config{StageRoot: layout.StagingDir()},
		RequestRestart: func() {
			select {
			case restart <- struct{}{}:
			default:
			}
		},
	}
	if layout.Isolated {
		cfg.Updater.APIBase = os.Getenv(releaseAPIEnv)
	}
	host := backend.NewServiceHost(cfg)
	backend.InstallCrashLog()
	backend.InstallStartupLog()

	l, err := listenControl()
	if err != nil {
		log.Printf("[SVC] Канал управления не открыт: %v", err)
		return 1
	}
	go control.Serve(l, host.Handle)
	started := make(chan struct{})
	go func() { defer close(started); host.Start(o.restore, o.profile) }()

	code, fast := 0, false
	select {
	case <-restart:
		code = updater.ExitRestart
	case word := <-stdinCommand(os.Stdin):
		fast = word == cmdShutdown
	}
	if !fast {
		select { // запуск может как раз возвращать DNS
		case <-started:
		case <-time.After(5 * time.Second):
		}
	}
	host.Shutdown(fast)
	_ = l.Close()
	log.Printf("[SVC] Завершение работы: готово")
	return code
}

// stdinCommand ждёт команду или закрытие stdin.
func stdinCommand(r io.Reader) <-chan string {
	ch := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(r).ReadString('\n')
		if word := strings.TrimSpace(line); word == cmdShutdown {
			ch <- word
			return
		}
		ch <- cmdStop
	}()
	return ch
}

// listenControl: прежний процесс (или закрывающееся приложение) может ещё
// держать имя канала.
func listenControl() (l net.Listener, err error) {
	for i := 0; i < 25; i++ {
		if l, err = control.ListenWithOptions(control.ListenOptions{ServiceMode: true}); err == nil {
			return l, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, err
}
