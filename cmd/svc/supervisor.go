//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"wdtt-desktop/backend"
	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// workerStopTimeout больше предела снятия туннеля (20 с): процесс снимаем,
// только если он завис.
const workerStopTimeout = 28 * time.Second

// publisher — чьей подписью должны быть подписаны обновления. Пока издатель не
// закреплён, достаточно любой действительной подписи с доверенным корнем.
var publisher updater.AuthenticodeVerifier

func newTransaction(layout service.Layout) *updater.Transaction {
	return &updater.Transaction{
		VersionsDir: layout.VersionsDir(),
		StateFile:   layout.UpdateStateFile(),
		Verify: func(path string) error {
			err := publisher.Verify(path)
			if !errors.Is(err, updater.ErrUnsigned) {
				return err
			}
			// Без подписи — только с явного разрешения администратора.
			if o, oerr := layout.LoadOptions(); oerr == nil && o.AllowUnsignedUpdates {
				return nil
			}
			return err
		},
	}
}

// supervise держит рабочий процесс до отмены ctx. fast — система выключается.
func supervise(ctx context.Context, layout service.Layout, fast *atomic.Bool) error {
	if err := layout.Secure(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	tx := newTransaction(layout)
	if err := tx.AdoptBuiltin(backend.AppVersion()); err != nil {
		log.Printf("[SVC] %v", err) // испорченное состояние сбросит Run
	}
	log.Printf("[SVC] супервизор %s, pid %d, данные %s", backend.AppVersion(), os.Getpid(), layout.Root)
	sup := &updater.Supervisor{
		Tx:         tx,
		BuiltinExe: self,
		Launch: func(spec updater.LaunchSpec) (updater.Process, error) {
			return launchWorker(layout, spec, fast)
		},
		Healthy:     workerHealthy,
		ExitProbe:   exitProbe,
		AfterExit: func() {
			if !layout.Isolated {
				restoreLeftDNS()
			}
			recoverRoutes(layout)
		},
		UserStopped: func() bool { return layout.LoadDesired().UserStopped },
	}
	recoverRoutes(layout) // прежнего супервизора могли снять вместе с рабочим процессом
	if !layout.Isolated {
		sup.OnStable = func(version string) {
			// Окно и консоль обновляются, когда откат службы уже невозможен:
			// иначе после него они остались бы новее неё. Открытое окно возьмёт
			// новую версию при следующем запуске.
			if err := tx.SyncInstalled(version, filepath.Dir(self)); err != nil {
				log.Printf("[Update] Окно и консоль не обновлены: %v", err)
			}
		}
	}
	return sup.Run(ctx)
}

// worker — рабочий процесс службы.
type worker struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	fast  *atomic.Bool
	done  chan struct{}
	stop  sync.Once
}

func launchWorker(layout service.Layout, spec updater.LaunchSpec, fast *atomic.Bool) (updater.Process, error) {
	args := []string{"--worker", "--slot", spec.Version}
	if layout.Isolated {
		args = append(args, "--data-dir", layout.Root)
	}
	if p := os.Getenv("WDTT_PIPE"); p != "" {
		args = append(args, "--pipe", p)
	}
	if spec.Restore {
		args = append(args, "--restore", "--profile", spec.Profile)
	}
	cmd := exec.Command(spec.Exe, args...)
	cmd.Dir = filepath.Dir(spec.Exe)
	// Своя группа: Ctrl+C в консоли получает только супервизор и сам просит
	// рабочий процесс остановиться. Приоритет — как у окна: иначе сборки в
	// фоне вытесняют VPN и локальный DNS.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.ABOVE_NORMAL_PRIORITY_CLASS}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &worker{cmd: cmd, stdin: stdin, fast: fast, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(w.done)
	}()
	log.Printf("[SVC] запущена версия %s, pid %d", spec.Version, cmd.Process.Pid)
	return w, nil
}

func (w *worker) Done() <-chan struct{} { return w.done }

func (w *worker) ExitCode() int {
	<-w.done
	return w.cmd.ProcessState.ExitCode()
}

// Stop просит процесс снять туннель и выйти (строка в stdin, затем его
// закрытие) и снимает его, если он завис.
func (w *worker) Stop() {
	w.stop.Do(func() {
		word := cmdStop
		if w.fast.Load() {
			word = cmdShutdown
		}
		_, _ = io.WriteString(w.stdin, word+"\n")
		_ = w.stdin.Close()
	})
	select {
	case <-w.done:
	case <-time.After(workerStopTimeout):
		log.Printf("[SVC] рабочий процесс не завершился за %s — снимаю", workerStopTimeout)
		_ = w.cmd.Process.Kill()
		<-w.done
	}
}

// workerHealthy — на канале отвечает именно этот процесс и он готов; с
// needTunnel — туннель поднят и в нём есть живые воркеры.
func workerHealthy(_ context.Context, p updater.Process, needTunnel bool) error {
	w := p.(*worker)
	info, err := control.PingService(3 * time.Second)
	if err != nil {
		return err
	}
	if info.PID != w.cmd.Process.Pid {
		return fmt.Errorf("на канале отвечает другой процесс (pid %d)", info.PID)
	}
	if !info.Ready {
		return errors.New("служба ещё запускается")
	}
	if !needTunnel {
		return nil
	}
	resp, err := control.CallService(control.Request{Cmd: control.CmdStatus}, 3*time.Second)
	if err != nil {
		return err
	}
	if resp.Status == nil || resp.Status.State != control.StateConnected {
		return errors.New("туннель ещё не поднят")
	}
	return nil
}

// probeURLs отвечают 204 из-за границы: поднятый туннель может не пропускать
// трафик дальше первого сервера, а проверка сертификата не даёт ответить
// порталу или провайдеру.
var probeURLs = []string{
	"https://www.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
	"https://www.google.com/generate_204",
}

func exitProbe(ctx context.Context) error { return probeAny(ctx, probeURLs) }

func probeAny(ctx context.Context, urls []string) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	// Новые соединения и без системного прокси: проверяется сам туннель.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	results := make(chan error, len(urls))
	for _, u := range urls {
		go func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				results <- err
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				results <- err
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				results <- fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
				return
			}
			results <- nil
		}()
	}
	var last error
	for range urls {
		if last = <-results; last == nil {
			return nil
		}
	}
	return last
}

// deleteHostRoute подменяется в тестах.
var deleteHostRoute = service.DeleteHostRoute

// recoverRoutes удаляет маршруты, которые рабочий процесс записал в журнал, но
// не успел убрать.
func recoverRoutes(layout service.Layout) {
	del := deleteHostRoute
	if layout.Isolated {
		// Изолированный прогон разбирает журнал, но таблицу маршрутов Windows
		// не трогает.
		del = func(r service.HostRoute) (bool, error) {
			log.Printf("[ROUTE] Изолированный прогон: маршрут %s через %s только вычеркнут", r.Dest, r.Gateway)
			return false, nil
		}
	}
	removed, err := layout.Routes().Recover(del)
	if err != nil {
		log.Printf("[ROUTE] Не все оставшиеся маршруты удалены: %v", err)
	}
	if removed > 0 {
		log.Printf("[ROUTE] Удалено маршрутов, оставшихся после сбоя: %d", removed)
	}
}

// restoreLeftDNS возвращает DNS адаптеров, если рабочий процесс упал или был
// снят с поднятым туннелем.
func restoreLeftDNS() {
	if _, err := os.Stat(filepath.Join(os.Getenv("ProgramData"), "WDTT", "dns_backup.json")); err != nil {
		return // возвращать нечего
	}
	unlock, err := control.LockDNS(5 * time.Second)
	if err != nil {
		log.Printf("[DNS] %v", err)
		return
	}
	defer unlock()
	restored, err := core.RestoreStaleDNSBackup()
	if err != nil {
		log.Printf("[DNS] Не удалось вернуть DNS: %v", err)
	}
	if len(restored) > 0 {
		log.Printf("[DNS] DNS возвращён: %v", restored)
	}
}
