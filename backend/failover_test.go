package backend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"

	"wdtt-desktop/control"
)

// failWorld — подставной мир для переключателя: серверы, резервная программа и
// единственный TUN. Время виртуальное, сроки — боевые; система не затрагивается.
type failWorld struct {
	t *testing.T

	mu      sync.Mutex
	alive   map[string]bool // сервер отвечает и выпускает в интернет
	reserve bool            // резервный носитель работает
	network string
	tun     string // кто держит TUN: имя сервера, «olcrtc» или пусто
	history []string
	proc    *fakeProc

	setup, teardown time.Duration
	ping            time.Duration // за сколько отвечает живой сервер
	silent          bool          // мёртвый сервер молчит, а не отказывает сразу
}

type fakeProc struct {
	w    *failWorld
	up   time.Time // когда носитель начнёт пропускать трафик
	done chan struct{}
	once sync.Once
}

func (p *fakeProc) Done() <-chan struct{} { return p.done }
func (p *fakeProc) Kill() error           { p.exit(); return nil }
func (p *fakeProc) exit() {
	p.once.Do(func() {
		p.w.releaseTUN("olcrtc")
		close(p.done)
	})
}

func (w *failWorld) set(f func()) { w.mu.Lock(); defer w.mu.Unlock(); f() }

func (w *failWorld) takeTUN(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tun != "" {
		w.t.Errorf("%s поднимает TUN, пока его держит %s", name, w.tun)
	}
	w.tun = name
	w.history = append(w.history, name)
}

func (w *failWorld) releaseTUN(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if name == "" || w.tun == name {
		w.tun = ""
	}
}

func (w *failWorld) holder() string { w.mu.Lock(); defer w.mu.Unlock(); return w.tun }

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *failWorld) vkDeps(entries ...string) vkCarrierDeps {
	works := func(name string) bool { w.mu.Lock(); defer w.mu.Unlock(); return w.alive[name] }
	stopVK := func() {
		if h := w.holder(); h != "" && h != "olcrtc" {
			time.Sleep(w.teardown)
			w.releaseTUN(h)
		}
	}
	return vkCarrierDeps{
		Entries: entries,
		Activate: func(ctx context.Context, name string) error {
			stopVK()
			if !works(name) { // сервер молчит до срока
				<-ctx.Done()
				return ctx.Err()
			}
			if err := pause(ctx, w.setup); err != nil {
				return err
			}
			w.takeTUN(name)
			return nil
		},
		Deactivate:   func() bool { stopVK(); return true },
		AwaitingUser: func() bool { return false },
		ExitProbe: func(ctx context.Context) error {
			if h := w.holder(); h != "" && h != "olcrtc" && works(h) {
				return pause(ctx, 100*time.Millisecond)
			}
			<-ctx.Done() // мёртвый путь молчит
			return ctx.Err()
		},
		Ping: func(ctx context.Context, name string) error {
			if !works(name) {
				if w.silent {
					<-ctx.Done()
				}
				return errors.New("сервер не отвечает")
			}
			return pause(ctx, w.ping)
		},
		Received: func() int64 { return 0 },
	}
}

func (w *failWorld) olcrtc() *OlcRTCCarrier {
	data := w.t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "client.yaml"), []byte("mode: cnc\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return newOlcRTCCarrier(olcrtcDeps{
		Home: `C:\trusted`, Data: data,
		Verify: func(string, ...string) error { return nil },
		Launch: func(exe string, args []string) (olcrtcProcess, error) {
			// Без -no-wdtt программа остановила бы саму службу.
			if exe != `C:\trusted\ghostlane-cli.exe` || !slices.Equal(args[len(args)-2:], []string{"-no-wdtt", "run"}) {
				w.t.Errorf("запуск %s %v", exe, args)
			}
			p := &fakeProc{w: w, up: time.Now().Add(5 * time.Second), done: make(chan struct{})}
			w.set(func() { w.proc = p })
			w.takeTUN("olcrtc")
			return p, nil
		},
		Run: func(context.Context, string, []string) error {
			w.t.Error("откат не нужен: программа выходит сама")
			return nil
		},
		Request: func(pipe, cmd string, _ time.Duration) error {
			w.mu.Lock()
			p := w.proc
			w.mu.Unlock()
			if p == nil {
				return control.ErrNotRunning
			}
			select {
			case <-p.done:
				return control.ErrNotRunning
			default:
			}
			if cmd == "quit" {
				time.AfterFunc(2*time.Second, p.exit)
			}
			return nil
		},
		AdapterPresent: func() bool { return w.holder() == "olcrtc" },
		ExitProbe: func(ctx context.Context) error {
			w.mu.Lock()
			ok := w.reserve && w.tun == "olcrtc" && !time.Now().Before(w.proc.up)
			w.mu.Unlock()
			if !ok {
				<-ctx.Done()
				return ctx.Err()
			}
			return pause(ctx, 200*time.Millisecond)
		},
		ReleaseDNS: func() {},
	})
}

func newFailWorld(t *testing.T, alive ...string) *failWorld {
	w := &failWorld{t: t, alive: map[string]bool{}, reserve: true, network: "net-1", setup: 3 * time.Second, teardown: time.Second,
		ping: 800 * time.Millisecond}
	for _, a := range alive {
		w.alive[a] = true
	}
	return w
}

func (w *failWorld) start(reserve *OlcRTCCarrier, entries ...string) *failoverRun {
	run, err := startFailoverRun(entries[0], w.vkDeps(entries...), reserve,
		func() string { w.mu.Lock(); defer w.mu.Unlock(); return w.network })
	if err != nil {
		w.t.Fatal(err)
	}
	return run
}

// await ждёт, пока TUN будет у name и через него пойдёт трафик; возвращает срок.
func (w *failWorld) await(run *failoverRun, name string, limit time.Duration) time.Duration {
	w.t.Helper()
	started := time.Now()
	for {
		active := run.sup.Snapshot().Active
		if w.holder() == name && ((name == "olcrtc" && active == control.CarrierOlcRTC) ||
			(active == control.CarrierVK && run.vk.ActiveEntry() == name)) {
			return time.Since(started)
		}
		if time.Since(started) > limit {
			w.t.Fatalf("за %s связь не перешла на %s: TUN у %q, носитель %q, события %v", limit, name, w.holder(), active, w.history)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (w *failWorld) stop(run *failoverRun) {
	w.t.Helper()
	run.cancel()
	<-run.done
	if h := w.holder(); h != "" {
		w.t.Errorf("после остановки TUN держит %s", h)
	}
	time.Sleep(vkPingTimeout) // фоновые проверки расходятся
}

// Отказ одного сервера лечится запасным сервером VK, а не сменой носителя.
func TestFailoverPrefersBackupEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		run := w.start(w.olcrtc(), "a", "b")
		w.await(run, "a", 30*time.Second)
		time.Sleep(time.Minute)

		w.set(func() { w.alive["a"] = false })
		took := w.await(run, "b", 20*time.Second)
		t.Logf("переход на запасной сервер: %s", took)
		time.Sleep(time.Minute)
		if slices.Contains(w.history, "olcrtc") {
			t.Errorf("резервный носитель включился при живом сервере: %v", w.history)
		}

		// Прежний сервер ожил — тихий возврат после паузы и трёх проверок.
		w.set(func() { w.alive["a"] = true })
		if back := w.await(run, "a", 10*time.Minute); back < 30*time.Second {
			t.Errorf("возврат слишком быстрый: %s", back)
		}
		w.stop(run)
	})
}

// Не работает ни один сервер: резервный носитель быстрее чем за 20 с, потом
// тихий возврат. Двух TUN одновременно не бывает (проверяет takeTUN).
func TestFailoverToReserveAndBack(t *testing.T) {
	for name, entries := range map[string][]string{"один сервер": {"a"}, "три сервера": {"a", "b", "c"}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t, entries...)
				run := w.start(w.olcrtc(), entries...)
				w.await(run, "a", 30*time.Second)
				time.Sleep(time.Minute + 700*time.Millisecond)

				w.set(func() { clear(w.alive) })
				took := w.await(run, "olcrtc", 20*time.Second)
				t.Logf("переход на резервный носитель: %s", took)
				if last := run.lastSwitch(); last == nil || last.To != control.CarrierOlcRTC || last.Reason == "" {
					t.Errorf("последний переход: %+v", last)
				}

				// Пока VK лежит, остаёмся на резервном.
				time.Sleep(5 * time.Minute)
				if h := w.holder(); h != "olcrtc" {
					t.Fatalf("резервный носитель брошен: %q", h)
				}
				// Ожил последний сервер списка: возврат сразу на него.
				back := entries[len(entries)-1]
				w.set(func() { w.alive[back] = true })
				took = w.await(run, back, 15*time.Minute)
				if took < 2*time.Minute {
					t.Errorf("возврат без выдержки: %s", took)
				}
				w.stop(run)
			})
		})
	}
}

// При запуске не отвечает ни один сервер VK: резервный носитель включается
// быстрее чем за 30 с.
func TestFailoverColdStartToReserve(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, maxFailoverEntries + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var entries []string
				for i := range n {
					entries = append(entries, fmt.Sprintf("s%d", i))
				}
				w := newFailWorld(t)
				run := w.start(w.olcrtc(), entries...)
				took := w.await(run, "olcrtc", 30*time.Second)
				t.Logf("резервный носитель с запуска: %s", took)
				w.stop(run)
			})
		})
	}
}

// Работает только последний из трёх серверов: до него успевает дойти очередь.
func TestFailoverColdStartTriesEveryEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "c")
		run := w.start(w.olcrtc(), "a", "b", "c")
		w.await(run, "c", 25*time.Second)
		if slices.Contains(w.history, "olcrtc") {
			t.Errorf("резервный носитель включился при живом сервере: %v", w.history)
		}
		w.stop(run)
	})
}

// Медленный VK успевает подключиться, если уходить некуда: резерва нет или он
// сам не поднимается.
func TestFailoverSlowColdStart(t *testing.T) {
	for name, reserve := range map[string]bool{"без резерва": false, "резерв не работает": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t, "a")
				w.setup, w.reserve = 25*time.Second, false
				var carrier *OlcRTCCarrier
				limit := 30 * time.Second
				if reserve {
					carrier, limit = w.olcrtc(), 2*time.Minute
				}
				run := w.start(carrier, "a")
				t.Logf("подключение: %s", w.await(run, "a", limit))
				w.stop(run)
			})
		})
	}
}

// Туннель поднимается 8 с, как бывает в Windows. Сервер, ответивший на
// проверки, успевает подключиться при возврате с резервного носителя, каким бы
// по счёту он ни был.
func TestFailoverReturnsWithSlowSetup(t *testing.T) {
	for _, back := range []string{"a", "b"} {
		t.Run(back, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t)
				w.setup = 8 * time.Second
				run := w.start(w.olcrtc(), "a", "b")
				w.await(run, "olcrtc", 30*time.Second)
				w.set(func() { w.alive[back] = true })
				t.Logf("возврат на VK: %s", w.await(run, back, 10*time.Minute))
				time.Sleep(5 * time.Minute)
				if !slices.Equal(w.history, []string{"olcrtc", back}) {
					t.Errorf("возврат не с первого раза: %v", w.history)
				}
				w.stop(run)
			})
		})
	}
}

// Первое подключение за 7 с при живом резерве обходится без него.
func TestFailoverSlowSetupColdStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		w.setup = 7 * time.Second
		run := w.start(w.olcrtc(), "a", "b")
		w.await(run, "a", 10*time.Second)
		time.Sleep(time.Minute)
		if !slices.Equal(w.history, []string{"a"}) {
			t.Errorf("лишние переключения: %v", w.history)
		}
		w.stop(run)
	})
}

// Медленное первое подключение: туннель поднимается 9 с, и ещё 2 с Windows не
// пускает в него пакеты. Исправный сервер остаётся активным: ни запасной
// сервер, ни резервный носитель не включаются.
func TestFailoverColdStartRouteSettle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		w.setup = 9 * time.Second
		deps := w.vkDeps("a", "b")
		probe := deps.ExitProbe
		var up time.Time // первая проверка: туннель только что поднят
		refused := 0
		deps.ExitProbe = func(ctx context.Context) error {
			if up.IsZero() {
				up = time.Now()
			}
			if time.Since(up) < 2*time.Second {
				refused++
				return windows.WSAEHOSTUNREACH
			}
			return probe(ctx)
		}
		run, err := startFailoverRun("a", deps, w.olcrtc(), func() string { return "net" })
		if err != nil {
			t.Fatal(err)
		}
		took := w.await(run, "a", 15*time.Second)
		t.Logf("подключение: %s, отказов проверки: %d", took, refused)
		if took < 11*time.Second || refused == 0 {
			t.Errorf("маршруты не задержали подключение: %s, отказов %d", took, refused)
		}
		time.Sleep(time.Minute)
		if !slices.Equal(w.history, []string{"a"}) {
			t.Errorf("лишние переключения: %v", w.history)
		}
		w.stop(run)
	})
}

// Сервер отказал сразу после подъёма туннеля: срок выходит на проверке выхода,
// туннель снимается до запуска резервного носителя (два TUN ловит takeTUN).
func TestFailoverExitProbeTimeoutLeavesNoTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a")
		time.AfterFunc(2*time.Second, func() { w.set(func() { w.alive["a"] = false }) })
		run := w.start(w.olcrtc(), "a", "b")
		w.await(run, "olcrtc", 30*time.Second)
		if !slices.Equal(w.history, []string{"a", "olcrtc"}) {
			t.Errorf("носители: %v", w.history)
		}
		w.stop(run)
	})
}

// Худший случай запуска: туннель поднимался 8 с, выхода через него нет, и
// снимается он не сразу. Резервный носитель всё равно включается быстрее чем за
// 30 с и только после снятия туннеля (два TUN ловит takeTUN).
func TestFailoverColdStartDeadExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a")
		w.setup, w.teardown = 8*time.Second, 1200*time.Millisecond
		deps := w.vkDeps("a")
		deps.ExitProbe = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		started := time.Now()
		run, err := startFailoverRun("a", deps, w.olcrtc(), func() string { return "net" })
		if err != nil {
			t.Fatal(err)
		}
		w.await(run, "olcrtc", 35*time.Second)
		took := time.Since(started)
		t.Logf("резервный носитель с запуска: %s", took)
		if took >= 30*time.Second {
			t.Errorf("переход занял %s, нужно меньше 30 с", took)
		}
		if !slices.Equal(w.history, []string{"a", "olcrtc"}) {
			t.Errorf("носители: %v", w.history)
		}
		w.stop(run)
	})
}

// Успешная проверка даёт длинный срок ровно одному запуску, а отказ, неготовый
// ответ и остановка её отменяют.
func TestVKProbeVerifiedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		deps := w.vkDeps("a", "b")
		deps.HasFallback = true
		var delay atomic.Int64 // за сколько отвечает сервер
		ping := deps.Ping
		deps.Ping = func(ctx context.Context, name string) error {
			if err := pause(ctx, time.Duration(delay.Load())); err != nil {
				return err
			}
			return ping(ctx, name)
		}
		deps.Network = &networkMonitor{current: func() string { return "net" }}
		deps.Network.check()
		c := newVKTurnCarrier(deps)
		probe := func() {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_ = c.Probe(ctx)
		}
		check := func(step string, want bool) {
			t.Helper()
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.probeVerified != want {
				t.Errorf("%s: probeVerified = %v", step, c.probeVerified)
			}
		}
		start := func(verified bool, first, second time.Duration) {
			t.Helper()
			if err := c.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			if c.verified != verified || c.startLimit(0) != first || c.startLimit(1) != second {
				t.Errorf("verified %v, сроки %s и %s", c.verified, c.startLimit(0), c.startLimit(1))
			}
			c.mu.Unlock()
			check("после запуска", false)
			if err := c.Stop(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		probe()
		check("сервер ответил", true)
		start(true, 20*time.Second, 5*time.Second)
		start(false, 15*time.Second, 5*time.Second)

		probe()
		w.set(func() { w.alive["a"] = false })
		probe()
		check("сервер отказал", false)
		probe()
		check("ответил следующий", true)
		delay.Store(int64(4 * time.Second))
		probe()
		check("ответа ещё нет", false)
		delay.Store(0)
		time.Sleep(5 * time.Second)
		probe()
		check("поздний ответ", true)
		if err := c.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
		check("после остановки", false)
		time.Sleep(vkPingTimeout)
	})
}

// Сервер стабильно отвечает дольше срока одной проверки: возврат на VK всё
// равно происходит.
func TestFailoverReturnsToSlowVK(t *testing.T) {
	for name, entries := range map[string][]string{"один сервер": {"a"}, "три сервера": {"a", "b", "c"}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t)
				w.ping, w.silent = 4*time.Second, true
				run := w.start(w.olcrtc(), entries...)
				w.await(run, "olcrtc", 30*time.Second)
				time.Sleep(5 * time.Minute)
				if h := w.holder(); h != "olcrtc" {
					t.Fatalf("возврат на молчащий VK: %q", h)
				}
				back := entries[len(entries)-1]
				w.set(func() { w.alive[back] = true })
				t.Logf("возврат на VK: %s", w.await(run, back, 10*time.Minute))
				w.stop(run)
			})
		})
	}
}

// Ответ, пришедший после срока вызова, засчитывается следующему — один раз и
// пока свежий.
func TestEntryProberKeepsLateAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var pings atomic.Int32
		var refuse atomic.Bool
		p := entryProber{ping: func(ctx context.Context, _ string) error {
			pings.Add(1)
			if err := pause(ctx, 4*time.Second); err != nil || !refuse.Load() {
				return err
			}
			return errors.New("отказ")
		}}
		probe := func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return p.probe(ctx, "a")
		}
		if err := probe(); !errors.Is(err, errPingPending) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("первый вызов: %v", err)
		}
		time.Sleep(10 * time.Second)
		if err := probe(); err != nil {
			t.Fatalf("опоздавший ответ: %v", err)
		}
		synctest.Wait() // следующая проверка уже начата
		if n := pings.Load(); n != 2 {
			t.Fatalf("проверок %d, нужно 2", n)
		}
		if err := probe(); !errors.Is(err, errPingPending) {
			t.Fatalf("один ответ засчитан дважды: %v", err)
		}
		time.Sleep(vkPingFresh + 5*time.Second)
		if err := probe(); !errors.Is(err, errPingPending) {
			t.Fatalf("засчитан устаревший ответ: %v", err)
		}
		refuse.Store(true)
		time.Sleep(10 * time.Second)
		if !p.takeFailure("a") || p.takeFailure("a") {
			t.Fatal("опоздавший отказ должен забираться ровно один раз")
		}
		time.Sleep(vkPingTimeout) // фоновые проверки расходятся до конца теста
		synctest.Wait()
	})
}

// Мигающий VK не превращается в карусель носителей.
func TestFailoverHysteresis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a")
		run := w.start(w.olcrtc(), "a")
		w.await(run, "a", 30*time.Second)
		for i := range 60 { // час: минута есть, минуты нет
			w.set(func() { w.alive["a"] = i%2 == 1 })
			time.Sleep(time.Minute)
		}
		if n := len(w.history); n > 12 {
			t.Errorf("за час переключений %d: %v", n, w.history)
		}
		w.stop(run)
	})
}

// Без сети и сразу после её возвращения серверы не виноваты.
func TestFailoverWaitsForNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		run := w.start(w.olcrtc(), "a", "b")
		w.await(run, "a", 30*time.Second)
		time.Sleep(time.Minute)
		w.set(func() { w.network = ""; w.alive["a"], w.alive["b"] = false, false })
		time.Sleep(10 * time.Minute)
		w.set(func() { w.network = "net-2" })
		time.Sleep(5 * time.Second) // туннель переподключается сам
		w.set(func() { w.alive["a"], w.alive["b"] = true, true })
		time.Sleep(2 * time.Minute)
		if !slices.Equal(w.history, []string{"a"}) {
			t.Errorf("переключения из-за пропавшей сети: %v", w.history)
		}
		w.stop(run)
	})
}

// Принятые данные доказывают выход, даже если проверка не успевает.
func TestVKTrafficCountsAsProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t, "a", "b")
		deps := w.vkDeps("a", "b")
		var rx atomic.Int64
		deps.Received = rx.Load
		run, err := startFailoverRun("a", deps, nil, func() string { return "net" })
		if err != nil {
			t.Fatal(err)
		}
		w.await(run, "a", 30*time.Second)
		w.set(func() { w.alive["a"] = false })
		for range 60 {
			rx.Add(minProofBytes)
			time.Sleep(500 * time.Millisecond)
		}
		if !slices.Equal(w.history, []string{"a"}) {
			t.Errorf("переключение при идущем трафике: %v", w.history)
		}
		w.await(run, "b", 20*time.Second)
		w.stop(run)
	})
}

func TestOlcRTCRefusesUntrustedOrUnconfigured(t *testing.T) {
	w := newFailWorld(t)
	c := w.olcrtc()
	c.deps.Launch = func(string, []string) (olcrtcProcess, error) {
		t.Error("ненадёжная программа запущена")
		return nil, errors.New("запрещено")
	}
	c.deps.Verify = func(home string, files ...string) error {
		if home != `C:\trusted` || !slices.Equal(files, olcrtcFiles) {
			t.Errorf("проверяется %s %v", home, files)
		}
		return errors.New("запись разрешена посторонним")
	}
	if err := c.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "ненадёжна") {
		t.Fatalf("ненадёжная программа: %v", err)
	}
	c.deps.Verify = func(string, ...string) error { return nil }
	if err := os.Remove(c.clientConfig()); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("запуск без настроек")
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Fatalf("остановка незапущенного: %v", err)
	}

	c.deps.Verify = func(string, ...string) error { return nil }
	_ = os.WriteFile(c.clientConfig(), []byte("x"), 0o600)
	c.deps.AdapterPresent = func() bool { return true }
	if err := c.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "занят") {
		t.Fatalf("чужой адаптер: %v", err)
	}
}

// Служба упала вместе с носителем: по журналу выполняется откат, и WDTT
// программа при этом не поднимает.
func TestOlcRTCRecoversLeftovers(t *testing.T) {
	w := newFailWorld(t)
	c := w.olcrtc()
	if err := os.WriteFile(c.journal(), []byte(`{"adapter":"x","wdttWasActive":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.pipeFile(), []byte(`\\.\pipe\wdtt-olcrtc-old`), 0o600); err != nil {
		t.Fatal(err)
	}
	var pipes []string
	undo := false
	c.deps.Run = func(_ context.Context, _ string, args []string) error {
		if !slices.Equal(args[len(args)-2:], []string{"-no-wdtt", "recover"}) {
			t.Errorf("аргументы отката: %v", args)
		}
		pipe := args[slices.Index(args, "-pipe")+1]
		if !strings.HasPrefix(pipe, olcrtcPipePrefix) || pipe == olcrtcPipePrefix+"old" || slices.Contains(pipes, pipe) {
			t.Errorf("канал отката не новый: %s", pipe)
		}
		pipes = append(pipes, pipe)
		if !undo {
			return nil // «готово», а журнал на месте
		}
		return os.Remove(c.journal())
	}
	if err := c.Stop(context.Background()); err == nil || !strings.Contains(err.Error(), "журнал") {
		t.Fatalf("незаконченный откат принят: %v", err)
	}
	undo = true
	if err := c.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(context.Background()); err != nil || len(pipes) != 2 {
		t.Fatalf("повторная остановка: %v, откатов %d", err, len(pipes))
	}
}

// Имя канала прошлого запуска занял посторонний: снятию он не мешает.
func TestOlcRTCIgnoresForeignPipe(t *testing.T) {
	for name, refusal := range map[string]error{
		"другой владелец": control.ErrNotService,
		"нет доступа":     &os.PathError{Op: "open", Path: "pipe", Err: os.ErrPermission},
	} {
		t.Run(name, func(t *testing.T) {
			c := newFailWorld(t).olcrtc()
			if err := os.WriteFile(c.journal(), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(c.pipeFile(), []byte(olcrtcPipePrefix+"old"), 0o600); err != nil {
				t.Fatal(err)
			}
			c.deps.Request = func(string, string, time.Duration) error { return refusal }
			c.deps.Run = func(context.Context, string, []string) error { return os.Remove(c.journal()) }
			if err := c.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			if c.pipe() != "" || c.unfinished() {
				t.Fatal("следы прошлого запуска остались")
			}
		})
	}
}

func TestNetworkMonitorSettles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := "a"
		m := &networkMonitor{current: func() string { return id }}
		m.check()
		if !m.Up() {
			t.Fatal("исправная сеть при запуске не принята сразу")
		}
		time.Sleep(time.Second)
		id = "b"
		m.check()
		if m.Up() {
			t.Fatal("смена сети не замечена")
		}
		for range 9 {
			time.Sleep(time.Second)
			m.check()
		}
		if !m.Up() {
			t.Fatal("сеть не принята после паузы")
		}
		time.Sleep(time.Hour) // сон
		m.check()
		if m.Up() {
			t.Fatal("пробуждение не замечено")
		}
	})
}

// Программа осталась от упавшей службы и не выходит: Stop сообщает об этом, а
// после её выхода — об успехе.
func TestOlcRTCStopReportsSurvivor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newFailWorld(t)
		c := w.olcrtc()
		if err := os.WriteFile(c.pipeFile(), []byte(`\\.\pipe\wdtt-olcrtc-old`), 0o600); err != nil {
			t.Fatal(err)
		}
		alive := true
		c.deps.Request = func(string, string, time.Duration) error {
			if alive {
				return nil
			}
			return control.ErrNotRunning
		}
		for range 2 {
			if err := c.Stop(context.Background()); err == nil {
				t.Fatal("живая программа считается снятой")
			}
		}
		alive = false
		if err := c.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}
