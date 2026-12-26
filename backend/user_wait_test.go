//go:build windows

package backend

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"wdtt-desktop/control"
	"wg-turn-client/core"
)

// accountRun — первое подключение службы в режиме «Аккаунт» с резервным
// носителем. Окно открыто и отвечает на запросы функцией answer; step — что
// ядру нужно от окна, чтобы сессия поднялась. Время виртуальное, вместо ядра,
// окон и адаптеров — заглушки.
func accountRun(t *testing.T, w *failWorld, step func(o *Orchestrator, ctx context.Context) error,
	answer func(h *eventHub, r control.AuthRequest)) (run *failoverRun, o *Orchestrator, stop func()) {
	hub := newEventHub(func(s string) string { return s })
	SetAuthUI(hub)
	winCtx, closeWindow := context.WithCancel(context.Background())
	go func() { // окно
		seen := map[string]bool{}
		for winCtx.Err() == nil {
			b := hub.poll(0, time.Second)
			for _, r := range b.Auth {
				if !seen[r.ID] {
					seen[r.ID] = true
					go answer(hub, r)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	o = NewOrchestrator(context.Background(), nil)
	o.launchFn = func(p ConnectParams, _ bool) (*coreSession, error) {
		ctx, cancel := context.WithCancel(context.Background())
		s := &coreSession{c: &core.Core{}, params: p, done: make(chan struct{}), lw: &wailsLogWriter{}}
		go func() {
			if step(o, ctx) == nil && ctx.Err() == nil {
				w.takeTUN("vk")
				s.upAt.Store(time.Now().Unix())
				s.wasUp.Store(true)
			}
		}()
		go func() {
			for !s.userStop.Load() {
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			w.releaseTUN("vk")
			close(s.done)
		}()
		return s, nil
	}
	f := newFailoverController(o, func() error { return nil }, w.olcrtc())
	f.network = func() string { return "net" }
	f.newExitProbe = func(string) func(context.Context) error {
		return func(ctx context.Context) error {
			if w.holder() == "vk" {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	run, err := f.newRun(ConnectParams{Profile: "vk"}, []string{"vk"}, true)
	if err != nil {
		t.Fatal(err)
	}
	return run, o, func() {
		w.stop(run)
		closeWindow()
		time.Sleep(3 * time.Minute) // расходятся и брошенные окна капчи
	}
}

func fetchStep(o *Orchestrator, ctx context.Context) error {
	_, _, _, err := o.fetchVkAccountCreds(ctx, "link")
	return err
}

func captchaStep(mode string) func(*Orchestrator, context.Context) error {
	return func(o *Orchestrator, ctx context.Context) error {
		_, err := o.solveCaptcha(ctx, mode, "https://example.com/captcha", "session")
		return err
	}
}

func accountModeEnv(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	stubTeardown(t, time.Second, func() {})
	mode := core.GetVkAuthMode()
	core.SetVkAuthMode("account")
	t.Cleanup(func() { core.SetVkAuthMode(mode); SetAuthUI(nil) })
}

// VK молчит, окно открыто, но от пользователя ничего не ждут: срок идёт, и связь
// уходит на резервный носитель быстрее чем за 20 с.
func TestSilentVKDoesNotHoldFailover(t *testing.T) {
	accountModeEnv(t)
	silent := func(h *eventHub, r control.AuthRequest) {
		time.Sleep(25 * time.Second) // повторы запросов к VK внутри окна
		h.submit(control.AuthResult{ID: r.ID, Error: "VK не отвечает"})
	}
	for name, step := range map[string]func(*Orchestrator, context.Context) error{
		"креды аккаунта": fetchStep, "автоматическая капча": captchaStep("auto"),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t)
				run, _, stop := accountRun(t, w, step, silent)
				t.Logf("резервный носитель с запуска: %s", w.await(run, "olcrtc", 20*time.Second))
				stop()
			})
		})
	}
}

// Пользователь вводит пароль или решает капчу две минуты: всё это время срок
// стоит, и подключение доходит до конца без резервного носителя.
func TestUserAtWindowHoldsFailover(t *testing.T) {
	accountModeEnv(t)
	const typing = 100 * time.Second
	for name, c := range map[string]struct {
		step   func(*Orchestrator, context.Context) error
		answer func(h *eventHub, r control.AuthRequest)
	}{
		"вход VK": {fetchStep, func(h *eventHub, r control.AuthRequest) {
			time.Sleep(3 * time.Second) // тихая попытка не удалась
			if !h.interactive(r.ID) {
				return
			}
			time.Sleep(typing)
			h.submit(control.AuthResult{ID: r.ID, User: "u", Pass: "p", URLs: []string{"192.0.2.1:3478"}})
		}},
		"капча": {captchaStep("manual"), func(h *eventHub, r control.AuthRequest) {
			time.Sleep(typing)
			h.submit(control.AuthResult{ID: r.ID, Token: "token"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newFailWorld(t)
				run, o, stop := accountRun(t, w, c.step, c.answer)
				if took := w.await(run, "vk", typing+15*time.Second); took < typing {
					t.Errorf("подключилось раньше ответа пользователя: %s", took)
				}
				if slices.Contains(w.history, "olcrtc") || o.awaitingUser() {
					t.Errorf("события %v, ожидание пользователя %t", w.history, o.awaitingUser())
				}
				stop()
			})
		})
	}
}

// Ожидание заканчивается вместе с сессией, даже если окно об этом не знает, а
// опоздавшее сообщение окна его не возвращает.
func TestUserWaitEndsWithSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := NewOrchestrator(context.Background(), nil)
		release := make(chan struct{})
		SetAuthUI(fakeAuth{captcha: func(string, string, string) (string, error) { <-release; return "", errors.New("закрыто") }})
		defer SetAuthUI(nil)
		ctx, cancel := context.WithCancel(context.Background())
		go func() { _ = captchaStep("selected")(o, ctx) }()
		synctest.Wait()
		if !o.awaitingUser() {
			t.Fatal("открытая капча не считается ожиданием")
		}
		cancel()
		synctest.Wait()
		if o.awaitingUser() {
			t.Fatal("ожидание пережило сессию")
		}
		close(release)

		begin, end := o.userWait()
		begin()
		begin()
		end()
		begin()
		if n := o.userWaits.Load(); n != 0 {
			t.Fatalf("ожиданий после окончания: %d", n)
		}
	})
}

type interactiveAuth struct {
	noAuthUI
	release chan struct{}
}

func (a interactiveAuth) FetchTurnCreds(_, _ context.Context, _ string, onInteractive func()) (string, string, []string, error) {
	onInteractive()
	<-a.release
	return "u", "p", []string{"192.0.2.1:3478"}, nil
}

// Служба узнаёт от окна, что вход показан пользователю, раньше самого ответа.
func TestThinWindowReportsInteractiveLogin(t *testing.T) {
	auth := interactiveAuth{release: make(chan struct{})}
	_, h, _ := thinPair(t, auth)
	SetAuthUI(auth)
	shown, done := make(chan struct{}), make(chan error, 1)
	go func() {
		_, _, _, err := h.events.FetchTurnCreds(t.Context(), nil, "link", func() { close(shown) })
		done <- err
	}()
	select {
	case <-shown:
	case err := <-done:
		t.Fatalf("запрос закончился раньше: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("служба не узнала об открытом окне")
	}
	close(auth.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r := h.Handle(control.Request{Cmd: control.CmdAuthInteractive, Auth: &control.AuthResult{ID: "чужой"}}); r.OK {
		t.Fatal("принят несуществующий запрос")
	}
}
