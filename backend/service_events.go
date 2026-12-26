package backend

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"wdtt-desktop/control"
	"wg-turn-client/core"
)

// Служба работает без окна. События, которые приложение отправило бы в Wails,
// она складывает в кольцо, а окно без прав забирает их через канал управления;
// тем же путём к окну уходят запросы капчи и входа VK.

const (
	eventRingSize = 1000
	// eventBatchMax — событий в одном ответе.
	eventBatchMax = 300
	// maxEventWait — предел ожидания новых событий одним запросом.
	maxEventWait = 20 * time.Second
	// uiPresence — окно считается открытым, если спрашивало события недавно
	// (между запросами длинного опроса есть короткая пауза).
	uiPresence = 5 * time.Second
)

// errNoWindow — капчу или вход VK некому показать.
var errNoWindow = errors.New("нужно окно WDTT: откройте приложение, чтобы пройти проверку VK")

type eventHub struct {
	instance string
	redact   func(string) string

	mu       sync.Mutex
	changed  chan struct{} // закрывается при каждом изменении
	seq      int64
	events   []control.UIEvent
	auth     []*authWait
	waiters  int
	lastPoll time.Time
}

type authWait struct {
	req    control.AuthRequest
	result chan control.AuthResult
	// onInteractive — окно показало запрос пользователю (nil — знать незачем).
	onInteractive func()
}

func newEventHub(redact func(string) string) *eventHub {
	return &eventHub{instance: uuid.NewString(), redact: redact, changed: make(chan struct{})}
}

func (h *eventHub) wakeLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// EventsEmit — событие окну (часть интерфейса UI).
func (h *eventHub) EventsEmit(_ context.Context, name string, data ...interface{}) {
	args := make([]json.RawMessage, 0, len(data))
	for _, d := range data {
		b, err := json.Marshal(d)
		if err != nil {
			continue
		}
		if clean := json.RawMessage(h.redact(string(b))); json.Valid(clean) {
			args = append(args, clean)
		} else {
			args = append(args, json.RawMessage(`"***"`))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	h.events = append(h.events, control.UIEvent{Seq: h.seq, Name: name, Args: args})
	if len(h.events) > eventRingSize {
		h.events = append(h.events[:0:0], h.events[len(h.events)-eventRingSize:]...)
	}
	h.wakeLocked()
}

// Окном служба не управляет.
func (*eventHub) WindowShow(context.Context)       {}
func (*eventHub) WindowHide(context.Context)       {}
func (*eventHub) WindowUnminimise(context.Context) {}
func (*eventHub) Quit(context.Context)             {}

// poll возвращает события после since (since < 0 — только текущую позицию) и
// открытые запросы авторизации; если нового нет, ждёт до wait.
func (h *eventHub) poll(since int64, wait time.Duration) *control.EventBatch {
	if wait > maxEventWait {
		wait = maxEventWait
	}
	timer := time.NewTimer(max(wait, 0))
	defer timer.Stop()

	h.mu.Lock()
	h.waiters++
	h.lastPoll = time.Now()
	known := len(h.auth)
	defer func() {
		h.waiters--
		h.lastPoll = time.Now()
		h.mu.Unlock()
	}()
	for expired := false; ; {
		b := &control.EventBatch{Instance: h.instance, Next: h.seq}
		if since >= 0 {
			for _, e := range h.events {
				if e.Seq > since && len(b.Events) < eventBatchMax {
					b.Events = append(b.Events, e)
				}
			}
			if n := len(b.Events); n > 0 {
				b.Next = b.Events[n-1].Seq
			}
		}
		for _, w := range h.auth {
			b.Auth = append(b.Auth, w.req)
		}
		if since < 0 || since > h.seq || len(b.Events) > 0 || len(h.auth) != known || expired || wait <= 0 {
			return b
		}
		changed := h.changed
		h.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			expired = true
		}
		h.mu.Lock()
	}
}

// ask передаёт запрос открытому окну и ждёт ответа.
func (h *eventHub) ask(ctx context.Context, req control.AuthRequest, onInteractive func()) (control.AuthResult, error) {
	req.ID = uuid.NewString()
	w := &authWait{req: req, result: make(chan control.AuthResult, 1), onInteractive: onInteractive}
	h.mu.Lock()
	if h.waiters == 0 && time.Since(h.lastPoll) > uiPresence {
		h.mu.Unlock()
		return control.AuthResult{}, errNoWindow
	}
	h.auth = append(h.auth, w)
	h.wakeLocked()
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.dropLocked(req.ID)
		h.mu.Unlock()
	}()
	select {
	case r := <-w.result:
		switch {
		case r.Cancelled:
			return r, core.ErrVkAccountAuthCancelled
		case r.DeadCode != 0:
			return r, &core.CallUnavailableError{Code: r.DeadCode}
		case r.Error != "":
			return r, errors.New(r.Error)
		}
		return r, nil
	case <-ctx.Done():
		return control.AuthResult{}, ctx.Err()
	}
}

func (h *eventHub) dropLocked(id string) *authWait {
	for i, w := range h.auth {
		if w.req.ID == id {
			h.auth = append(h.auth[:i:i], h.auth[i+1:]...)
			h.wakeLocked()
			return w
		}
	}
	return nil
}

// interactive — окно сообщило, что запрос id ждёт пользователя; false — такого
// запроса нет.
func (h *eventHub) interactive(id string) bool {
	h.mu.Lock()
	var found *authWait
	for _, w := range h.auth {
		if w.req.ID == id {
			found = w
		}
	}
	h.mu.Unlock()
	if found == nil {
		return false
	}
	if found.onInteractive != nil {
		found.onInteractive()
	}
	return true
}

// submit принимает ответ окна; false — такого запроса нет (уже отвечен,
// отменён или истёк).
func (h *eventHub) submit(r control.AuthResult) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.dropLocked(r.ID)
	if w == nil {
		return false
	}
	w.result <- r
	return true
}

// SolveCaptcha, FetchTurnCreds, Login, CancelLogin — AuthUI службы.
func (h *eventHub) SolveCaptcha(mode, redirectURI, sessionToken string) (string, error) {
	timeout := 40 * time.Second // не меньше предела ядра и окна для этого режима
	if manualCaptcha(mode) {
		timeout = 125 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	r, err := h.ask(ctx, control.AuthRequest{Kind: control.AuthCaptcha, Mode: mode, RedirectURI: redirectURI, SessionToken: sessionToken}, nil)
	if err != nil {
		return "", err
	}
	if r.Token == "" {
		return "", errors.New("окно вернуло пустой ответ капчи")
	}
	return r.Token, nil
}

func (h *eventHub) FetchTurnCreds(ctx, _ context.Context, hash string, onInteractive func()) (string, string, []string, error) {
	quiet := !core.InteractionAllowed(ctx)
	if quiet || onInteractive == nil {
		onInteractive = nil
	} else {
		onInteractive = sync.OnceFunc(onInteractive)
	}
	r, err := h.ask(ctx, control.AuthRequest{Kind: control.AuthTurnCreds, Link: hash, Quiet: quiet}, onInteractive)
	if err != nil {
		return "", "", nil, err
	}
	return r.User, r.Pass, r.URLs, nil
}

func (*eventHub) Login(context.Context, context.Context) error { return ErrNoAuthUI }
func (*eventHub) CancelLogin()                                 {}
