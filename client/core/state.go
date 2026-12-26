package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
)

// CaptchaResultChan — токен капчи от внешнего решателя (консоль), когда
// обработчик не задан. Пишет туда и (c *Core) SolveCaptcha.
var CaptchaResultChan = make(chan string, 1)

// CaptchaHandler показывает пользователю капчу и возвращает success_token. ctx
// отменяется, когда ответ больше не нужен.
type CaptchaHandler func(ctx context.Context, mode, redirectURI, sessionToken string) (string, error)

var captchaHandler atomic.Pointer[CaptchaHandler]

// SetCaptchaHandler задаёт решатель капчи окном; nil — ядро шлёт событие
// captcha_required и ждёт токен в CaptchaResultChan.
func SetCaptchaHandler(h CaptchaHandler) {
	if h == nil {
		captchaHandler.Store(nil)
		return
	}
	captchaHandler.Store(&h)
}

type noInteractionKey struct{}

// WithoutInteraction помечает фоновую проверку: окна входа и капчи в ней не
// открываются — запрос, которому нужен человек, завершается ошибкой.
func WithoutInteraction(ctx context.Context) context.Context {
	return context.WithValue(ctx, noInteractionKey{}, true)
}

// InteractionAllowed — можно ли показать пользователю окно.
func InteractionAllowed(ctx context.Context) bool { return ctx.Value(noInteractionKey{}) == nil }

// ErrInteractionRequired — фоновой проверке понадобился человек.
var ErrInteractionRequired = errors.New("non_interactive: нужно действие пользователя")

func solveCaptcha(ctx context.Context, mode, redirectURI, sessionToken string) (string, error) {
	if !InteractionAllowed(ctx) {
		return "", ErrInteractionRequired
	}
	if h := captchaHandler.Load(); h != nil {
		return (*h)(ctx, mode, redirectURI, sessionToken)
	}
	drainCaptchaResult()
	emitEvent(Event{Type: EventEvent, Name: "captcha_required", Data: fmt.Sprintf("%s|%s|%s", mode, redirectURI, sessionToken)})
	select {
	case token := <-CaptchaResultChan:
		token = strings.TrimSpace(token)
		if strings.HasPrefix(strings.ToLower(token), "error:") {
			return "", errors.New(token)
		}
		return token, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// drainCaptchaResult — выкидывает устаревший токен из канала, если там что-то есть.
func drainCaptchaResult() {
	select {
	case <-CaptchaResultChan:
	default:
	}
}

// emitEventPtr — получатель событий текущего Core; хранится атомарно: Stop
// снимает его, пока другие горутины ещё сообщают о событиях.
var emitEventPtr atomic.Pointer[func(Event)]

// SetEmitEvent устанавливает (или сбрасывает, если nil) глобальный эмиттер.
func SetEmitEvent(f func(Event)) {
	if f == nil {
		emitEventPtr.Store(nil)
		return
	}
	emitEventPtr.Store(&f)
}

// emitEvent безопасно вызывает текущий эмиттер (no-op, если он не задан).
func emitEvent(ev Event) {
	if p := emitEventPtr.Load(); p != nil {
		(*p)(ev)
	}
}
