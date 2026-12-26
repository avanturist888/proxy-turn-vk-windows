//go:build windows

package service

import (
	"context"
	"log"
	"time"

	"golang.org/x/sys/windows/svc"
)

// Handler — служба для диспетчера служб Windows.
type Handler struct {
	// Run работает до отмены ctx и возвращается, когда туннель снят, а DNS и
	// маршруты возвращены.
	Run func(ctx context.Context) error
	// OnShutdown вызывается перед отменой, если выключается система: времени
	// мало, DNS возвращают первым.
	OnShutdown func()
	// CheckpointInterval — как часто сообщать, что остановка идёт; по
	// умолчанию 2 с.
	CheckpointInterval time.Duration
}

// stopWaitHint — сколько диспетчеру ждать следующего признака жизни.
const stopWaitHint = 10 * time.Second

// Execute — svc.Handler. Преждевременный выход Run завершает службу с ошибкой,
// чтобы сработали действия диспетчера при сбое.
func (h *Handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	// PreShutdown приходит раньше Shutdown и даёт на остановку минуты, а не
	// секунды.
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	current := svc.Status{State: svc.Running, Accepts: accepts}
	status <- current

	interval := h.CheckpointInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if current.State == svc.StopPending {
				if err != nil {
					log.Printf("[SVC] остановка: %v", err)
				}
				return false, 0
			}
			log.Printf("[SVC] служба завершилась сама: %v", err)
			return true, 1
		case <-tick.C:
			if current.State == svc.StopPending {
				current.CheckPoint++
				status <- current
			}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- current
			case svc.Stop, svc.Shutdown, svc.PreShutdown:
				if current.State == svc.StopPending {
					continue
				}
				current = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: uint32(stopWaitHint / time.Millisecond)}
				status <- current
				if r.Cmd != svc.Stop && h.OnShutdown != nil {
					h.OnShutdown()
				}
				cancel()
			}
		}
	}
}
