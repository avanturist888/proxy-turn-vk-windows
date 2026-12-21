package core

import (
	"context"
	"net"
	"testing"
	"time"
)

func newTestDispatcher(t *testing.T, nowFn func() int64) *Dispatcher {
	t.Helper()
	dctx, dcancel := context.WithCancel(context.Background())
	t.Cleanup(dcancel)
	d := &Dispatcher{
		nowMs:    nowFn,
		ReturnCh: make(chan []byte, returnChBuf),
		ctx:      dctx,
		cancel:   dcancel,
		stats:    NewStats(),
	}
	empty := make([]*WorkerSlot, 0)
	d.workers.Store(&empty)
	return d
}

// Shutdown не должен зависеть от того, придёт ли ещё пакет на локальный
// порт: после снятия WG-интерфейса туда больше никто не пишет.
func TestDispatcherShutdownWithoutTraffic(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	d := NewDispatcher(context.Background(), conn, NewStats())
	done := make(chan struct{})
	go func() {
		d.Shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown завис: readLoop ждёт пакет на локальном порту")
	}
}

func TestChunkSizeFor(t *testing.T) {
	cases := []struct {
		size int
		want int
	}{
		{32, 1},
		{100, 1},
		{101, 3},
		{300, 3},
		{301, 8},
		{700, 8},
		{701, 24},
		{1100, 24},
		{1101, 64},
		{1312, 64},
	}
	for _, tc := range cases {
		if got := chunkSizeFor(tc.size); got != tc.want {
			t.Errorf("chunkSizeFor(%d) = %d, want %d", tc.size, got, tc.want)
		}
	}
}

// Крупные пакеты (>1100 Б) уходят чанком по 64 подряд на один worker и
// переключаются на следующий на 65-м пакете.
func TestDispatcherLargeChunkSize64(t *testing.T) {
	var clock int64
	d := newTestDispatcher(t, func() int64 { return clock })
	w1 := &WorkerSlot{ID: 1, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	w2 := &WorkerSlot{ID: 2, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	d.Register(w1)
	d.Register(w2)

	for i := 0; i < 65; i++ {
		d.dispatchPacket(getPktBuf(1312))
	}
	if len(w1.SendCh) != 64 || len(w2.SendCh) != 1 {
		t.Fatalf("got w1=%d w2=%d, want w1=64 w2=1", len(w1.SendCh), len(w2.SendCh))
	}
}

// Мелкие пакеты (<= prioThreshold, например WG-обёрнутые TCP ACK ~96 Б) идут в
// PrioCh текущего воркера и не сдвигают rrIndex ни при частых, ни при редких ACK
// (пауза > idleChunkGapMS), тогда как крупные пакеты после паузы > idleChunkGapMS
// переключаются на следующий воркер.
func TestDispatcherPrioACKStaysOnCurrentWorker(t *testing.T) {
	var clock int64
	d := newTestDispatcher(t, func() int64 { return clock })
	w1 := &WorkerSlot{ID: 1, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	w2 := &WorkerSlot{ID: 2, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	d.Register(w1)
	d.Register(w2)

	// Плотный всплеск ACK (шаг 2 мс < idleChunkGapMS).
	for i := 0; i < 8; i++ {
		clock += 2
		d.dispatchPacket(getPktBuf(96))
	}
	// Редкие ACK (шаг 50 мс > idleChunkGapMS, характерно для 1–2 Мбит/с и стриминга):
	// тоже должны оставаться на w1.PrioCh, не перекидывая downlink сервера на каждом ACK.
	for i := 0; i < 8; i++ {
		clock += 50
		d.dispatchPacket(getPktBuf(96))
	}
	if len(w1.PrioCh) != 16 || len(w2.PrioCh) != 0 || len(w1.SendCh) != 0 {
		t.Fatalf("burst+sparse ACKs: w1.Prio=%d w2.Prio=%d w1.Send=%d, want 16/0/0",
			len(w1.PrioCh), len(w2.PrioCh), len(w1.SendCh))
	}

	// Крупные пакеты данных (> prioThreshold): после паузы > idleChunkGapMS
	// сдвигают rrIndex на w2.
	d.dispatchPacket(getPktBuf(1312)) // → w1.SendCh
	clock += idleChunkGapMS + 1
	d.dispatchPacket(getPktBuf(1312)) // пауза > 10 мс → w2.SendCh
	if len(w1.SendCh) != 1 || len(w2.SendCh) != 1 {
		t.Fatalf("data idle gap: w1.Send=%d w2.Send=%d, want 1/1", len(w1.SendCh), len(w2.SendCh))
	}
}

// Ограничение maxDwellMS переключает worker до окончания 64-пакетного чанка.
func TestDispatcherMaxDwellSwitchesWorker(t *testing.T) {
	var clock int64
	d := newTestDispatcher(t, func() int64 { return clock })
	w1 := &WorkerSlot{ID: 1, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	w2 := &WorkerSlot{ID: 2, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, prioBuf)}
	d.Register(w1)
	d.Register(w2)

	// 4 пакета с шагом 4 мс (0, 4, 8, 12 мс) — все укладываются в < maxDwellMS.
	for i := 0; i < 4; i++ {
		d.dispatchPacket(getPktBuf(1312))
		clock += 4
	}
	// На 16 мс (4*4 >= maxDwellMS=15, пауза 4 мс <= idleChunkGapMS=10) должен переключиться на w2.
	d.dispatchPacket(getPktBuf(1312))
	if len(w1.SendCh) != 4 || len(w2.SendCh) != 1 {
		t.Fatalf("dwell switch: w1=%d w2=%d, want 4/1", len(w1.SendCh), len(w2.SendCh))
	}
}

// Переполнение PrioCh у текущего воркера откатывается на PrioCh соседа, а если
// все PrioCh полны — на SendCh (в т.ч. без PrioCh у воркера).
func TestDispatcherPrioOverflowFallback(t *testing.T) {
	var clock int64
	d := newTestDispatcher(t, func() int64 { return clock })
	w1 := &WorkerSlot{ID: 1, SendCh: make(chan []byte, 4), PrioCh: make(chan []byte, 1)}
	w2 := &WorkerSlot{ID: 2, SendCh: make(chan []byte, 4), PrioCh: make(chan []byte, 1)}
	d.Register(w1)
	d.Register(w2)

	d.dispatchPacket(getPktBuf(80)) // → w1.PrioCh
	d.dispatchPacket(getPktBuf(80)) // w1.PrioCh полон → w2.PrioCh
	d.dispatchPacket(getPktBuf(80)) // оба PrioCh полны → SendCh
	if len(w1.PrioCh) != 1 || len(w2.PrioCh) != 1 || len(w1.SendCh)+len(w2.SendCh) != 1 {
		t.Fatalf("fallback: w1.Prio=%d w2.Prio=%d Send=%d, want 1/1/1",
			len(w1.PrioCh), len(w2.PrioCh), len(w1.SendCh)+len(w2.SendCh))
	}

	// Слот с nil PrioCh не паникует и отправляет в SendCh.
	dNil := newTestDispatcher(t, func() int64 { return clock })
	wNil := &WorkerSlot{ID: 3, SendCh: make(chan []byte, 2)}
	dNil.Register(wNil)
	dNil.dispatchPacket(getPktBuf(80))
	if len(wNil.SendCh) != 1 {
		t.Fatalf("nil PrioCh slot: SendCh=%d, want 1", len(wNil.SendCh))
	}
}
