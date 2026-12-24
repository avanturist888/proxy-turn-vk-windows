package core

import (
	"context"
	"fmt"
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

// newPrioTestDispatcher — диспетчер с n воркерами, у которых PrioCh и SendCh
// вмещают больше пакетов, чем отправляет любой тест окна PrioCh.
func newPrioTestDispatcher(t *testing.T, clock *int64, n int) (*Dispatcher, []*WorkerSlot) {
	t.Helper()
	d := newTestDispatcher(t, func() int64 { return *clock })
	ws := make([]*WorkerSlot, n)
	for i := range ws {
		ws[i] = &WorkerSlot{ID: i + 1, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, 128)}
		d.Register(ws[i])
	}
	return d, ws
}

func sendACKs(d *Dispatcher, n int) {
	for i := 0; i < n; i++ {
		d.dispatchPacket(getPktBuf(96))
	}
}

func wantPrio(t *testing.T, step string, ws []*WorkerSlot, want ...int) {
	t.Helper()
	for i, w := range ws {
		if len(w.PrioCh) != want[i] {
			t.Fatalf("%s: w%d.PrioCh=%d, want %d", step, w.ID, len(w.PrioCh), want[i])
		}
	}
}

// Короткий всплеск ACK (меньше prioChunkSize и prioMaxDwellMS) целиком остаётся
// на одном воркере, даже если паузы между ACK больше idleChunkGapMS.
func TestDispatcherPrioShortBurstStaysOnWorker(t *testing.T) {
	var clock int64
	d, ws := newPrioTestDispatcher(t, &clock, 2)

	sendACKs(d, prioChunkSize-4)
	for i := 0; i < 3; i++ {
		clock += idleChunkGapMS + 5
		sendACKs(d, 1)
	}
	wantPrio(t, "burst", ws, prioChunkSize-1, 0)
	if len(ws[0].SendCh)+len(ws[1].SendCh) != 0 {
		t.Fatal("ACK попали в SendCh")
	}
}

// Непрерывный поток ACK переходит на следующий воркер каждые prioChunkSize
// пакетов и обходит всех по кругу, даже если часы не двигаются.
func TestDispatcherPrioCountRotation(t *testing.T) {
	var clock int64
	d, ws := newPrioTestDispatcher(t, &clock, 3)

	sendACKs(d, prioChunkSize)
	wantPrio(t, "first chunk", ws, prioChunkSize, 0, 0)
	sendACKs(d, 1)
	wantPrio(t, "chunk+1", ws, prioChunkSize, 1, 0)
	sendACKs(d, prioChunkSize-1)
	wantPrio(t, "second chunk", ws, prioChunkSize, prioChunkSize, 0)
	sendACKs(d, prioChunkSize+1)
	wantPrio(t, "wrap", ws, prioChunkSize+1, prioChunkSize, prioChunkSize)
}

// Редкие ACK держатся на воркере до prioMaxDwellMS от начала окна, после чего
// следующий ACK открывает новое полное окно на соседе.
func TestDispatcherPrioDwellRotation(t *testing.T) {
	var clock int64
	d, ws := newPrioTestDispatcher(t, &clock, 2)

	for _, step := range []struct {
		at     int64
		w1, w2 int
	}{
		{1000, 1, 0},
		{1000 + prioMaxDwellMS/2, 2, 0},
		{1000 + prioMaxDwellMS - 1, 3, 0},
		{1000 + prioMaxDwellMS, 3, 1}, // окно w1 истекло
		{1000 + 2*prioMaxDwellMS - 1, 3, 2},
		{1000 + 2*prioMaxDwellMS, 4, 2},  // окно w2 истекло
		{1000 + 10*prioMaxDwellMS, 4, 3}, // долгая пауза — ровно один сдвиг
	} {
		clock = step.at
		sendACKs(d, 1)
		wantPrio(t, fmt.Sprintf("t=%d", step.at), ws, step.w1, step.w2)
	}
}

// Сосед, принявший ACK вместо переполненного или отсутствующего PrioCh,
// становится текущим воркером и получает полное окно, включая принятый пакет.
func TestDispatcherPrioFallbackAdoptsWorker(t *testing.T) {
	for _, tc := range []struct {
		name string
		prio chan []byte
		full int
	}{
		{"full", make(chan []byte, 1), 1},
		{"nil", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clock int64
			d, ws := newPrioTestDispatcher(t, &clock, 3)
			ws[0].PrioCh = tc.prio

			sendACKs(d, tc.full)
			clock = prioMaxDwellMS - 1
			sendACKs(d, 1)
			wantPrio(t, "fallback", ws, tc.full, 1, 0)
			if tc.prio != nil {
				<-tc.prio // место освободилось, но текущим остаётся w2
			}
			// Окно w2 отсчитывается от fallback, а не от начала окна w1.
			clock += prioMaxDwellMS - 1
			sendACKs(d, prioChunkSize-1)
			wantPrio(t, "adopted", ws, 0, prioChunkSize, 0)
			sendACKs(d, 1)
			wantPrio(t, "next", ws, 0, prioChunkSize, 1)
		})
	}
}

// Каждая смена воркера на пути SendCh начинает окно PrioCh заново, поэтому ACK
// получают на новом воркере полный prioChunkSize.
func TestDispatcherSendRotationResetsPrioWindow(t *testing.T) {
	data := func(d *Dispatcher, n int) {
		for i := 0; i < n; i++ {
			d.dispatchPacket(getPktBuf(1312))
		}
	}
	fill := func(w *WorkerSlot) {
		for len(w.SendCh) < cap(w.SendCh) {
			w.SendCh <- getPktBuf(1312)
		}
	}
	for _, tc := range []struct {
		name   string
		rotate func(d *Dispatcher, ws []*WorkerSlot, clock *int64)
	}{
		{"chunk", func(d *Dispatcher, _ []*WorkerSlot, _ *int64) {
			data(d, chunkSizeFor(1312))
		}},
		{"idle gap", func(d *Dispatcher, _ []*WorkerSlot, clock *int64) {
			data(d, 1)
			*clock += idleChunkGapMS + 1
			data(d, 1)
		}},
		{"dwell", func(d *Dispatcher, _ []*WorkerSlot, clock *int64) {
			data(d, 1)
			*clock += idleChunkGapMS
			data(d, 1)
			*clock += maxDwellMS - idleChunkGapMS
			data(d, 1)
		}},
		{"overflow", func(d *Dispatcher, ws []*WorkerSlot, _ *int64) {
			fill(ws[0])
			data(d, 1)
		}},
		{"drop", func(d *Dispatcher, ws []*WorkerSlot, _ *int64) {
			fill(ws[0])
			fill(ws[1])
			data(d, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clock int64
			d, ws := newPrioTestDispatcher(t, &clock, 2)
			sendACKs(d, prioChunkSize-1)
			tc.rotate(d, ws, &clock)
			sendACKs(d, prioChunkSize)
			wantPrio(t, "after rotation", ws, prioChunkSize-1, prioChunkSize)
			sendACKs(d, 1)
			wantPrio(t, "next chunk", ws, prioChunkSize, prioChunkSize)
		})
	}
}

// Обратный переход: ротация по окну PrioCh (dwell, count и fallback) переводит
// на новый воркер и данные без повторной ротации по старому idle-таймеру
// lastPktTime, и данные получают там полный chunk с новым отсчётом maxDwellMS.
func TestDispatcherPrioRotationResetsSendChunk(t *testing.T) {
	t.Run("chunk and dwell reset", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 2)
		chunk := chunkSizeFor(1312)

		for i := 0; i < chunk-1; i++ {
			d.dispatchPacket(getPktBuf(1312))
			clock = idleChunkGapMS
		}
		sendACKs(d, prioChunkSize)
		clock = maxDwellMS // chunk на w1 уже истёк бы, на w2 он только начинается
		for i := 0; i < chunk; i++ {
			d.dispatchPacket(getPktBuf(1312))
		}
		if len(ws[0].SendCh) != chunk-1 || len(ws[1].SendCh) != chunk {
			t.Fatalf("w1.SendCh=%d w2.SendCh=%d, want %d/%d", len(ws[0].SendCh), len(ws[1].SendCh), chunk-1, chunk)
		}
	})

	for _, tc := range []struct {
		name  string
		setup func(d *Dispatcher, ws []*WorkerSlot, clock *int64) (wantW1Prio, wantW2Prio int)
	}{
		{"dwell", func(d *Dispatcher, _ []*WorkerSlot, clock *int64) (int, int) {
			d.dispatchPacket(getPktBuf(1312)) // t=0 → w1
			sendACKs(d, 1)                    // t=0 → w1.PrioCh
			*clock = prioMaxDwellMS           // 60 мс > idleChunkGapMS
			sendACKs(d, 1)                    // dwell → w2.PrioCh
			return 1, 1
		}},
		{"count", func(d *Dispatcher, _ []*WorkerSlot, clock *int64) (int, int) {
			d.dispatchPacket(getPktBuf(1312)) // t=0 → w1
			*clock = idleChunkGapMS + 5       // > idleChunkGapMS
			sendACKs(d, prioChunkSize)        // count → rrIndex = w2
			return prioChunkSize, 0
		}},
		{"fallback", func(d *Dispatcher, ws []*WorkerSlot, clock *int64) (int, int) {
			ws[0].PrioCh = make(chan []byte, 1)
			d.dispatchPacket(getPktBuf(1312)) // t=0 → w1
			sendACKs(d, 1)                    // заполняет w1.PrioCh
			*clock = idleChunkGapMS + 5       // > idleChunkGapMS
			sendACKs(d, 1)                    // fallback → w2.PrioCh
			return 1, 1
		}},
	} {
		t.Run("no double rotation after "+tc.name, func(t *testing.T) {
			var clock int64
			d, ws := newPrioTestDispatcher(t, &clock, 3)
			w1Prio, w2Prio := tc.setup(d, ws, &clock)
			clock++
			d.dispatchPacket(getPktBuf(1312)) // должен попасть в w2, а не в w3
			sendACKs(d, 1)                    // и ACK остаётся на w2
			if len(ws[0].SendCh) != 1 || len(ws[1].SendCh) != 1 || len(ws[2].SendCh) != 0 {
				t.Fatalf("SendCh=%d/%d/%d, want 1/1/0",
					len(ws[0].SendCh), len(ws[1].SendCh), len(ws[2].SendCh))
			}
			wantPrio(t, tc.name, ws, w1Prio, w2Prio+1, 0)
		})
	}
}

// Смена состава воркеров (Unregister/Register): новый слот не наследует
// остаток окна удалённого, сдвиг активного слота не рвёт его окно, а повторная
// регистрация после сокращения списка не перебрасывает трафик посреди окна.
func TestDispatcherWorkerSetChanges(t *testing.T) {
	t.Run("unregister active resets prio window", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 3)
		sendACKs(d, prioChunkSize-1) // 15 ACK на w1
		d.Unregister(ws[0])          // остаются [w2, w3]
		sendACKs(d, prioChunkSize)   // w2 получает полное окно (16 ACK)
		wantPrio(t, "w2 full prio", ws, prioChunkSize-1, prioChunkSize, 0)
		sendACKs(d, 1)
		wantPrio(t, "switch to w3", ws, prioChunkSize-1, prioChunkSize, 1)
	})

	t.Run("unregister active resets send chunk", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 3)
		chunk := chunkSizeFor(1312)
		for i := 0; i < chunk-1; i++ {
			d.dispatchPacket(getPktBuf(1312)) // 63 пакета на w1
		}
		d.Unregister(ws[0]) // остаются [w2, w3]
		for i := 0; i < chunk; i++ {
			d.dispatchPacket(getPktBuf(1312)) // w2 получает полный chunk (64)
		}
		if len(ws[0].SendCh) != chunk-1 || len(ws[1].SendCh) != chunk || len(ws[2].SendCh) != 0 {
			t.Fatalf("SendCh=%d/%d/%d, want %d/%d/0",
				len(ws[0].SendCh), len(ws[1].SendCh), len(ws[2].SendCh), chunk-1, chunk)
		}
		d.dispatchPacket(getPktBuf(1312))
		if len(ws[2].SendCh) != 1 {
			t.Fatalf("next packet after w2 chunk: w3.SendCh=%d, want 1", len(ws[2].SendCh))
		}
	})

	t.Run("unregister earlier preserves active window", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 3)
		sendACKs(d, prioChunkSize+5) // w1=16, w2=5 (текущий — w2 на индексе 1)
		d.Unregister(ws[0])          // w2 смещается на индекс 0, w3 на индекс 1
		sendACKs(d, prioChunkSize-5) // оставшиеся 11 ACK добирает w2
		wantPrio(t, "w2 completes window", ws, prioChunkSize, prioChunkSize, 0)
		sendACKs(d, 1)
		wantPrio(t, "then w3", ws, prioChunkSize, prioChunkSize, 1)
	})

	t.Run("shrink then register does not jump mid-window", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 3)
		sendACKs(d, prioChunkSize+1) // текущий — w2 (rrIndex=1; после регистрации w4 без нормализации 1%2 указал бы на w4)
		d.Unregister(ws[2])
		d.Unregister(ws[1]) // остался [w1]
		sendACKs(d, 3)      // нормализует rrIndex=0, w1 начинает новое окно (3/16)
		if d.rrIndex != 0 {
			t.Fatalf("after shrink: rrIndex=%d, want 0", d.rrIndex)
		}
		w4 := &WorkerSlot{ID: 4, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, 128)}
		d.Register(w4)               // теперь [w1, w4]; w1 должен добрать 13 ACK
		sendACKs(d, prioChunkSize-3) // без перескока на w4
		if len(ws[0].PrioCh) != 2*prioChunkSize || len(w4.PrioCh) != 0 {
			t.Fatalf("w1=%d w4=%d, want %d/0", len(ws[0].PrioCh), len(w4.PrioCh), 2*prioChunkSize)
		}
		sendACKs(d, 1)
		if len(w4.PrioCh) != 1 {
			t.Fatalf("after w1 window: w4=%d, want 1", len(w4.PrioCh))
		}
	})

	t.Run("shrink then register without intermediate packet resets window", func(t *testing.T) {
		var clock int64
		d, ws := newPrioTestDispatcher(t, &clock, 3)
		sendACKs(d, 2*prioChunkSize+prioChunkSize-1) // w3 набрал 15/16 (rrIndex=2)
		d.Unregister(ws[2])
		d.Unregister(ws[1])
		w4 := &WorkerSlot{ID: 4, SendCh: make(chan []byte, 128), PrioCh: make(chan []byte, 128)}
		d.Register(w4)             // теперь [w1, w4], rrIndex=2 % 2 == 0 → w1 (новый слот)
		sendACKs(d, prioChunkSize) // w1 получает полное окно, а не 1 пакет от w3
		if len(ws[0].PrioCh) != 2*prioChunkSize || len(w4.PrioCh) != 0 {
			t.Fatalf("w1=%d w4=%d, want %d/0", len(ws[0].PrioCh), len(w4.PrioCh), 2*prioChunkSize)
		}
	})
}

// С одним воркером ротация по числу и по времени остаётся на нём, а после
// Unregister индекс за пределами списка безопасно сворачивается.
func TestDispatcherPrioSingleWorker(t *testing.T) {
	var clock int64
	d, ws := newPrioTestDispatcher(t, &clock, 1)
	sendACKs(d, 2*prioChunkSize+1)
	clock += prioMaxDwellMS
	sendACKs(d, 1)
	wantPrio(t, "single", ws, 2*prioChunkSize+2)
	if d.rrIndex != 0 || d.prioCount != 1 {
		t.Fatalf("rrIndex=%d prioCount=%d, want 0/1", d.rrIndex, d.prioCount)
	}

	d, ws = newPrioTestDispatcher(t, &clock, 3)
	sendACKs(d, 2*prioChunkSize+1) // текущий — w3
	d.Unregister(ws[2])
	d.Unregister(ws[1])
	sendACKs(d, prioChunkSize)
	clock += prioMaxDwellMS
	sendACKs(d, 1)
	wantPrio(t, "after Unregister", ws, 2*prioChunkSize+1, prioChunkSize, 1)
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
