package core

import (
	"context"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var pktPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 2048)
	},
}

func getPktBuf(size int) []byte {
	b := pktPool.Get().([]byte)
	if cap(b) < size {
		b = make([]byte, size)
	}
	return b[:size]
}

func putPktBuf(b []byte) {
	if cap(b) < 2048 {
		return
	}
	pktPool.Put(b[:cap(b)])
}

const (
	// returnChBuf — глубина канала пакетов, готовых к возврату локальному
	// WireGuard. При RTT ~50-60 мс и скорости 70-80 Мбит/с BDP ≈ 440-600 КБ
	// (~340-460 пакетов при MTU 1280); 512 даёт запас поверх 384.
	returnChBuf = 512
	prioBuf     = 32

	// maxDwellMS — сколько максимум миллисекунд подряд пакеты одного chunk'а
	// идут через один и тот же worker, даже если лимит по числу пакетов не
	// исчерпан. Подстраховка на случай тормозящего relay.
	maxDwellMS = 15

	// idleChunkGapMS — пауза между пакетами, после которой предыдущий chunk
	// сбрасывается и трафик переходит на следующий worker.
	idleChunkGapMS = 10

	// prioThreshold — пакеты размером до этого числа байт (в первую очередь
	// WireGuard-обёрнутые TCP ACK ~80-96 Б) идут в приоритетный канал PrioCh
	// текущего воркера, не сдвигая rrIndex. Это не даёт ACK застревать за
	// крупным chunk'ом данных и удерживает downlink-поток сервера на одном
	// воркере в течение непрерывного всплеска ACK.
	prioThreshold = 128
)

// chunkSizeFor — сколько подряд пакетов такого размера отправлять в один
// worker, прежде чем переключиться на следующий. Крупные пакеты группируются
// крупнее (меньше переключений relay на мегабайт → меньше reorder/rcv_ooopack
// при разбросе задержки между воркерами).
func chunkSizeFor(pktSize int) int {
	switch {
	case pktSize > 1100:
		return 64
	case pktSize >= 701:
		return 24
	case pktSize >= 301:
		return 8
	case pktSize >= 101:
		return 3
	default:
		return 1
	}
}

type WorkerSlot struct {
	ID     int
	SendCh chan []byte
	PrioCh chan []byte
}

type Dispatcher struct {
	localConn  net.PacketConn
	clientAddr atomic.Pointer[net.Addr]
	workers    atomic.Pointer[[]*WorkerSlot]
	mu         sync.Mutex // Используется только для Register/Unregister
	rrIndex    int
	rrCount    int
	// Монотонные метки времени (мс от старта) для readLoop: пауза > idleChunkGapMS
	// сдвигает worker, а длинный chunk ограничен maxDwellMS.
	hasLastPkt   bool
	lastPktTime  int64
	hasChunkTs   bool
	chunkStartTs int64
	nowMs        func() int64
	// droppedPackets — счётчик пакетов, дропнутых при переполнении всех workers.
	// lastDropLog — unixnano последнего лога о дропах (для троттлинга, не чаще раза в 10с).
	droppedPackets int64
	lastDropLog    int64
	ReturnCh       chan []byte
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	stats          *Stats
}

func NewDispatcher(ctx context.Context, localConn net.PacketConn, stats *Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	startedAt := time.Now()
	d := &Dispatcher{
		localConn: localConn,
		nowMs:     func() int64 { return time.Since(startedAt).Milliseconds() },
		ReturnCh:  make(chan []byte, returnChBuf),
		ctx:       dctx,
		cancel:    dcancel,
		stats:     stats,
	}

	empty := make([]*WorkerSlot, 0)
	d.workers.Store(&empty)

	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	return d
}

func (d *Dispatcher) Shutdown() {
	d.cancel()
	// readLoop висит в ReadFrom без дедлайна и проверяет ctx только после
	// пакета, а localConn закрывается уже после Shutdown. Когда WG-интерфейс
	// снят, на порт никто не пишет — будим чтение сами, иначе ждём вечно
	// (ядро не завершится, порт останется занят, автопереподключения не будет).
	_ = d.localConn.SetReadDeadline(time.Now())
	d.wg.Wait()
}

func (d *Dispatcher) Register(w *WorkerSlot) {
	d.mu.Lock()
	defer d.mu.Unlock()
	oldWorkers := d.workers.Load()
	newWorkers := make([]*WorkerSlot, len(*oldWorkers)+1)
	copy(newWorkers, *oldWorkers)
	newWorkers[len(*oldWorkers)] = w
	d.workers.Store(&newWorkers)
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (всего: %d)", w.ID, len(newWorkers))
}

func (d *Dispatcher) Unregister(slot *WorkerSlot) {
	d.mu.Lock()
	defer d.mu.Unlock()
	oldWorkers := d.workers.Load()
	newWorkers := make([]*WorkerSlot, 0, len(*oldWorkers))
	for _, w := range *oldWorkers {
		if w != slot {
			newWorkers = append(newWorkers, w)
		}
	}
	d.workers.Store(&newWorkers)
	log.Printf("[ДИСП] Воркер #%d отключён (осталось: %d)", slot.ID, len(newWorkers))
}

// readLoop читает WireGuard-пакеты и распределяет по workers адаптивными chunk'ами.
//
// Логика: крупные пакеты группируются в chunkSizeFor(размер) подряд на одном
// worker'е (с ограничением maxDwellMS), мелкие пакеты (<= prioThreshold, в т.ч.
// TCP ACK) идут через приоритетный канал PrioCh текущего worker'а без сдвига
// rrIndex. При перегрузке текущего worker'а пакет немедленно уходит на
// свободный. Это снижает reorder/rcv_ooopack на аплоаде, удерживает downlink
// сервера на одном воркере при всплеске ACK и не даёт ACK застревать за данными.
func (d *Dispatcher) readLoop() {
	defer d.wg.Done()

	// Stack-allocated большой буфер для ReadFrom (один раз, без GC).
	// Копируем в pool нужного размера — экономит память на типичных
	// пакетах <200 байт (раньше тянули 2048-байтный буфер из пула).
	buf := make([]byte, readBufSize)
	for {
		if err := d.ctx.Err(); err != nil {
			return
		}

		n, addr, err := d.localConn.ReadFrom(buf)
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		pkt := getPktBuf(n)
		copy(pkt, buf[:n])
		pkt = pkt[:n]

		d.clientAddr.Store(&addr)
		atomic.AddInt64(&d.stats.TotalBytesUp, int64(n))

		d.dispatchPacket(pkt)
	}
}

func (d *Dispatcher) dispatchPacket(pkt []byte) {
	workersPtr := d.workers.Load()
	if workersPtr == nil || len(*workersPtr) == 0 {
		putPktBuf(pkt)
		return
	}

	ws := *workersPtr
	nw := len(ws)
	pktSize := len(pkt)

	// Мелкие пакеты (TCP ACK и т.п.) — в приоритетный канал текущего worker'а
	// ДО проверки паузы idleChunkGapMS и без сдвига rrIndex: при редких ACK
	// (>10 мс, загрузки 1–2 Мбит/с и стриминг) это не перекидывает обратный
	// WG-канал сервера между воркерами на каждом ACK. При переполнении всех
	// PrioCh падаем в обычный путь ниже.
	if pktSize <= prioThreshold {
		idx := d.rrIndex % nw
		sentPrio := false
		if ws[idx].PrioCh != nil {
			select {
			case ws[idx].PrioCh <- pkt:
				sentPrio = true
			default:
			}
		}
		if !sentPrio {
			for i := 1; i < nw; i++ {
				alt := (idx + i) % nw
				if ws[alt].PrioCh == nil {
					continue
				}
				select {
				case ws[alt].PrioCh <- pkt:
					sentPrio = true
				default:
				}
				if sentPrio {
					break
				}
			}
		}
		if sentPrio {
			return
		}
	}

	now := d.nowMs()
	if d.hasLastPkt && now-d.lastPktTime > idleChunkGapMS {
		// После паузы > idleChunkGapMS прошлый chunk данных больше не даёт
		// выгоды от affinity — начинаем новый на следующем worker'е.
		d.rrIndex = (d.rrIndex + 1) % nw
		d.rrCount = 0
		d.hasChunkTs = true
		d.chunkStartTs = now
	}
	d.hasLastPkt = true
	d.lastPktTime = now

	chunk := chunkSizeFor(pktSize)
	if !d.hasChunkTs {
		d.hasChunkTs = true
		d.chunkStartTs = now
	} else if now-d.chunkStartTs >= maxDwellMS {
		// Текущий relay слишком долго держит chunk — переключаемся раньше.
		d.rrIndex = (d.rrIndex + 1) % nw
		d.rrCount = 0
		d.chunkStartTs = now
	}

	sent := false
	idx := d.rrIndex % nw

	// Пробуем текущий worker (chunk affinity)
	w := ws[idx]
	select {
	case w.SendCh <- pkt:
		sent = true
		d.rrCount++
		if d.rrCount >= chunk {
			d.rrIndex = (idx + 1) % nw
			d.rrCount = 0
			d.chunkStartTs = now
		}
	default:
		// Текущий worker перегружен — ищем свободный, начинаем новый chunk
		for i := 1; i < nw; i++ {
			altIdx := (idx + i) % nw
			select {
			case ws[altIdx].SendCh <- pkt:
				sent = true
				if chunk <= 1 {
					d.rrIndex = (altIdx + 1) % nw
					d.rrCount = 0
				} else {
					d.rrIndex = altIdx
					d.rrCount = 1 // первый пакет нового chunk'а уже отправлен
				}
				d.chunkStartTs = now
			default:
			}
			if sent {
				break
			}
		}
	}

	if !sent {
		// Все workers перегружены — сдвигаем указатель, пакет дропается.
		// Инкрементируем счётчик дропов и логируем троттлированно (не чаще раза в 10с),
		// чтобы избежать спама при перегрузке.
		d.rrIndex = (idx + 1) % nw
		d.rrCount = 0
		d.chunkStartTs = now
		putPktBuf(pkt)
		dropped := atomic.AddInt64(&d.droppedPackets, 1)
		nowNano := time.Now().UnixNano()
		last := atomic.LoadInt64(&d.lastDropLog)
		if nowNano-last > int64(10*time.Second) && atomic.CompareAndSwapInt64(&d.lastDropLog, last, nowNano) {
			log.Printf("[ДИСП] Все %d workers перегружены, дропнуто пакетов: %d (всего)", nw, dropped)
		}
	}
}

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()

	for {
		select {
		case <-d.ctx.Done():
			return
		case pkt := <-d.ReturnCh:
			addrPtr := d.clientAddr.Load()
			if addrPtr == nil {
				putPktBuf(pkt)
				continue
			}
			addr := *addrPtr
			if _, err := d.localConn.WriteTo(pkt, addr); err != nil {
				if d.ctx.Err() != nil {
					putPktBuf(pkt)
					return
				}
			}
			atomic.AddInt64(&d.stats.TotalBytesDown, int64(len(pkt)))
			putPktBuf(pkt)
		}
	}
}

