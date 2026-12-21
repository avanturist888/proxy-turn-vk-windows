package core

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestBuildKeepalivePacketFormat(t *testing.T) {
	// Загрязняем буфер в пуле, чтобы убедиться, что clear() затирает хвост deviceID.
	dirty := getPktBuf(64)
	for i := range dirty {
		dirty[i] = 0xAA
	}
	putPktBuf(dirty)

	seenLen := make(map[int]bool)
	for i := 0; i < 64; i++ {
		pkt := buildKeepalivePacket("dev-1")
		if len(pkt) < keepaliveMinSize || len(pkt) >= keepaliveMinSize+keepaliveSizeSpan {
			t.Fatalf("keepalive length %d out of [%d, %d)", len(pkt), keepaliveMinSize, keepaliveMinSize+keepaliveSizeSpan)
		}
		if pkt[0] != keepaliveByte {
			t.Fatalf("pkt[0] = 0x%02x, want 0x%02x", pkt[0], keepaliveByte)
		}
		wantID := make([]byte, 16)
		copy(wantID, "dev-1")
		if !bytes.Equal(pkt[1:17], wantID) {
			t.Fatalf("pkt[1:17] = %x, want %x", pkt[1:17], wantID)
		}
		for j := 17; j < len(pkt); j++ {
			if pkt[j] != keepaliveByte {
				t.Fatalf("pkt[%d] = 0x%02x, want 0x%02x", j, pkt[j], keepaliveByte)
			}
		}
		seenLen[len(pkt)] = true
		putPktBuf(pkt)
	}
	if len(seenLen) < 2 {
		t.Fatalf("expected variable keepalive lengths, got only %v", seenLen)
	}
}

func TestRunSessionWriterPrioritizesPrioChAndDrains(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	slot := &WorkerSlot{
		ID:     1,
		SendCh: make(chan []byte, 4),
		PrioCh: make(chan []byte, 4),
	}
	// Кладём сначала данные в SendCh, затем keepalive и ACK в PrioCh.
	dataPkt := getPktBuf(200)
	dataPkt[0] = 4
	dataPkt[1] = 0x42
	slot.SendCh <- dataPkt

	kaPkt := buildKeepalivePacket("dev-1")
	slot.PrioCh <- kaPkt

	ackPkt := getPktBuf(80)
	ackPkt[0] = 4
	ackPkt[1] = 0x77
	slot.PrioCh <- ackPkt

	ctx, cancel := context.WithCancel(context.Background())
	live := newLiveness(time.Now())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runSessionWriter(ctx, clientConn, slot, live, 1)
	}()

	got := make([][]byte, 0, 3)
	buf := make([]byte, 512)
	for i := 0; i < 3; i++ {
		_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := serverConn.Read(buf)
		if err != nil {
			t.Fatalf("read #%d: %v", i, err)
		}
		got = append(got, append([]byte(nil), buf[:n]...))
	}

	// Первыми обязаны уйти оба пакета из PrioCh, затем данные из SendCh.
	if got[0][0] != keepaliveByte {
		t.Fatalf("packet 0 = 0x%02x, want keepalive 0x%02x", got[0][0], keepaliveByte)
	}
	if len(got[1]) != 80 || got[1][1] != 0x77 {
		t.Fatalf("packet 1 = len %d b1=0x%02x, want ACK len 80 b1=0x77", len(got[1]), got[1][1])
	}
	if len(got[2]) != 200 || got[2][1] != 0x42 {
		t.Fatalf("packet 2 = len %d b1=0x%02x, want data len 200 b1=0x42", len(got[2]), got[2][1])
	}
	// Останавливаем Writer до проверки счётчиков: <-done гарантирует happens-before
	// после live.sent() на 3-м пакете (net.Pipe разблокирует Read одновременно с Write).
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runSessionWriter did not exit on cancel")
	}

	// Keepalive и 80-байтный ACK не должны увеличивать unanswered; только dataPkt (200 Б).
	if u := live.unanswered.Load(); u != 1 {
		t.Fatalf("unanswered = %d, want 1 (only 200B data packet)", u)
	}

	// Докладываем невычитанные пакеты и проверяем drainWorkerSlot.
	slot.SendCh <- getPktBuf(300)
	slot.PrioCh <- getPktBuf(64)
	drainWorkerSlot(slot)
	if len(slot.SendCh) != 0 || len(slot.PrioCh) != 0 {
		t.Fatalf("drainWorkerSlot left SendCh=%d PrioCh=%d", len(slot.SendCh), len(slot.PrioCh))
	}
}
