package core

import (
	"sync/atomic"
	"time"
)

// wgKeepaliveLen — длина пустого транспортного сообщения WireGuard
// (persistent keepalive): заголовок 16 байт + тег Poly1305 16 байт.
const wgKeepaliveLen = 32

// wgOneWayMaxLen — транспортные сообщения WireGuard не длиннее этого могут
// быть пакетами, на которые ответа не бывает: чистый TCP ACK (IPv4/IPv6, с
// метками времени и SACK), ACK-only QUIC. Внутренний пакет до 80 байт после
// выравнивания до 16 + 32 байта заголовка и тега дают не больше 112.
// На простое такой «последний ACK» уходил через воркер, и воркер через
// sessionDeadAfter считался мёртвым — сотни лишних TURN-аллокаций в час.
const wgOneWayMaxLen = 112

// minUnanswered — сколько пакетов, ждущих ответа, должно уйти без ответа,
// чтобы сессию признать мёртвой в fallback-режиме (старый сервер без pong).
const minUnanswered = 3

const (
	livenessTick = time.Second

	// Активная проверка живости на сервере ≥ v1.5.1 (отвечает pong):
	// keepalive раз в 5 с, тишина > 15 с считается смертью потока.
	keepaliveInterval   = 5 * time.Second
	pongLivenessTimeout = 15 * time.Second

	// livenessWakeWindow — окно на ответ после выхода процесса из заморозки
	// (сон/гибернация Windows).
	livenessWakeWindow = 5 * time.Second

	// livenessFreezeGap — разрыв между соседними тиками, означающий заморозку
	// процесса (сон ноутбука, приостановка планировщика).
	livenessFreezeGap = 5 * time.Second
)

// expectsReply — ждать ли на этот пакет хоть какого-то ответа от сервера
// (используется в fallback-режиме для старых серверов без pong).
// DTLS-keepalive (0xFF), WG-keepalive и короткие транспортные пакеты (bare ACK)
// не в счёт. Рукопожатие и данные — в счёт.
func expectsReply(pkt []byte) bool {
	if len(pkt) == 0 || pkt[0] == keepaliveByte {
		return false
	}
	if pkt[0] == 4 && len(pkt) <= wgOneWayMaxLen {
		return false
	}
	return true
}

// liveness решает, мертва ли сессия.
//
// Два режима, автоматически определяемых по ответам сервера:
//  1. Сервер ≥ v1.5.1 отвечает на keepalive байтом 0xFF (pongSeen == true):
//     любая тишина дольше pongLivenessTimeout (15 с) означает смерть потока —
//     мёртвый воркер снимается даже на простое или при единичных ответах.
//  2. Старый сервер без pong (pongSeen == false): тишина на простое не
//     считается смертью; поток объявляется мёртвым, только если ушло не меньше
//     minUnanswered пакетов, ждущих ответа, и за sessionDeadAfter (45 с) от
//     первого из них ничего не вернулось.
//
// pongSeen разделяется между всеми воркерами одного запуска Core (но не между
// разными профилями в одном процессе): если сервер уже отвечал на keepalive,
// новый воркер сразу под защитой 15-секундного порога.
type liveness struct {
	lastRx        atomic.Int64 // unix-nano последнего принятого пакета (wall clock)
	awaitingSince atomic.Int64 // unix-nano первого пакета без ответа, 0 — таких нет
	unanswered    atomic.Int32 // сколько пакетов, ждущих ответа, ушло после последнего приёма
	pongSeen      *atomic.Bool // сервер умеет отвечать на keepalive (общий на запуск Core)
}

func newLiveness(now time.Time) *liveness {
	return newLivenessShared(now, new(atomic.Bool))
}

func newLivenessShared(now time.Time, pongSeen *atomic.Bool) *liveness {
	if pongSeen == nil {
		pongSeen = new(atomic.Bool)
	}
	l := &liveness{pongSeen: pongSeen}
	l.lastRx.Store(now.Round(0).UnixNano())
	return l
}

// sent — пакет ушёл к серверу.
func (l *liveness) sent(pkt []byte, now time.Time) {
	if expectsReply(pkt) {
		l.awaitingSince.CompareAndSwap(0, now.Round(0).UnixNano())
		l.unanswered.Add(1)
	}
}

// received — от сервера пришёл пакет с данными.
func (l *liveness) received(now time.Time) {
	l.lastRx.Store(now.Round(0).UnixNano())
	l.awaitingSince.Store(0)
	l.unanswered.Store(0)
}

// receivedPong — от сервера пришёл ответ на keepalive (один байт 0xFF).
func (l *liveness) receivedPong(now time.Time) {
	l.pongSeen.Store(true)
	l.received(now)
}

// grace оставляет потоку минимум livenessWakeWindow на ответ после сна/заморозки
// процесса (никогда не сдвигает свежую отметку назад).
func (l *liveness) grace(now time.Time, pongTimeout, legacyTimeout time.Duration) {
	nowWall := now.Round(0)
	pongFloor := nowWall.Add(-(pongTimeout - livenessWakeWindow)).UnixNano()
	for {
		cur := l.lastRx.Load()
		if cur >= pongFloor || l.lastRx.CompareAndSwap(cur, pongFloor) {
			break
		}
	}
	legacyFloor := nowWall.Add(-(legacyTimeout - livenessWakeWindow)).UnixNano()
	for {
		cur := l.awaitingSince.Load()
		if cur == 0 || cur >= legacyFloor || l.awaitingSince.CompareAndSwap(cur, legacyFloor) {
			break
		}
	}
}

// dead — сессия мертва; silent — сколько длится тишина с последнего приёма.
func (l *liveness) dead(now time.Time, legacyAfter time.Duration) (bool, time.Duration) {
	nowWall := now.Round(0)
	silent := nowWall.Sub(time.Unix(0, l.lastRx.Load()))
	if l.pongSeen.Load() {
		return silent > pongLivenessTimeout, silent
	}
	since := l.awaitingSince.Load()
	if since == 0 || l.unanswered.Load() < minUnanswered {
		return false, silent
	}
	return nowWall.Sub(time.Unix(0, since)) > legacyAfter, silent
}

// livenessPlanner решает на каждом тике: слать ли keepalive и не умер ли
// поток. Вынесен отдельно от сети для детерминированного тестирования.
type livenessPlanner struct {
	l             *liveness
	legacyTimeout time.Duration
	lastTick      time.Time
	nextKeepalive time.Time
}

func newLivenessPlanner(l *liveness, now time.Time, legacyTimeout time.Duration) *livenessPlanner {
	// lastTick храним без монотонной части (Round(0)), в одной шкале с lastRx
	// (unix nano), чтобы разрыв после сна/гибернации Windows корректно
	// распознавался даже если монотонные часы во время suspend стояли.
	// nextKeepalive с now отправляет первый keepalive сразу на 1-м тике: в
	// WG-режиме сервер проксирует самый первый пакет после AUTH без проверки
	// 0xFF, а следующий keepalive успевает прогреть pong-проверку с запасом.
	return &livenessPlanner{
		l:             l,
		legacyTimeout: legacyTimeout,
		lastTick:      now.Round(0),
		nextKeepalive: now,
	}
}

type livenessStep struct {
	sendKeepalive bool
	dead          bool
	silent        time.Duration
	woke          bool
}

func (p *livenessPlanner) step(now time.Time) livenessStep {
	var st livenessStep
	nowWall := now.Round(0)
	if nowWall.Sub(p.lastTick) > livenessFreezeGap {
		p.l.grace(now, pongLivenessTimeout, p.legacyTimeout)
		p.nextKeepalive = now
		st.woke = true
	}
	p.lastTick = nowWall

	st.dead, st.silent = p.l.dead(now, p.legacyTimeout)
	if st.dead {
		return st
	}
	if !now.Before(p.nextKeepalive) {
		st.sendKeepalive = true
		p.nextKeepalive = now.Add(keepaliveInterval)
	}
	return st
}
