// SPDX-License-Identifier: MIT
package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	replayWindowPackets   = uint64(4096)
	replayWindowWords     = replayWindowPackets / 64
	replayCheckpointShift = 6 // one checkpoint per 64 sequence indices
	replayCheckpointSlots = 128
	extOfferPackets       = 10
	extTimestampLimit     = uint32(1 << 31)
	obfsPadPayloadLimit   = 1000
	obfsAudioPT           = 111
	obfsVideoPT           = 96
	obfsAudioMaxWire      = 300
	obfsAudioMinWire      = 100
	obfsAudioPadSpread    = 50
	obfsVideoMarkerOdds   = 8
	obfsOpusFrameTicks    = 960
	obfsMaxFrameRun       = 1 << 16
)

var errObfsRekey = errors.New("obfs: RTP timestamp exhausted, reconnect required")

type replayCheckpoint struct {
	bucket     uint64
	maxTs      uint32
	firstIndex uint64
	valid      bool
}

type replayStream struct {
	ssrc          uint32
	initialized   bool
	highest       uint64
	highestTs     uint32
	floorTs       uint32
	floorTsFirst  uint64
	hasFloor      bool
	floorBucket   uint64
	seenExt       bool
	firstExtIndex uint64
	window        [replayWindowWords]uint64
	checkpoints   [replayCheckpointSlots]replayCheckpoint
}

type replayWindow struct {
	mu      sync.Mutex
	streams []*replayStream
}

func (w *replayWindow) accept(key, wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy {
		return false
	}
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	isExt := obfsHasExtension(wire)
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.stream(key, ssrc)
	if s == nil {
		return false
	}
	return s.accept(seq, ts, isExt)
}

func (w *replayWindow) paired() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.streams) == 2
}

func (w *replayWindow) stream(key []byte, ssrc uint32) *replayStream {
	for _, s := range w.streams {
		if s.ssrc == ssrc {
			return s
		}
	}
	switch len(w.streams) {
	case 0:
	case 1:
		first := w.streams[0].ssrc
		if ssrc != obfsPartnerSSRC(key, first) && obfsPartnerSSRC(key, ssrc) != first {
			return nil
		}
	default:
		return nil
	}
	s := &replayStream{ssrc: ssrc}
	w.streams = append(w.streams, s)
	return s
}

func (s *replayStream) accept(seq uint16, ts uint32, isExt bool) bool {
	if !s.initialized {
		s.initialized = true
		s.highest = 1<<32 | uint64(seq)
		s.highestTs = ts
		s.floorBucket = (s.highest - replayWindowPackets) >> replayCheckpointShift
		if isExt {
			s.seenExt = true
			s.firstExtIndex = s.highest
		}
		slot := s.highest & (replayWindowPackets - 1)
		s.window[slot>>6] |= uint64(1) << (slot & 63)
		s.recordCheckpoint(s.highest, ts)
		return true
	}

	index := s.highest&^0xffff | uint64(seq)
	if index+(1<<15) < s.highest {
		index += 1 << 16
	} else if index > s.highest+(1<<15) {
		index -= 1 << 16
	}
	if index+replayWindowPackets <= s.highest {
		return false
	}
	slot := index & (replayWindowPackets - 1)
	mask := uint64(1) << (slot & 63)
	if index <= s.highest && s.window[slot>>6]&mask != 0 {
		return false
	}
	if s.seenExt && !isExt && index >= s.firstExtIndex {
		return false
	}

	if index > s.highest {
		dt := int32(ts - s.highestTs)
		if dt < 0 {
			return false
		}
		if !s.seenExt && !isExt {
			// Legacy sender formula: ts(c) = initTs + uint32(c)*960 + uint32(c>>16).
			// For 1 <= delta < 65536, (c2>>16)-(c1>>16) is strictly 0 or 1.
			want := uint32(index-s.highest) * obfsOpusFrameTicks
			if uint32(dt) != want && uint32(dt) != want+1 {
				return false
			}
		}
		if s.hasFloor && ts == s.floorTs && index >= s.floorTsFirst+obfsMaxFrameRun {
			return false
		}
		shift := index - s.highest
		if shift >= replayWindowPackets {
			clear(s.window[:])
		} else {
			for i := s.highest + 1; i <= index; i++ {
				clearSlot := i & (replayWindowPackets - 1)
				s.window[clearSlot>>6] &^= uint64(1) << (clearSlot & 63)
			}
		}
		s.highest = index
		s.highestTs = ts
		s.advanceFloor(s.highest - replayWindowPackets)
	} else {
		back := int32(s.highestTs - ts)
		if back < 0 {
			return false
		}
		if s.hasFloor {
			floorDiff := int32(ts - s.floorTs)
			if floorDiff < 0 {
				return false
			}
			if floorDiff == 0 && index >= s.floorTsFirst+obfsMaxFrameRun {
				return false
			}
		}
		if !s.seenExt && !isExt {
			want := uint32(s.highest-index) * obfsOpusFrameTicks
			if uint32(back) != want && uint32(back) != want+1 {
				return false
			}
		}
	}

	s.window[slot>>6] |= mask
	s.recordCheckpoint(index, ts)
	if isExt {
		if !s.seenExt || index < s.firstExtIndex {
			s.firstExtIndex = index
		}
		s.seenExt = true
	}
	return true
}

func (s *replayStream) recordCheckpoint(index uint64, ts uint32) {
	b := index >> replayCheckpointShift
	cp := &s.checkpoints[b&(replayCheckpointSlots-1)]
	if !cp.valid || cp.bucket != b {
		*cp = replayCheckpoint{bucket: b, maxTs: ts, firstIndex: index, valid: true}
		return
	}
	diff := int32(ts - cp.maxTs)
	if diff > 0 {
		cp.maxTs = ts
		cp.firstIndex = index
	} else if diff == 0 && index < cp.firstIndex {
		cp.firstIndex = index
	}
}

func (s *replayStream) advanceFloor(cutoff uint64) {
	cutoffBucket := cutoff >> replayCheckpointShift
	if cutoffBucket <= s.floorBucket {
		return
	}
	if cutoffBucket-s.floorBucket > replayCheckpointSlots {
		for i := range s.checkpoints {
			cp := &s.checkpoints[i]
			if cp.valid && cp.bucket < cutoffBucket {
				s.applyFloorCheckpoint(cp)
			}
		}
	} else {
		for b := s.floorBucket; b < cutoffBucket; b++ {
			cp := &s.checkpoints[b&(replayCheckpointSlots-1)]
			if cp.valid && cp.bucket == b {
				s.applyFloorCheckpoint(cp)
			}
		}
	}
	s.floorBucket = cutoffBucket
}

func (s *replayStream) applyFloorCheckpoint(cp *replayCheckpoint) {
	if !s.hasFloor {
		s.floorTs = cp.maxTs
		s.floorTsFirst = cp.firstIndex
		s.hasFloor = true
		return
	}
	diff := int32(cp.maxTs - s.floorTs)
	if diff > 0 {
		s.floorTs = cp.maxTs
		s.floorTsFirst = cp.firstIndex
	} else if diff == 0 && cp.firstIndex < s.floorTsFirst {
		s.floorTsFirst = cp.firstIndex
	}
}

func obfsPartnerSSRC(key []byte, ssrc uint32) uint32 {
	mac := hmac.New(sha256.New, key)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ssrc)
	mac.Write([]byte("rtp-video-ssrc"))
	mac.Write(b[:])
	partner := binary.BigEndian.Uint32(mac.Sum(nil))
	if partner == ssrc {
		partner ^= 1
	}
	return partner
}

type rtpVideoStream struct {
	ssrc    uint32
	initSeq uint16
	base    uint32
	count   uint64
	start   time.Time
	last    int64
}

type ObfsState struct {
	mu       sync.Mutex
	initSeq  uint16
	initTs   uint32
	count    uint64
	offer    int
	ext      bool
	extBase  uint32
	extStart time.Time
	extLast  int64
	frameRun int
	lastTs   uint32
	twcc     uint16
	announce bool
	marks    int
	dual     bool
	video    rtpVideoStream
}

func NewObfsState() *ObfsState {
	var buf [14]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic("obfs: crypto/rand failed: " + err.Error())
	}
	initTs := binary.BigEndian.Uint32(buf[2:6])
	return &ObfsState{
		initSeq: binary.BigEndian.Uint16(buf[0:2]),
		initTs:  initTs,
		lastTs:  initTs,
		twcc:    binary.BigEndian.Uint16(buf[6:8]),
		video: rtpVideoStream{
			initSeq: binary.BigEndian.Uint16(buf[8:10]),
			base:    binary.BigEndian.Uint32(buf[10:14]),
		},
	}
}

func (s *ObfsState) OfferExtension() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ext {
		s.offer = extOfferPackets
	}
}

func (s *ObfsState) AnnounceDual() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.announce = true
}

func (s *ObfsState) EnableExtension() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ext {
		return
	}
	s.ext = true
	s.offer = 0
	s.extBase = s.lastTs + 1
	s.extStart = time.Now()
	s.extLast = -1
	if s.announce {
		s.marks = extOfferPackets
	}
}

func (s *ObfsState) ExtensionEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ext
}

func (s *ObfsState) EnableDual(key []byte, ssrc uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dual || !s.ext {
		return false
	}
	s.dual = true
	s.marks = extOfferPackets
	s.video.ssrc = obfsPartnerSSRC(key, ssrc)
	s.video.start = time.Now()
	s.video.last = -1
	return true
}

func (s *ObfsState) DualEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dual
}

type rtpFields struct {
	ssrc   uint32
	pt     uint8
	seq    uint16
	ts     uint32
	marker bool
	ext    bool
	dual   bool
	video  bool
	abs    uint32
	twcc   uint16
}

func (s *ObfsState) next(cfg *ObfsConfig, payloadLen int) (rtpFields, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dual && rtpHeaderLenFull+payloadLen+chacha20poly1305.Overhead > obfsAudioMaxWire {
		return s.nextVideo()
	}
	pt := cfg.PayloadType
	if s.dual {
		pt = obfsAudioPT
	}
	c := s.count
	s.count++
	f := rtpFields{ssrc: cfg.SSRC, pt: pt, seq: s.initSeq + uint16(c), dual: s.dual}
	if !s.ext {
		f.ts = s.initTs + uint32(c)*960 + uint32(c>>16)
		s.lastTs = f.ts
		if s.offer > 0 {
			s.offer--
			f.marker = true
		}
		return f, nil
	}
	progress := int64(rtpTicks(time.Since(s.extStart), pt))
	if pt == obfsAudioPT {
		progress -= progress % obfsOpusFrameTicks
		if progress < s.extLast {
			progress = s.extLast
		}
		if progress == s.extLast && s.frameRun >= obfsMaxFrameRun {
			progress += obfsOpusFrameTicks
		}
	} else if progress <= s.extLast {
		progress = s.extLast + 1
	}
	if progress >= int64(extTimestampLimit) {
		return f, errObfsRekey
	}
	if progress == s.extLast {
		s.frameRun++
	} else {
		s.frameRun = 1
	}
	s.extLast = progress
	f.ts = s.extBase + uint32(progress)
	s.lastTs = f.ts
	if s.marks > 0 {
		s.marks--
		f.marker = true
	}
	s.stamp(&f)
	return f, nil
}

func (s *ObfsState) nextVideo() (rtpFields, error) {
	v := &s.video
	c := v.count
	v.count++
	f := rtpFields{ssrc: v.ssrc, pt: obfsVideoPT, seq: v.initSeq + uint16(c), dual: true, video: true}
	progress := int64(rtpTicks(time.Since(v.start), obfsVideoPT))
	if progress <= v.last {
		progress = v.last + 1
	}
	if progress >= int64(extTimestampLimit) {
		return f, errObfsRekey
	}
	v.last = progress
	f.ts = v.base + uint32(progress)
	s.stamp(&f)
	return f, nil
}

func (s *ObfsState) stamp(f *rtpFields) {
	f.ext = true
	f.abs = absSendTime(time.Now())
	f.twcc = s.twcc
	s.twcc++
}

func rtpTicks(elapsed time.Duration, payloadType uint8) uint64 {
	rate := uint64(48000)
	if payloadType == obfsVideoPT {
		rate = 90000
	}
	secs := uint64(elapsed / time.Second)
	nanos := uint64(elapsed % time.Second)
	return secs*rate + nanos*rate/uint64(time.Second)
}

func absSendTime(t time.Time) uint32 {
	frac := uint64(t.Nanosecond()) << 18 / uint64(time.Second)
	return uint32(uint64(t.Unix())<<18|frac) & 0xffffff
}

func obfsShape(cfg *ObfsConfig, f *rtpFields, payloadLen int) (int, error) {
	if !f.dual && (cfg.PaddingMax <= 0 || payloadLen >= obfsPadPayloadLimit) {
		return 0, nil
	}
	var rnd [2]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return 0, err
	}
	if !f.dual {
		return int(rnd[0]) % (cfg.PaddingMax + 1), nil
	}
	if f.video {
		f.marker = rnd[0]%obfsVideoMarkerOdds == 0
		return 0, nil
	}
	wire := rtpHeaderLenFull + payloadLen + chacha20poly1305.Overhead
	if wire >= obfsAudioMinWire {
		return 0, nil
	}
	return obfsAudioMinWire + int(rnd[1])%(obfsAudioPadSpread+1) - wire, nil
}

func obfsBuildNonce(ssrc uint32, seq uint16, ts uint32) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[0:4], ssrc)
	binary.BigEndian.PutUint16(n[4:6], seq)
	binary.BigEndian.PutUint32(n[8:12], ts)
	return n
}

const (
	rtpHeaderLenFull   = 24
	rtpHeaderLenLegacy = 12
)

func putRTPHeader(out []byte, f rtpFields, padded bool) int {
	out[0] = 0x80
	if padded {
		out[0] |= 0x20
	}
	out[1] = f.pt & 0x7F
	if f.marker {
		out[1] |= 0x80
	}
	binary.BigEndian.PutUint16(out[2:4], f.seq)
	binary.BigEndian.PutUint32(out[4:8], f.ts)
	binary.BigEndian.PutUint32(out[8:12], f.ssrc)
	if !f.ext {
		return rtpHeaderLenLegacy
	}
	out[0] |= 0x10
	out[12], out[13], out[14], out[15] = 0xbe, 0xde, 0x00, 0x02
	out[16] = 0x32
	out[17], out[18], out[19] = byte(f.abs>>16), byte(f.abs>>8), byte(f.abs)
	out[20] = 0x51
	binary.BigEndian.PutUint16(out[21:23], f.twcc)
	out[23] = 0
	return rtpHeaderLenFull
}

func rtpHeaderLength(wire []byte) (int, error) {
	if wire[0]&0x10 == 0 {
		return rtpHeaderLenLegacy, nil
	}
	if len(wire) < rtpHeaderLenLegacy+4 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}
	return rtpHeaderLenLegacy + 4 + 4*int(binary.BigEndian.Uint16(wire[14:16])), nil
}

func obfsHasExtension(wire []byte) bool {
	return len(wire) > 0 && wire[0]&0x10 != 0
}

func obfsPeerAcceptsDual(wire []byte) bool {
	return len(wire) > 1 && wire[0]&0x10 != 0 && wire[1]&0x80 != 0
}

func obfsPeerWantsExtension(wire []byte) bool {
	return len(wire) > 1 && (wire[0]&0x10 != 0 || wire[1]&0x80 != 0)
}
