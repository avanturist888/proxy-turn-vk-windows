// SPDX-License-Identifier: MIT
// obfs.go — WebRTC SRTP-like obfuscation for DTLS traffic
// Each UDP packet is wrapped in an RTP header making it indistinguishable
// from a real WebRTC stream to DPI systems.
//
// Packet format:
//   [RTP Header 12 or 24 bytes][ChaCha20-Poly1305 payload+tag][Padding 0-N bytes][PadLen 1 byte (when P=1)]
//
// The RTP header fields (SSRC + SeqNum + Timestamp) form the 12-byte AEAD
// nonce, so no separate nonce prefix is needed. The RTP header (including any
// extension block) is the AEAD's associated data.

package core

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	aeadCache     sync.Map
	obfsModeValue atomic.Value
)

func init() {
	obfsModeValue.Store("audio")
}

func getAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes", wrapKeyLen)
	}
	keyStr := string(key)
	if val, ok := aeadCache.Load(keyStr); ok {
		return val.(cipher.AEAD), nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	aeadCache.Store(keyStr, aead)
	return aead, nil
}

// ─── Configuration ───

// ObfsConfig holds per-session obfuscation parameters.
type ObfsConfig struct {
	SSRC        uint32 // Synchronization Source — random per session
	PayloadType uint8  // RTP payload type (111 = OPUS dynamic, 96 = video)
	PaddingMax  int    // Max random padding bytes appended
	Unified     bool   // Dual audio+video RTP stream mode when server announces support
}

// NormalizeObfsMode returns "unified", "video", or "audio".
func NormalizeObfsMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "video":
		return "video"
	case "unified":
		return "unified"
	default:
		return "audio"
	}
}

// SetObfsMode sets the current process-wide RTP masking mode.
func SetObfsMode(mode string) string {
	normalized := NormalizeObfsMode(mode)
	obfsModeValue.Store(normalized)
	return normalized
}

// GetObfsMode returns the current process-wide RTP masking mode.
func GetObfsMode() string {
	mode, _ := obfsModeValue.Load().(string)
	return NormalizeObfsMode(mode)
}

// NewObfsConfig creates a config with random SSRC and payload type based on mode.
// mode: "unified" (audio+video), "audio" (OPUS-like, PT 111, pad 24), or "video" (H264-like, PT 96, pad 60).
func NewObfsConfig(mode string) *ObfsConfig {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic("obfs: crypto/rand failed: " + err.Error())
	}

	pt := uint8(obfsAudioPT)
	pad := 24
	normalized := NormalizeObfsMode(mode)
	if normalized == "video" {
		pt = obfsVideoPT
		pad = 60
	}

	return &ObfsConfig{
		SSRC:        binary.BigEndian.Uint32(buf[:]),
		PayloadType: pt,
		PaddingMax:  pad,
		Unified:     normalized == "unified",
	}
}

// ─── Wrap (encrypt + add RTP header) ───

// obfsWrapPacket wraps a plaintext payload into an RTP-like packet with authenticated encryption.
func obfsWrapPacket(key, payload []byte, cfg *ObfsConfig, state *ObfsState) ([]byte, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(payload) == 0 {
		return nil, errors.New("obfs: empty payload")
	}

	f, err := state.next(cfg, len(payload))
	if err != nil {
		return nil, err
	}
	nonce := obfsBuildNonce(f.ssrc, f.seq, f.ts)

	padTotal, err := obfsShape(cfg, &f, len(payload))
	if err != nil {
		return nil, fmt.Errorf("obfs: padding random: %w", err)
	}

	headerLen := rtpHeaderLenLegacy
	if f.ext {
		headerLen = rtpHeaderLenFull
	}
	outLen := headerLen + len(payload) + chacha20poly1305.Overhead + padTotal
	out := make([]byte, outLen)
	putRTPHeader(out, f, padTotal > 0)

	aead, err := getAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("obfs: cipher init: %w", err)
	}
	sealed := aead.Seal(out[headerLen:headerLen], nonce, payload, out[:headerLen])

	padStart := headerLen + len(sealed)
	if padTotal > 1 {
		if _, err := rand.Read(out[padStart : padStart+padTotal-1]); err != nil {
			return nil, fmt.Errorf("obfs: padding bytes: %w", err)
		}
	}

	if padTotal > 0 {
		out[outLen-1] = byte(padTotal)
	}

	return out, nil
}

// ─── Unwrap (strip RTP header + decrypt) ───

// obfsUnwrapPacket strips the RTP header+extension, removes padding, and
// decrypts the payload. Returns number of plaintext bytes written to dst.
func obfsUnwrapPacket(key, wire, dst []byte) (int, error) {
	if len(key) != wrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(wire) < rtpHeaderLenLegacy+1 {
		return 0, errors.New("obfs: packet too short")
	}

	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}

	headerLen, err := rtpHeaderLength(wire)
	if err != nil {
		return 0, err
	}
	if len(wire) < headerLen+1 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}

	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	ssrc := binary.BigEndian.Uint32(wire[8:12])

	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-headerLen {
			return 0, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}

	ciphertextLen := payloadEnd - headerLen
	if ciphertextLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload after stripping header/padding")
	}
	if ciphertextLen-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}

	nonce := obfsBuildNonce(ssrc, seq, ts)
	aead, err := getAEAD(key)
	if err != nil {
		return 0, fmt.Errorf("obfs: cipher init: %w", err)
	}
	plain, err := aead.Open(dst[:0], nonce, wire[headerLen:payloadEnd], wire[:headerLen])
	if err != nil {
		return 0, fmt.Errorf("obfs: auth: %w", err)
	}

	return len(plain), nil
}

// ─── Detection ───

// obfsIsRTPPacket checks if a raw UDP packet looks like our obfuscated RTP.
// Used by the server and client to reject non-obfuscated packets.
func obfsIsRTPPacket(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy+1 {
		return false
	}
	if (wire[0] >> 6) != 2 {
		return false
	}
	pt := wire[1] & 0x7F
	return pt == obfsAudioPT || pt == obfsVideoPT
}

// obfsReceivePacket decrypts, replay-checks, and updates extension/dual
// negotiation state for one incoming RTP packet from the relay.
// Returns (plaintextLen, dualActivated, accepted, unwrapErr).
func obfsReceivePacket(
	key, wire, dst []byte,
	replay *replayWindow,
	cfg *ObfsConfig,
	writeState *ObfsState,
) (int, bool, bool, error) {
	if !obfsIsRTPPacket(wire) {
		return 0, false, false, errors.New("unexpected packet")
	}
	m, err := obfsUnwrapPacket(key, wire, dst)
	if err != nil {
		return 0, false, false, err
	}
	if replay != nil && !replay.accept(key, wire) {
		return 0, false, false, nil
	}
	dualActivated := false
	if writeState != nil && obfsHasExtension(wire) {
		writeState.EnableExtension()
		if cfg != nil && cfg.Unified && obfsPeerAcceptsDual(wire) && writeState.EnableDual(key, cfg.SSRC) {
			dualActivated = true
		}
	}
	return m, dualActivated, true, nil
}
