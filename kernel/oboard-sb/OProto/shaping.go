// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMinRecordSize      = 4096
	defaultMaxRecordSize      = 65400
	defaultShapingPadMax      = 128
	defaultOverheadPercent    = 15
	maxAllowedPadBytes        = 2048
	maxAllowedPacingDelayMs   = 25
	maxAllowedOverheadPercent = 50
	shapingInitialPadBurst    = 4096
	shapingIdleReset          = 100 * time.Millisecond
)

var shapingBuckets = [...]int{128, 256, 512, 768, 1024, 1400, 2048, 4096, 8192, 16384}

// ShapingConfig configures Snell-inspired dynamic record sizing, optional
// bounded length padding, and optional bounded timing pacing per link.
type ShapingConfig struct {
	DynamicRecord      *bool  `json:"dynamic_record,omitempty"`
	MinRecordSize      int    `json:"min_record_size,omitempty"`
	MaxRecordSize      int    `json:"max_record_size,omitempty"`
	PaddingMode        string `json:"padding_mode,omitempty"`
	MaxPadBytes        int    `json:"max_pad_bytes,omitempty"`
	MaxOverheadPercent int    `json:"max_overhead_percent,omitempty"`
	PacingMaxDelayMs   int    `json:"pacing_max_delay_ms,omitempty"`
	TargetRateKBps     int    `json:"target_rate_kbps,omitempty"`
}

// LinkStats exposes separate application payload vs wire accounting.
type LinkStats struct {
	PayloadBytesSent uint64
	WireBytesSent    uint64
	PaddingBytesSent uint64
	RecordsSent      uint64
	ShapedRecords    uint64
}

type resolvedShaping struct {
	dynamicRecord      bool
	minRecordSize      int
	maxRecordSize      int
	paddingMode        string
	maxPadBytes        int
	maxOverheadPercent int
	pacingMaxDelay     time.Duration
	targetBytesPerSec  float64
}

func resolveShaping(cfg *ShapingConfig) (resolvedShaping, error) {
	r := resolvedShaping{
		dynamicRecord:      true,
		minRecordSize:      defaultMinRecordSize,
		maxRecordSize:      defaultMaxRecordSize,
		paddingMode:        "off",
		maxOverheadPercent: defaultOverheadPercent,
	}
	if cfg == nil {
		return r, nil
	}
	if cfg.DynamicRecord != nil {
		r.dynamicRecord = *cfg.DynamicRecord
	}
	if cfg.MaxRecordSize != 0 {
		if cfg.MaxRecordSize < 1024 || cfg.MaxRecordSize > recordMax {
			return resolvedShaping{}, errors.New("OProto shaping max_record_size must be between 1024 and 65400")
		}
		r.maxRecordSize = cfg.MaxRecordSize
	}
	if cfg.MinRecordSize != 0 {
		if cfg.MinRecordSize < 512 || cfg.MinRecordSize > r.maxRecordSize {
			return resolvedShaping{}, errors.New("OProto shaping min_record_size is out of range")
		}
		r.minRecordSize = cfg.MinRecordSize
	}
	if r.minRecordSize > r.maxRecordSize {
		r.minRecordSize = r.maxRecordSize
	}
	switch cfg.PaddingMode {
	case "", "off":
		r.paddingMode = "off"
	case "random", "bucket":
		r.paddingMode = cfg.PaddingMode
	default:
		return resolvedShaping{}, errors.New("OProto shaping padding_mode must be off, random, or bucket")
	}
	if cfg.MaxPadBytes < 0 || cfg.MaxPadBytes > maxAllowedPadBytes {
		return resolvedShaping{}, errors.New("OProto shaping max_pad_bytes must be between 0 and 2048")
	}
	if r.paddingMode != "off" {
		if cfg.MaxPadBytes == 0 {
			r.maxPadBytes = defaultShapingPadMax
		} else {
			r.maxPadBytes = cfg.MaxPadBytes
		}
	}
	if cfg.MaxOverheadPercent != 0 {
		if cfg.MaxOverheadPercent < 1 || cfg.MaxOverheadPercent > maxAllowedOverheadPercent {
			return resolvedShaping{}, errors.New("OProto shaping max_overhead_percent must be between 1 and 50")
		}
		r.maxOverheadPercent = cfg.MaxOverheadPercent
	}
	if cfg.PacingMaxDelayMs < 0 || cfg.PacingMaxDelayMs > maxAllowedPacingDelayMs {
		return resolvedShaping{}, errors.New("OProto shaping pacing_max_delay_ms must be between 0 and 25")
	}
	r.pacingMaxDelay = time.Duration(cfg.PacingMaxDelayMs) * time.Millisecond
	if cfg.TargetRateKBps < 0 || cfg.TargetRateKBps > 10_000_000 {
		return resolvedShaping{}, errors.New("OProto shaping target_rate_kbps is out of range")
	}
	if cfg.TargetRateKBps > 0 {
		r.targetBytesPerSec = float64(cfg.TargetRateKBps) * 1024
	}
	return r, nil
}

// ValidateShapingConfig validates a ShapingConfig without allocating runtime state.
func ValidateShapingConfig(cfg *ShapingConfig) error {
	_, err := resolveShaping(cfg)
	return err
}

type trafficShaper struct {
	cfg resolvedShaping

	// Protected by link.writeMu for TCP.
	rng           *mrand.Rand
	paceNext      time.Time
	lastBurstTime time.Time

	payloadBytes  atomic.Uint64
	wireBytes     atomic.Uint64
	paddingBytes  atomic.Uint64
	recordsSent   atomic.Uint64
	shapedRecords atomic.Uint64

	// Protected by udpMu for native UDP so TCP and UDP never race on RNG state.
	udpMu  sync.Mutex
	udpRng *mrand.Rand
}

func newTrafficShaper(cfg resolvedShaping) *trafficShaper {
	var seed [64]byte
	_, _ = crand.Read(seed[:])
	return &trafficShaper{
		cfg:    cfg,
		rng:    mrand.New(mrand.NewChaCha8([32]byte(seed[:32]))),
		udpRng: mrand.New(mrand.NewChaCha8([32]byte(seed[32:]))),
	}
}

func (s *trafficShaper) maxDataPayload(flowBurstBytes uint64, idle bool) int {
	maxPayload := s.cfg.maxRecordSize - 8
	if !s.cfg.dynamicRecord {
		return maxPayload
	}
	if idle {
		flowBurstBytes = 0
	}
	var target int
	switch {
	case flowBurstBytes < 16<<10:
		target = s.cfg.minRecordSize
	case flowBurstBytes < 48<<10:
		target = min(s.cfg.maxRecordSize, max(s.cfg.minRecordSize*2, 16<<10))
	case flowBurstBytes < 96<<10:
		target = min(s.cfg.maxRecordSize, max(s.cfg.minRecordSize*4, 32<<10))
	default:
		target = s.cfg.maxRecordSize
	}
	if target > s.cfg.maxRecordSize {
		target = s.cfg.maxRecordSize
	}
	if target <= 8 {
		return 512
	}
	return target - 8
}

func (s *trafficShaper) paddingEnabled() bool {
	return s.cfg.paddingMode != "off" && s.cfg.maxPadBytes >= 8
}

func (s *trafficShaper) pacingEnabled() bool {
	return s.cfg.pacingMaxDelay > 0 || s.cfg.targetBytesPerSec > 0
}

// choosePaddingBytesLocked returns the total PADDING frame bytes (including its 8-byte header,
// so either 0 or >= 8) to append to a TCP record of currentPlainLen within maxPlainLen.
// Caller must hold link.writeMu.
func (s *trafficShaper) choosePaddingBytesLocked(currentPlainLen, maxPlainLen int) int {
	return s.choosePaddingWithRng(s.rng, currentPlainLen, maxPlainLen)
}

// chooseUDPPaddingBytesLocked returns the total PADDING frame bytes for a native UDP packet.
// Caller must hold s.udpMu.
func (s *trafficShaper) chooseUDPPaddingBytesLocked(currentPlainLen, maxPlainLen int) int {
	return s.choosePaddingWithRng(s.udpRng, currentPlainLen, maxPlainLen)
}

func (s *trafficShaper) choosePaddingWithRng(rng *mrand.Rand, currentPlainLen, maxPlainLen int) int {
	if !s.paddingEnabled() {
		return 0
	}
	room := maxPlainLen - currentPlainLen
	if room < 8 {
		return 0
	}
	payload := s.payloadBytes.Load()
	padded := s.paddingBytes.Load()
	allowed := uint64(shapingInitialPadBurst) + (payload*uint64(s.cfg.maxOverheadPercent))/100
	if padded >= allowed {
		return 0
	}
	budget := int(min(allowed-padded, uint64(s.cfg.maxPadBytes), uint64(room)))
	if budget < 8 {
		return 0
	}
	switch s.cfg.paddingMode {
	case "bucket":
		for _, bucket := range shapingBuckets {
			if bucket > currentPlainLen {
				diff := bucket - currentPlainLen
				if diff >= 8 && diff <= budget {
					return diff
				}
				break
			}
		}
		return 0
	case "random":
		// Uniformly pick a total PADDING frame size in [8, budget].
		return 8 + rng.IntN(budget-8+1)
	default:
		return 0
	}
}

// appendPaddingFrame appends a PADDING frame (0x14, id=0) of total length totalFrameBytes (>= 8).
func appendPaddingFrame(dst []byte, totalFrameBytes int) []byte {
	if totalFrameBytes < 8 {
		return dst
	}
	bodyLen := totalFrameBytes - 8
	dst = slices.Grow(dst, totalFrameBytes)
	dst = append(dst, paddingFrame, 0)
	dst = binary.BigEndian.AppendUint32(dst, 0)
	dst = binary.BigEndian.AppendUint16(dst, uint16(bodyLen))
	if bodyLen > 0 {
		start := len(dst)
		dst = dst[:start+bodyLen]
		clear(dst[start:])
	}
	return dst
}

// paceDelayLocked computes an optional bounded delay before transmitting a data record.
func (s *trafficShaper) paceDelayLocked(now time.Time, wireLen int, interactive bool) time.Duration {
	if !s.pacingEnabled() {
		return 0
	}
	var delay time.Duration
	if s.cfg.targetBytesPerSec > 0 {
		if s.paceNext.Before(now) {
			s.paceNext = now
		}
		step := time.Duration(float64(wireLen) / s.cfg.targetBytesPerSec * float64(time.Second))
		s.paceNext = s.paceNext.Add(step)
		if wait := s.paceNext.Sub(now); wait > 0 {
			maxWait := 50 * time.Millisecond
			if s.cfg.pacingMaxDelay > 0 && s.cfg.pacingMaxDelay < maxWait {
				maxWait = s.cfg.pacingMaxDelay
			}
			delay = min(wait, maxWait)
		}
	}
	if s.cfg.pacingMaxDelay > 0 && (interactive || now.Sub(s.lastBurstTime) > 10*time.Millisecond) {
		jitter := time.Duration(s.rng.Int64N(int64(s.cfg.pacingMaxDelay) + 1))
		if jitter > delay {
			delay = jitter
		}
	}
	s.lastBurstTime = now
	return delay
}

func (s *trafficShaper) recordSend(payloadBytes, wireBytes, padBytes int) {
	if payloadBytes > 0 {
		s.payloadBytes.Add(uint64(payloadBytes))
	}
	if wireBytes > 0 {
		s.wireBytes.Add(uint64(wireBytes))
	}
	s.recordsSent.Add(1)
	if padBytes > 0 {
		s.paddingBytes.Add(uint64(padBytes))
		s.shapedRecords.Add(1)
	}
}

func (s *trafficShaper) stats() LinkStats {
	return LinkStats{
		PayloadBytesSent: s.payloadBytes.Load(),
		WireBytesSent:    s.wireBytes.Load(),
		PaddingBytesSent: s.paddingBytes.Load(),
		RecordsSent:      s.recordsSent.Load(),
		ShapedRecords:    s.shapedRecords.Load(),
	}
}
