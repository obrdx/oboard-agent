// Package activity holds bounded, process-local business activity, independently
// of destination diagnostics. Snapshots are cumulative and are not a wire report.
package activity

import (
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
)

const Capacity = 4096
const PerAccountCapacity = 32
const RetainedMinutes = 3

type Identity struct {
	UserID, InboundID, PathID int64
	Source                    netip.Prefix
}

// Bind resolves only a local network group, never a device identity. Invalid or
// non-public sources remain unavailable; trusted-forward callers must supply
// the authenticated original source rather than the relay address.
func Bind(user, inbound, path int64, source netip.Addr) Identity {
	id := Identity{UserID: user, InboundID: inbound, PathID: path}
	source = source.Unmap()
	if !source.IsValid() || source.IsPrivate() || source.IsLoopback() || source.IsUnspecified() || source.IsMulticast() || source.IsLinkLocalUnicast() {
		return id
	}
	bits := 56
	if source.Is4() {
		bits = 24
	}
	id.Source = netip.PrefixFrom(source, bits).Masked()
	return id
}

type Bucket struct {
	Identity
	MinuteUnix                 int64
	ActivityBits               uint16
	UploadBytes, DownloadBytes uint64
	ActiveConnections          uint32
}

type counters struct {
	bits     atomic.Uint32
	maxConns atomic.Uint32
	upload   atomic.Uint64
	download atomic.Uint64
}

// BucketCache caches a bound per-minute bucket pointer for lock-free hot-path
// updates on long-lived connections. Any collector epoch change invalidates it.
type BucketCache struct {
	epoch uint64
	at    int64
	b     *counters
}

type minute struct {
	at               int64
	buckets          map[Identity]*counters
	accounts         map[int64]int
	dropped, unknown uint64
	dirty            bool
}

type Snapshot struct {
	Buckets                              []Bucket
	DroppedUpdates, UnknownSourceUpdates uint64
	TimeUnaligned                        bool
	// Completeness cannot be inferred from a process-local snapshot.
}

type Collector struct {
	readMu                 sync.Mutex
	mu                     sync.Mutex
	enabledFlag            atomic.Bool
	epoch                  atomic.Uint64
	enabled                bool
	latest                 int64
	slots                  [RetainedMinutes]minute
	unalignedUntil         int64
	delivery               deliveryState
	clockSince, clockUntil int64
}

func (c *Collector) SetEnabled(enabled bool) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enabled = enabled
	c.enabledFlag.Store(enabled)
	if !enabled {
		c.epoch.Add(1)
		c.delivery = deliveryState{}
		c.clockSince = 0
		c.clockUntil = 0
		c.slots = [RetainedMinutes]minute{}
		c.latest = 0
		c.unalignedUntil = 0
	}
}

func (c *Collector) HasData() bool {
	if !c.enabledFlag.Load() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.delivery.pending != nil {
		return true
	}
	for i := range c.slots {
		s := &c.slots[i]
		if len(s.buckets) > 0 || s.dropped > 0 || s.unknown > 0 {
			return true
		}
	}
	return false
}

func add(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func atomicAddSat(dst *atomic.Uint64, delta uint64) {
	if delta == 0 {
		return
	}
	for {
		old := dst.Load()
		next := add(old, delta)
		if next == old || dst.CompareAndSwap(old, next) {
			return
		}
	}
}

func atomicOrBit(dst *atomic.Uint32, bit uint32) {
	if dst.Load()&bit != 0 {
		return
	}
	for {
		old := dst.Load()
		next := old | bit
		if next == old || dst.CompareAndSwap(old, next) {
			return
		}
	}
}

func atomicMaxUint32(dst *atomic.Uint32, v uint32) {
	if v == 0 || v <= dst.Load() {
		return
	}
	for {
		old := dst.Load()
		if v <= old || dst.CompareAndSwap(old, v) {
			return
		}
	}
}

// Record marks only the actual payload's five-second event-time slice. Byte
// counters saturate; capacity loss is explicit. Old/backward time is not moved
// into a current bucket. No connection lifetime interpolation is performed.
func (c *Collector) Record(id Identity, unix int64, upload, download uint64) {
	c.RecordFastWithConns(nil, id, unix, upload, download, 0)
}

// RecordFast updates the cached minute bucket with atomic operations when the
// connection stays inside the same active minute and collector epoch, avoiding
// the global mutex and map lookups on the packet hot path.
func (c *Collector) RecordFast(cache *atomic.Pointer[BucketCache], id Identity, unix int64, upload, download uint64) {
	c.RecordFastWithConns(cache, id, unix, upload, download, 0)
}

// RecordFastWithConns is like RecordFast and also records the monotonic peak of
// concurrent connections observed on payload-bearing traffic in the minute.
func (c *Collector) RecordFastWithConns(cache *atomic.Pointer[BucketCache], id Identity, unix int64, upload, download uint64, activeConns uint32) {
	if id.UserID <= 0 || (upload == 0 && download == 0) || !c.enabledFlag.Load() {
		return
	}
	if cache != nil && unix >= 0 && id.Source.IsValid() {
		at := unix / 60 * 60
		if cached := cache.Load(); cached != nil && cached.at == at && cached.epoch == c.epoch.Load() {
			atomicOrBit(&cached.b.bits, 1<<uint((unix-at)/5))
			atomicAddSat(&cached.b.upload, upload)
			atomicAddSat(&cached.b.download, download)
			atomicMaxUint32(&cached.b.maxConns, activeConns)
			if c.epoch.Load() != cached.epoch {
				c.markDirtyIfRetained(at)
			}
			return
		}
	}
	c.mu.Lock()
	if !c.enabled {
		c.mu.Unlock()
		return
	}
	if unix < 0 {
		c.unalignedUntil = c.latest + RetainedMinutes*60
		c.mu.Unlock()
		return
	}
	at := unix / 60 * 60
	if c.latest-at >= RetainedMinutes*60 {
		c.unalignedUntil = c.latest + RetainedMinutes*60
		c.mu.Unlock()
		return
	}
	// Concurrent payload writers may commit a previous minute after a newer
	// one. Accept retained event time without mistaking scheduling for skew.
	if at > c.latest {
		c.latest = at
	}
	s := &c.slots[(at/60)%RetainedMinutes]
	if s.buckets == nil || s.at != at {
		c.epoch.Add(1)
		if s.buckets == nil {
			s.buckets = make(map[Identity]*counters, 64)
			s.accounts = make(map[int64]int, 32)
		} else {
			clear(s.buckets)
			clear(s.accounts)
		}
		s.at = at
		s.dropped = 0
		s.unknown = 0
		s.dirty = false
	}
	lateCorrection := c.delivery.boot != "" && at < c.delivery.next
	if lateCorrection {
		s.dirty = true
	}
	if !id.Source.IsValid() {
		s.unknown = add(s.unknown, 1)
		c.mu.Unlock()
		return
	}
	b := s.buckets[id]
	if b == nil {
		if len(s.buckets) >= Capacity || s.accounts[id.UserID] >= PerAccountCapacity {
			s.dropped = add(s.dropped, 1)
			c.mu.Unlock()
			return
		}
		b = &counters{}
		s.buckets[id] = b
		s.accounts[id.UserID]++
	}
	if cache != nil && !lateCorrection {
		cache.Store(&BucketCache{epoch: c.epoch.Load(), at: at, b: b})
	}
	c.mu.Unlock()
	atomicOrBit(&b.bits, 1<<uint((unix-at)/5))
	atomicAddSat(&b.upload, upload)
	atomicAddSat(&b.download, download)
	atomicMaxUint32(&b.maxConns, activeConns)
}

func (c *Collector) markDirtyIfRetained(at int64) {
	c.mu.Lock()
	if c.enabled && c.delivery.boot != "" && at < c.delivery.next {
		s := &c.slots[(at/60)%RetainedMinutes]
		if s.buckets != nil && s.at == at {
			s.dirty = true
		}
	}
	c.mu.Unlock()
}

// Snapshot is non-destructive. Its caller must not sum repeated snapshots.
// Nothing here asserts reliable delivery, coverage, or legal fleet metering.
func (c *Collector) Snapshot(unix int64) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := Snapshot{TimeUnaligned: unix < c.unalignedUntil}
	if !c.enabled {
		return out
	}
	at := unix / 60 * 60
	for i := range c.slots {
		s := &c.slots[i]
		if s.buckets == nil || s.at > at || at-s.at >= RetainedMinutes*60 {
			continue
		}
		out.DroppedUpdates = add(out.DroppedUpdates, s.dropped)
		out.UnknownSourceUpdates = add(out.UnknownSourceUpdates, s.unknown)
		for id, b := range s.buckets {
			out.Buckets = append(out.Buckets, Bucket{
				Identity:          id,
				MinuteUnix:        s.at,
				ActivityBits:      uint16(b.bits.Load()),
				UploadBytes:       b.upload.Load(),
				DownloadBytes:     b.download.Load(),
				ActiveConnections: b.maxConns.Load(),
			})
		}
	}
	return out
}
