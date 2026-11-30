package activity

import (
	"crypto/rand"
	"encoding/hex"
	"math"
	"sort"
	"time"

	"github.com/OboardProject/oboard-agent/kernel/oboard-sb/internal/auditwire"
)

type deliveryState struct {
	boot       string
	generation int64
	sequence   uint64
	next       int64
	pending    *auditwire.Report
	started    int64
}

type rawBucketSnapshot struct {
	id       Identity
	bits     uint16
	upload   uint64
	download uint64
	maxConns uint32
}

// Read freezes one completed minute after a one-minute lateness allowance.
// A single immutable pending report bounds memory and is never removed by reads.
func (c *Collector) Read(now time.Time, stream string) *auditwire.Report {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	unix := now.Unix()
	if !c.enabledFlag.Load() || unix < 120 {
		return nil
	}

	c.mu.Lock()
	if !c.enabled {
		c.mu.Unlock()
		return nil
	}
	d := &c.delivery
	if d.boot == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			c.mu.Unlock()
			return nil
		}
		d.boot = hex.EncodeToString(id[:])
		d.generation = now.UnixNano()
		d.next = unix/60*60 - 120
		d.started = (unix + 59) / 60 * 60
	}
	if d.pending != nil {
		pending := d.pending
		c.mu.Unlock()
		return cloneReport(pending)
	}
	end := unix/60*60 - 120
	at := d.next
	correction := false
	for i := range c.slots {
		s := &c.slots[i]
		if s.dirty && s.at <= end && s.at < at {
			at = s.at
			correction = true
		}
	}
	if at > end {
		c.mu.Unlock()
		return nil
	}
	// Invalidate fast-path caches so any subsequent late update to the frozen
	// minute enters the slow path and marks the slot dirty for re-emission.
	c.epoch.Add(1)
	// An unavailable historical minute is reported explicitly, not fabricated as zero.
	d.sequence++
	r := &auditwire.Report{
		CollectorBootID:    d.boot,
		CollectorStartedAt: d.generation,
		StreamType:         stream,
		Sequence:           d.sequence,
		MinuteUnix:         at,
		ClockState:         "unknown",
		Complete:           at >= d.started,
		Items:              []auditwire.Item{},
	}
	if c.clockSince > 0 && at >= c.clockSince && at+60 <= c.clockUntil {
		r.ClockState = "aligned"
	}
	if unix < c.unalignedUntil || unix/60*60 < c.latest {
		r.ClockState = "unaligned"
		r.Complete = false
	}
	if end-at >= RetainedMinutes*60 {
		r.Complete = false
		r.DroppedUpdates = 1
		d.next = end
	} else if !correction {
		d.next += 60
	}
	var raw []rawBucketSnapshot
	s := &c.slots[(at/60)%RetainedMinutes]
	if s.at == at {
		s.dirty = false
		r.DroppedUpdates = add(r.DroppedUpdates, s.dropped)
		r.UnknownSourceUpdates = s.unknown
		if len(s.buckets) > 0 {
			raw = make([]rawBucketSnapshot, 0, len(s.buckets))
			for id, b := range s.buckets {
				raw = append(raw, rawBucketSnapshot{
					id:       id,
					bits:     uint16(b.bits.Load()),
					upload:   b.upload.Load(),
					download: b.download.Load(),
					maxConns: b.maxConns.Load(),
				})
			}
		}
	}
	c.mu.Unlock()

	// Format prefixes and sort completely outside the data-plane mutex.
	if len(raw) > 0 {
		r.Items = make([]auditwire.Item, 0, len(raw))
		for _, entry := range raw {
			up := entry.upload
			if up > math.MaxInt64 {
				up = math.MaxInt64
				r.DroppedUpdates = add(r.DroppedUpdates, 1)
			}
			down := entry.download
			if down > math.MaxInt64 {
				down = math.MaxInt64
				r.DroppedUpdates = add(r.DroppedUpdates, 1)
			}
			r.Items = append(r.Items, auditwire.Item{
				UserID:            entry.id.UserID,
				InboundID:         entry.id.InboundID,
				PathID:            entry.id.PathID,
				SourcePrefix:      entry.id.Source.String(),
				ActivityBits:      entry.bits,
				UploadBytes:       up,
				DownloadBytes:     down,
				ActiveConnections: entry.maxConns,
			})
		}
		sort.Slice(r.Items, func(i, j int) bool {
			a, b := r.Items[i], r.Items[j]
			if a.UserID != b.UserID {
				return a.UserID < b.UserID
			}
			if a.InboundID != b.InboundID {
				return a.InboundID < b.InboundID
			}
			if a.PathID != b.PathID {
				return a.PathID < b.PathID
			}
			return a.SourcePrefix < b.SourcePrefix
		})
	}
	if r.DroppedUpdates > 0 || r.UnknownSourceUpdates > 0 {
		r.Complete = false
	}

	c.mu.Lock()
	if c.enabled && c.delivery.boot == r.CollectorBootID {
		c.delivery.pending = r
	}
	c.mu.Unlock()
	return cloneReport(r)
}

// AlignClock leases only a continuously observed interval; a gap or mismatch
// invalidates cross-node alignment without modifying immutable pending reports.
func (c *Collector) AlignClock(unix int64, aligned bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !aligned {
		c.clockSince = 0
		c.clockUntil = 0
		return
	}
	if c.clockUntil < unix || c.clockSince == 0 {
		c.clockSince = unix
	}
	c.clockUntil = unix + 45
}

func cloneReport(r *auditwire.Report) *auditwire.Report {
	v := *r
	v.Items = append([]auditwire.Item{}, r.Items...)
	return &v
}

func (c *Collector) Ack(boot string, sequence uint64) bool {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.delivery.pending == nil {
		return false
	}
	if c.delivery.boot != boot || c.delivery.pending.Sequence != sequence {
		return false
	}
	c.delivery.pending = nil
	return true
}
