package minibox

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

const (
	maxConnectionAuditBuckets   = 4096
	maxConnectionPresenceEvents = 4096
	connectionPresenceRefresh   = 30 * time.Second
)

// connectionAuditHandle binds an active connection directly to its bucket and
// presence entry so per-packet payload updates avoid string splitting, map
// lookups, and timestamp formatting/parsing on the data path.
type connectionAuditHandle struct {
	bucket      *ConnectionAuditBucket
	presence    *connectionPresenceState
	generation  uint64
	startedNano int64
	userID      int64
	admitted    bool
	presenceKey string
}

// ConnectionAuditBucket is a bounded, payload-free summary of routed
// connections. The Agent drains these buckets and moves the history to the
// Controller; the kernel only retains the current reporting window.
type ConnectionAuditBucket struct {
	UserID             int64  `json:"user_id"`
	InboundID          int64  `json:"inbound_id,omitempty"`
	PathID             int64  `json:"path_id,omitempty"`
	DeviceIDHash       string `json:"device_id_hash,omitempty"`
	CredentialEpoch    int64  `json:"credential_epoch,omitempty"`
	SourceIP           string `json:"source_ip"`
	SourceGeoCode      string `json:"source_geo_code,omitempty"`
	Network            string `json:"network"`
	ConnectionCount    int64  `json:"connection_count"`
	ClosedCount        int64  `json:"closed_count"`
	DurationTotalMS    int64  `json:"duration_total_ms"`
	DurationMaxMS      int64  `json:"duration_max_ms"`
	UploadBytes        int64  `json:"upload_bytes"`
	DownloadBytes      int64  `json:"download_bytes"`
	PayloadFirstAt     string `json:"payload_first_at,omitempty"`
	PayloadLastAt      string `json:"payload_last_at,omitempty"`
	DurationLE1SCount  int64  `json:"duration_le_1s_count"`
	DurationLE5SCount  int64  `json:"duration_le_5s_count"`
	DurationLE20SCount int64  `json:"duration_le_20s_count"`
	DurationGT20SCount int64  `json:"duration_gt_20s_count"`
	ProbeState         string `json:"probe_state,omitempty"`
	InternalProbe      bool   `json:"internal_probe"`
	PresenceSequence   uint64 `json:"presence_sequence,omitempty"`
	ActivePeak         int64  `json:"active_peak"`
	ActiveAtEnd        int64  `json:"active_at_end"`
	StartedAt          string `json:"started_at"`
	EndedAt            string `json:"ended_at"`

	startedNano      int64
	endedNano        int64
	payloadFirstNano int64
	payloadLastNano  int64
	active           int64
	key              string
	activeIdentity   string
}

type ConnectionPresenceEvent struct {
	Sequence          uint64 `json:"sequence"`
	UserID            int64  `json:"user_id"`
	InboundID         int64  `json:"inbound_id,omitempty"`
	PathID            int64  `json:"path_id,omitempty"`
	DeviceIDHash      string `json:"device_id_hash,omitempty"`
	CredentialEpoch   int64  `json:"credential_epoch,omitempty"`
	SourceIP          string `json:"source_ip"`
	Network           string `json:"network"`
	Event             string `json:"event"`
	State             string `json:"state"`
	ActiveConnections int64  `json:"active_connections"`
	Meaningful        bool   `json:"meaningful"`
	PayloadLastAt     string `json:"payload_last_at,omitempty"`
	At                string `json:"at"`
}

type ConnectionPresenceDrain struct {
	Events       []ConnectionPresenceEvent `json:"events"`
	DroppedCount int64                     `json:"dropped_count"`
}

type connectionPresenceState struct {
	ConnectionPresenceEvent
	payloadLastNano int64
	lastEmittedAt   time.Time
}

func (t *RateLimitTracker) FamilySelectorSelected(ctx context.Context, _, childTag, _ string) {
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		metadata.Outbound = childTag
	}
}

func (t *RateLimitTracker) recordConnectionStart(state *runtimeState, metadata adapter.InboundContext, _ adapter.Outbound, network string, admittedValue ...bool) *connectionAuditHandle {
	if t == nil || state == nil || !t.auditEnabled.Load() || !t.auditDiagnostics.Load() {
		return nil
	}
	policy := state.currentConfig().policy
	if policy.UserID <= 0 || !t.auditCollection.Load().Allows(policy.UserID, t.timeNow()) {
		return nil
	}
	sourceAddr := metadata.Source.Addr.Unmap()
	if !sourceAddr.IsValid() {
		return nil
	}
	sourceIP := sourceAddr.String()
	if network == "" {
		network = strings.TrimSpace(metadata.Network)
	}
	if network == "" {
		network = "tcp"
	}
	sourceGeoCode := strings.ToUpper(strings.TrimSpace(metadata.SourceGeoIPCode))
	if len(sourceGeoCode) != 2 {
		sourceGeoCode = ""
	}
	baseKey := state.key + "\x00" + sourceIP + "\x00" + network
	now := t.timeNow().UTC()
	nowNano := now.UnixNano()
	admitted := true
	if len(admittedValue) > 0 {
		admitted = admittedValue[0]
	}

	t.auditMu.Lock()
	defer t.auditMu.Unlock()
	if !t.auditEnabled.Load() || !t.auditDiagnostics.Load() || !t.auditCollection.Load().Allows(policy.UserID, now) {
		return nil
	}
	generation := t.auditGeneration
	key := strconv.FormatUint(generation, 10) + "\x00" + baseKey
	if t.auditBuckets == nil {
		t.auditBuckets = make(map[string]*ConnectionAuditBucket, 64)
	}
	bucket := t.auditBuckets[key]
	if bucket == nil {
		if len(t.auditBuckets) >= maxConnectionAuditBuckets {
			t.auditDropped++
			return nil
		}
		bucket = &ConnectionAuditBucket{
			UserID:           policy.UserID,
			InboundID:        policy.InboundID,
			PathID:           policy.PathID,
			DeviceIDHash:     policy.DeviceIDHash,
			CredentialEpoch:  policy.CredentialEpoch,
			SourceIP:         sourceIP,
			SourceGeoCode:    sourceGeoCode,
			Network:          network,
			PresenceSequence: t.auditPresenceSequence.Add(1),
			startedNano:      nowNano,
			endedNano:        nowNano,
			key:              key,
			activeIdentity:   connectionAuditActiveIdentity(policy.UserID, policy.DeviceIDHash, sourceIP),
		}
		t.auditBuckets[key] = bucket
	}
	if t.auditActiveByIdentity == nil {
		t.auditActiveByIdentity = make(map[string]int64, 64)
	}
	identityKey := bucket.activeIdentity
	t.auditActiveByIdentity[identityKey]++
	bucket.ConnectionCount++
	bucket.active++
	if t.auditActiveByIdentity[identityKey] > bucket.ActivePeak {
		bucket.ActivePeak = t.auditActiveByIdentity[identityKey]
	}
	advanceAuditEndNano(bucket, nowNano)
	presenceKey := connectionPresenceKey(policy.UserID, policy.DeviceIDHash, policy.CredentialEpoch, sourceIP, network)
	var presence *connectionPresenceState
	if admitted {
		if t.presenceStates == nil {
			t.presenceStates = make(map[string]*connectionPresenceState, 64)
		}
		presence = t.presenceStates[presenceKey]
		if presence == nil {
			if len(t.presenceStates) >= maxConnectionAuditBuckets {
				t.presenceDropped++
			} else {
				presence = &connectionPresenceState{
					ConnectionPresenceEvent: ConnectionPresenceEvent{
						UserID:          policy.UserID,
						InboundID:       policy.InboundID,
						PathID:          policy.PathID,
						DeviceIDHash:    policy.DeviceIDHash,
						CredentialEpoch: policy.CredentialEpoch,
						SourceIP:        sourceIP,
						Network:         network,
						State:           "active",
					},
				}
				t.presenceStates[presenceKey] = presence
			}
		}
		if presence != nil {
			presence.ActiveConnections++
			if presence.ActiveConnections == 1 {
				t.enqueuePresenceEventLocked(presence, "first_authenticated", now)
			}
		}
	} else {
		rejected := &connectionPresenceState{
			ConnectionPresenceEvent: ConnectionPresenceEvent{
				UserID:          policy.UserID,
				InboundID:       policy.InboundID,
				PathID:          policy.PathID,
				DeviceIDHash:    policy.DeviceIDHash,
				CredentialEpoch: policy.CredentialEpoch,
				SourceIP:        sourceIP,
				Network:         network,
				State:           "rejected",
			},
		}
		t.enqueuePresenceEventLocked(rejected, "credential_rejected", now)
	}
	return &connectionAuditHandle{
		bucket:      bucket,
		presence:    presence,
		generation:  generation,
		startedNano: nowNano,
		userID:      policy.UserID,
		admitted:    admitted,
		presenceKey: presenceKey,
	}
}

func (t *RateLimitTracker) recordConnectionPayload(handle *connectionAuditHandle, upload, download int64) {
	if t == nil || handle == nil || !t.auditDiagnostics.Load() || upload < 0 || download < 0 || upload+download <= 0 {
		return
	}
	nowTime := t.timeNow().UTC()
	if !t.auditCollection.Load().Allows(handle.userID, nowTime) {
		return
	}
	nowNano := nowTime.UnixNano()
	t.auditMu.Lock()
	if t.auditGeneration != handle.generation || handle.bucket == nil || handle.bucket.active <= 0 {
		t.auditMu.Unlock()
		return
	}
	bucket := handle.bucket
	if bucket.payloadFirstNano == 0 {
		bucket.payloadFirstNano = nowNano
	}
	if nowNano > bucket.payloadLastNano {
		bucket.payloadLastNano = nowNano
	}
	bucket.UploadBytes += upload
	bucket.DownloadBytes += download
	// A bucket that survived a drain keeps its window end at the drain
	// boundary. Payload recorded afterwards must move that end forward too, or
	// the next drain would emit payload_last_at > ended_at.
	advanceAuditEndNano(bucket, nowNano)
	if handle.admitted && handle.presence != nil {
		presence := handle.presence
		firstPayload := !presence.Meaningful
		presence.Meaningful = true
		if nowNano > presence.payloadLastNano {
			presence.payloadLastNano = nowNano
		}
		if firstPayload {
			t.enqueuePresenceEventLocked(presence, "first_meaningful_payload", nowTime)
		}
	}
	t.auditMu.Unlock()
}

func (t *RateLimitTracker) recordConnectionEnd(handle *connectionAuditHandle) {
	if t == nil || handle == nil {
		return
	}
	now := t.timeNow().UTC()
	nowNano := now.UnixNano()
	t.auditMu.Lock()
	defer t.auditMu.Unlock()
	if t.auditGeneration != handle.generation {
		return
	}
	if bucket := handle.bucket; bucket != nil && bucket.active > 0 {
		bucket.active--
		if active := t.auditActiveByIdentity[bucket.activeIdentity]; active > 1 {
			t.auditActiveByIdentity[bucket.activeIdentity] = active - 1
		} else {
			delete(t.auditActiveByIdentity, bucket.activeIdentity)
		}
		if handle.startedNano > 0 {
			duration := (nowNano - handle.startedNano) / int64(time.Millisecond)
			if duration < 0 {
				duration = 0
			}
			bucket.ClosedCount++
			bucket.DurationTotalMS += duration
			if duration > bucket.DurationMaxMS {
				bucket.DurationMaxMS = duration
			}
			switch {
			case duration <= 1000:
				bucket.DurationLE1SCount++
			case duration <= 5000:
				bucket.DurationLE5SCount++
			case duration <= 20000:
				bucket.DurationLE20SCount++
			default:
				bucket.DurationGT20SCount++
			}
		}
		advanceAuditEndNano(bucket, nowNano)
	}
	if handle.admitted && handle.presence != nil {
		presence := handle.presence
		if presence.ActiveConnections > 0 {
			presence.ActiveConnections--
		}
		if presence.ActiveConnections == 0 {
			presence.State = "inactive"
			t.enqueuePresenceEventLocked(presence, "last_connection_closed", now)
			delete(t.presenceStates, handle.presenceKey)
		}
	}
}

// advanceAuditEndNano moves a bucket's window end forward without ever moving it
// backwards, and keeps it at or after the bucket's start and last payload time.
func advanceAuditEndNano(bucket *ConnectionAuditBucket, nowNano int64) {
	if bucket == nil {
		return
	}
	end := nowNano
	if bucket.endedNano > end {
		end = bucket.endedNano
	}
	if bucket.startedNano > end {
		end = bucket.startedNano
	}
	if bucket.payloadLastNano > end {
		end = bucket.payloadLastNano
	}
	bucket.endedNano = end
}

// normalizeAuditItemWindowNano clamps emitted bucket timestamps into
// collection_started_at <= started_at <= payload_first_at <= payload_last_at <= ended_at <= collection_ended_at
// and formats RFC3339Nano strings once outside the hot path.
func normalizeAuditItemWindowNano(item *ConnectionAuditBucket, collectionStartedNano, collectionEndedNano int64) {
	if item == nil {
		return
	}
	started := item.startedNano
	if started == 0 || started < collectionStartedNano {
		started = collectionStartedNano
	}
	if started > collectionEndedNano {
		started = collectionEndedNano
	}
	ended := item.endedNano
	if ended == 0 || ended < started {
		ended = started
	}
	payloadFirst := item.payloadFirstNano
	payloadLast := item.payloadLastNano
	if payloadFirst != 0 || payloadLast != 0 {
		if payloadFirst == 0 {
			payloadFirst = payloadLast
		}
		if payloadLast == 0 {
			payloadLast = payloadFirst
		}
		if payloadFirst < started {
			payloadFirst = started
		}
		if payloadLast < payloadFirst {
			payloadLast = payloadFirst
		}
		if payloadLast > collectionEndedNano {
			payloadLast = collectionEndedNano
		}
		if payloadFirst > payloadLast {
			payloadFirst = payloadLast
		}
		if ended < payloadLast {
			ended = payloadLast
		}
		item.PayloadFirstAt = time.Unix(0, payloadFirst).UTC().Format(time.RFC3339Nano)
		item.PayloadLastAt = time.Unix(0, payloadLast).UTC().Format(time.RFC3339Nano)
	}
	if ended > collectionEndedNano {
		ended = collectionEndedNano
	}
	if ended < started {
		started = ended
	}
	item.StartedAt = time.Unix(0, started).UTC().Format(time.RFC3339Nano)
	item.EndedAt = time.Unix(0, ended).UTC().Format(time.RFC3339Nano)
}

func connectionPresenceKey(userID int64, deviceIDHash string, credentialEpoch int64, sourceIP, network string) string {
	return strconv.FormatInt(userID, 10) + "\x00" + strings.TrimSpace(deviceIDHash) + "\x00" + strconv.FormatInt(credentialEpoch, 10) + "\x00" + strings.TrimSpace(sourceIP) + "\x00" + strings.ToLower(strings.TrimSpace(network))
}

func (t *RateLimitTracker) enqueuePresenceEventLocked(state *connectionPresenceState, event string, at time.Time) {
	if state == nil || event == "" {
		return
	}
	state.Event = event
	state.At = at.UTC().Format(time.RFC3339Nano)
	if state.payloadLastNano > 0 {
		state.PayloadLastAt = time.Unix(0, state.payloadLastNano).UTC().Format(time.RFC3339Nano)
	}
	state.Sequence = t.auditPresenceSequence.Add(1)
	state.lastEmittedAt = at.UTC()
	item := state.ConnectionPresenceEvent
	if len(t.presenceEvents) >= maxConnectionPresenceEvents {
		t.presenceDropped++
		return
	}
	t.presenceEvents = append(t.presenceEvents, item)
}

func (t *RateLimitTracker) DrainConnectionPresenceEvents() ConnectionPresenceDrain {
	if t == nil || !t.auditEnabled.Load() || !t.auditDiagnostics.Load() {
		return ConnectionPresenceDrain{}
	}
	t.auditMu.Lock()
	defer t.auditMu.Unlock()
	if len(t.presenceStates) == 0 && len(t.presenceEvents) == 0 && t.presenceDropped == 0 {
		return ConnectionPresenceDrain{}
	}
	now := t.timeNow().UTC()
	for _, state := range t.presenceStates {
		if state != nil && state.ActiveConnections > 0 && now.Sub(state.lastEmittedAt) >= connectionPresenceRefresh {
			t.enqueuePresenceEventLocked(state, "activity_refresh", now)
		}
	}
	drain := ConnectionPresenceDrain{Events: append([]ConnectionPresenceEvent(nil), t.presenceEvents...), DroppedCount: t.presenceDropped}
	t.presenceEvents = t.presenceEvents[:0]
	t.presenceDropped = 0
	return drain
}

type ConnectionAuditDrain struct {
	Items                []ConnectionAuditBucket `json:"items"`
	CollectionGeneration uint64                  `json:"collection_generation"`
	BucketCapacity       int                     `json:"bucket_capacity"`
	DroppedBucketCount   int64                   `json:"dropped_bucket_count"`
	CollectionStartedAt  string                  `json:"collection_started_at"`
	CollectionEndedAt    string                  `json:"collection_ended_at"`
}

// DrainConnectionAudits atomically advances the in-kernel reporting window.
// Buckets with active connections remain so their eventual close is tracked.
func (t *RateLimitTracker) DrainConnectionAudits() []ConnectionAuditBucket {
	return t.DrainConnectionAuditSnapshot().Items
}

func (t *RateLimitTracker) DrainConnectionAuditSnapshot() ConnectionAuditDrain {
	if t == nil || !t.auditEnabled.Load() {
		return ConnectionAuditDrain{BucketCapacity: maxConnectionAuditBuckets}
	}
	t.auditMu.Lock()
	nowTime := t.timeNow().UTC()
	nowNano := nowTime.UnixNano()
	started := t.auditWindowStart
	if started.IsZero() || started.After(nowTime) {
		started = nowTime
	}
	startedNano := started.UnixNano()
	generation := t.auditGeneration
	dropped := t.auditDropped
	items := make([]ConnectionAuditBucket, 0, len(t.auditBuckets))
	for key, bucket := range t.auditBuckets {
		if bucket == nil {
			delete(t.auditBuckets, key)
			continue
		}
		if bucket.ConnectionCount > 0 || bucket.active > 0 {
			item := *bucket
			item.ActiveAtEnd = bucket.active
			item.active = 0
			item.key = ""
			if item.endedNano == 0 {
				item.endedNano = nowNano
			}
			items = append(items, item)
		}
		if bucket.active == 0 {
			delete(t.auditBuckets, key)
			continue
		}
		bucket.ConnectionCount = 0
		bucket.ClosedCount = 0
		bucket.DurationTotalMS = 0
		bucket.DurationMaxMS = 0
		bucket.UploadBytes = 0
		bucket.DownloadBytes = 0
		bucket.PayloadFirstAt = ""
		bucket.PayloadLastAt = ""
		bucket.payloadFirstNano = 0
		bucket.payloadLastNano = 0
		bucket.DurationLE1SCount = 0
		bucket.DurationLE5SCount = 0
		bucket.DurationLE20SCount = 0
		bucket.DurationGT20SCount = 0
		bucket.ProbeState = ""
		bucket.InternalProbe = false
		bucket.PresenceSequence = t.auditPresenceSequence.Add(1)
		bucket.ActivePeak = t.auditActiveByIdentity[bucket.activeIdentity]
		bucket.ActiveAtEnd = 0
		bucket.startedNano = nowNano
		bucket.endedNano = nowNano
	}
	t.auditDropped = 0
	t.auditWindowStart = nowTime
	t.auditMu.Unlock()

	// Format timestamps and sort completely outside t.auditMu so packet
	// forwarding never stalls during a drain.
	for i := range items {
		normalizeAuditItemWindowNano(&items[i], startedNano, nowNano)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].UserID != items[j].UserID {
			return items[i].UserID < items[j].UserID
		}
		if items[i].SourceIP != items[j].SourceIP {
			return items[i].SourceIP < items[j].SourceIP
		}
		return items[i].Network < items[j].Network
	})
	return ConnectionAuditDrain{
		Items:                items,
		CollectionGeneration: generation,
		BucketCapacity:       maxConnectionAuditBuckets,
		DroppedBucketCount:   dropped,
		CollectionStartedAt:  started.Format(time.RFC3339Nano),
		CollectionEndedAt:    nowTime.Format(time.RFC3339Nano),
	}
}

func connectionAuditActiveIdentity(userID int64, deviceIDHash, sourceIP string) string {
	deviceIDHash = strings.TrimSpace(deviceIDHash)
	if deviceIDHash != "" {
		return strconv.FormatInt(userID, 10) + "\x00device:" + deviceIDHash
	}
	return strconv.FormatInt(userID, 10) + "\x00legacy:" + strings.TrimSpace(sourceIP)
}
