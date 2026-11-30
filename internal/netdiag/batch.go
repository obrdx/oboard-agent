package netdiag

import (
	"context"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OboardProject/oboard-agent/internal/model"
)

// ValidatePingBatch enforces the batch bounds independently of the Controller,
// including the worst-case duration of every wave of concurrent targets.
func ValidatePingBatch(p model.NetworkPingBatchTaskPayload) error {
	switch {
	case p.Mode != model.PingBatchModeICMP && p.Mode != model.PingBatchModeTCP:
		return invalid("mode must be icmp or tcp")
	case !validFamily(p.IPFamily):
		return invalid("ip_family must be auto, ipv4 or ipv6")
	case p.Count < 1 || p.Count > model.PingBatchMaxCount:
		return invalid("count is out of range")
	case p.IntervalMS < model.PingMinIntervalMS || p.IntervalMS > model.PingMaxIntervalMS:
		return invalid("interval_ms is out of range")
	case p.TimeoutMS < model.PingMinTimeoutMS || p.TimeoutMS > model.PingMaxTimeoutMS:
		return invalid("timeout_ms is out of range")
	case len(p.Targets) == 0 || len(p.Targets) > model.PingBatchMaxTargets:
		return invalid("targets must contain 1 to 64 entries")
	}
	waves := (len(p.Targets) + model.PingBatchConcurrency - 1) / model.PingBatchConcurrency
	if waves*p.Count*(p.IntervalMS+p.TimeoutMS) > model.PingBatchMaxDurationMS {
		return invalid("batch would exceed the diagnostic time budget")
	}
	seen := make(map[string]bool, len(p.Targets))
	for _, target := range p.Targets {
		id := target.ID
		if id == "" || len(id) > model.PingBatchMaxTargetIDLen || strings.ContainsAny(id, " \t\r\n") || seen[id] {
			return invalid("target ids must be unique, non-empty and at most 64 bytes")
		}
		seen[id] = true
		if len(target.Target) == 0 || len(target.Target) > model.NetworkTargetMaxBytes {
			return invalid("target is invalid")
		}
		if p.Mode == model.PingBatchModeICMP && target.Port != 0 {
			return invalid("port is only valid for tcp batches")
		}
		if p.Mode == model.PingBatchModeTCP && (target.Port < 1 || target.Port > 65535) {
			return invalid("port is out of range")
		}
	}
	return nil
}

// PingBatch measures every target with at most PingBatchConcurrency in flight.
// A target that cannot be measured carries its own code; it never fails the
// batch. Only summaries are returned.
func PingBatch(ctx context.Context, resolver Resolver, open transportFactory, dialer Dialer, p model.NetworkPingBatchTaskPayload) (model.NetworkPingBatchResult, error) {
	result := model.NetworkPingBatchResult{OperationID: p.OperationID, Mode: p.Mode, Items: []model.NetworkPingBatchItem{}}
	if err := ValidatePingBatch(p); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(model.PingBatchMaxDurationMS)*time.Millisecond)
	defer cancel()
	items := make([]model.NetworkPingBatchItem, len(p.Targets))
	slots := make(chan struct{}, model.PingBatchConcurrency)
	var wg sync.WaitGroup
	for i, target := range p.Targets {
		items[i] = model.NetworkPingBatchItem{ID: target.ID, Target: target.Target}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			items[i].Code, items[i].Error = model.NetworkDiagnosticCodeExpired, "the batch ran out of time"
			continue
		}
		wg.Add(1)
		go func(item *model.NetworkPingBatchItem, target model.NetworkPingBatchTarget) {
			defer wg.Done()
			defer func() { <-slots }()
			measureBatchTarget(ctx, resolver, open, dialer, p, target, item)
		}(&items[i], target)
	}
	wg.Wait()
	result.Items = items
	return result, nil
}

func measureBatchTarget(ctx context.Context, resolver Resolver, open transportFactory, dialer Dialer, p model.NetworkPingBatchTaskPayload, target model.NetworkPingBatchTarget, item *model.NetworkPingBatchItem) {
	if ctx.Err() != nil {
		item.Code, item.Error = model.NetworkDiagnosticCodeExpired, "the batch ran out of time"
		return
	}
	if p.Mode == model.PingBatchModeICMP {
		ping, err := Ping(ctx, resolver, open, model.NetworkPingTaskPayload{
			NetworkDiagnosticEnvelope: p.NetworkDiagnosticEnvelope,
			Target:                    target.Target, IPFamily: p.IPFamily, Count: p.Count,
			IntervalMS: p.IntervalMS, TimeoutMS: p.TimeoutMS, PacketSize: 56,
		})
		item.ResolvedIP, item.IPFamily = ping.ResolvedIP, ping.IPFamily
		item.Sent, item.Received, item.LossPercent = ping.Sent, ping.Received, ping.LossPercent
		item.MinRTTMS, item.AvgRTTMS, item.MaxRTTMS = ping.MinRTTMS, ping.AvgRTTMS, ping.MaxRTTMS
		if err != nil {
			item.Code, item.Error = CodeOf(err), err.Error()
		}
		return
	}
	ip, err := ResolveTarget(ctx, resolver, target.Target, p.IPFamily)
	if err != nil {
		item.Code, item.Error = CodeOf(err), err.Error()
		return
	}
	item.ResolvedIP, item.IPFamily = ip.String(), familyName(ip)
	address := net.JoinHostPort(ip.String(), strconv.Itoa(target.Port))
	var rtts []float64
	for attempt := 1; attempt <= p.Count; attempt++ {
		if ctx.Err() != nil {
			break
		}
		item.Sent++
		dialCtx, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutMS)*time.Millisecond)
		started := time.Now()
		conn, dialErr := dialer.DialContext(dialCtx, "tcp", address)
		elapsed := time.Since(started)
		cancel()
		if dialErr == nil {
			_ = conn.Close()
			rtts = append(rtts, roundMS(elapsed))
			item.Received++
		}
		if attempt < p.Count && sleepContext(ctx, time.Duration(p.IntervalMS)*time.Millisecond) != nil {
			break
		}
	}
	summarizeBatchItem(item, rtts)
}

func summarizeBatchItem(item *model.NetworkPingBatchItem, rtts []float64) {
	if item.Sent > 0 {
		item.LossPercent = math.Round(float64(item.Sent-item.Received)/float64(item.Sent)*1000) / 10
	}
	if len(rtts) == 0 {
		return
	}
	minRTT, maxRTT, sum := math.MaxFloat64, 0.0, 0.0
	for _, rtt := range rtts {
		minRTT, maxRTT, sum = math.Min(minRTT, rtt), math.Max(maxRTT, rtt), sum+rtt
	}
	item.MinRTTMS, item.MaxRTTMS, item.AvgRTTMS = minRTT, maxRTT, math.Round(sum/float64(len(rtts))*1000)/1000
}
