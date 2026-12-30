package agent

import (
	"testing"

	"github.com/OboardProject/oboard-agent/internal/model"
)

func TestBillingSSHQuota(t *testing.T) {
	c := &sshInboundCounter{billingInbound: 2, usage: &sshInboundUserUsage{}}
	c.setPolicy(model.TrafficRuntimePolicy{UserID: 8, TrafficLimitBytes: 51, PeriodKey: "p", Billing: &model.BillingPolicy{Revision: 1, Rates: []model.BillingRate{{InboundID: 2, Rate: 50, Revision: 1}}}})
	for range 101 {
		c.addTraffic(true, 1)
	}
	if c.quotaExceeded() || c.upload.Load() != 101 {
		t.Fatal("raw rounding")
	}
	c.addTraffic(true, 1)
	if !c.quotaExceeded() {
		t.Fatal("quota open")
	}
	c.acknowledge(trafficCounterCheckpoint{PeriodKey: "p", Upload: 100})
	if c.unacknowledged("p") != 1 {
		t.Fatal("bad ack")
	}
}

func TestBillingSSHPathIsolation(t *testing.T) {
	c := &sshInboundCounter{billingInbound: 2, usage: &sshInboundUserUsage{}}
	a, b := c.branch(8), c.branch(9)
	c.setPolicy(model.TrafficRuntimePolicy{UserID: 7, TrafficLimitBytes: 25, PeriodKey: "p", Billing: &model.BillingPolicy{Revision: 1, Rates: []model.BillingRate{{InboundID: 2, PathID: 8, Rate: 50, Revision: 1}, {InboundID: 2, PathID: 9, Rate: 200, Revision: 2}}}})
	a.addTraffic(true, 10)
	b.addTraffic(false, 10)
	if !c.quotaExceeded() {
		t.Fatal("missing shared usage")
	}
	m := &sshInboundManager{listeners: map[int64]*managedSSHInbound{2: {plan: model.SSHInbound{InboundID: 2}, counters: map[int64]*sshInboundCounter{7: c}}}}
	items := m.snapshot()
	if len(items) != 2 || items[0].PathID == items[1].PathID || items[0].Key == items[1].Key {
		t.Fatal(items)
	}
}
