package minibox

import "testing"

func TestBillingSharedUserAndTransition(t *testing.T) {
	p := RuntimeUserLimit{UserID: 8, InboundID: 2, PathID: 3, PeriodKey: "p", Billable: true, TrafficLimitBytes: 100, Billing: &BillingPolicy{Revision: 1, Rates: []BillingRate{{InboundID: 2, PathID: 3, Rate: 200, Revision: 1}, {InboundID: 2, PathID: 4, Rate: 50, Revision: 2}}}}
	a := newRuntimeState("a", "", "", p)
	p.PathID = 4
	b := newRuntimeState("b", "", "", p)
	a.usage = &runtimeUserUsage{}
	b.usage = a.usage
	a.addTraffic(0, 30)
	b.addTraffic(0, 79)
	if b.unacknowledged(b.currentConfig()) != 99 || b.denied() {
		t.Fatal("wrong shared budget")
	}
	b.addTraffic(0, 1)
	if !a.denied() {
		t.Fatal("quota open")
	}
	b.acknowledge(TrafficCounterAcknowledgement{PeriodKey: "p", Download: 80})
	if a.unacknowledged(a.currentConfig()) != 60 {
		t.Fatal("ack weighting")
	}
	p.PathID = 3
	p.Billing = &BillingPolicy{Revision: 2, Rates: []BillingRate{{InboundID: 2, PathID: 3, Rate: 50, Revision: 3}}}
	a.updatePolicy(p)
	a.addTraffic(0, 80)
	r, ok := a.snapshot()
	if !ok || r.Download != 110 || len(r.Billing) != 2 || r.Billing[1].Download != 30 || !a.denied() {
		t.Fatal(r)
	}
}

func TestBillingExpiryAndAckRounding(t *testing.T) {
	policy := &BillingPolicy{Revision: 1, Rates: []BillingRate{{InboundID: 1, Rate: 125, Revision: 17}, {InboundID: 1, Rate: 200, Revision: 18, From: 10}}}
	var m BillingMeter
	m.Select(policy, 1, 0, 9, 0, 0)
	m.Select(policy, 1, 0, 10, 3, 5)
	if m.Delta(0, 7, true) != 11 || m.Delta(0, 9, false) != 14 {
		t.Fatal(m)
	}
	m.Prune(3, 4)
	if len(m.Marks) != 2 {
		t.Fatal("pruned before a full ACK")
	}
	m.Prune(3, 5)
	if len(m.Marks) != 1 || m.Delta(3, 7, true) != 8 {
		t.Fatal(m)
	}
}
