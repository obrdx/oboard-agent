package minibox

type BillingPolicy struct {
	Revision int64         `json:"revision"`
	Rates    []BillingRate `json:"rates"`
}

type BillingRate struct {
	InboundID int64 `json:"inbound_id"`
	PathID    int64 `json:"path_id"`
	Revision  int64 `json:"billing_revision"`
	Rate      int64 `json:"rate_x100"`
	From      int64 `json:"from,omitempty"`
}

type BillingMark struct {
	Revision int64 `json:"billing_revision"`
	Upload   int64 `json:"start_up"`
	Download int64 `json:"start_down"`
	Rate     int64 `json:"rate_x100"`
}

type BillingMeter struct {
	Marks               []BillingMark
	policy              *BillingPolicy
	inbound, path, next int64
}

func (m *BillingMeter) Select(policy *BillingPolicy, inbound, path, at, up, down int64) {
	if policy == nil {
		return
	}
	if m.policy == policy && m.inbound == inbound && m.path == path && (m.next == 0 || at < m.next) {
		return
	}
	m.policy, m.inbound, m.path, m.next = policy, inbound, path, 0
	var best BillingRate
	for _, r := range policy.Rates {
		if r.InboundID != inbound || r.PathID != path {
			continue
		}
		if r.From > at && (m.next == 0 || r.From < m.next) {
			m.next = r.From
		}
		if r.From <= at && r.From >= best.From {
			best = r
		}
	}
	if best.Rate < 1 || best.Rate > 10000 {
		return
	}
	if len(m.Marks) > 0 {
		last := m.Marks[len(m.Marks)-1]
		// A metadata-only refresh must preserve the fractional byte origin.
		if last.Revision == best.Revision || last.Rate == best.Rate {
			return
		}
		if last.Upload == up && last.Download == down {
			m.Marks = m.Marks[:len(m.Marks)-1]
		}
	}
	m.Marks = append(m.Marks, BillingMark{best.Revision, up, down, best.Rate})
}

func (m *BillingMeter) Prune(up, down int64) {
	for len(m.Marks) > 1 && m.Marks[1].Upload <= up && m.Marks[1].Download <= down {
		m.Marks = m.Marks[1:]
	}
}

func (m *BillingMeter) Delta(from, to int64, upload bool) int64 {
	if to <= from {
		return 0
	}
	var sum int64
	for i := len(m.Marks) - 1; i >= 0 && to > from; i-- {
		b := m.Marks[i]
		base := b.Download
		if upload {
			base = b.Upload
		}
		if to <= base {
			continue
		}
		lo := max(from, base)
		n := to - lo
		rem := (lo - base) % 100 * b.Rate % 100
		sum += n/100*b.Rate + (n%100*b.Rate+rem)/100
		to = lo
	}
	return sum + max(int64(0), to-from)
}
