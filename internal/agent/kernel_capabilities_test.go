package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func TestParseKernelCapabilitiesKeepsCapabilitiesBeyondSixtyFour(t *testing.T) {
	caps := []string{"billing_rates_v1", "traffic_ledger", "runtime_users_v1"}
	for i := range 80 {
		caps = append(caps, fmt.Sprintf("a_capability_%03d_v1", i))
	}
	raw, err := json.Marshal(map[string]any{"capabilities": append(caps, "billing_rates_v1", " ")})
	if err != nil {
		t.Fatal(err)
	}
	got := parseKernelCapabilities(string(raw))
	if len(got) != len(caps) {
		t.Fatalf("parsed %d capabilities, want %d", len(got), len(caps))
	}
	for _, want := range []string{"billing_rates_v1", "traffic_ledger", "runtime_users_v1"} {
		if !slices.Contains(got, want) {
			t.Fatalf("parsed capabilities dropped %s", want)
		}
	}

	var bounded []string
	for i := range maxKernelCapabilities + 10 {
		bounded = append(bounded, fmt.Sprintf("cap_%04d", i))
	}
	raw, _ = json.Marshal(map[string]any{"capabilities": bounded})
	if got := parseKernelCapabilities(string(raw)); len(got) != maxKernelCapabilities {
		t.Fatalf("parsed %d capabilities, want bound %d", len(got), maxKernelCapabilities)
	}
}
