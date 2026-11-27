package registry

import (
	"strings"
	"testing"
)

const valid = `
trust_domain: garrison.test
upstreams: {model: "http://model:1", tools: "http://tools:1"}
agents:
  planner:  {model: true, delegate_to: [executor]}
  executor: {model: true, tools: [send_email], inbound: "https://executor:15443"}
`

func TestParseDerivesSPIFFEIDsFromNames(t *testing.T) {
	r, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ByName("executor").ID.String(); got != "spiffe://garrison.test/agent/executor" {
		t.Fatalf("executor ID %s", got)
	}
	if r.GatewayID.String() != "spiffe://garrison.test/gateway" {
		t.Fatalf("gateway ID %s", r.GatewayID)
	}
	if r.ByID(r.ByName("planner").ID).Name != "planner" {
		t.Fatal("ByID didn't find planner")
	}
	if !r.ByName("planner").MayDelegateTo("executor") || r.ByName("executor").MayDelegateTo("planner") {
		t.Fatal("delegation is wrong")
	}
}

func TestParseRejects(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"a misspelled field": {strings.Replace(valid, "delegate_to", "delegates_to", 1), "delegates_to"},
		"an unknown delegate": {strings.Replace(valid, "[executor]", "[ghost]", 1), "unknown agent"},
		"a delegate with no inbound address": {strings.Replace(valid, `, inbound: "https://executor:15443"`, "", 1), "no inbound"},
		"a bad trust domain": {strings.Replace(valid, "garrison.test", "Not A Domain", 1), "trust_domain"},
	} {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}
