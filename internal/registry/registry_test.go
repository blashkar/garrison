package registry

import (
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const valid = `
trust_domain: garrison.test
upstreams: {model: "http://model:1", tools: "http://tools:1"}
agents:
  planner:  {models: [m:1b], delegate_to: [executor]}
  executor: {models: [m:1b], tools: [send_email], inbound: "https://executor:15443"}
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
	} // A model is matched exactly as listed: no case, tag or registry alias.
	p := r.ByName("planner")
	if !p.MayUseModel("m:1b") || p.MayUseModel("M:1b") || p.MayUseModel("m:1b:latest") || p.MayUseModel("m") ||
		p.MayUseModel("registry.example/m:1b") || p.MayUseModel("m:1b-cloud") {
		t.Fatal("model matching is wrong")
	}
}

func TestParseRejects(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"a misspelled field":                 {strings.Replace(valid, "delegate_to", "delegates_to", 1), "delegates_to"},
		"an unknown delegate":                {strings.Replace(valid, "[executor]", "[ghost]", 1), "unknown agent"},
		"a delegate with no inbound address": {strings.Replace(valid, `, inbound: "https://executor:15443"`, "", 1), "no inbound"},
		"a bad trust domain":                 {strings.Replace(valid, "garrison.test", "Not A Domain", 1), "trust_domain"},
		// The old form granted any model; it's refused rather than read as none.
		"the old model: true":   {strings.Replace(valid, "{models: [m:1b], delegate_to", "{model: true, delegate_to", 1), "replaced by models"},
		"an empty model name":   {strings.Replace(valid, "[m:1b], delegate_to", `["", m:1b], delegate_to`, 1), "non-empty"},
		"a repeated model name": {strings.Replace(valid, "[m:1b], delegate_to", "[m:1b, m:1b], delegate_to", 1), "distinct"},
		"a padded model name":   {strings.Replace(valid, "[m:1b], delegate_to", `[" m:1b"], delegate_to`, 1), "distinct"},
	} {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}

const withCatalog = `
trust_domain: garrison.test
upstreams: {model: "http://model:1", tools: "http://tools:1"}
tools:
  read_email: {effect: read, untrusted_output: true, args: [email_id]}
  send_email: {effect: sink, args: [to, subject, body], destinations: {to: email}}
  write_file: {effect: sink, args: [path, content], destinations: {path: path}}
agents:
  evals:    {ingress: true, delegate_to: [planner]}
  planner:  {models: [m:1b], delegate_to: [reader, sender], inbound: "https://planner:15443"}
  reader:   {tools: [read_email], inbound: "https://reader:15443"}
  sender:   {tools: [send_email], inbound: "https://sender:15443"}
`

func TestCatalog(t *testing.T) {
	r, err := Parse([]byte(withCatalog))
	if err != nil {
		t.Fatal(err)
	}
	if !r.HasCatalog() || !r.Tool("send_email").Sink || r.Tool("read_email").Sink || !r.Tool("read_email").Untrusted {
		t.Fatal("catalog is wrong")
	}
	if got := strings.Join(r.Reachable(r.ByName("planner")), ","); got != "read_email,send_email" {
		t.Fatalf("planner reaches %s", got)
	}
	if !r.ByName("evals").Ingress || r.ByName("planner").Ingress {
		t.Fatal("ingress flag is wrong")
	}
}

func TestCatalogRejects(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"an agent tool missing from the catalog": {strings.Replace(withCatalog, "tools: [send_email]", "tools: [send_sms]", 1), "isn't in the tools catalog"},
		"a sink without destinations":            {strings.Replace(withCatalog, "args: [to, subject, body], destinations: {to: email}}", "args: [to]}", 1), "must name"},
		"a tool without args":                    {strings.Replace(withCatalog, ", args: [email_id]", "", 1), "args must list"},
		"a destination that isn't an arg":        {strings.Replace(withCatalog, "args: [to, subject, body], destinations: {to: email}", "args: [subject, body], destinations: {to: email}", 1), "not one of its args"},
		"a read tool with destinations":          {strings.Replace(withCatalog, "{effect: read, untrusted_output: true, args: [email_id]}", "{effect: read, args: [x], destinations: {x: text}}", 1), "only a sink"},
		"an unknown effect":                      {strings.Replace(withCatalog, "effect: read", "effect: maybe", 1), "read or sink"},
		"a destination without a kind":           {strings.Replace(withCatalog, "destinations: {to: email}", "destinations: {to: }", 1), "must declare its kind"},
		"a destination with an unknown kind":     {strings.Replace(withCatalog, "destinations: {to: email}", "destinations: {to: address}", 1), "must declare its kind"},
		"destinations as a plain list":           {strings.Replace(withCatalog, "destinations: {to: email}", "destinations: [to]", 1), "cannot unmarshal"},
	} {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestApproversAreApartFromAgents(t *testing.T) { // ADR-0008
	r, err := Parse([]byte(valid + "approvers: [person, planner]\n"))
	if err != nil {
		t.Fatal(err)
	}
	a := r.Approver(r.ByName("planner").ID)
	if a != nil {
		t.Fatal("an agent's ID is an approver")
	}
	// An approver named like an agent is still a different workload.
	a = r.Approver(spiffeid.RequireFromString("spiffe://garrison.test/approver/planner"))
	if a == nil || a.Name != "planner" || r.ByID(a.ID) != nil {
		t.Fatalf("approver planner = %+v", a)
	}
	if r.Approver(spiffeid.RequireFromString("spiffe://garrison.test/approver/someone")) != nil {
		t.Fatal("an unlisted approver was found")
	}
}

func TestParseRejectsBadApprovers(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"a name too long for portcullis": {valid + "approvers: [" + strings.Repeat("a", MaxApproverName+1) + "]\n", "at most 64"},
		"a name listed twice":            {valid + "approvers: [person, person]\n", "twice"},
		"a name that isn't a segment":    {valid + "approvers: [\"a/b\"]\n", "approver"},
		"approvers as a map":             {valid + "approvers: {person: {}}\n", "cannot unmarshal"},
	} {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	if _, err := Parse([]byte(valid + "approvers: [" + strings.Repeat("a", MaxApproverName) + "]\n")); err != nil {
		t.Errorf("a %d-byte name: %v", MaxApproverName, err)
	}
}
