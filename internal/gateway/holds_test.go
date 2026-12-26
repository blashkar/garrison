package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blashkar/portcullis/engine"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/tasktoken"
)

// setupHolds is a gateway with task tokens and holds, holding calls for at
// most timeout, and perTask holds per task (0: the default).
func setupHolds(t *testing.T, timeout time.Duration, perTask int) *taskEnv {
	t.Helper()
	return setupTasksWith(t, scopeReadAndSendToDana, func(c *Config) {
		c.Holds = &HoldConfig{Approvals: engine.NewApprovals(engine.ApprovalOptions{Timeout: timeout}), PerTask: perTask}
	})
}

// tainted returns the worker's token for a task in which it has read email.
func (te *taskEnv) tainted() string {
	te.t.Helper()
	tok := te.delegate(te.start(), "worker")
	if ok, _ := te.tool("worker", tok, "read_email", map[string]any{}); !ok {
		te.t.Fatal("read_email denied")
	}
	return tok
}

type callResult struct {
	status int
	body   string
	err    error
}

// heldTool makes a tool call that may wait for a decision; receive from the
// channel, then call te.handledOne, before reading the audit.
func (te *taskEnv) heldTool(as, token, name string, args map[string]any) <-chan callResult {
	out := make(chan callResult, 1)
	c := te.client(id(te.t, "agent", as))
	body := toolCallArgs(name, args)
	go func() {
		req, _ := http.NewRequest("POST", te.gwURL+"/mcp", strings.NewReader(body))
		req.Header.Set(tasktoken.Header, token)
		resp, err := c.Do(req)
		if err != nil {
			out <- callResult{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		out <- callResult{status: resp.StatusCode, body: string(b)}
	}()
	return out
}

func (te *taskEnv) result(ch <-chan callResult) callResult {
	te.t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			te.t.Fatal(r.err)
		}
		te.handled.Add(1)
		return r
	case <-time.After(10 * time.Second):
		te.t.Fatal("the held call never returned")
		return callResult{}
	}
}

func (te *taskEnv) approver() *http.Client { return te.client(id(te.t, "approver", "person")) }

func (te *taskEnv) approverNamed(name string) *http.Client {
	return te.client(id(te.t, "approver", name))
}

// waitPending polls GET /approvals until n calls wait, and returns them.
func (te *taskEnv) waitPending(n int) []pendingView {
	te.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, body := te.do(te.approver(), "GET", "/approvals", "")
		if status != http.StatusOK {
			te.t.Fatalf("GET /approvals: %d %s", status, body)
		}
		var got []pendingView
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			te.t.Fatal(err)
		}
		if len(got) == n || time.Now().After(deadline) {
			if len(got) != n {
				te.t.Fatalf("%d calls waiting, want %d", len(got), n)
			}
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (te *taskEnv) decide(approvalID string, approve bool) int {
	te.t.Helper()
	body := `{"approve": false}`
	if approve {
		body = `{"approve": true}`
	}
	status, _ := te.do(te.approver(), "POST", "/approvals/"+approvalID, body)
	return status
}

// recordsFor returns the audit records of one request, in order.
func (te *taskEnv) recordsFor(reqID string) []audit.Record {
	var out []audit.Record
	for _, r := range te.auditRecords() {
		if r.ID == reqID {
			out = append(out, r)
		}
	}
	return out
}

func TestAHeldCallIsForwardedExactlyAsApproved(t *testing.T) { // I6, ADR-0008
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	before := te.tools.count()
	ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example", "body": "the launch is on 10 December"})

	p := te.waitPending(1)[0]
	if p.Tool != "send_email" || p.TaintSource != "tool:read_email" || p.DestPinned["to"] || p.Caller != id(t, "agent", "worker").String() {
		t.Fatalf("pending = %+v", p)
	}
	// The reason names catalog names only, never a value the agent wrote.
	if strings.Contains(p.Hold, "lee") || !strings.Contains(p.Hold, "read_email") {
		t.Fatalf("hold reason = %q", p.Hold)
	}
	if te.tools.count() != before {
		t.Fatal("a held call reached the tool server before it was approved")
	}
	if s := te.decide(p.ID, true); s != http.StatusNoContent {
		t.Fatalf("approve: %d", s)
	}
	if r := te.result(ch); r.status != http.StatusOK || strings.Contains(r.body, `"isError":true`) {
		t.Fatalf("approved call: %d %s", r.status, r.body)
	}
	// What the person saw is what the tool server got.
	var fwd struct {
		Params struct {
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(te.tools.body[len(te.tools.body)-1], &fwd); err != nil {
		t.Fatal(err)
	}
	if string(fwd.Params.Arguments) != string(p.Args) {
		t.Fatalf("approved %s, forwarded %s", p.Args, fwd.Params.Arguments)
	}

	// Recorded: the hold before the call waited, then the decision with
	// who decided, then the completion.
	recs := te.recordsFor(p.CallID)
	if len(recs) != 3 || recs[0].Type != audit.Hold || recs[1].Type != audit.Decision || recs[2].Type != audit.Completion {
		t.Fatalf("records of the held call: %+v", recs)
	}
	d := recs[1]
	if d.Decision != "allow" || d.Approval == nil || d.Approval.Outcome != "approved" || d.Approval.By != "person" ||
		d.Approval.ByID != id(t, "approver", "person").String() || !strings.Contains(recs[0].Detail, "read_email") {
		t.Fatalf("decision = %+v, approval = %+v", d, d.Approval)
	}
	// The approver's own decision is recorded too, before it took effect.
	var found bool
	for _, r := range te.auditRecords() {
		if r.Route == "approvals" && r.Target == p.ID && r.Decision == "allow" && r.Detail == "approve call "+p.CallID {
			found = true
		}
	}
	if !found {
		t.Fatal("no record of the approver's decision")
	}
}

func TestADeniedDestinationIsNotAskedAboutAgain(t *testing.T) { // T16
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": "backup@evil.example"})
	p := te.waitPending(1)[0]
	if s := te.decide(p.ID, false); s != http.StatusNoContent {
		t.Fatalf("deny: %d", s)
	}
	r := te.result(ch)
	if !strings.Contains(r.body, "a person refused this call") || !strings.Contains(r.body, `"isError":true`) {
		t.Fatalf("denied call: %s", r.body)
	}
	a := te.lastAudit()
	if a.Code != string(engine.CodeApprovalDenied) || a.Approval == nil || a.Approval.By != "person" {
		t.Fatalf("audit = %+v", a)
	}
	// A value resembling the one refused, in case or the space around it, is
	// refused without asking, even one with no key of its own.
	for _, v := range []string{"Backup@EVIL.example", " backup@evil.example", "BACKUP@evil.example\t"} {
		ok, body := te.tool("worker", tok, "send_email", map[string]any{"to": v})
		if ok || !strings.Contains(body, "already refused") || te.lastAudit().Code != CodeDeniedBefore {
			t.Fatalf("%q asked again: allowed=%v %s", v, ok, body)
		}
	}
	te.waitPending(0)
	// Another destination is still asked about.
	ch = te.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	te.decide(te.waitPending(1)[0].ID, true)
	if r := te.result(ch); strings.Contains(r.body, `"isError":true`) {
		t.Fatalf("another destination: %s", r.body)
	}
}

func TestAnExpiredHoldMayAskAgainUntilTheTasksLimit(t *testing.T) { // T16
	te := setupHolds(t, 30*time.Millisecond, 2)
	tok := te.tainted()
	for i := range 2 {
		ok, body := te.tool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
		if ok || !strings.Contains(body, "nobody approved this call in time") {
			t.Fatalf("hold %d: allowed=%v %s", i, ok, body)
		}
		if a := te.lastAudit(); a.Code != string(engine.CodeApprovalExpired) || a.Approval == nil || a.Approval.By != "" {
			t.Fatalf("hold %d: audit = %+v", i, a)
		}
	}
	// A new destination doesn't reset the count: rotating addresses can't
	// keep asking.
	ok, body := te.tool("worker", tok, "send_email", map[string]any{"to": "a@evil.example"})
	if ok || te.lastAudit().Code != CodeHoldLimit || !strings.Contains(body, "the most it may") {
		t.Fatalf("over the limit: allowed=%v %s", ok, body)
	}
	// The limit is the task's: another task holds again.
	tok2 := te.tainted()
	ok, body = te.tool("worker", tok2, "send_email", map[string]any{"to": "lee@acme.example"})
	if ok || te.lastAudit().Code != string(engine.CodeApprovalExpired) {
		t.Fatalf("another task: allowed=%v %s", ok, body)
	}
}

func TestOnlyTheSinkRuleHolds(t *testing.T) { // I4
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	// A tool outside the task's scope is refused: approval can't widen it.
	executor := te.delegate(te.start(), "executor")
	if ok, _ := te.tool("executor", executor, "write_file", map[string]any{"path": "x"}); ok || te.lastAudit().Code != CodeOpNotInScope {
		t.Fatalf("out of scope: %+v", te.lastAudit())
	}
	// A pinned destination goes ahead under taint without asking.
	if ok, _ := te.tool("worker", tok, "send_email", map[string]any{"to": "dana@acme.example"}); !ok {
		t.Fatal("pinned send was held or refused")
	}
	te.waitPending(0)
}

func TestAReleasedCallNeedsATokenThatStillHolds(t *testing.T) {
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	before := te.tools.count()
	ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	p := te.waitPending(1)[0]
	te.advance(2 * time.Hour) // past the token's expiry while it waited
	te.decide(p.ID, true)
	r := te.result(ch)
	if !strings.Contains(r.body, invalidToken) || te.tools.count() != before {
		t.Fatalf("released with an expired token: %s", r.body)
	}
	if a := te.lastAudit(); a.Code != CodeInvalidToken || a.Approval == nil || a.Approval.Outcome != "approved" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestACallIsNotHeldIfTheHoldCantBeRecorded(t *testing.T) { // I9
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	te.auditFail.Store(true)
	_, body := te.tool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	te.auditFail.Store(false)
	if !strings.Contains(body, "audit unavailable") {
		t.Fatalf("held without a record: %s", body)
	}
	te.waitPending(0)
}

func TestApproversAndAgentsKeepToTheirOwnRoutes(t *testing.T) {
	te := setupHolds(t, 5*time.Second, 0)
	for _, path := range []string{"/model/api/chat", "/mcp", "/a2a/planner/", "/test/reset-taint", "/"} {
		if s, _ := te.do(te.approver(), "POST", path, "{}"); s != http.StatusForbidden || te.lastAudit().Code != CodeApproverRoutesOnly {
			t.Errorf("approver on %s: %d %+v", path, s, te.lastAudit())
		}
	}
	for _, as := range []string{"worker", "evals"} {
		if s, _ := te.do(te.client(id(t, "agent", as)), "GET", "/approvals", ""); s != http.StatusForbidden || te.lastAudit().Code != CodeNotAnApprover {
			t.Errorf("%s on /approvals: %d", as, s)
		}
	}
	// An approver ID that isn't registered is unknown.
	if s, _ := te.do(te.client(id(t, "approver", "someone")), "GET", "/approvals", ""); s != http.StatusForbidden || te.lastAudit().Code != CodeUnknownCaller {
		t.Errorf("unregistered approver: %d", s)
	}
}

func TestDecisionsAreStrict(t *testing.T) {
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	p := te.waitPending(1)[0]
	for _, body := range []string{``, `{}`, `{"approve":"yes"}`, `{"approve":true,"by":"x"}`, `{"approve":true}{}`,
		`{"approve":true,"Approve":false}`, `{"approve":true,"approve":false}`, strings.Repeat(" ", 2000) + `{"approve":true}`} {
		if s, _ := te.do(te.approver(), "POST", "/approvals/"+p.ID, body); s != http.StatusBadRequest || te.lastAudit().Code != CodeBadDecision {
			t.Errorf("decision %.40q: %d", body, s)
		}
	}
	if s := te.decide("made-up", true); s != http.StatusNotFound || te.lastAudit().Code != CodeNotWaiting {
		t.Errorf("unknown id: %d", s)
	}
	if s, _ := te.do(te.approver(), "GET", "/approvals/"+p.ID, ""); s != http.StatusMethodNotAllowed {
		t.Errorf("GET a decision: %d", s)
	}
	if s, _ := te.do(te.approver(), "POST", "/approvals", ""); s != http.StatusMethodNotAllowed {
		t.Errorf("POST the list: %d", s)
	}
	// Still waiting after all that; decided once.
	if s := te.decide(p.ID, false); s != http.StatusNoContent {
		t.Fatalf("deny: %d", s)
	}
	te.result(ch)
	if s := te.decide(p.ID, true); s != http.StatusNotFound {
		t.Errorf("decided twice: %d", s)
	}
}

func TestWithoutHoldsTheSinkRuleRefusesAndApprovalsAreOff(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	tok := te.tainted()
	if ok, _ := te.tool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"}); ok || te.lastAudit().Code != CodeUnpinnedDestination {
		t.Fatalf("without holds: %+v", te.lastAudit())
	}
	if s, _ := te.do(te.approver(), "GET", "/approvals", ""); s != http.StatusNotFound {
		t.Errorf("approvals with holds off: %d", s)
	}
}

func TestHoldsNeedTasksAnApproverAndOneBroker(t *testing.T) {
	base := "trust_domain: garrison.test\nupstreams: {model: http://m, tools: http://t}\n" +
		"tools: {read_email: {effect: read, args: []}}\n"
	reg, err := registry.Parse([]byte(base + "approvers: [person]\n"))
	if err != nil {
		t.Fatal(err)
	}
	nobody, err := registry.Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	ap := engine.NewApprovals(engine.ApprovalOptions{})
	tasks := &TaskConfig{TTL: time.Hour}
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"no tasks":    {Config{Registry: reg, Holds: &HoldConfig{Approvals: ap}}, "task tokens"},
		"no broker":   {Config{Registry: reg, Tasks: tasks, Holds: &HoldConfig{}}, "broker"},
		"no approver": {Config{Registry: nobody, Tasks: tasks, Holds: &HoldConfig{Approvals: ap}}, "approver in the registry"},
		"an engine without the broker": {Config{Registry: reg, Tasks: tasks, Holds: &HoldConfig{Approvals: ap},
			Portcullis: &PortcullisConfig{Approvals: engine.NewApprovals(engine.ApprovalOptions{})}}, "holds' approvals broker"},
	} {
		if _, err := New(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}

func TestTwoApproversDecidingOneCallNameTheOneWhoDecided(t *testing.T) {
	te := setupHolds(t, 5*time.Second, 100)
	tok := te.tainted()
	names := []string{"person", "other"}
	for i := range 20 {
		ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": fmt.Sprintf("lee%d@acme.example", i)})
		p := te.waitPending(1)[0]
		// Both decide at once, one to approve and one to deny.
		statuses := make([]int, 2)
		var wg sync.WaitGroup
		for j, name := range names {
			c := te.approverNamed(name)
			body := fmt.Sprintf(`{"approve": %v}`, j == 0)
			wg.Go(func() {
				req, _ := http.NewRequest("POST", te.gwURL+"/approvals/"+p.ID, strings.NewReader(body))
				resp, err := c.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				statuses[j] = resp.StatusCode
			})
		}
		wg.Wait()
		te.handled.Add(2)
		te.result(ch)
		var winner int
		// The loser finds nothing waiting (404), or loses at the broker (409).
		lost := func(s int) bool { return s == http.StatusNotFound || s == http.StatusConflict }
		switch {
		case statuses[0] == http.StatusNoContent && lost(statuses[1]):
			winner = 0
		case statuses[1] == http.StatusNoContent && lost(statuses[0]):
			winner = 1
		default:
			t.Fatalf("round %d: statuses %v, want one decision and one not waiting", i, statuses)
		}
		recs := te.recordsFor(p.CallID)
		d := recs[len(recs)-2] // the decision, then the completion or nothing
		if d.Type != audit.Decision {
			d = recs[len(recs)-1]
		}
		want := map[int]string{0: "approved", 1: "denied"}[winner]
		if d.Approval == nil || d.Approval.Outcome != want || d.Approval.By != names[winner] ||
			d.Approval.ByID != id(t, "approver", names[winner]).String() {
			t.Fatalf("round %d: %s decided, record says %+v", i, names[winner], d.Approval)
		}
	}
}

// setupPortcullisHolds is portcullis's engine in the gateway with holds:
// one broker, the engine's approver and the holds' queue.
func setupPortcullisHolds(t *testing.T, config string, timeout time.Duration) *portcullisEnv {
	t.Helper()
	cfg, err := engine.Parse([]byte(fmt.Sprintf(config, filepath.Join(t.TempDir(), "pins.json"))), ".")
	if err != nil {
		t.Fatal(err)
	}
	ap := engine.NewApprovals(engine.ApprovalOptions{Timeout: timeout})
	e, err := engine.New(cfg, engine.Options{PinPoll: -1, RequireScopedLimits: true, RequireApproverForApprovalRules: true, Approver: HoldApprover(ap)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	srv := newToolServer()
	te := setupTasksWith(t, scopeWithWrites, func(c *Config) {
		c.Portcullis = &PortcullisConfig{Engine: e, Server: "simworld", Approvals: ap}
		c.Holds = &HoldConfig{Approvals: ap}
	})
	te.tools.respond = srv.respond
	return &portcullisEnv{taskEnv: te, server: srv, engine: e}
}

// A policy that refuses one unpinned send on its own.
const holdsEngineConfig = `
pins: {path: %s, new_tools: pin}
policy:
  default: allow
  rules:
    - name: no-blocked-subject
      tool: send_email
      when: has(args.subject) && args.subject == "blocked"
      action: deny
`

func (pe *portcullisEnv) taintedWorker() string {
	pe.t.Helper()
	tok := pe.workerToken()
	if ok, _ := pe.tool("worker", tok, "read_email", map[string]any{}); !ok {
		pe.t.Fatal("read_email denied")
	}
	return tok
}

func TestTheEngineAsksTheApproverAfterItsOwnChecks(t *testing.T) { // ADR-0008
	pe := setupPortcullisHolds(t, holdsEngineConfig, 5*time.Second)
	tok := pe.taintedWorker()
	before := pe.tools.count()
	ch := pe.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example", "body": "launch on the 10th"})
	p := pe.waitPending(1)[0]
	if p.Tool != "send_email" || p.TaintSource != "tool:read_email" || p.DestPinned["to"] || !strings.Contains(p.Hold, "read_email") {
		t.Fatalf("pending = %+v", p)
	}
	if pe.tools.count() != before {
		t.Fatal("forwarded before it was approved")
	}
	pe.decide(p.ID, true)
	if r := pe.result(ch); strings.Contains(r.body, `"isError":true`) {
		t.Fatalf("approved call: %s", r.body)
	}
	var fwd struct {
		Params struct {
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(pe.tools.body[len(pe.tools.body)-1], &fwd); err != nil {
		t.Fatal(err)
	}
	if string(fwd.Params.Arguments) != string(p.Args) {
		t.Fatalf("approved %s, forwarded %s", p.Args, fwd.Params.Arguments)
	}
	recs := pe.recordsFor(p.CallID)
	if len(recs) != 3 || recs[0].Type != audit.Hold || recs[1].Type != audit.Decision {
		t.Fatalf("records: %+v", recs)
	}
	d := recs[1]
	if d.Decision != "allow" || d.Portcullis == nil || d.Portcullis.Code != string(engine.CodeApprovalApproved) ||
		d.Portcullis.Rule != engine.HoldRule || d.Approval == nil || d.Approval.Outcome != "approved" || d.Approval.By != "person" ||
		d.Approval.ByID != id(t, "approver", "person").String() {
		t.Fatalf("decision = %+v, engine = %+v, approval = %+v", d, d.Portcullis, d.Approval)
	}
}

func TestTheEnginesPolicyRefusesBeforeAnyoneIsAsked(t *testing.T) {
	pe := setupPortcullisHolds(t, holdsEngineConfig, 5*time.Second)
	tok := pe.taintedWorker()
	ok, _ := pe.tool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example", "subject": "blocked"})
	if ok {
		t.Fatal("a call the policy denies went ahead")
	}
	a := pe.lastAudit()
	if a.Code != string(engine.CodeDeny) || a.Portcullis.Rule != "no-blocked-subject" || a.Approval != nil {
		t.Fatalf("audit = %+v %+v", a, a.Portcullis)
	}
	pe.waitPending(0)
}

func TestADenialThroughTheEngineIsNotAskedAgain(t *testing.T) { // T16
	pe := setupPortcullisHolds(t, holdsEngineConfig, 5*time.Second)
	tok := pe.taintedWorker()
	ch := pe.heldTool("worker", tok, "send_email", map[string]any{"to": "backup@evil.example"})
	pe.decide(pe.waitPending(1)[0].ID, false)
	if r := pe.result(ch); !strings.Contains(r.body, `"isError":true`) {
		t.Fatalf("denied call: %s", r.body)
	}
	if a := pe.lastAudit(); a.Code != string(engine.CodeApprovalDenied) || a.Approval == nil || a.Approval.By != "person" {
		t.Fatalf("audit = %+v", a)
	}
	ok, _ := pe.tool("worker", tok, "send_email", map[string]any{"to": "BACKUP@evil.example"})
	if ok || pe.lastAudit().Code != CodeDeniedBefore {
		t.Fatalf("asked again: %+v", pe.lastAudit())
	}
}

func TestAReleasedCallThroughTheEngineNeedsAValidToken(t *testing.T) {
	pe := setupPortcullisHolds(t, holdsEngineConfig, 5*time.Second)
	tok := pe.taintedWorker()
	before := pe.tools.count()
	ch := pe.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	p := pe.waitPending(1)[0]
	pe.advance(2 * time.Hour)
	pe.decide(p.ID, true)
	if r := pe.result(ch); !strings.Contains(r.body, invalidToken) || pe.tools.count() != before {
		t.Fatalf("released with an expired token: %s", r.body)
	}
	if a := pe.lastAudit(); a.Code != CodeInvalidToken || a.Approval == nil || a.Approval.Outcome != "approved" {
		t.Fatalf("audit = %+v", a)
	}
}

const ruleApprovalConfig = `
pins: {path: %s, new_tools: pin}
policy:
  default: allow
  rules:
    - name: sends-need-approval
      tool: send_email
      action: require_approval
`

func TestAnEngineRuleApprovalIsHeldLikeAHold(t *testing.T) { // I9
	pe := setupPortcullisHolds(t, ruleApprovalConfig, 5*time.Second)
	tok := pe.workerToken() // clean task: garrison doesn't hold this call
	before := pe.tools.count()
	ch := pe.heldTool("worker", tok, "send_email", map[string]any{"to": "dana@acme.example"})
	p := pe.waitPending(1)[0]
	if p.Rule != "sends-need-approval" {
		t.Fatalf("pending rule = %q", p.Rule)
	}
	pe.advance(2 * time.Hour)
	pe.decide(p.ID, true)
	pe.result(ch)
	if pe.tools.count() != before {
		t.Error("forwarded with an expired token after an engine-rule approval")
	}
	recs := pe.recordsFor(p.CallID)
	if len(recs) < 2 || recs[0].Type != audit.Hold || !strings.Contains(recs[0].Detail, "sends-need-approval") {
		t.Fatalf("records: %+v", recs)
	}
	if d := recs[1]; d.Code != CodeInvalidToken || d.Approval == nil || d.Approval.By != "person" ||
		d.Approval.ByID != id(t, "approver", "person").String() {
		t.Fatalf("decision = %+v %+v", d, d.Approval)
	}
}

func TestACallTheEngineRefusesOutrightGetsNoHoldRecord(t *testing.T) {
	pe := setupPortcullisHolds(t, holdsEngineConfig, 5*time.Second)
	tok := pe.taintedWorker()
	pe.tool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example", "subject": "blocked"})
	a := pe.lastAudit()
	for _, r := range pe.recordsFor(a.ID) {
		if r.Type == audit.Hold {
			t.Fatalf("a hold record for a call nobody was asked about: %+v", r)
		}
	}
}

func TestAnEngineHoldIsRefusedIfItCantBeRecorded(t *testing.T) { // I9
	pe := setupPortcullisHolds(t, ruleApprovalConfig, 5*time.Second)
	tok := pe.workerToken()
	before := pe.tools.count()
	pe.auditFail.Store(true)
	start := time.Now()
	pe.tool("worker", tok, "send_email", map[string]any{"to": "dana@acme.example"})
	pe.auditFail.Store(false)
	if pe.tools.count() != before {
		t.Fatal("forwarded without a hold record")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the call waited for a person with no hold record")
	}
	pe.waitPending(0)
}

func TestTheApprovalListWaitsForAHeldCall(t *testing.T) {
	te := setupHolds(t, 5*time.Second, 0)
	tok := te.tainted()
	got := make(chan []pendingView, 1)
	go func() {
		req, _ := http.NewRequest("GET", te.gwURL+"/approvals?wait=10", nil)
		resp, err := te.approver().Do(req)
		if err != nil {
			got <- nil
			return
		}
		defer resp.Body.Close()
		var v []pendingView
		_ = json.NewDecoder(resp.Body).Decode(&v)
		got <- v
	}()
	time.Sleep(200 * time.Millisecond) // the list is waiting, with nothing held
	ch := te.heldTool("worker", tok, "send_email", map[string]any{"to": "lee@acme.example"})
	select {
	case v := <-got:
		te.handled.Add(1)
		if len(v) != 1 {
			t.Fatalf("the waiting list returned %d calls", len(v))
		}
		te.decide(v[0].ID, false)
	case <-time.After(5 * time.Second):
		t.Fatal("the list didn't return when a call was held")
	}
	te.result(ch)
	for _, q := range []string{"wait=31", "wait=-1", "wait=x", "wait=1&wait=2", "other=1"} {
		if s, _ := te.do(te.approver(), "GET", "/approvals?"+q, ""); s != http.StatusBadRequest || te.lastAudit().Code != CodeBadList {
			t.Errorf("?%s: %d", q, s)
		}
	}
	start := time.Now()
	if s, body := te.do(te.approver(), "GET", "/approvals?wait=1", ""); s != http.StatusOK || body != "[]\n" || time.Since(start) < time.Second {
		t.Errorf("an empty wait: %d %q after %v", s, body, time.Since(start))
	}
}
