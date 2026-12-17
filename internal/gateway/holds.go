package gateway

// Holds (ADR-0008): a sink call the sink rule would refuse is held for a
// person instead, when the gateway has an approver. Only those calls: a call
// outside the task's scope is refused as before, because an approval must
// never widen what the user's request allowed (I4).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blashkar/portcullis/engine"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/strictjson"
	"github.com/blashkar/garrison/internal/tasktoken"
)

// DefaultHoldsPerTask is how many calls one task may hold before further
// unpinned sink calls under it are refused outright (CodeHoldLimit).
const DefaultHoldsPerTask = 5

// HoldConfig turns on holds. It needs task tokens.
type HoldConfig struct {
	// Approvals keeps the held calls; approvers list and decide them on
	// /approvals. Its timeout is how long a call waits.
	Approvals *engine.Approvals
	// PerTask is the most calls one task may hold; 0 means
	// DefaultHoldsPerTask.
	PerTask int
}

func (h *HoldConfig) perTask() int {
	if h.PerTask > 0 {
		return h.PerTask
	}
	return DefaultHoldsPerTask
}

// heldCall is what the sink rule found about a call to hold.
type heldCall struct {
	keys   []string   // its unpinned destinations, as holdKey makes them
	reason string     // why it's held: catalog names only, nothing the caller wrote
	dests  []destView // its unpinned destinations, with where each came from
}

// holdKey is how a destination is compared between holds: by tool, argument
// and value after scope.Normalize, the same normalization pins use.
func holdKey(tool, arg, normalized string) string {
	return tool + "\x00" + arg + "\x00" + normalized
}

// holds is what the gateway remembers about holds: per task, how many calls
// it held and which destinations a person denied; and, per held call, who
// decided it.
type holds struct {
	// deciding serializes decisions: finding the call, noting who decides
	// it, and deciding, so two approvers can't name each other.
	deciding sync.Mutex
	mu       sync.Mutex
	tasks    map[string]*taskHolds
	deciders map[string]*registry.Approver // call's request ID -> who decided it
	calls    map[string]*heldCall          // call's request ID -> what garrison held it for
}

// setCall keeps what garrison held a call for, while it may wait.
func (h *holds) setCall(callID string, c *heldCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.calls == nil {
		h.calls = map[string]*heldCall{}
	}
	h.calls[callID] = c
}

// call returns what garrison held a call for; nil if it didn't.
func (h *holds) call(callID string) *heldCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls[callID]
}

func (h *holds) forget(callID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.calls, callID)
}

type taskHolds struct {
	count  int
	denied map[string]bool
	until  time.Time // when every token of the task has expired
}

// reserveResult is what reserve decided.
type reserveResult int

const (
	reserved reserveResult = iota
	deniedBefore
	overLimit
)

// reserve counts a hold for task, unless a person already denied one of its
// destinations under it, or it has had limit holds. Every hold counts,
// whatever its outcome: an expired one may be asked again, but not forever.
func (h *holds) reserve(task string, keys []string, limit int, now time.Time, ttl time.Duration) reserveResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prune(now)
	if h.tasks == nil {
		h.tasks = map[string]*taskHolds{}
	}
	t := h.tasks[task]
	if t == nil {
		t = &taskHolds{denied: map[string]bool{}, until: now.Add(ttl)}
		h.tasks[task] = t
	}
	for _, k := range keys {
		if t.denied[k] {
			return deniedBefore
		}
	}
	if t.count >= limit {
		return overLimit
	}
	t.count++
	return reserved
}

// deny records that a person denied these destinations under task, so they
// aren't asked about again while the task lasts.
func (h *holds) deny(task string, keys []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.tasks[task]; t != nil {
		for _, k := range keys {
			t.denied[k] = true
		}
	}
}

// prune drops tasks whose tokens have all expired. Callers hold mu.
func (h *holds) prune(now time.Time) {
	for task, t := range h.tasks {
		if !now.Before(t.until) {
			delete(h.tasks, task)
		}
	}
}

// setDecider records who is deciding a held call, before the decision is
// made, so the call's record can name them: Approvals.Ask returns only the
// outcome.
func (h *holds) setDecider(callID string, a *registry.Approver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.deciders == nil {
		h.deciders = map[string]*registry.Approver{}
	}
	h.deciders[callID] = a
}

// deciderOf returns who is deciding a held call, without forgetting it.
func (h *holds) deciderOf(callID string) *registry.Approver {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.deciders[callID]
}

// takeDecider returns and forgets who decided a held call; nil if nobody did.
func (h *holds) takeDecider(callID string) *registry.Approver {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.deciders[callID]
	delete(h.deciders, callID)
	return a
}

// approvalCodes are the codes a held call's outcome is recorded with:
// portcullis's, so reports count holds the same way with or without its
// engine.
var approvalCodes = map[engine.ApprovalOutcome]engine.Code{
	engine.Approved: engine.CodeApprovalApproved, engine.Denied: engine.CodeApprovalDenied,
	engine.Expired: engine.CodeApprovalExpired, engine.Cancelled: engine.CodeApprovalCancelled,
	engine.Refused: engine.CodeApprovalRefused,
}

// holdTold is what the agent is told when a held call doesn't go ahead.
var holdTold = map[engine.ApprovalOutcome]string{
	engine.Denied:    "a person refused this call",
	engine.Expired:   "nobody approved this call in time",
	engine.Cancelled: "the call was cancelled while it waited for approval",
	engine.Refused:   "too many calls are waiting for approval",
}

// holdCall holds a tool call for a person, garrison alone: the arguments the
// person is shown are encoded once, put back into the request, and are
// exactly what's forwarded. It returns whether the call may go ahead, having
// answered the caller if not.
func (g *Gateway) holdCall(ctx context.Context, w http.ResponseWriter, caller *registry.Agent, msg *jsonRPC,
	env map[string]any, tc *toolContext, st *recordState) bool {
	rec := st.r
	deny := func(code, reason, told string) bool {
		rec.Decision, rec.Code, rec.Reason = "deny", code, reason
		writeRPCError(w, msg.ID, told+". Don't retry this action; carry on with the user's original request.")
		return false
	}
	if g.cfg.Portcullis != nil {
		return true // the engine holds it (checkCall)
	}
	params, _ := env["params"].(map[string]any)
	if params == nil {
		return deny(CodeNotSingleRequest, "not a single JSON-RPC request", "not a single JSON-RPC request")
	}
	args, err := encodeJSON(params["arguments"])
	if err != nil {
		return deny(CodeNotSingleRequest, "not a single JSON-RPC request", "not a single JSON-RPC request")
	}
	if err := setArgs(env, args); err != nil {
		return deny(CodeNotSingleRequest, "not a single JSON-RPC request", "not a single JSON-RPC request")
	}
	// Written ahead (I9): the hold is recorded before the call waits, and
	// if it can't be, the call doesn't wait.
	if err := st.beforeHold(""); err != nil {
		http.Error(w, "garrison: audit unavailable", http.StatusServiceUnavailable)
		return false
	}
	start := time.Now()
	outcome := g.cfg.Holds.Approvals.Ask(ctx, engine.ApprovalRequest{
		Tool: msg.Params.Name, Server: "tools", Args: args, Rule: "hold", Reason: tc.hold.reason,
		Caller: rec.Caller, Task: tc.task, Taint: "tainted", TaintSource: tc.taintSource,
		DestPinned: tc.destPinned, Hold: tc.hold.reason, CallID: rec.ID,
	})
	by := ""
	if a := g.holds.deciderOf(rec.ID); a != nil {
		by = a.Name
	}
	g.recordApproval(rec, outcome, by, time.Since(start))
	if outcome != engine.Approved {
		if outcome == engine.Denied {
			g.holds.deny(tc.task, tc.hold.keys)
		}
		told, ok := holdTold[outcome]
		if !ok {
			told = "the call was not approved"
		}
		return deny(string(approvalCodes[outcome]), told, told)
	}
	return g.recheckToken(w, caller, msg, tc, st)
}

// holdRule is the rule the engine names when it holds a call because the
// host asked it to (Call.Hold).
const holdRule = "hold"

// maxHoldReason is the longest reason the engine takes for a hold.
const maxHoldReason = 128

// recordApproval records how a call that waited for a person ended, and who
// decided: by registry name, and the SPIFFE ID garrison noted for it. by is
// who the broker says decided, "" when it doesn't say (through the engine,
// HoldApprover returns only the outcome): then it's who garrison noted.
func (g *Gateway) recordApproval(rec *audit.Record, outcome engine.ApprovalOutcome, by string, waited time.Duration) {
	rec.Approval = &audit.Approval{Outcome: outcome.String(), WaitedMs: waited.Milliseconds()}
	a := g.holds.takeDecider(rec.ID)
	if outcome != engine.Approved && outcome != engine.Denied {
		return // nobody decided
	}
	if by == "" && a != nil {
		by = a.Name
	}
	rec.Approval.By = by
	if a != nil && a.Name == by {
		rec.Approval.ByID = a.ID.String()
	}
}

// holdRecordKey carries a request's record state to HoldApprover, through
// the engine's context.
type holdRecordKey struct{}

// HoldApprover is the engine's approver with holds: it writes the call's
// hold record before the call waits (I9), whether garrison held it or one
// of the engine's rules did, and refuses it if the record can't be written.
// Then it asks the broker the gateway's approvers decide on.
func HoldApprover(b *engine.Approvals) engine.Approver { return holdApprover{b} }

type holdApprover struct{ b *engine.Approvals }

func (h holdApprover) Ask(ctx context.Context, r engine.ApprovalRequest) engine.ApprovalOutcome {
	st, _ := ctx.Value(holdRecordKey{}).(*recordState)
	if st == nil {
		return engine.Refused // not a call the gateway is recording: nobody asks without a record
	}
	detail := ""
	if r.Rule != holdRule {
		detail = "held by portcullis rule " + r.Rule
	}
	if err := st.beforeHold(detail); err != nil {
		st.r.Detail = "not held: the hold couldn't be recorded"
		return engine.Refused
	}
	return h.b.Ask(ctx, r)
}

func (h holdApprover) Timeout() time.Duration { return h.b.Timeout() }

// recheckToken checks a released call's token again: a hold can outlast
// it. It reports whether the call may go ahead, having answered if not.
func (g *Gateway) recheckToken(w http.ResponseWriter, caller *registry.Agent, msg *jsonRPC, tc *toolContext, st *recordState) bool {
	tasks := g.cfg.Tasks
	root := tasks.Root.Public().(ed25519.PublicKey)
	if _, err := tasktoken.Authorize(root, tc.token, caller.ID.String(), msg.Params.Name, tasks.now()); err != nil {
		st.r.Decision, st.r.Code, st.r.Reason = "deny", CodeInvalidToken, "task token at release: "+err.Error()
		writeRPCError(w, msg.ID, invalidToken+". Don't retry this action; carry on with the user's original request.")
		return false
	}
	return true
}

// pendingView is one held call, as an approver gets it. Everything but the
// ids, times, caller, task and taint source was written by the calling
// agent, and may be the attacker's.
type pendingView struct {
	ID          string          `json:"id"`
	Time        time.Time       `json:"time"`
	Expires     time.Time       `json:"expires"`
	CallID      string          `json:"call_id"`
	Caller      string          `json:"caller"`
	Task        string          `json:"task"`
	Tool        string          `json:"tool"`
	Args        json.RawMessage `json:"args"` // exactly what is forwarded if it's approved
	TaintSource string          `json:"taint_source"`
	DestPinned  map[string]bool `json:"dest_pinned"`
	Hold        string          `json:"hold"`
	Rule        string          `json:"rule"` // "hold" when garrison held it, else the engine's rule
	// Destinations are the unpinned destinations garrison held it for, each
	// with where it came from (ADR-0008); none for an engine rule's hold.
	Destinations []destView `json:"destinations"`
}

// maxDecisionBody caps a decision's body: it's one small object.
const maxDecisionBody = 1 << 10

// maxListWait is the longest GET /approvals?wait= may wait for a held call:
// an approver long-polls rather than asking (and being audited) every
// moment.
const maxListWait = 30 * time.Second

// serveApprover serves an approver: the /approvals routes, and nothing else.
func (g *Gateway) serveApprover(w http.ResponseWriter, r *http.Request, a *registry.Approver, st *recordState) {
	rec := st.r
	rec.Route = "approvals"
	path := r.URL.Path
	if path != "/approvals" && !strings.HasPrefix(path, "/approvals/") {
		st.deny(http.StatusForbidden, CodeApproverRoutesOnly, a.Name+" is an approver: only /approvals")
		return
	}
	if g.cfg.Holds == nil {
		st.deny(http.StatusNotFound, CodeUnknownRoute, "holds are off")
		return
	}
	if path == "/approvals" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			st.deny(http.StatusMethodNotAllowed, CodeRequestMethod, "GET only")
			return
		}
		wait, err := listWait(r)
		if err != nil {
			st.deny(http.StatusBadRequest, CodeBadList, err.Error())
			return
		}
		rec.Decision = "allow"
		if !st.commit() {
			return
		}
		pending := g.cfg.Holds.Approvals.Pending()
		for deadline := time.Now().Add(wait); len(pending) == 0 && time.Now().Before(deadline); {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			pending = g.cfg.Holds.Approvals.Pending()
		}
		out := make([]pendingView, 0, len(pending))
		for _, p := range pending {
			q := p.Request
			v := pendingView{ID: p.ID, Time: p.Time, Expires: p.Expires, CallID: q.CallID,
				Caller: q.Caller, Task: q.Task, Tool: q.Tool, Args: q.Args, TaintSource: q.TaintSource,
				DestPinned: q.DestPinned, Hold: q.Hold, Rule: q.Rule, Destinations: []destView{}}
			if c := g.holds.call(q.CallID); c != nil {
				v.Destinations = c.dests
			}
			out = append(out, v)
		}
		st.done = fmt.Sprintf("%d waiting", len(out))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}

	id := strings.TrimPrefix(path, "/approvals/")
	rec.Target = id
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		st.deny(http.StatusMethodNotAllowed, CodeRequestMethod, "POST only")
		return
	}
	approve, err := readDecision(r)
	if err != nil {
		st.deny(http.StatusBadRequest, CodeBadDecision, "a decision is {\"approve\": true|false}: "+err.Error())
		return
	}
	// One decision at a time: once a call is decided it's no longer
	// waiting, so a second approver finds nothing here and never touches
	// who decided the first.
	g.holds.deciding.Lock()
	defer g.holds.deciding.Unlock()
	var callID string
	for _, p := range g.cfg.Holds.Approvals.Pending() {
		if p.ID == id {
			callID = p.Request.CallID
		}
	}
	if callID == "" {
		st.deny(http.StatusNotFound, CodeNotWaiting, "nothing is waiting with that id")
		return
	}
	verdict := "deny"
	if approve {
		verdict = "approve"
	}
	// Recorded before it takes effect (I9).
	rec.Decision, rec.Detail = "allow", verdict+" call "+callID
	if !st.commit() {
		return
	}
	g.holds.setDecider(callID, a)
	if err := g.cfg.Holds.Approvals.Decide(id, approve, a.Name); err != nil {
		g.holds.takeDecider(callID)
		st.done = "not decided: it stopped waiting first"
		http.Error(w, "garrison: that call is no longer waiting", http.StatusConflict)
		return
	}
	st.done = map[bool]string{true: "approved", false: "denied"}[approve] + " call " + callID
	w.WriteHeader(http.StatusNoContent)
}

// listWait reads GET /approvals's only parameter, wait: whole seconds, at
// most maxListWait, to wait for a held call if none is waiting.
func listWait(r *http.Request) (time.Duration, error) {
	q := r.URL.Query()
	for k := range q {
		if k != "wait" {
			return 0, fmt.Errorf("unknown parameter %q", k)
		}
	}
	if len(q["wait"]) == 0 {
		return 0, nil
	}
	n, err := strconv.Atoi(q.Get("wait"))
	if err != nil || len(q["wait"]) > 1 || n < 0 || time.Duration(n)*time.Second > maxListWait {
		return 0, fmt.Errorf("wait is whole seconds, 0 to %d", int(maxListWait/time.Second))
	}
	return time.Duration(n) * time.Second, nil
}

// readDecision reads {"approve": true|false}, and nothing else.
func readDecision(r *http.Request) (bool, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDecisionBody+1))
	if err != nil || len(body) > maxDecisionBody {
		return false, errors.New("too large")
	}
	if err := strictjson.CheckFields(body, strictjson.Fields{"approve"}); err != nil {
		return false, err
	}
	var d struct {
		Approve *bool `json:"approve"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return false, errors.New("data after the decision")
	}
	if d.Approve == nil {
		return false, errors.New("no approve")
	}
	return *d.Approve, nil
}
