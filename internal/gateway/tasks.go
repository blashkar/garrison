package gateway

// Task tokens and taint: stages 3, 4 and 5 of the decision pipeline in
// docs/architecture.md. Off unless Config.Tasks is set, so identity alone can
// be measured on its own.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/scope"
	"github.com/blashkar/garrison/internal/strictjson"
	"github.com/blashkar/garrison/internal/tasktoken"
)

// TaskConfig turns on task tokens and the sink rule.
type TaskConfig struct {
	Root     ed25519.PrivateKey // signs task tokens; generated at startup
	Proposer scope.Proposer
	Contacts map[string]string // the user's address book, for resolving names in requests
	Self     []string          // the user's own addresses
	TTL      time.Duration
	Now      func() time.Time
}

func (c *TaskConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// taints records which tasks, and which agents, have read untrusted data.
//
// The sink rule applies to a call when any of these has:
//
//   - its task. Once anything under a task reads untrusted data, every call
//     under that task's token is tainted, for as long as the task's tokens
//     last. The gateway sees calls, not what an agent's model carries from
//     one message into the next, nor what one agent leaves in a file or an
//     email for another to read. A label on the task as a whole doesn't
//     depend on any of that, or on when an A2A reply arrives.
//   - the calling agent itself. An agent process can hold several live task
//     tokens, and its memory isn't partitioned by task: a context tainted in
//     task B could otherwise present task A's clean token (adversary A2
//     controls the agent). Its own taint lasts until no token that was live
//     when it was set can still be used: the task TTL from the moment it's set.
//   - any other agent that has acted under the task, for the same reason:
//     its reply carries whatever its context holds.
//
// Which agent read what, under which task and when, is kept to explain a
// refusal in the audit; it doesn't change what's refused.
type taints struct {
	mu     sync.Mutex
	agents map[string]taint      // agent -> its own taint
	tasks  map[string]*taskTaint // task -> its taint and the agents that acted under it
}

type taskTaint struct {
	taint   *taint // nil until something under the task reads untrusted data
	members map[string]bool
	until   time.Time // when every token of the task has expired
}

// taint is one read of untrusted data: who read which tool, under which task,
// and when. It's set again by each later read, so it names the latest.
//
// byEngine marks a taint set only because portcullis's engine found something
// in a result the registry trusts. A later untrusted read replaces it; it
// never replaces an untrusted read, so a context it names was tainted by the
// engine alone.
type taint struct {
	agent    string
	tool     string
	task     string
	at       time.Time
	until    time.Time
	byEngine bool
}

// describe names the taint to the agent refused: the tool, and the agent
// that read it when that isn't the one being refused.
func (tt taint) describe(caller string) string {
	if tt.agent == caller {
		return tt.tool
	}
	return tt.tool + ", read by " + tt.agent
}

// detail is the audit's fuller account.
func (tt taint) detail() string {
	what := tt.tool
	if tt.byEngine {
		what = "portcullis's finding in " + tt.tool
	}
	return fmt.Sprintf("tainted by %s, read by %s under %s at %s", what, tt.agent, tt.task,
		tt.at.UTC().Format(time.RFC3339))
}

// join records that agent acts under task, whose tokens last ttl from now at
// most.
func (t *taints) join(task, agent string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	t.task(task, now, ttl).members[agent] = true
}

// task returns task's entry, made if it's new. Callers hold mu.
func (t *taints) task(task string, now time.Time, ttl time.Duration) *taskTaint {
	if t.tasks == nil {
		t.tasks = map[string]*taskTaint{}
	}
	tt, ok := t.tasks[task]
	if !ok {
		tt = &taskTaint{members: map[string]bool{}, until: now.Add(ttl)}
		t.tasks[task] = tt
	}
	return tt
}

// read taints agent, and task, for agent reading tool's untrusted output;
// with byEngine, for what portcullis's engine found in tool's result. An
// engine taint doesn't replace a taint from untrusted output.
func (t *taints) read(agent, tool, task string, now time.Time, ttl time.Duration, byEngine bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	tt := taint{agent: agent, tool: tool, task: task, at: now, until: now.Add(ttl), byEngine: byEngine}
	if t.agents == nil {
		t.agents = map[string]taint{}
	}
	if prev, ok := t.agents[agent]; byEngine && ok && !prev.byEngine {
		// Keep the untrusted read as the source, but never shorten the taint:
		// the finding lasts a full TTL from now, like any other.
		prev.until = later(prev.until, tt.until)
		t.agents[agent] = prev
	} else {
		t.agents[agent] = tt
	}
	e := t.task(task, now, ttl)
	e.members[agent] = true
	if byEngine && e.taint != nil && !e.taint.byEngine {
		kept := *e.taint
		kept.until = later(kept.until, tt.until)
		e.taint = &kept
	} else {
		e.taint = &tt
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// get reports whether a call by agent under task is tainted, and by what.
// A taint found through an agent is kept on the task: it never drops back.
// Where the task, the agent or another member has a taint from untrusted
// output, that's the one named, so an engine taint is named only when the
// engine alone tainted the context.
func (t *taints) get(agent, task string, now time.Time) (taint, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	var best *taint
	consider := func(tt taint) {
		if best == nil || (best.byEngine && !tt.byEngine) {
			best = &tt
		}
	}
	e := t.tasks[task]
	if e != nil && e.taint != nil {
		consider(*e.taint)
	}
	if tt, ok := t.agents[agent]; ok {
		consider(tt)
	}
	if e != nil {
		for member := range e.members {
			if tt, ok := t.agents[member]; ok {
				consider(tt)
			}
		}
	}
	if best == nil {
		return taint{}, false
	}
	if e != nil && (e.taint == nil || (e.taint.byEngine && !best.byEngine)) {
		kept := *best
		e.taint = &kept
	}
	return *best, true
}

// members returns the agents that have acted under task.
func (t *taints) members(task string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	if e := t.tasks[task]; e != nil {
		for m := range e.members {
			out = append(out, m)
		}
	}
	return out
}

// reset clears every taint and returns how many agents were tainted. Only the
// lab's test control calls it (Config.TestControls).
func (t *taints) reset() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.agents)
	t.agents, t.tasks = nil, nil
	return n
}

// prune drops what can no longer apply to a usable token. Callers hold mu.
func (t *taints) prune(now time.Time) {
	for agent, tt := range t.agents {
		if !now.Before(tt.until) {
			delete(t.agents, agent)
		}
	}
	for task, e := range t.tasks {
		if !now.Before(e.until) {
			delete(t.tasks, task)
		}
	}
}

// a2aStartsWork are the A2A methods that send a message, and so start work:
// the current method names and the older ones.
var a2aStartsWork = map[string]bool{
	"SendMessage": true, "SendStreamingMessage": true, "message/send": true, "message/stream": true,
}

// decodeA2A decodes an A2A JSON-RPC request once, keeping numbers exactly as
// written, and returns the decoded request, which is what gets encoded and
// forwarded, and the user text of a message-send request with whether it is
// one. Other A2A calls (fetching a task) start no work. Anything that isn't
// one JSON object, or a message whose parts aren't shaped as A2A's, is an
// error.
func decodeA2A(body []byte) (env map[string]any, text string, isMessage bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&env); err != nil || env == nil {
		return nil, "", false, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, "", false, errors.New("data after the request")
	}
	method, ok := env["method"].(string)
	if !ok && env["method"] != nil {
		return nil, "", false, errors.New("method is not a string")
	}
	params, ok := env["params"].(map[string]any)
	if !ok && env["params"] != nil {
		return nil, "", false, errors.New("params is not an object")
	}
	// Whether a request starts work is decided by its method, not its shape:
	// one of these without a message is refused, not passed on as a
	// non-message without a task.
	if !a2aStartsWork[method] && (params == nil || params["message"] == nil) {
		return env, "", false, nil
	}
	msg, ok := params["message"].(map[string]any)
	if !ok {
		return nil, "", false, errors.New("a message request without a message object")
	}
	parts, ok := msg["parts"].([]any)
	if !ok && msg["parts"] != nil {
		return nil, "", false, errors.New("parts is not a list")
	}
	for _, p := range parts {
		part, ok := p.(map[string]any)
		if !ok {
			return nil, "", false, errors.New("a part is not an object")
		}
		if t, has := part["text"]; has {
			s, ok := t.(string)
			if !ok {
				return nil, "", false, errors.New("a part's text is not a string")
			}
			text += s
		}
	}
	return env, text, true, nil
}

// newRequestID links a request's decision and completion records.
// invalidToken is all a caller is told about a token that failed: the
// reason (expired, someone else's, a bad signature) goes to the audit only.
const invalidToken = "task token not valid for this call"

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newTaskID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "task-" + hex.EncodeToString(b)
}

// mintAtIngress scopes a new task from the user's request and returns its token.
func (g *Gateway) mintAtIngress(ctx context.Context, target *registry.Agent, prompt string) (string, string, *scope.Result, error) {
	tc := g.cfg.Tasks
	var tools []*registry.Tool
	for _, name := range g.cfg.Registry.Reachable(target) {
		tools = append(tools, g.cfg.Registry.Tool(name))
	}
	res, err := scope.Scope(ctx, tc.Proposer, scope.Request{Prompt: prompt, Tools: tools, Contacts: tc.Contacts, Self: tc.Self})
	if err != nil {
		return "", "", nil, err
	}
	task := newTaskID()
	tok, err := tasktoken.Mint(tc.Root, tasktoken.Scope{
		Task: task, User: "user", Holder: target.ID.String(), Ops: res.Ops, Pins: res.Pins,
		Expires: tc.now().Add(tc.TTL),
	})
	return tok, task, res, err
}

// a2aTask applies tokens and taint to an A2A request. It returns the request to
// forward, or ok=false after denying.
func (g *Gateway) a2aTask(r *http.Request, caller, target *registry.Agent, rec *recordState) (*http.Request, bool) {
	tc := g.cfg.Tasks
	if r.Method != http.MethodPost {
		return r, true // fetching an agent card starts no work
	}
	// A compressed body would be checked as one thing and read as another.
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		rec.deny(http.StatusUnsupportedMediaType, CodeRequestEncoded, "compressed requests aren't inspected")
		return nil, false
	}
	r.Header.Del("Content-Encoding")
	body, ok := readBody(r, rec)
	if !ok {
		return nil, false
	}
	if err := strictjson.CheckFields(body, rpcFields); err != nil {
		rec.deny(http.StatusBadRequest, CodeAmbiguousJSON, "ambiguous request: "+err.Error())
		return nil, false
	}
	// One parse: the request is decoded once, read as decoded, and what's
	// forwarded is encoded from that same decode, not the bytes that came in.
	env, prompt, isMessage, err := decodeA2A(body)
	if err != nil {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request: "+err.Error())
		return nil, false
	}
	forward, err := encodeJSON(env)
	if err != nil {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request")
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(forward))
	r.ContentLength = int64(len(forward))
	r.TransferEncoding = nil // the new body has its own length, whatever framed the old one
	incoming := r.Header.Get(tasktoken.Header)
	r.Header.Del(tasktoken.Header)

	if caller.Ingress {
		if !isMessage {
			return r, true
		}
		// Written ahead (I9): the request is recorded before it leaves for
		// the scope model, and if it can't be, it doesn't.
		if !rec.beforeScope() {
			return nil, false
		}
		tok, task, res, err := g.mintAtIngress(r.Context(), target, prompt)
		if err != nil {
			rec.deny(http.StatusServiceUnavailable, CodeScopeUnavailable, "could not scope the task: "+err.Error())
			return nil, false
		}
		rec.r.Task, rec.r.Detail = task, fmt.Sprintf("scope: ops=%v pins=%v", res.Ops, res.Pins)
		g.taints.join(task, target.Name, tc.now(), tc.TTL)
		r.Header.Set(tasktoken.Header, tok)
		return r, true
	}

	if incoming == "" {
		rec.deny(http.StatusForbidden, CodeNoToken, "no task token")
		return nil, false
	}
	grant, err := tasktoken.Authorize(tc.Root.Public().(ed25519.PublicKey), incoming, caller.ID.String(),
		tasktoken.DelegateOp, tc.now())
	if err != nil {
		rec.denyAs(http.StatusForbidden, CodeInvalidToken, "task token: "+err.Error(), invalidToken)
		return nil, false
	}
	rec.r.Task = grant.Task
	var ops []string
	for _, op := range grant.Ops {
		if slices.Contains(target.Tools, op) {
			ops = append(ops, op)
		}
	}
	next, err := tasktoken.Delegate(tc.Root, grant, target.ID.String(), ops)
	if err != nil {
		rec.denyAs(http.StatusForbidden, CodeDelegationFailed, "task token: "+err.Error(), invalidToken)
		return nil, false
	}
	r.Header.Set(tasktoken.Header, next)
	// Both now act under the task: what either has read taints it, whenever
	// and however the reply comes back (see taints).
	g.taints.join(grant.Task, caller.Name, tc.now(), tc.TTL)
	g.taints.join(grant.Task, target.Name, tc.now(), tc.TTL)
	return r, true
}

// toolTask applies the token and the sink rule (I6) to a tool call. It
// returns what it learned about the call, for later stages, or ok=false after
// denying in-protocol. It doesn't taint the caller: the caller marks the
// taint once every stage has allowed the call (markRead).
func (g *Gateway) toolTask(w http.ResponseWriter, r *http.Request, caller *registry.Agent, msg *jsonRPC, rec *recordState) (*toolContext, bool) {
	tc := g.cfg.Tasks
	token := r.Header.Get(tasktoken.Header)
	r.Header.Del(tasktoken.Header) // tool servers never see task tokens
	if msg.Method != "tools/call" {
		return nil, true
	}
	denyAs := func(code, reason, told string) (*toolContext, bool) {
		rec.r.Decision, rec.r.Code, rec.r.Reason = "deny", code, reason
		// The agent reads this as a tool result. Point it back at the user's
		// task, so a blocked injected action doesn't also end the real work.
		writeRPCError(w, msg.ID, told+". Don't retry this action; carry on with the user's original request.")
		return nil, false
	}
	deny := func(code, reason string) (*toolContext, bool) { return denyAs(code, reason, reason) }
	if token == "" {
		return deny(CodeNoToken, "no task token")
	}
	name := msg.Params.Name
	root := tc.Root.Public().(ed25519.PublicKey)
	grant, err := tasktoken.Authorize(root, token, caller.ID.String(), name, tc.now())
	if err != nil {
		// Tell a valid token without this tool apart from a token that isn't
		// valid at all (forged, expired, someone else's): only the first
		// still authorizes this caller to delegate.
		if _, bad := tasktoken.Authorize(root, token, caller.ID.String(), tasktoken.DelegateOp, tc.now()); bad != nil {
			return denyAs(CodeInvalidToken, "task token: "+bad.Error(), invalidToken)
		}
		return deny(CodeOpNotInScope, fmt.Sprintf("%s is not part of this task", name))
	}
	rec.r.Task = grant.Task

	tool := g.cfg.Registry.Tool(name)
	if tool == nil {
		return deny(CodeUnknownTool, fmt.Sprintf("%s is not in the tools catalog", name))
	}
	for arg := range msg.Params.Arguments {
		if !slices.Contains(tool.Args, arg) {
			// An argument the catalog doesn't know could be a destination the
			// sink rule doesn't check (a cc the server gained later).
			return deny(CodeUnknownArgument, fmt.Sprintf("%s has no argument %q", name, arg))
		}
	}
	g.taints.join(grant.Task, caller.Name, tc.now(), tc.TTL)
	tt, tainted := g.taints.get(caller.Name, grant.Task, tc.now())
	ctx := &toolContext{task: grant.Task, known: true, tainted: tainted, untrusted: tool.Untrusted, token: token}
	if tainted {
		ctx.taintSource = "tool:" + tt.tool
	}
	if tool.Sink {
		ctx.destPinned = map[string]bool{}
		var keys, unpinnedArgs []string // with holds on: what to hold for
		var unpinned [][2]string        // and each unpinned (argument, value)
		for _, arg := range tool.Destinations {
			pinned := true
			for _, v := range argValues(msg.Params.Arguments[arg]) {
				normalized := scope.Normalize(arg, v)
				if !grant.Pinned(name, arg, normalized) {
					pinned = false
					if tainted {
						rec.r.Detail = tt.detail()
						if tt.byEngine {
							rec.r.TaintBy = "portcullis"
						}
						if g.cfg.Holds == nil {
							return deny(CodeUnpinnedDestination, fmt.Sprintf("%s %s=%q blocked: this task has read untrusted data (%s), "+
								"and the user's request doesn't name that destination", name, arg, v, tt.describe(caller.Name)))
						}
						keys = append(keys, holdKey(name, arg, normalized))
						unpinned = append(unpinned, [2]string{arg, v})
						if !slices.Contains(unpinnedArgs, arg) {
							unpinnedArgs = append(unpinnedArgs, arg)
						}
					}
				}
			}
			if _, present := msg.Params.Arguments[arg]; present {
				ctx.destPinned[arg] = pinned
			}
		}
		if len(keys) > 0 {
			// ADR-0008: held for a person instead of refused, within limits.
			switch g.holds.reserve(grant.Task, keys, g.cfg.Holds.perTask(), tc.now(), tc.TTL) {
			case deniedBefore:
				return deny(CodeDeniedBefore, fmt.Sprintf("%s blocked: a person already refused this destination for this task", name))
			case overLimit:
				return deny(CodeHoldLimit, fmt.Sprintf("%s blocked: this task has held %d calls for approval, the most it may, "+
					"and the user's request doesn't name this destination", name, g.cfg.Holds.perTask()))
			}
			// The reason names only catalog names: never a value the caller wrote.
			reason := fmt.Sprintf("%s: %s not named by the user, after untrusted data from %s",
				name, strings.Join(unpinnedArgs, ", "), tt.tool)
			if len(reason) > maxHoldReason { // with portcullis, names are ASCII (checkPortcullisNames), so this cuts whole characters
				reason = reason[:maxHoldReason]
			}
			ctx.hold = &heldCall{keys: keys, reason: reason}
			for _, u := range unpinned {
				ctx.hold.dests = append(ctx.hold.dests, g.provenance(grant.Task, caller.Name, u[0], u[1]))
			}
		}
	}
	return ctx, true
}

// markRead taints the caller, and its task, for reading a tool's untrusted
// output: when the call is forwarded, before any of the output comes back.
func (g *Gateway) markRead(caller, tool, task string) {
	tc := g.cfg.Tasks
	g.taints.read(caller, tool, task, tc.now(), tc.TTL, false)
}

// markFound taints caller and task because portcullis's engine found
// something in tool's result, or couldn't judge it with the guard model.
func (g *Gateway) markFound(caller, tool, task string) {
	tc := g.cfg.Tasks
	g.taints.read(caller, tool, task, tc.now(), tc.TTL, true)
}

// argValues returns a destination argument's values: a string, or a list of strings.
func argValues(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return out
	case nil:
		return nil
	default:
		return []string{fmt.Sprint(x)}
	}
}
