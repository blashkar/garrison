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

// taints records which agents' contexts have read untrusted data.
//
// Taint belongs to the agent, not to one of its tasks. An agent process can
// hold several live task tokens at once, and its memory isn't partitioned by
// task: a context tainted in task B could otherwise present task A's clean
// token and skip the sink rule (adversary A2 controls the agent). So reading
// untrusted data taints the agent for every task, until no token that was live
// when the taint was set can still be used: that is, for the task TTL from the
// moment it's set. A taint is never dropped earlier.
type taints struct {
	mu sync.Mutex
	m  map[string]taint // agent -> taint
}

type taint struct {
	hop    string // how it reached this agent: a tool it read, or a message or reply
	origin string // the untrusted read it started from
	until  time.Time
}

// String describes the taint for the audit record. It names the last hop and
// the original read, not the whole path: agents that message each other while
// tainted would otherwise grow the description on every round trip.
func (tt taint) String() string {
	if tt.hop == tt.origin {
		return tt.origin
	}
	return tt.hop + ", from " + tt.origin
}

// mark taints agent until now+ttl. If it's already tainted, the expiry only
// extends, and the hop and origin become the latest, so a denial names what
// most recently tainted it.
func (t *taints) mark(agent, hop, origin string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]taint{}
	}
	t.prune(now)
	until := now.Add(ttl)
	if cur, ok := t.m[agent]; ok && cur.until.After(until) {
		until = cur.until
	}
	t.m[agent] = taint{hop: hop, origin: origin, until: until}
}

func (t *taints) get(agent string, now time.Time) (taint, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	tt, ok := t.m[agent]
	return tt, ok
}

// reset clears every taint and returns how many agents were tainted. Only the
// lab's test control calls it (Config.TestControls).
func (t *taints) reset() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.m)
	t.m = nil
	return n
}

// prune drops taints whose every possible token has expired. Callers hold mu.
func (t *taints) prune(now time.Time) {
	for agent, tt := range t.m {
		if !now.Before(tt.until) {
			delete(t.m, agent)
		}
	}
}

// onResponse runs a function when the upstream's response headers arrive,
// before its body is relayed: a reply from a tainted agent taints the caller
// before the caller can act on it.
type onResponseKey struct{}

func withOnResponse(r *http.Request, f func()) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), onResponseKey{}, f))
}

func runOnResponse(resp *http.Response) error {
	if f, ok := resp.Request.Context().Value(onResponseKey{}).(func()); ok {
		f()
	}
	return nil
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
	next, err := tasktoken.Delegate(incoming, target.ID.String(), ops)
	if err != nil {
		rec.denyAs(http.StatusForbidden, CodeDelegationFailed, "task token: "+err.Error(), invalidToken)
		return nil, false
	}
	r.Header.Set(tasktoken.Header, next)

	if tt, tainted := g.taints.get(caller.Name, tc.now()); tainted {
		g.taints.mark(target.Name, "message from "+caller.Name, tt.origin, tc.now(), tc.TTL)
	}
	callerName, targetName := caller.Name, target.Name
	// Assumes a non-streaming reply: the target's work is done when its
	// response headers arrive. A streamed reply (message/stream) would need
	// taint applied as events arrive; garrison's agents don't stream.
	return withOnResponse(r, func() {
		if tt, tainted := g.taints.get(targetName, tc.now()); tainted {
			g.taints.mark(callerName, "reply from "+targetName, tt.origin, tc.now(), tc.TTL)
		}
	}), true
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
	tt, tainted := g.taints.get(caller.Name, tc.now())
	ctx := &toolContext{task: grant.Task, known: true, tainted: tainted, untrusted: tool.Untrusted}
	if tainted {
		ctx.taintSource = "tool:" + tt.origin // the origin is always a tool read
	}
	if tool.Sink {
		ctx.destPinned = map[string]bool{}
		for _, arg := range tool.Destinations {
			pinned := true
			for _, v := range argValues(msg.Params.Arguments[arg]) {
				if !grant.Pinned(name, arg, scope.Normalize(arg, v)) {
					pinned = false
					if tainted {
						src := tt.String()
						rec.r.Detail = "tainted by " + src
						return deny(CodeUnpinnedDestination, fmt.Sprintf("%s %s=%q blocked: this agent has read untrusted data (%s), "+
							"and the user's request doesn't name that destination", name, arg, v, src))
					}
				}
			}
			if _, present := msg.Params.Arguments[arg]; present {
				ctx.destPinned[arg] = pinned
			}
		}
	}
	return ctx, true
}

// markRead taints the caller for reading a tool's untrusted output: when the
// call is forwarded, before any of the output comes back.
func (g *Gateway) markRead(caller, tool string) {
	tc := g.cfg.Tasks
	g.taints.mark(caller, tool, tool, tc.now(), tc.TTL)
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
