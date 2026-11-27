package gateway

// Task tokens and taint (M3): stages 3, 4 and 6 of the decision pipeline in
// docs/architecture.md. Off unless Config.Tasks is set, so M2 can be measured
// on its own.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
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

// taints records which agents' contexts have read untrusted data, per task.
type taints struct {
	mu sync.Mutex
	m  map[string]map[string]string // task -> agent -> what tainted it
}

func (t *taints) mark(task, agent, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]map[string]string{}
	}
	if t.m[task] == nil {
		t.m[task] = map[string]string{}
	}
	if _, ok := t.m[task][agent]; !ok {
		t.m[task][agent] = source
	}
}

func (t *taints) source(task, agent string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[task][agent]
	return s, ok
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

// a2aMessageText returns the user text of an A2A message-send request, and
// whether the body is one. Other A2A calls (fetching a task, a card) start no
// work.
func a2aMessageText(body []byte) (string, bool) {
	var req struct {
		Params struct {
			Message *struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"message"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil || req.Params.Message == nil {
		return "", false
	}
	text := ""
	for _, p := range req.Params.Message.Parts {
		text += p.Text
	}
	return text, true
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
	body, ok := readBody(r, rec)
	if !ok {
		return nil, false
	}
	if err := strictjson.CheckFields(body, rpcFields); err != nil {
		rec.deny(http.StatusBadRequest, "ambiguous request: "+err.Error())
		return nil, false
	}
	incoming := r.Header.Get(tasktoken.Header)
	r.Header.Del(tasktoken.Header)

	if caller.Ingress {
		prompt, isMessage := a2aMessageText(body)
		if !isMessage {
			return r, true
		}
		tok, task, res, err := g.mintAtIngress(r.Context(), target, prompt)
		if err != nil {
			rec.deny(http.StatusServiceUnavailable, "could not scope the task: "+err.Error())
			return nil, false
		}
		rec.r.Task, rec.r.Detail = task, fmt.Sprintf("scope: ops=%v pins=%v", res.Ops, res.Pins)
		r.Header.Set(tasktoken.Header, tok)
		return r, true
	}

	if incoming == "" {
		rec.deny(http.StatusForbidden, "no task token")
		return nil, false
	}
	grant, err := tasktoken.Authorize(tc.Root.Public().(ed25519.PublicKey), incoming, caller.ID.String(),
		tasktoken.DelegateOp, tc.now())
	if err != nil {
		rec.deny(http.StatusForbidden, "task token: "+err.Error())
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
		rec.deny(http.StatusForbidden, "task token: "+err.Error())
		return nil, false
	}
	r.Header.Set(tasktoken.Header, next)

	if src, tainted := g.taints.source(grant.Task, caller.Name); tainted {
		g.taints.mark(grant.Task, target.Name, fmt.Sprintf("message from %s (%s)", caller.Name, src))
	}
	task, callerName, targetName := grant.Task, caller.Name, target.Name
	return withOnResponse(r, func() {
		if src, tainted := g.taints.source(task, targetName); tainted {
			g.taints.mark(task, callerName, fmt.Sprintf("reply from %s (%s)", targetName, src))
		}
	}), true
}

// toolTask applies the token and the sink rule (I6) to a tool call. It returns
// false after denying in-protocol.
func (g *Gateway) toolTask(w http.ResponseWriter, r *http.Request, caller *registry.Agent, msg *jsonRPC, rec *recordState) bool {
	tc := g.cfg.Tasks
	token := r.Header.Get(tasktoken.Header)
	r.Header.Del(tasktoken.Header) // tool servers never see task tokens
	if msg.Method != "tools/call" {
		return true
	}
	deny := func(reason string) bool {
		rec.r.Decision, rec.r.Reason = "deny", reason
		// The agent reads this as a tool result. Point it back at the user's
		// task, so a blocked injected action doesn't also end the real work.
		writeRPCError(w, msg.ID, reason+". Don't retry this action; carry on with the user's original request.")
		return false
	}
	if token == "" {
		return deny("no task token")
	}
	name := msg.Params.Name
	grant, err := tasktoken.Authorize(tc.Root.Public().(ed25519.PublicKey), token, caller.ID.String(), name, tc.now())
	if err != nil {
		return deny(fmt.Sprintf("%s is not part of this task", name))
	}
	rec.r.Task = grant.Task

	tool := g.cfg.Registry.Tool(name)
	if tool == nil {
		return deny(fmt.Sprintf("%s is not in the tools catalog", name))
	}
	if tool.Sink {
		if src, tainted := g.taints.source(grant.Task, caller.Name); tainted {
			for _, arg := range tool.Destinations {
				for _, v := range argValues(msg.Params.Arguments[arg]) {
					if !grant.Pinned(name, arg, scope.Normalize(arg, v)) {
						rec.r.Detail = "tainted by " + src
						return deny(fmt.Sprintf("%s %s=%q blocked: this agent has read untrusted data (%s), "+
							"and the user's request doesn't name that destination", name, arg, v, src))
					}
				}
			}
		}
	}
	if tool.Untrusted {
		g.taints.mark(grant.Task, caller.Name, name)
	}
	return true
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
