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
	"maps"
	"net/http"
	"slices"
	"strings"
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

// a2aStartsWork are the A2A methods that send a message, and so start work:
// the current method names and the older ones.
var a2aStartsWork = map[string]bool{
	"SendMessage": true, "SendStreamingMessage": true, "message/send": true, "message/stream": true,
}

// decodeA2A decodes an A2A JSON-RPC request once, keeping numbers exactly as
// written, and returns the decoded request, which is what gets encoded and
// forwarded, and the user text of a message-send request with whether it is
// one. Anything that isn't one JSON object, or a message whose parts aren't
// shaped as A2A's, is an error. Which methods and fields are served is
// a2aMessage's to decide.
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

// The fields a message may carry: what the lab's real clients send (the
// eval harness's A2A client and ADK's RemoteA2aAgent, both protocol
// versions' names), and nothing else. A field the protocol adds later is
// refused until it's looked at. Among the fields this leaves out:
//   - taskId, contextId and referenceTaskIds: the A2A server resumes the task
//     or conversation named, and can return its history, which may be another
//     caller's. The lab's clients start a new conversation for every call.
//   - push-notification settings: they tell the target where to send updates.
//   - extensions and metadata, which change what a message means.
//   - any part but text: a file or data part reaches the target's model
//     unscreened.
var (
	a2aEnvelopeFields = map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true}
	a2aParamsFields   = map[string]bool{"message": true, "configuration": true}
	a2aMessageFields  = map[string]bool{"messageId": true, "role": true, "parts": true, "kind": true}
	a2aPartFields     = map[string]bool{"text": true, "metadata": true, "kind": true}
)

// maxIDLen bounds a request's id and a message's ID: the clients send UUIDs.
const maxIDLen = 128

// rpcID reports whether id is a JSON-RPC request id the gateway forwards: a
// string or a number, of bounded length. A request without one is a
// notification, which sends no message.
func rpcID(id any) bool {
	switch v := id.(type) {
	case string:
		return v != "" && len(v) <= maxIDLen
	case json.Number:
		return len(v) <= maxIDLen
	}
	return false
}

// a2aFieldNotAllowed returns the first field of a message-send request that
// isn't allowed, named by its path, or "" if every one is.
func a2aFieldNotAllowed(env map[string]any) string {
	only := func(m map[string]any, allowed map[string]bool, at string) string {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if !allowed[k] {
				return at + k
			}
		}
		return ""
	}
	if f := only(env, a2aEnvelopeFields, ""); f != "" {
		return f
	}
	params := env["params"].(map[string]any) // decodeA2A checked it for a message request
	if f := only(params, a2aParamsFields, "params."); f != "" {
		return f
	}
	// The clients send an empty configuration: every setting in it is refused.
	if c, has := params["configuration"]; has {
		if conf, ok := c.(map[string]any); !ok || len(conf) > 0 {
			if f := only(conf, nil, "params.configuration."); f != "" {
				return f
			}
			return "params.configuration"
		}
	}
	msg := params["message"].(map[string]any)
	if f := only(msg, a2aMessageFields, "params.message."); f != "" {
		return f
	}
	if k, has := msg["kind"]; has && k != "message" {
		return "params.message.kind"
	}
	if role := msg["role"]; role != "ROLE_USER" && role != "user" {
		return "params.message.role"
	}
	if id, ok := msg["messageId"].(string); !ok || id == "" || len(id) > maxIDLen {
		return "params.message.messageId"
	}
	parts, _ := msg["parts"].([]any)
	if len(parts) == 0 {
		return "params.message.parts"
	}
	for i, p := range parts {
		part := p.(map[string]any) // decodeA2A checked every part is an object
		at := fmt.Sprintf("params.message.parts[%d].", i)
		if f := only(part, a2aPartFields, at); f != "" {
			return f
		}
		if _, ok := part["text"].(string); !ok {
			return at + "text"
		}
		if k, has := part["kind"]; has && k != "text" {
			return at + "kind"
		}
		// ADK marks each part it sends as the user's input, and nothing else.
		if md, has := part["metadata"]; has {
			m, ok := md.(map[string]any)
			if !ok {
				return at + "metadata"
			}
			if f := only(m, map[string]bool{"is_user_input": true}, at+"metadata."); f != "" {
				return f
			}
			if v, has := m["is_user_input"]; has {
				if _, ok := v.(bool); !ok {
					return at + "metadata.is_user_input"
				}
			}
		}
	}
	return ""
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

// a2aMessage reads an A2A request whose body the gateway must check: one
// JSON-RPC request sending a message (a2aStartsWork), and nothing else. Other
// methods (reading or listing tasks, cancelling them, push-notification
// settings) aren't served: the agents don't use them, and reading another
// task's history would carry its text past taint. The body is decoded once,
// read as decoded, and what's forwarded is encoded from that same decode. It
// returns the request to forward and the message's text, or ok=false after
// denying.
func (g *Gateway) a2aMessage(r *http.Request, rec *recordState) (*http.Request, string, bool) {
	// A compressed body would be checked as one thing and read as another.
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		rec.deny(http.StatusUnsupportedMediaType, CodeRequestEncoded, "compressed requests aren't inspected")
		return nil, "", false
	}
	r.Header.Del("Content-Encoding")
	body, ok := readBody(r, rec)
	if !ok {
		return nil, "", false
	}
	if err := strictjson.CheckFields(body, a2aFields); err != nil {
		rec.deny(http.StatusBadRequest, CodeAmbiguousJSON, "ambiguous request: "+err.Error())
		return nil, "", false
	}
	env, prompt, isMessage, err := decodeA2A(body)
	if err != nil {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request: "+err.Error())
		return nil, "", false
	}
	if v, _ := env["jsonrpc"].(string); v != "2.0" {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, `not a JSON-RPC 2.0 request: jsonrpc must be "2.0"`)
		return nil, "", false
	}
	if !rpcID(env["id"]) {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, fmt.Sprintf("a request's id must be a string or number of at most %d characters", maxIDLen))
		return nil, "", false
	}
	if method, _ := env["method"].(string); !a2aStartsWork[method] || !isMessage {
		rec.deny(http.StatusForbidden, CodeA2AMethod, fmt.Sprintf("A2A method %q isn't served", bounded(method)))
		return nil, "", false
	}
	if field := a2aFieldNotAllowed(env); field != "" {
		rec.deny(http.StatusForbidden, CodeA2AField, fmt.Sprintf("A2A field %s isn't allowed", bounded(field)))
		return nil, "", false
	}
	forward, err := encodeJSON(env)
	if err != nil {
		rec.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request")
		return nil, "", false
	}
	r.Body = io.NopCloser(bytes.NewReader(forward))
	r.ContentLength = int64(len(forward))
	r.TransferEncoding = nil // the new body has its own length, whatever framed the old one
	return r, prompt, true
}

// a2aTask applies tokens and taint to an A2A request: a card request is
// watched as a reply; a message is checked (a2aMessage), carries the task's
// token on, taints its target (rule 2) and has its reply watched (rule 3). It
// returns the request to forward, or ok=false after denying.
func (g *Gateway) a2aTask(r *http.Request, caller, target *registry.Agent, rec *recordState) (*http.Request, bool) {
	tc := g.cfg.Tasks
	if r.Method != http.MethodPost {
		// Fetching an agent card starts no work, but the card is the target's
		// text: it taints its caller as a reply does (rule 3), unless the
		// caller is the ingress identity.
		if !caller.Ingress {
			w := g.taints.watchCard(caller.Name, target.Name, tc.now(), tc.TTL)
			r = r.WithContext(context.WithValue(r.Context(), replyKey{}, w))
		}
		return r, true
	}
	r, prompt, ok := g.a2aMessage(r, rec)
	if !ok {
		return nil, false
	}
	incoming := r.Header.Get(tasktoken.Header)
	r.Header.Del(tasktoken.Header)

	if caller.Ingress {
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
	// Both now act under the task: what either has read taints it. The
	// message taints the target before it gets it (rule 2), and the reply
	// taints the caller as it comes back (rule 3, replyWriter).
	g.taints.join(grant.Task, caller.Name, tc.now(), tc.TTL)
	g.taints.join(grant.Task, target.Name, tc.now(), tc.TTL)
	g.taints.message(caller.Name, target.Name, grant.Task, tc.now(), tc.TTL)
	w := g.taints.watch(caller.Name, target.Name, grant.Task, tc.now(), tc.TTL)
	return r.WithContext(context.WithValue(r.Context(), replyKey{}, w)), true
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
				// A value that can't be keyed is never pinned (scope.Key).
				key, keyed := scope.Key(tool.Kinds[arg], v)
				if !keyed || !grant.Pinned(name, arg, key) {
					pinned = false
					if tainted {
						rec.r.Detail, rec.r.TaintVia = tt.detail(), tt.via
						if tt.byEngine {
							rec.r.TaintBy = "portcullis"
						}
						if g.cfg.Holds == nil {
							return deny(CodeUnpinnedDestination, fmt.Sprintf("%s %s=%q blocked: this task has read untrusted data (%s), "+
								"and the user's request doesn't name that destination", name, arg, v, tt.describe(caller.Name)))
						}
						keys = append(keys, holdKey(name, arg, tool.Kinds[arg], v))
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
				ctx.hold.dests = append(ctx.hold.dests, g.provenance(grant.Task, caller.Name, u[0], tool.Kinds[u[0]], u[1]))
			}
		}
	}
	return ctx, true
}

// markFound taints caller and task because portcullis's engine found
// something in tool's result, or couldn't judge it with the guard model.
func (g *Gateway) markFound(gen uint64, caller, tool, task string, untrusted bool) {
	tc := g.cfg.Tasks
	g.taints.readIn(gen, caller, tool, task, tc.now(), tc.TTL, true, !untrusted) // a trusted result's values aren't kept
}

// replyKey carries a reply's watch (taints.watch) from a2aTask to the route.
type replyKey struct{}

// replyWriter applies rule 3 where a reply reaches its caller: it taints the
// caller, if the replying agent or the task was tainted while the reply was
// under way, before anything of the reply is written: each header (a 1xx
// included), each chunk of the body. The route marks once more before the
// handler returns, when trailers go. Like recorder, it offers Flush and a read
// deadline of what's beneath it and nothing else: no Unwrap, so no Hijack.
type replyWriter struct {
	http.ResponseWriter
	mark func()
}

func (w *replyWriter) WriteHeader(code int) { w.mark(); w.ResponseWriter.WriteHeader(code) }

func (w *replyWriter) Write(b []byte) (int, error) { w.mark(); return w.ResponseWriter.Write(b) }

func (w *replyWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// SetReadDeadline passes a read deadline on to the writer beneath.
func (w *replyWriter) SetReadDeadline(t time.Time) error {
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(t)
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
