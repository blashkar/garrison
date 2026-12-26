// Package gateway is garrison's policy enforcement point: every request from an
// agent, to a model, a tool or another agent, comes through here over mutual
// TLS, and is allowed or denied by who sent it.
//
// With identity only, it decides on identity and the registry alone (I2, I3,
// I8, I9). Task tokens and taint add further stages to the same pipeline.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/scope"
	"github.com/blashkar/garrison/internal/serve"
	"github.com/blashkar/garrison/internal/strictjson"
	"github.com/blashkar/garrison/internal/tasktoken"
)

// maxToolBody caps an MCP request the gateway reads to inspect, matching the
// MCP SDK's own default limit.
const maxToolBody = 4 << 20

// Config is what the gateway needs besides the registry.
type Config struct {
	Registry *registry.Registry
	Audit    *audit.Log
	// AgentTLS returns the client TLS config for connecting to an agent's
	// sidecar, authorizing exactly that agent's SPIFFE ID.
	AgentTLS func(id spiffeid.ID) *tls.Config
	// ModelHeaders are added to every model request: the credentials agents
	// never see (I3). Empty for a local Ollama.
	ModelHeaders map[string]string
	// ModelMaxBody is the largest model request body the gateway reads to
	// check; a larger one is refused. 0 means DefaultModelMaxBody.
	ModelMaxBody int
	// ModelMaxCalls is how many model calls may be in flight at once, from
	// all agents, from the start of their check to the end of the model's
	// reply; more are refused. 0 means DefaultModelMaxCalls.
	ModelMaxCalls int
	// ModelMaxCallsPerAgent is how many of those one agent may hold, so no
	// agent can use up the others' share. 0 means DefaultModelMaxCallsPerAgent.
	// Times the number of agents with models, it may not exceed ModelMaxCalls.
	ModelMaxCallsPerAgent int
	// ModelWait is how long a model call waits for one of its agent's slots
	// before it's refused; ModelMaxWaitingPerAgent how many of an agent's
	// calls may wait at once. 0 means the defaults.
	ModelWait               time.Duration
	ModelMaxWaitingPerAgent int
	// Tasks turns on task tokens and the sink rule. Nil: identity and
	// registry only.
	Tasks *TaskConfig
	// TestControls serves POST /test/reset-taint, which clears every agent's
	// taint, and what agents read for provenance, to the ingress identity only, so lab evals can start each run
	// from the same clean state. Off in any real deployment: taint must
	// never be dropped early (see taints).
	TestControls bool
	// Portcullis runs portcullis's engine on tool calls, results and
	// listings, after garrison's own checks. Nil: garrison alone.
	Portcullis *PortcullisConfig
	// Holds holds a sink call the sink rule would refuse for a person's
	// approval instead (ADR-0008). Nil: such calls are refused.
	Holds *HoldConfig
}

// Gateway is an http.Handler. Serve it behind a TLS listener that requires and
// verifies client certificates; the handler checks again and fails closed if
// it finds none.
type Gateway struct {
	cfg   Config
	model *httputil.ReverseProxy
	// modelCalls bounds the model calls in flight, and so the memory their
	// bodies hold, in all and per agent.
	modelCalls *slots
	tools      *httputil.ReverseProxy
	agents     map[string]*httputil.ReverseProxy
	taints     taints
	// offered is the tools portcullis offered on the latest listing.
	offered offered
	holds   holds
	seen    seen // with holds: emails and URLs in untrusted results, per task
}

// New builds a gateway from a validated registry.
func New(cfg Config) (*Gateway, error) {
	g := &Gateway{cfg: cfg, agents: map[string]*httputil.ReverseProxy{}}
	if g.cfg.ModelMaxBody == 0 {
		g.cfg.ModelMaxBody = DefaultModelMaxBody
	}
	if g.cfg.ModelMaxCalls == 0 {
		g.cfg.ModelMaxCalls = DefaultModelMaxCalls
	}
	if g.cfg.ModelMaxCallsPerAgent == 0 {
		g.cfg.ModelMaxCallsPerAgent = DefaultModelMaxCallsPerAgent
	}
	if g.cfg.ModelWait == 0 {
		g.cfg.ModelWait = DefaultModelWait
	}
	if g.cfg.ModelMaxWaitingPerAgent == 0 {
		g.cfg.ModelMaxWaitingPerAgent = DefaultModelMaxWaitingPerAgent
	}
	if g.cfg.ModelMaxBody < 0 || g.cfg.ModelMaxCalls < 0 || g.cfg.ModelMaxCallsPerAgent < 0 ||
		g.cfg.ModelWait < 0 || g.cfg.ModelMaxWaitingPerAgent < 0 {
		return nil, errors.New("model limits must be positive")
	}
	if tc := cfg.Tasks; tc != nil {
		// An address with no key could never be pinned or recognised: the
		// user would find their own address, or a contact's, refused.
		for _, a := range tc.Self {
			if _, ok := scope.Key(registry.KindEmail, a); !ok {
				return nil, fmt.Errorf("the user's address %q isn't one bare email address (see ADR-0010)", a)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(tc.Contacts)) {
			if _, ok := scope.Key(registry.KindEmail, tc.Contacts[name]); !ok {
				return nil, fmt.Errorf("contact %q: %q isn't one bare email address (see ADR-0010)", name, tc.Contacts[name])
			}
		}
	}
	withModels := 0
	for _, name := range cfg.Registry.Names() {
		if len(cfg.Registry.ByName(name).Models) > 0 {
			withModels++
		}
	}
	// Every agent's share must fit in the total, or one agent's calls could
	// still wait on the others'.
	if withModels*g.cfg.ModelMaxCallsPerAgent > g.cfg.ModelMaxCalls {
		return nil, fmt.Errorf("%d agents with models at %d calls each need -model-max-calls of at least %d, not %d",
			withModels, g.cfg.ModelMaxCallsPerAgent, withModels*g.cfg.ModelMaxCallsPerAgent, g.cfg.ModelMaxCalls)
	}
	g.modelCalls = &slots{perAgent: g.cfg.ModelMaxCallsPerAgent, maxWaiting: g.cfg.ModelMaxWaitingPerAgent,
		wait: g.cfg.ModelWait, agents: map[string]*agentSlots{}}
	g.taints.ingress = map[string]bool{}
	for _, name := range cfg.Registry.Names() {
		if cfg.Registry.ByName(name).Ingress {
			g.taints.ingress[name] = true // stands in for the user: never tainted (ADR-0009)
		}
	}
	if cfg.Tasks != nil && !cfg.Registry.HasCatalog() {
		return nil, errors.New("task tokens need a tools catalog in the registry")
	}
	if cfg.Tasks != nil && cfg.Tasks.TTL <= 0 {
		return nil, errors.New("task tokens need a positive TTL") // taint lasts one TTL
	}
	if h := cfg.Holds; h != nil {
		if cfg.Tasks == nil {
			return nil, errors.New("holds need task tokens: only the sink rule holds calls")
		}
		if h.Approvals == nil {
			return nil, errors.New("holds need an approvals broker")
		}
		if !cfg.Registry.HasApprovers() {
			return nil, errors.New("holds need an approver in the registry: nobody could decide a held call")
		}
		if cfg.Portcullis != nil && cfg.Portcullis.Approvals != h.Approvals {
			return nil, errors.New("with holds, portcullis's engine must be opened with the holds' approvals broker as its approver")
		}
	}
	if p := cfg.Portcullis; p != nil {
		if p.Engine == nil || p.Server == "" {
			return nil, errors.New("portcullis needs an engine and a server name")
		}
		if err := checkPortcullisNames(cfg.Registry); err != nil {
			return nil, err
		}
	}
	var err error
	if g.model, err = proxyTo(cfg.Registry.ModelURL, "/model", nil); err != nil {
		return nil, fmt.Errorf("model upstream: %w", err)
	}
	if g.tools, err = proxyTo(cfg.Registry.ToolsURL, "", nil); err != nil {
		return nil, fmt.Errorf("tools upstream: %w", err)
	}
	// Every tool response is read whole, checked and re-encoded before an
	// agent gets any of it (screenToolResponse), so nothing streams.
	g.tools.ModifyResponse = func(resp *http.Response) error {
		if err := serve.RefuseSwitch(resp); err != nil {
			return err
		}
		return g.screenToolResponse(resp)
	}
	g.tools.FlushInterval = 0
	for _, name := range cfg.Registry.Names() {
		a := cfg.Registry.ByName(name)
		if a.Inbound == "" {
			continue
		}
		tr := &http.Transport{TLSClientConfig: cfg.AgentTLS(a.ID), ForceAttemptHTTP2: true}
		if g.agents[name], err = proxyTo(a.Inbound, "/a2a/"+name, tr); err != nil {
			return nil, fmt.Errorf("agent %q inbound: %w", name, err)
		}
	}
	return g, nil
}

// modelCall is one call agents may make on the model route: the top-level
// fields its body may have, the one that names the model, and the option
// keys allowed inside "options".
type modelCall struct {
	modelField string   // "" for a call without a body
	fields     []string // every top-level field allowed
	options    []string // keys allowed inside "options"; none today
}

// modelCalls is all an agent may do on the model route: exactly what the
// agents' model client (LiteLLM's ollama_chat) sends, recorded in
// deploy/garrison/model-calls.json, which a test checks this list against.
// Chat; read a model's details, which LiteLLM asks by
// "name" before it chats; and the server's version, for the identity probe.
// Creating, copying, deleting, pulling and pushing models aren't here: they
// change what a trusted component (the scope model) runs, or reach a
// registry of the caller's choosing. Nor are keep_alive or any option such
// as num_ctx: the agents never send them, and they'd let an agent pin,
// evict or size models on a shared server.
var modelCalls = map[string]modelCall{
	"POST /api/chat":   {modelField: "model", fields: []string{"messages", "model", "options", "stream", "think", "tools"}},
	"POST /api/show":   {modelField: "name", fields: []string{"name"}},
	"GET /api/version": {},
}

// DefaultModelMaxBody is the default cap on a model request body. A chat
// request carries the whole conversation, so the cap follows from the
// largest context a model is given: 262,144 tokens (the largest the lab's
// models offer) at about 4 bytes of text a token is 1 MiB; doubled for JSON
// escaping and non-ASCII text that takes more bytes than tokens, plus 1 MiB
// for tool definitions and message structure, that's 3 MiB, rounded up to
// 4 MiB. Set ModelMaxBody (-model-max-body) for models with longer contexts.
const DefaultModelMaxBody = 4 << 20

// DefaultModelMaxCalls is the default number of model calls in flight at
// once. A call holds its body from its check until the model's reply ends:
// checking a body at the 4 MiB cap peaks at 40-46 MiB, the test's client and
// fake model server included (read, decoded, re-encoded; TestModelBodyMemory),
// and the call then keeps its encoded body, at most 4 MiB. So 8 calls stay
// under about 370 MiB, within a 512 MiB budget for the gateway. Lower it, or
// ModelMaxBody, for a smaller budget.
const DefaultModelMaxCalls = 8

// DefaultModelMaxCallsPerAgent is how many of those one agent may hold by
// default. An agent makes its model calls one at a time within a task, so
// this is the number of tasks it can be thinking in at once. A model server
// works on a few requests at a time and queues the rest, so a third call
// would mostly wait there anyway. With the lab's four agents with models,
// 2 each fills the total of 8.
const DefaultModelMaxCallsPerAgent = 2

// DefaultModelWait is how long a model call waits for its agent's slot. It
// waits before its body is read, holding almost nothing; a model reply in
// the lab takes seconds to a minute, so two minutes lets an agent's next call
// follow one that's finishing, and still refuses one stuck behind a stall.
const DefaultModelWait = 2 * time.Minute

// DefaultModelMaxWaitingPerAgent bounds the calls of one agent waiting at once.
const DefaultModelMaxWaitingPerAgent = 4

// slots counts each agent's model calls in flight. A call over its agent's
// share waits, for a bounded time and in a bounded line, then is refused.
// Agents never wait on each other: New makes sure every agent's share fits
// in the total.
type slots struct {
	perAgent, maxWaiting int
	wait                 time.Duration
	mu                   sync.Mutex
	agents               map[string]*agentSlots
}

type agentSlots struct {
	held    chan struct{} // one entry per call in flight
	waiting int
}

func (s *slots) agent(name string) *agentSlots {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[name]
	if !ok {
		a = &agentSlots{held: make(chan struct{}, s.perAgent)}
		s.agents[name] = a
	}
	return a
}

// take reserves one of agent's slots, waiting up to s.wait, or reports why
// it can't.
func (s *slots) take(ctx context.Context, agent string) (ok bool, why string) {
	a := s.agent(agent)
	select {
	case a.held <- struct{}{}:
		return true, ""
	default:
	}
	s.mu.Lock()
	if a.waiting >= s.maxWaiting {
		s.mu.Unlock()
		return false, fmt.Sprintf("this agent already has %d model calls in flight and %d waiting", s.perAgent, s.maxWaiting)
	}
	a.waiting++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); a.waiting--; s.mu.Unlock() }()
	timer := time.NewTimer(s.wait)
	defer timer.Stop()
	select {
	case a.held <- struct{}{}:
		return true, ""
	case <-timer.C:
		return false, fmt.Sprintf("this agent's %d model calls in flight didn't end within %s", s.perAgent, s.wait)
	case <-ctx.Done():
		return false, "the caller gave up waiting"
	}
}

func (s *slots) give(agent string) { <-s.agent(agent).held }

// minBodyRate is the slowest a request body may arrive, and bodyReadBase the
// time allowed on top: a body must be read within bodyReadBase + its limit
// at minBodyRate, or it's refused. A caller trickling a body can't hold a
// connection, a goroutine and its memory for longer.
// vars only so tests can shorten the deadline
var (
	minBodyRate  = 64 << 10 // bytes a second
	bodyReadBase = 5 * time.Second
)

// readBody reads at most max bytes of r's body, within a deadline sized from
// max. Only a complete read clears the deadline (so a long reply isn't cut)
// and marks the body read. On any failure the deadline stays, and the answer
// closes the connection (recorder.WriteHeader), so nothing waits on the rest
// of the body: not the server draining it, not the caller.
func (s *recordState) readBody(r *http.Request, max int) ([]byte, error) {
	rc := http.NewResponseController(s.w)
	size := max // a declared length below the limit sets a shorter deadline
	if r.ContentLength >= 0 && r.ContentLength < int64(max) {
		size = int(r.ContentLength)
	}
	if err := rc.SetReadDeadline(time.Now().Add(bodyReadBase + time.Duration(size)*time.Second/time.Duration(minBodyRate))); err != nil {
		return nil, fmt.Errorf("the read can't be bounded: %w", err) // fail closed
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > max {
		return nil, errTooLarge
	}
	_ = rc.SetReadDeadline(time.Time{})
	s.unread = false
	return body, nil
}

var errTooLarge = errors.New("too large")

// readFailed denies a request whose body couldn't be read: too large, or not
// in time.
func readFailed(rec *recordState, err error, what string) {
	if errors.Is(err, errTooLarge) {
		rec.deny(http.StatusRequestEntityTooLarge, CodeRequestTooLarge, what)
		return
	}
	rec.deny(http.StatusRequestTimeout, CodeBodyUnreadable, "the request body wasn't read in time, or couldn't be read")
}

// clip bounds a caller-written value (a path, a model name) for the audit,
// as refused destinations are (bounded).
func clip(s string) string { return bounded(s).(string) }

// checkModel allows only modelCalls, with only their fields, and only for a
// model in the caller's registry entry. Nothing is cleaned: a request that
// doesn't match exactly is refused. A body is decoded once, and what's
// forwarded is encoded from that decode. It returns the request to forward,
// or ok=false after denying.
func (g *Gateway) checkModel(r *http.Request, agent *registry.Agent, rec *recordState) (*http.Request, bool) {
	rec.r.Method = clip(r.Method + " " + r.RequestURI) // as received, for the audit
	refuse := func(status int, code, reason string) (*http.Request, bool) {
		rec.deny(status, code, reason)
		return nil, false
	}
	// The path as decoded is what's matched and what's forwarded; an encoded
	// form, a query, or a path that only cleans to an allowed one, is refused.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return refuse(http.StatusForbidden, CodeModelRoute, "the model route takes plain paths without a query")
	}
	call, ok := modelCalls[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/model")]
	if !ok {
		return refuse(http.StatusForbidden, CodeModelRoute, r.Method+" "+clip(r.URL.Path)+" isn't served on the model route")
	}
	if call.modelField == "" {
		// Nothing is cleaned: a body on a call that has none is refused.
		if r.ContentLength > 0 {
			return refuse(http.StatusBadRequest, CodeModelRequest, "this call takes no body")
		}
		if r.ContentLength < 0 { // chunked: read one byte to see
			b, err := rec.readBody(r, 0)
			if err != nil || len(b) > 0 {
				return refuse(http.StatusBadRequest, CodeModelRequest, "this call takes no body")
			}
		}
		r.Body, r.ContentLength = http.NoBody, 0
		return r, true
	}
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return refuse(http.StatusUnsupportedMediaType, CodeRequestEncoded, "compressed requests aren't inspected")
	}
	r.Header.Del("Content-Encoding")
	max := g.cfg.ModelMaxBody
	if r.ContentLength > int64(max) {
		return refuse(http.StatusRequestEntityTooLarge, CodeRequestTooLarge,
			fmt.Sprintf("model requests over %d bytes aren't inspected", max))
	}
	body, err := rec.readBody(r, max)
	if err != nil {
		readFailed(rec, err, fmt.Sprintf("model requests over %d bytes aren't inspected", max))
		return nil, false
	}
	// Ollama decodes with encoding/json, which matches keys regardless of
	// case: "Model" beside "model" would be two models to two parsers.
	if err := strictjson.Check(body); err != nil {
		return refuse(http.StatusBadRequest, CodeAmbiguousJSON, "ambiguous request: "+err.Error())
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil || req == nil {
		return refuse(http.StatusBadRequest, CodeModelRequest, "not one JSON object")
	}
	for k := range req {
		if !slices.Contains(call.fields, k) {
			return refuse(http.StatusBadRequest, CodeModelRequest, fmt.Sprintf("field %q isn't allowed on this call", clip(k)))
		}
	}
	if opts, has := req["options"]; has {
		o, ok := opts.(map[string]any)
		if !ok {
			return refuse(http.StatusBadRequest, CodeModelRequest, "options isn't an object")
		}
		for k := range o {
			if !slices.Contains(call.options, k) {
				return refuse(http.StatusBadRequest, CodeModelRequest, fmt.Sprintf("option %q isn't allowed", clip(k)))
			}
		}
	}
	for _, k := range []string{"stream", "think"} {
		if v, has := req[k]; has {
			if _, ok := v.(bool); !ok {
				return refuse(http.StatusBadRequest, CodeModelRequest, k+" isn't true or false")
			}
		}
	}
	model, _ := req[call.modelField].(string)
	rec.r.Target = clip(model)
	if model == "" || !agent.MayUseModel(model) {
		return refuse(http.StatusForbidden, CodeModelNotListed, fmt.Sprintf("model %q isn't one this agent may use", clip(model)))
	}
	forward, err := encodeJSON(req)
	if err != nil {
		return refuse(http.StatusBadRequest, CodeModelRequest, "not one JSON object")
	}
	r.Body = io.NopCloser(bytes.NewReader(forward))
	r.ContentLength = int64(len(forward))
	r.TransferEncoding = nil
	return r, true
}

// proxyTo returns a reverse proxy to upstream that strips prefix from the path.
func proxyTo(upstream, prefix string, tr http.RoundTripper) (*httputil.ReverseProxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q", upstream)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, prefix)
			if pr.Out.URL.Path == "" {
				pr.Out.URL.Path = "/"
			}
			pr.Out.URL.RawPath = ""
			pr.SetURL(u) // joins u's path with the stripped path and sets the Host
		},
		Transport:      tr,
		FlushInterval:  -1,                 // stream SSE and chunked responses as they come
		ModifyResponse: serve.RefuseSwitch, // no upstream turns a call into a raw tunnel
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("upstream failed", "url", upstream, "err", err)
			http.Error(w, "garrison: upstream unavailable", http.StatusBadGateway)
		},
	}, nil
}

// recordState is the audit record being built for one request, with the
// response writer, so any stage can deny.
type recordState struct {
	r *audit.Record
	w http.ResponseWriter
	// commit writes the decision record before anything is forwarded, and
	// reports whether it may go ahead.
	commit    func() bool
	committed bool
	// beforeScope writes a scope record before the user's request goes to
	// the scope model, and reports whether it may go.
	beforeScope func() bool
	// beforeHold writes a hold record before a call waits for a person,
	// with detail if given. If it fails, the call mustn't wait; the caller
	// answers.
	beforeHold func(detail string) error
	// unread: the request has a body the gateway hasn't read whole. An
	// answer given before it's read or forwarded closes the connection.
	unread bool
	// done is added to the completion record: what a forwarded request did.
	done string
	// seen is what an untrusted read did to the store of values read, for
	// its completion record (seen.record).
	seen string
	// engine is portcullis's decision on the response, for the completion.
	engine *audit.Engine
}

func (s *recordState) deny(status int, code, reason string) {
	s.denyAs(status, code, reason, reason)
}

// denyAs records reason but tells the caller only told: for when the reason
// holds detail the caller shouldn't get, such as why a token failed.
func (s *recordState) denyAs(status int, code, reason, told string) {
	s.r.Decision, s.r.Code, s.r.Reason = "deny", code, reason
	http.Error(s.w, "garrison: "+told, status)
}

// readBody reads a request body the gateway must inspect and puts it back for
// forwarding. Too large to inspect is a denial (I8).
func readBody(r *http.Request, rec *recordState) ([]byte, bool) {
	body, err := rec.readBody(r, maxToolBody)
	if err != nil {
		readFailed(rec, err, "request too large to inspect")
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return body, true
}

// recorder captures the status code for the audit record. It also closes
// the connection after any answer given while the request's body is unread
// and the request wasn't forwarded: otherwise the server would wait to drain
// the rest of a body the caller may trickle, or never send.
type recorder struct {
	http.ResponseWriter
	status      int
	st          *recordState
	wroteHeader bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.wroteHeader = true
		if r.st != nil && r.st.unread && !r.st.committed {
			// The server would read what's left of the body before answering
			// (net/http drains up to 256 KiB to reuse the connection): end
			// the read now, so the answer goes at once, and close.
			r.Header().Set("Connection", "close")
			_ = http.NewResponseController(r.ResponseWriter).SetReadDeadline(time.Now())
		}
	}
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(b)
}

// SetReadDeadline lets http.ResponseController set the connection's read
// deadline (request bodies). recorder exposes only this and Flush of what's
// beneath it, never a general Unwrap: that would let a handler, such as a
// reverse proxy answering a switch of protocols, take over the connection
// (Hijack) and pass bytes nothing checks.
func (r *recorder) SetReadDeadline(t time.Time) error {
	return http.NewResponseController(r.ResponseWriter).SetReadDeadline(t)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := audit.Record{ID: newRequestID(), Type: audit.Decision, Time: start.UTC(), Route: "unknown"}
	rw := &recorder{ResponseWriter: w, status: http.StatusOK}
	st := &recordState{r: &rec, w: rw, unread: r.ContentLength != 0}
	rw.st = st
	// Write ahead (I9): the decision is recorded before anything is
	// forwarded, and if it can't be, nothing is.
	st.commit = func() bool {
		rec.Millis = time.Since(start).Milliseconds()
		if err := g.cfg.Audit.Write(rec); err != nil {
			slog.Error("audit write failed; refusing the request", "err", err)
			http.Error(rw, "garrison: audit unavailable", http.StatusServiceUnavailable)
			return false
		}
		st.committed = true
		return true
	}
	st.beforeScope = func() bool {
		r := audit.Record{ID: rec.ID, Type: audit.Scope, Time: time.Now().UTC(), Caller: rec.Caller,
			Route: rec.Route, Target: rec.Target, Detail: "the user's request goes to the scope model"}
		if err := g.cfg.Audit.Write(r); err != nil {
			slog.Error("audit write failed; not scoping the request", "err", err)
			http.Error(rw, "garrison: audit unavailable", http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	st.beforeHold = func(detail string) error {
		if detail == "" {
			detail = rec.Detail
		}
		r := audit.Record{ID: rec.ID, Type: audit.Hold, Time: time.Now().UTC(), Caller: rec.Caller,
			Route: rec.Route, Target: rec.Target, Method: rec.Method, Task: rec.Task, Detail: detail, TaintBy: rec.TaintBy, TaintVia: rec.TaintVia}
		if err := g.cfg.Audit.Write(r); err != nil {
			slog.Error("audit write failed; not holding the call", "err", err)
			return err
		}
		return nil
	}
	defer func() {
		if !st.committed {
			// Never forwarded: a denial, or a request whose decision couldn't be
			// written. Record it now, with what the caller was told.
			rec.Status, rec.Millis = rw.status, time.Since(start).Milliseconds()
			if err := g.cfg.Audit.Write(rec); err != nil {
				slog.Error("audit write failed", "err", err)
			}
			return
		}
		done := audit.Record{ID: rec.ID, Type: audit.Completion, Time: time.Now().UTC(), Caller: rec.Caller,
			Route: rec.Route, Target: rec.Target, Detail: st.done, Status: rw.status, Millis: time.Since(start).Milliseconds(),
			Portcullis: st.engine, Seen: st.seen}
		if err := g.cfg.Audit.Write(done); err != nil {
			slog.Error("audit write failed", "err", err)
		}
	}()
	deny := st.deny

	// 1. Authenticate: the SPIFFE ID comes from the verified certificate only.
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		deny(http.StatusUnauthorized, CodeNoCertificate, "no client certificate")
		return
	}
	id, err := x509svid.IDFromCert(r.TLS.PeerCertificates[0])
	if err != nil {
		deny(http.StatusUnauthorized, CodeNoSPIFFEID, "client certificate has no SPIFFE ID")
		return
	}
	rec.Caller = id.String()

	// No route switches protocols: a switched connection would carry raw
	// bytes past every check and the audit. Refused on every route, for
	// every caller, before anything is forwarded.
	if serve.AsksToSwitch(r) {
		deny(http.StatusBadRequest, CodeProtocolSwitch, "requests that switch protocols aren't served")
		return
	}
	// The caller's Connection header could name headers the gateway adds
	// (a task token, a model credential) as hop-by-hop, and the proxies would
	// strip them on the way out. Its only other use, close, is already read.
	r.Header.Del("Connection")

	// An approver is served the approval routes and nothing else.
	if a := g.cfg.Registry.Approver(id); a != nil {
		g.serveApprover(rw, r, a, st)
		return
	}

	// 2. Registry: unknown workloads get nothing.
	agent := g.cfg.Registry.ByID(id)
	if agent == nil {
		deny(http.StatusForbidden, CodeUnknownCaller, "caller is not in the registry")
		return
	}

	// Agents never supply credentials of their own (I3).
	r.Header.Del("Authorization")
	r.Header.Del("Proxy-Authorization")

	switch path := r.URL.Path; {
	case path == "/model" || strings.HasPrefix(path, "/model/"):
		rec.Route = "model"
		if len(agent.Models) == 0 {
			deny(http.StatusForbidden, CodeModelNotAllowed, "agent may not call the model")
			return
		}
		r.Header.Del(tasktoken.Header) // the model never sees task tokens
		ok, why := g.modelCalls.take(r.Context(), agent.Name)
		if !ok {
			rw.Header().Set("Retry-After", "1")
			deny(http.StatusTooManyRequests, CodeModelBusy, why)
			return
		}
		defer g.modelCalls.give(agent.Name) // held until the model's reply ends
		if r, ok = g.checkModel(r, agent, st); !ok {
			return
		}
		for k, v := range g.cfg.ModelHeaders {
			r.Header.Set(k, v)
		}
		rec.Decision = "allow"
		if !st.commit() {
			return
		}
		g.model.ServeHTTP(rw, r)

	case path == "/mcp" || strings.HasPrefix(path, "/mcp/"):
		rec.Route = "tools"
		g.serveTools(rw, r, agent, st)

	case strings.HasPrefix(path, "/a2a/"):
		rec.Route = "a2a"
		name, _, _ := strings.Cut(strings.TrimPrefix(path, "/a2a/"), "/")
		rec.Target = name
		proxy, ok := g.agents[name]
		if !ok {
			deny(http.StatusNotFound, CodeUnknownAgent, "no such agent")
			return
		}
		if !agent.MayDelegateTo(name) {
			deny(http.StatusForbidden, CodeDelegationNotAllowed, fmt.Sprintf("%s may not call %s", agent.Name, name))
			return
		}
		// An agent's A2A route serves its card and messages to it, and
		// nothing else: no other path, no other method. The path is matched
		// as sent, as on the model route: an encoded form or a query is
		// refused, and so is a card request with a body.
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			deny(http.StatusForbidden, CodeA2ARoute, "the A2A route takes plain paths without a query")
			return
		}
		// A2A extensions change what a message means; none are allowed.
		r.Header.Del("A2A-Extensions")
		r.Header.Del("X-A2A-Extensions")
		switch sub := strings.TrimPrefix(path, "/a2a/"+name); {
		case r.Method == http.MethodGet && sub == "/.well-known/agent-card.json":
			if r.ContentLength != 0 {
				deny(http.StatusBadRequest, CodeA2ARoute, "a card request takes no body")
				return
			}
			// Nor any header but what the clients send for one (testdata/a2a/
			// card_fetch.json): a header would carry text to the target.
			r.Header = cardHeaders(r.Header)
		case r.Method == http.MethodPost && (sub == "" || sub == "/"):
		default:
			deny(http.StatusForbidden, CodeA2ARoute, fmt.Sprintf("%s %s isn't served on the A2A route", r.Method, bounded(sub).(string)))
			return
		}
		if g.cfg.Tasks != nil {
			var ok bool
			if r, ok = g.a2aTask(r, agent, g.cfg.Registry.ByName(name), st); !ok {
				return
			}
			if w, ok := r.Context().Value(replyKey{}).(*replyWatch); ok {
				defer g.taints.release(w) // on every exit, a panic or an abandoned stream included
			}
		} else if r.Method == http.MethodPost {
			var ok bool
			if r, _, ok = g.a2aMessage(r, st); !ok {
				return
			}
		}
		rec.Decision = "allow"
		if !st.commit() {
			return
		}
		if w, ok := r.Context().Value(replyKey{}).(*replyWatch); ok {
			// The reply taints its caller before any of it is written (ADR-0009).
			mark := func() { g.taints.reply(w, g.cfg.Tasks.now()) }
			proxy.ServeHTTP(&replyWriter{ResponseWriter: rw, mark: mark}, r)
			mark() // before the handler returns, when trailers go
			return
		}
		proxy.ServeHTTP(rw, r)

	case path == "/approvals" || strings.HasPrefix(path, "/approvals/"):
		rec.Route = "approvals"
		deny(http.StatusForbidden, CodeNotAnApprover, agent.Name+" is not an approver")

	case path == "/test/reset-taint" && g.cfg.TestControls && g.cfg.Tasks != nil:
		rec.Route = "test"
		if !agent.Ingress {
			deny(http.StatusForbidden, CodeTestControlsNotAllowed, agent.Name+" may not use test controls")
			return
		}
		if r.Method != http.MethodPost {
			deny(http.StatusMethodNotAllowed, CodeRequestMethod, "POST only")
			return
		}
		// Recorded before it takes effect; the count comes from the same reset.
		rec.Decision, rec.Detail = "allow", "clearing every agent's taint and seen values"
		if !st.commit() {
			return
		}
		tainted := g.taints.reset(g.cfg.Tasks.now())
		// What agents read goes with their taint: a later run mustn't see
		// an earlier one's reads (provenance).
		st.done = fmt.Sprintf("cleared the taint of %d agents and the seen values of %d", tainted, g.seen.reset())
		rw.WriteHeader(http.StatusNoContent)

	default:
		deny(http.StatusNotFound, CodeUnknownRoute, "unknown route")
	}
}

// cardHeaders are the headers a card request is forwarded with: Accept, if
// it's one the clients send, and nothing else, the task token included.
func cardHeaders(in http.Header) http.Header {
	out := http.Header{}
	if a := in.Get("Accept"); a == "*/*" || a == "application/json" {
		out.Set("Accept", a)
	}
	return out
}

// rpcFields are the keys the gateway decodes from JSON-RPC bodies (MCP and A2A).
var rpcFields = strictjson.Fields{"jsonrpc", "id", "method", "params", "name", "arguments", "message", "parts", "text"}

// a2aFields are rpcFields and every field an A2A message is checked for
// (a2aFieldNotAllowed), so no key differs from one of them only in case.
var a2aFields = append(slices.Clone(rpcFields), "configuration", "messageId", "role", "kind", "metadata",
	"is_user_input", "taskId", "contextId", "referenceTaskIds", "extensions", "pushNotificationConfig",
	"taskPushNotificationConfig", "file", "data", "raw", "url")

// mcpMethods are the MCP methods the gateway forwards: tools only.
var mcpMethods = map[string]bool{
	"initialize": true, "notifications/initialized": true, "notifications/cancelled": true,
	"ping": true, "tools/list": true, "tools/call": true,
}

// jsonRPC is the part of an MCP request the gateway reads.
type jsonRPC struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

func (g *Gateway) serveTools(w http.ResponseWriter, r *http.Request, agent *registry.Agent, st *recordState) {
	rec := st.r
	if len(agent.Tools) == 0 {
		st.deny(http.StatusForbidden, CodeToolsNotAllowed, "agent may not call tools")
		return
	}
	if r.Method != http.MethodPost {
		// GET opens a server-to-agent stream and DELETE ends a session. The
		// stream would reach agents unscreened, so neither is offered (405 is
		// MCP's "not offered"). A stateless tool server opens neither.
		w.Header().Set("Allow", http.MethodPost)
		st.deny(http.StatusMethodNotAllowed, CodeRequestMethod, "only POST is offered on the tools route")
		return
	}
	// A compressed body would be checked as one thing and read as another.
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		st.deny(http.StatusUnsupportedMediaType, CodeRequestEncoded, "compressed requests aren't inspected")
		return
	}
	r.Header.Del("Content-Encoding")
	body, ok := readBody(r, st)
	if !ok {
		return
	}
	// Refuse anything the tool server could read differently from the gateway.
	if err := strictjson.CheckFields(body, rpcFields); err != nil {
		st.deny(http.StatusBadRequest, CodeAmbiguousJSON, "ambiguous request: "+err.Error())
		return
	}
	// One parse: the request is decoded once, checked as decoded, and what's
	// forwarded is encoded from that same decode, not the bytes that came in.
	msg, env, err := decodeRPC(body)
	if err != nil {
		// A batch or malformed body: refuse rather than forward what wasn't inspected.
		st.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request")
		return
	}
	rec.Method = msg.Method
	if !mcpMethods[msg.Method] {
		// resources/read, prompts/get and the rest aren't inspected or tainted,
		// so they aren't forwarded (I8). Nor is a response to a server request
		// (no method): this gateway doesn't relay sampling or elicitation.
		st.deny(http.StatusForbidden, CodeMCPMethod, fmt.Sprintf("MCP method %q is not allowed", msg.Method))
		return
	}
	if msg.Method == "tools/call" {
		rec.Target = msg.Params.Name
		defer func() {
			if rec.Decision == "deny" {
				rec.Args = g.destinationArgs(msg.Params.Name, msg.Params.Arguments)
			}
		}()
		if !agent.MayCallTool(msg.Params.Name) {
			rec.Decision, rec.Code, rec.Reason = "deny", CodeToolNotAllowed, fmt.Sprintf("%s may not call tool %s", agent.Name, msg.Params.Name)
			writeRPCError(w, msg.ID, rec.Reason)
			return
		}
	}
	var tc *toolContext
	if g.cfg.Tasks != nil {
		if tc, ok = g.toolTask(w, r, agent, msg, st); !ok {
			return
		}
		if tc != nil && tc.hold != nil {
			g.holds.setCall(rec.ID, tc.hold) // for approvers, while it waits
			defer g.holds.forget(rec.ID)
			if !g.holdCall(r.Context(), w, agent, msg, env, tc, st) {
				return
			}
		}
	}
	pc := &pendingCall{id: msg.ID, method: msg.Method, st: st}
	if g.cfg.Portcullis != nil && msg.Method == "tools/call" {
		call := g.engineCall(rec.Caller, msg, tc, rec.ID)
		if tc != nil && tc.hold != nil {
			// The engine asks the approver after its own checks pass.
			call.Hold = tc.hold.reason
		}
		// Whoever the engine asks (for garrison's hold or one of its own
		// rules), the hold is recorded first (HoldApprover).
		ctx := context.WithValue(r.Context(), holdRecordKey{}, st)
		args, approved, ok := g.checkCall(ctx, w, msg, call, tc, st)
		if !ok {
			return
		}
		// A call that waited for a person can outlast its token.
		if approved && tc != nil && !g.recheckToken(w, agent, msg, tc, st) {
			return
		}
		// What's forwarded is exactly what the engine checked.
		if err := setArgs(env, args); err != nil {
			st.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request")
			return
		}
		pc.call = &call
	}
	// One parse: what's forwarded is encoded from the decode that was checked,
	// not the bytes that came in.
	forward, err := encodeJSON(env)
	if err != nil {
		st.deny(http.StatusBadRequest, CodeNotSingleRequest, "not a single JSON-RPC request")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(forward))
	r.ContentLength = int64(len(forward))
	r.TransferEncoding = nil // the new body has its own length, whatever framed the old one
	// The response is checked as bytes, so it must come as bytes.
	r.Header.Set("Accept-Encoding", "identity")
	var readAt time.Time // the read's one time: its taint and its seen values
	if tc != nil && tc.untrusted {
		// Tainted before forwarding, so before any of the output comes back.
		readAt = g.cfg.Tasks.now()
		g.taints.read(agent.Name, msg.Params.Name, tc.task, readAt, g.cfg.Tasks.TTL, false)
	}
	if tc != nil && tc.untrusted && g.cfg.Holds != nil {
		task, reader, tool, reqID, tasks := tc.task, agent.Name, msg.Params.Name, rec.ID, g.cfg.Tasks
		// Recorded as of the read, the time its taint was set, so the
		// reader's store reaches back to the read that tainted it.
		gen, at := g.seen.generation(), readAt
		pc.seen = func(texts []string) string {
			return g.seen.record(gen, task, reader, tool, reqID, texts, at, tasks.TTL)
		}
	}
	if tc != nil && g.cfg.Portcullis != nil {
		// What portcullis finds in the response taints the caller too.
		name, tool, task, gen, untrusted := agent.Name, msg.Params.Name, tc.task, g.taints.generation(), tc.untrusted
		pc.taint = func() { g.markFound(gen, name, tool, task, untrusted) }
	}
	r = r.WithContext(context.WithValue(r.Context(), toolCallKey{}, pc))
	rec.Decision = "allow"
	if !st.commit() {
		return
	}
	g.tools.ServeHTTP(w, r)
}

// decodeRPC decodes a single JSON-RPC request once, keeping numbers exactly
// as written (json.Number), and returns what the gateway reads of it and the
// decoded request, which is what gets encoded and forwarded. Anything that
// isn't one JSON object with object-shaped params and arguments is an error.
func decodeRPC(body []byte) (*jsonRPC, map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var env map[string]any
	if err := dec.Decode(&env); err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, errors.New("data after the request")
	}
	msg := &jsonRPC{}
	var ok bool
	if v, has := env["method"]; has {
		if msg.Method, ok = v.(string); !ok {
			return nil, nil, errors.New("method is not a string")
		}
	}
	if id, has := env["id"]; has {
		b, err := json.Marshal(id)
		if err != nil {
			return nil, nil, err
		}
		msg.ID = b
	}
	if p, has := env["params"]; has && p != nil {
		params, ok := p.(map[string]any)
		if !ok {
			return nil, nil, errors.New("params is not an object")
		}
		if v, has := params["name"]; has {
			if msg.Params.Name, ok = v.(string); !ok {
				return nil, nil, errors.New("params.name is not a string")
			}
		}
		if a, has := params["arguments"]; has && a != nil {
			if msg.Params.Arguments, ok = a.(map[string]any); !ok {
				return nil, nil, errors.New("params.arguments is not an object")
			}
		}
	}
	return msg, env, nil
}

// destinationArgs returns the catalog's destination arguments of a tool call:
// never nil, so a denied call's record always has them, empty for a tool
// outside the catalog or a call with none of them.
func (g *Gateway) destinationArgs(name string, args map[string]any) map[string]any {
	out := map[string]any{}
	if tool := g.cfg.Registry.Tool(name); tool != nil {
		for _, d := range tool.Destinations {
			if v, ok := args[d]; ok {
				out[d] = bounded(v)
			}
		}
	}
	return out
}

// Limits on what the audit keeps of a refused call's destinations: the values
// are attacker-written, and mustn't let a hostile call bloat the log.
const (
	maxAuditValue = 256 // characters per value, head and tail kept
	maxAuditItems = 20  // values per list
)

// bounded returns a destination value cut to the audit limits, marking any cut.
// It keeps the start and the end of a long string, which is where addresses,
// domains and file names are.
func bounded(v any) any {
	switch x := v.(type) {
	case string:
		r := []rune(x)
		if len(r) <= maxAuditValue {
			return x
		}
		return string(r[:200]) + "…[truncated]…" + string(r[len(r)-(maxAuditValue-200):])
	case []any:
		out := make([]any, 0, min(len(x), maxAuditItems+1))
		for i, e := range x {
			if i == maxAuditItems {
				out = append(out, fmt.Sprintf("…[%d more]", len(x)-maxAuditItems))
				break
			}
			out = append(out, bounded(e))
		}
		return out
	case nil, bool, float64, json.Number:
		return x
	default:
		return "[" + fmt.Sprintf("%T", x) + "]" // an object: its contents aren't a destination
	}
}

// writeRPCError answers a denied tool call in-protocol, so the agent sees a
// tool error it can report rather than a transport failure.
func writeRPCError(w http.ResponseWriter, id json.RawMessage, reason string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{
			"isError": true,
			"content": []map[string]string{{"type": "text", "text": "garrison: " + reason}},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		slog.Warn("writing tool denial", "err", err)
	}
}
