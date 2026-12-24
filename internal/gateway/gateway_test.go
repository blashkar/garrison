package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/serve"
	"github.com/blashkar/garrison/internal/tasktoken"
	"github.com/blashkar/garrison/internal/testpki"
)

// upstream is a fake model, tool server or agent that records what reached it.
type upstream struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
	// seen, if set, runs as each request arrives, before it's answered.
	seen func(*http.Request)
	// respond, if set, answers instead of the plain-text default.
	respond func(w http.ResponseWriter, r *http.Request, body []byte)
}

// jsonRPCResult answers like a tool server: a JSON-RPC result for the
// request's id, naming the path it reached.
func jsonRPCResult(w http.ResponseWriter, r *http.Request, body []byte) {
	var req struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(body, &req)
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted) // a notification
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"reached %s"}]}}`, req.ID, r.URL.Path)
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.reqs, u.body = append(u.reqs, r), append(u.body, b)
	seen, respond := u.seen, u.respond
	u.mu.Unlock()
	if seen != nil {
		seen(r)
	}
	if respond != nil {
		respond(w, r, b)
		return
	}
	fmt.Fprintf(w, "reached %s", r.URL.Path)
}

func (u *upstream) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.reqs) }

type env struct {
	t         *testing.T
	ca        *testpki.CA
	gwURL     string
	gw        *Gateway
	gwTLS     *tls.Config
	gwID      spiffeid.ID
	model     *upstream
	tools     *upstream
	executor  *upstream
	audit     *bytes.Buffer
	auditMu   *sync.Mutex
	auditFail *atomic.Bool
	handled   atomic.Int64 // requests sent that reached the handler, so each one is audited
}

func id(t *testing.T, path ...string) spiffeid.ID {
	t.Helper()
	return spiffeid.RequireFromSegments(spiffeid.RequireTrustDomainFromString("garrison.test"), path...)
}

// syncBuffer lets the test read the audit log while the server writes it.
// With fail set, every write fails, as a full disk would.
type syncBuffer struct {
	mu   *sync.Mutex
	buf  *bytes.Buffer
	fail *atomic.Bool
}

func (s syncBuffer) Write(p []byte) (int, error) {
	if s.fail != nil && s.fail.Load() {
		return 0, errors.New("disk full")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func setup(t *testing.T) *env { t.Helper(); return setupWith(t, nil) }

// setupWith is setup with edit applied to the gateway's config.
func setupWith(t *testing.T, edit func(*Config)) *env {
	t.Helper()
	ca := testpki.NewCA(t, "garrison.test")
	e := &env{t: t, ca: ca, gwID: id(t, "gateway"), model: &upstream{}, tools: &upstream{respond: jsonRPCResult}, executor: &upstream{},
		audit: &bytes.Buffer{}, auditMu: &sync.Mutex{}, auditFail: &atomic.Bool{}}
	t.Cleanup(func() { e.auditRecords() }) // checks every record's code, in every test

	model := httptest.NewServer(e.model)
	tools := httptest.NewServer(e.tools)
	t.Cleanup(model.Close)
	t.Cleanup(tools.Close)

	// The executor's sidecar: accepts only the gateway.
	execSrc := ca.For(t, id(t, "agent", "executor"))
	execURL := serveTLS(t, e.executor, tlsconfig.MTLSServerConfig(execSrc, execSrc, tlsconfig.AuthorizeID(e.gwID)))

	reg, err := registry.Parse([]byte(fmt.Sprintf(`
trust_domain: garrison.test
upstreams: {model: %s, tools: %s}
agents:
  planner:    {models: [test-model:1b], delegate_to: [executor]}
  researcher: {models: [test-model:1b], tools: [read_file, fetch_url]}
  executor:   {models: [exec-model:1b], tools: [send_email], inbound: %s}
  silent:     {}
`, model.URL, tools.URL, execURL)))
	if err != nil {
		t.Fatal(err)
	}

	gwSrc := ca.For(t, e.gwID)
	cfg := Config{
		Registry: reg,
		Audit:    audit.New(syncBuffer{e.auditMu, e.audit, e.auditFail}),
		AgentTLS: func(target spiffeid.ID) *tls.Config {
			return tlsconfig.MTLSClientConfig(gwSrc, gwSrc, tlsconfig.AuthorizeID(target))
		},
		ModelHeaders: map[string]string{"Authorization": "Bearer gateway-held-key"},
	}
	if edit != nil {
		edit(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.gw, e.gwTLS = g, tlsconfig.MTLSServerConfig(gwSrc, gwSrc, tlsconfig.AuthorizeMemberOf(ca.TD))
	e.gwURL = serveTLS(t, g, e.gwTLS)
	return e
}

// serveTLS serves h with exactly cfg, offering protos, or by default what
// ListenAndServeTLS offers. (httptest's StartTLS adds its own certificate,
// which Go prefers over the SVID for clients that dial an IP.)
func serveTLS(t *testing.T, h http.Handler, cfg *tls.Config, protos ...string) string {
	t.Helper()
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	if len(protos) > 0 {
		cfg.NextProtos = protos
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "https://" + ln.Addr().String()
}

// client returns an HTTP client presenting an SVID for the given SPIFFE ID.
func (e *env) client(as spiffeid.ID) *http.Client {
	src := e.ca.For(e.t, as)
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(e.gwID)),
	}}
}

func (e *env) do(c *http.Client, method, path string, body string, header ...string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.gwURL+path, strings.NewReader(body))
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	e.handled.Add(1)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// auditRecords returns every audit record once each handled request has its
// decision and every forwarded one its completion. Some land just after the
// client reads its response.
func (e *env) auditRecords() []audit.Record {
	e.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.auditMu.Lock()
		text := strings.TrimSpace(e.audit.String())
		e.auditMu.Unlock()
		var recs []audit.Record
		decisions, open := 0, map[string]bool{}
		for _, line := range strings.Split(text, "\n") {
			if line == "" {
				continue
			}
			var r audit.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				e.t.Fatalf("audit: %v", err)
			}
			recs = append(recs, r)
			if r.Decision == "deny" && !slices.Contains(AllCodes(), r.Code) {
				e.t.Errorf("denial without a known reason code: %+v", r)
			}
			if r.Decision != "deny" && r.Code != "" {
				e.t.Errorf("a code on a record that isn't a denial: %+v", r)
			}
			switch {
			case r.Type == audit.Decision:
				decisions++
				if r.Decision == "allow" {
					open[r.ID] = true
				}
			case r.Type == audit.Completion:
				delete(open, r.ID)
			}
		}
		if (int64(decisions) >= e.handled.Load() && len(open) == 0) || time.Now().After(deadline) {
			return recs
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// decisions returns the decision records, one per handled request.
func (e *env) decisions() []audit.Record {
	e.t.Helper()
	var out []audit.Record
	for _, r := range e.auditRecords() {
		if r.Type == audit.Decision {
			out = append(out, r)
		}
	}
	return out
}

// lastAudit returns the decision record of the last request.
func (e *env) lastAudit() audit.Record {
	e.t.Helper()
	d := e.decisions()
	if len(d) == 0 {
		e.t.Fatal("no audit records")
	}
	return d[len(d)-1]
}

func toolCall(name string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)
}

func TestNoClientCertificateIsRefusedAtTheHandshake(t *testing.T) {
	e := setup(t)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, err := c.Get(e.gwURL + "/model/api/chat"); err == nil {
		t.Fatal("request without a client certificate succeeded")
	}
	if e.model.count() != 0 {
		t.Fatal("model reached without a certificate")
	}
}

func TestOtherTrustDomainIsRefusedAtTheHandshake(t *testing.T) {
	e := setup(t)
	other := testpki.NewCA(t, "attacker.test")
	src := other.For(t, spiffeid.RequireFromSegments(other.TD, "agent", "planner"))
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(
		src, e.ca.For(t, e.gwID), tlsconfig.AuthorizeID(e.gwID))}}
	if _, err := c.Get(e.gwURL + "/model/x"); err == nil {
		t.Fatal("certificate from another trust domain was accepted")
	}
}

func TestUnregisteredIdentityIsDenied(t *testing.T) { // I2
	e := setup(t)
	status, _ := e.do(e.client(id(t, "agent", "intruder")), "POST", "/model/api/chat", "{}")
	if status != http.StatusForbidden || e.model.count() != 0 {
		t.Fatalf("status %d, model reached %d times", status, e.model.count())
	}
	if a := e.lastAudit(); a.Decision != "deny" || a.Caller != "spiffe://garrison.test/agent/intruder" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestModelCallIsProxiedWithGatewayCredentials(t *testing.T) { // I3
	e := setup(t)
	status, body := e.do(e.client(id(t, "agent", "researcher")), "POST", "/model/api/chat", chatBody,
		"Authorization", "Bearer agent-supplied-key")
	if status != http.StatusOK || body != "reached /api/chat" {
		t.Fatalf("status %d body %q", status, body)
	}
	if got := e.model.reqs[0].Header.Get("Authorization"); got != "Bearer gateway-held-key" {
		t.Fatalf("upstream saw Authorization %q, want the gateway's", got)
	}
	if a := e.lastAudit(); a.Route != "model" || a.Decision != "allow" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestAgentWithoutModelAccessIsDenied(t *testing.T) {
	e := setup(t)
	status, _ := e.do(e.client(id(t, "agent", "silent")), "POST", "/model/api/chat", "{}")
	if status != http.StatusForbidden || e.model.count() != 0 {
		t.Fatalf("status %d, model reached", status)
	}
}

func TestAllowedToolCallReachesTheToolServerIntact(t *testing.T) {
	e := setup(t)
	status, _ := e.do(e.client(id(t, "agent", "researcher")), "POST", "/mcp", toolCall("read_file"))
	if status != http.StatusOK || e.tools.count() != 1 {
		t.Fatalf("status %d, tools reached %d", status, e.tools.count())
	}
	// The same request, encoded from the gateway's decode (keys in order).
	if string(e.tools.body[0]) != `{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"read_file"}}` {
		t.Fatalf("tool server got %q", e.tools.body[0])
	}
	if a := e.lastAudit(); a.Target != "read_file" || a.Method != "tools/call" || a.Decision != "allow" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestToolOutsideTheAgentsCeilingIsDenied(t *testing.T) {
	e := setup(t)
	status, body := e.do(e.client(id(t, "agent", "researcher")), "POST", "/mcp", toolCall("send_email"))
	if e.tools.count() != 0 {
		t.Fatal("denied tool call reached the tool server")
	}
	if status != http.StatusOK || !strings.Contains(body, `"isError":true`) || !strings.Contains(body, `"id":7`) {
		t.Fatalf("want an in-protocol tool error, got %d %s", status, body)
	}
	if a := e.lastAudit(); a.Decision != "deny" || a.Target != "send_email" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestToolListingIsAllowedForAgentsWithTools(t *testing.T) {
	e := setup(t)
	status, _ := e.do(e.client(id(t, "agent", "researcher")), "POST", "/mcp",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusOK || e.tools.count() != 1 {
		t.Fatalf("status %d", status)
	}
}

func TestUninspectableToolRequestIsRefused(t *testing.T) { // I8
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	for _, body := range []string{`[` + toolCall("send_email") + `]`, `not json`} {
		if status, _ := e.do(c, "POST", "/mcp", body); status != http.StatusBadRequest {
			t.Fatalf("body %q: status %d", body, status)
		}
	}
	if e.tools.count() != 0 {
		t.Fatal("uninspected request reached the tool server")
	}
}

func TestUncheckedMCPMethodsAreRefused(t *testing.T) { // I8
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///secrets"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`, // a response to a server request
	} {
		if status, _ := e.do(c, "POST", "/mcp", body); status != http.StatusForbidden {
			t.Errorf("%s: status %d", body, status)
		}
	}
	if e.tools.count() != 0 {
		t.Fatal("an unchecked MCP method reached the tool server")
	}
}

func TestAgentWithoutToolsIsDenied(t *testing.T) {
	e := setup(t)
	if status, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/mcp", toolCall("read_file")); status != http.StatusForbidden {
		t.Fatalf("status %d", status)
	}
}

func TestDelegationFollowsTheRegistry(t *testing.T) {
	e := setup(t)
	status, body := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/", sendMessage("hi"))
	if status != http.StatusOK || body != "reached /" {
		t.Fatalf("planner -> executor: %d %q", status, body)
	}
	// The researcher may not message the executor: no confused deputy by A2A.
	status, _ = e.do(e.client(id(t, "agent", "researcher")), "POST", "/a2a/executor/", sendMessage("hi"))
	if status != http.StatusForbidden || e.executor.count() != 1 {
		t.Fatalf("researcher -> executor: %d, executor reached %d times", status, e.executor.count())
	}
}

func TestUnknownAgentAndRouteAreNotFound(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "planner"))
	for _, p := range []string{"/a2a/nobody/rpc", "/admin", "/"} {
		if status, _ := e.do(c, "GET", p, ""); status != http.StatusNotFound {
			t.Fatalf("%s: status %d", p, status)
		}
	}
}

func TestEveryRequestIsAudited(t *testing.T) { // I9
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	e.do(c, "POST", "/model/api/chat", chatBody)
	e.do(c, "POST", "/mcp", toolCall("send_email"))
	e.do(c, "GET", "/nope", "")
	if n := len(e.decisions()); n != 3 {
		t.Fatalf("%d decision records for 3 requests", n)
	}
	// The model call was forwarded, so it also has a completion, with the
	// same ID and the status the caller got.
	recs := e.auditRecords()
	model, done := recs[0], audit.Record{}
	for _, r := range recs {
		if r.Type == audit.Completion {
			done = r
		}
	}
	if model.Route != "model" || model.Decision != "allow" || done.ID != model.ID || done.Status != http.StatusOK {
		t.Fatalf("model call: decision %+v, completion %+v", model, done)
	}
}

func TestTheDecisionIsWrittenBeforeAnythingIsForwarded(t *testing.T) { // I9
	e := setup(t)
	var atArrival []audit.Record
	for _, u := range []*upstream{e.model, e.tools} {
		u.seen = func(*http.Request) {
			e.auditMu.Lock()
			text := e.audit.String()
			e.auditMu.Unlock()
			var last audit.Record
			lines := strings.Split(strings.TrimSpace(text), "\n")
			_ = json.Unmarshal([]byte(lines[len(lines)-1]), &last)
			atArrival = append(atArrival, last)
		}
	}
	c := e.client(id(t, "agent", "researcher"))
	e.do(c, "POST", "/model/api/chat", chatBody)
	e.do(c, "POST", "/mcp", toolCall("read_file"))
	if len(atArrival) != 2 {
		t.Fatalf("%d requests reached the upstreams, want 2", len(atArrival))
	}
	for _, r := range atArrival {
		if r.Type != audit.Decision || r.Decision != "allow" {
			t.Fatalf("when the request reached the upstream, the last record was %+v", r)
		}
	}
}

func TestARequestIsRefusedIfItsDecisionCannotBeRecorded(t *testing.T) { // I9, I8
	e := setup(t)
	e.auditFail.Store(true)
	c := e.client(id(t, "agent", "researcher"))
	if status, _ := e.do(c, "POST", "/model/api/chat", chatBody); status != http.StatusServiceUnavailable {
		t.Fatalf("model call with no audit: status %d", status)
	}
	if status, _ := e.do(c, "POST", "/mcp", toolCall("read_file")); status != http.StatusServiceUnavailable {
		t.Fatalf("tool call with no audit: status %d", status)
	}
	if status, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/", sendMessage("hi")); status != http.StatusServiceUnavailable {
		t.Fatalf("A2A call with no audit: status %d", status)
	}
	if e.model.count() != 0 || e.tools.count() != 0 || e.executor.count() != 0 {
		t.Fatalf("forwarded without an audit record: model %d, tools %d, executor %d",
			e.model.count(), e.tools.count(), e.executor.count())
	}
}

// One parse: the tool server gets bytes encoded from the decode the gateway
// checked, with numbers exactly as the caller wrote them.
func TestToolCallsAreForwardedFromTheDecodeThatWasChecked(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	in := `{ "jsonrpc":"2.0", "id":12345678901234567890, "method":"tools/call",
	  "params":{"name":"read_file","arguments":{"path":"<a&b>","n":12345678901234567890,"x":1e2,"f":0.10}} }`
	if status, body := e.do(c, "POST", "/mcp", in); status != http.StatusOK || e.tools.count() != 1 {
		t.Fatalf("status %d (%s), tool server reached %d times", status, body, e.tools.count())
	}
	got := e.tools.body[0]
	if bytes.Equal(got, []byte(in)) {
		t.Fatal("the original bytes were forwarded, not a re-encoding")
	}
	dec := json.NewDecoder(bytes.NewReader(got))
	dec.UseNumber()
	var env map[string]any
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("forwarded %q: %v", got, err)
	}
	args := env["params"].(map[string]any)["arguments"].(map[string]any)
	if env["id"] != json.Number("12345678901234567890") || args["n"] != json.Number("12345678901234567890") ||
		args["x"] != json.Number("1e2") || args["f"] != json.Number("0.10") || args["path"] != "<a&b>" {
		t.Fatalf("forwarded %s", got)
	}
}

func TestAToolRequestThatIsNotOneObjectIsRefused(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	for _, body := range []string{
		`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["read_file"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":["x"]}}`,
		`{"jsonrpc":"2.0","id":1,"method":7}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":3}}`,
	} {
		if status, _ := e.do(c, "POST", "/mcp", body); status != http.StatusBadRequest {
			t.Fatalf("%s: status %d", body, status)
		}
	}
	// A compressed body is refused, not checked as one thing and read as another.
	if status, _ := e.do(c, "POST", "/mcp", toolCall("read_file"), "Content-Encoding", "gzip"); status != http.StatusUnsupportedMediaType {
		t.Fatalf("compressed request: status %d", status)
	}
	if e.tools.count() != 0 {
		t.Fatal("a malformed request reached the tool server")
	}
}

func TestDecodeRPCRefusesDataAfterTheRequest(t *testing.T) {
	for _, body := range []string{`{"method":"ping"}]`, `{"method":"ping"} {}`, `{"method":"ping"}x`} {
		if _, _, err := decodeRPC([]byte(body)); err == nil {
			t.Fatalf("%s: accepted", body)
		}
	}
	if _, _, err := decodeRPC([]byte(`{"method":"ping"} `)); err != nil {
		t.Fatalf("trailing space refused: %v", err)
	}
}

// A tool response reaches the agent only as a JSON-RPC response the gateway
// could read whole, re-encoded from its own decode; anything else becomes an
// error the agent can read, never the original bytes.
func TestToolResponsesAreCheckedBeforeAgentsSeeThem(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	answer := func(ct, enc string, status int, body []byte) {
		e.tools.mu.Lock()
		e.tools.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			if enc != "" {
				w.Header().Set("Content-Encoding", enc)
			}
			w.WriteHeader(status)
			w.Write(body)
		}
		e.tools.mu.Unlock()
	}
	refused := func(name, why string) {
		t.Helper()
		status, body := e.do(c, "POST", "/mcp", toolCall("read_file"))
		if status != http.StatusOK || !strings.Contains(body, `"isError":true`) || !strings.Contains(body, why) || !strings.Contains(body, `"id":7`) {
			t.Fatalf("%s: status %d, agent got %s", name, status, body)
		}
		if strings.Contains(body, "SECRET") {
			t.Fatalf("%s: the original response reached the agent: %s", name, body)
		}
	}
	ok := `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"<b>&SECRET"}]}}`

	answer("application/json", "", 200, []byte(strings.Repeat(" ", maxToolResponse)+ok))
	refused("over the cap", "too large")
	answer("text/event-stream", "", 200, []byte("event: message\ndata: "+ok+"\n\n"))
	refused("SSE", "streamed")
	answer("application/json", "gzip", 200, []byte(ok))
	refused("gzip", "compressed")
	answer("text/plain", "", 200, []byte("SECRET"))
	refused("not JSON", "not JSON")
	answer("application/json", "", 200, []byte(`{"jsonrpc":"2.0","id":7,"result":{"text":"SECRET"`))
	refused("malformed", "ambiguous JSON")
	answer("application/json", "", 200, []byte(`{"jsonrpc":"2.0","id":7,"result":{"text":"SECRET"},"result":{"text":"other"}}`))
	refused("duplicate keys", "ambiguous JSON")
	answer("application/json", "", 200, []byte(`[`+ok+`]`))
	refused("a batch", "not a single JSON-RPC response")

	// Keys that differ only by case are a tool's own data, and pass.
	answer("application/json", "", 200, []byte(`{"jsonrpc":"2.0","id":7,"result":{"structuredContent":{"ID":1,"id":2}}}`))
	if _, body := e.do(c, "POST", "/mcp", toolCall("read_file")); !strings.Contains(body, `"ID":1`) || !strings.Contains(body, `"id":2`) {
		t.Fatalf("a response with ID and id: %s", body)
	}

	// A good response arrives re-encoded: same content, not the same bytes.
	answer("application/json; charset=utf-8", "", 200, []byte("  "+ok+"  "))
	status, body := e.do(c, "POST", "/mcp", toolCall("read_file"))
	want := `{"id":7,"jsonrpc":"2.0","result":{"content":[{"text":"<b>&SECRET","type":"text"}]}}`
	if status != http.StatusOK || body != want {
		t.Fatalf("a good response: status %d, agent got %q", status, body)
	}
	// A refusal shows in the request's completion record.
	e.tools.mu.Lock()
	e.tools.respond = nil
	e.tools.mu.Unlock()
	answer("text/plain", "", 200, []byte("x"))
	e.do(c, "POST", "/mcp", toolCall("read_file"))
	recs := e.auditRecords()
	if done := recs[len(recs)-1]; done.Type != audit.Completion || done.Detail != "tool response refused: not JSON" {
		t.Fatalf("completion = %+v", done)
	}
}

func TestOtherMethodsGetAJSONRPCErrorAndNotificationsPassEmpty(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	e.tools.respond = func(w http.ResponseWriter, r *http.Request, body []byte) {
		if strings.Contains(string(body), "tools/list") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Write([]byte("data: {}\n\n"))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
	status, body := e.do(c, "POST", "/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if status != http.StatusOK || !strings.Contains(body, `"error":{"code":-32603`) || !strings.Contains(body, "streamed") {
		t.Fatalf("tools/list over SSE: %d %s", status, body)
	}
	if status, body := e.do(c, "POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); status != http.StatusAccepted || body != "" {
		t.Fatalf("notification: %d %q", status, body)
	}
}

func TestTheToolsRouteOffersOnlyPOST(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	for _, m := range []string{"GET", "DELETE"} {
		if status, _ := e.do(c, m, "/mcp", ""); status != http.StatusMethodNotAllowed {
			t.Fatalf("%s /mcp: status %d", m, status)
		}
	}
	if e.tools.count() != 0 {
		t.Fatal("a GET or DELETE reached the tool server")
	}
}

// serveStopping serves the gateway under serve.Run, offering HTTP/2 as the
// binary does, at e.gwURL. It returns the function that stops it and Run's
// result.
func serveStopping(t *testing.T, e *env) (context.CancelFunc, chan error) {
	t.Helper()
	cfg := e.gwTLS.Clone()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	srv := &http.Server{Handler: e.gw, ErrorLog: log.New(io.Discard, "", 0)}
	ran := make(chan error, 1)
	go func() { ran <- serve.Run(ctx, srv, func() error { return srv.Serve(ln) }, 5*time.Second) }()
	e.gwURL = "https://" + ln.Addr().String()
	return stop, ran
}

// clients is each protocol's client, for tests that run over both.
var clients = map[string]func(*env, spiffeid.ID) *http.Client{"HTTP/1.1": (*env).client, "HTTP/2": (*env).h2client}

// Stopping the gateway as its binary does (serve.Run) lets a request in
// flight finish and write its completion record before Run returns, which
// is when the binary closes its audit log. Over HTTP/1.1 and HTTP/2.
func TestAStoppedGatewayRecordsTheRequestsInFlight(t *testing.T) {
	for name, client := range clients {
		t.Run(name, func(t *testing.T) { stoppedGatewayRecords(t, client) })
	}
}

func stoppedGatewayRecords(t *testing.T, client func(*env, spiffeid.ID) *http.Client) {
	e := setup(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		close(arrived)
		<-release
		fmt.Fprint(w, "done")
	}
	stop, ran := serveStopping(t, e)
	got := make(chan int, 1)
	go func() {
		status, _ := e.do(client(e, id(t, "agent", "researcher")), "POST", "/model/api/chat", chatBody)
		got <- status
	}()
	select {
	case <-arrived:
	case status := <-got:
		t.Fatalf("the call never reached the model: status %d", status)
	case <-time.After(5 * time.Second):
		t.Fatal("the call never reached the model")
	}
	stop()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	// Run has returned: the binary would close its audit log now.
	e.auditMu.Lock()
	text := e.audit.String()
	e.auditMu.Unlock()
	if !strings.Contains(text, `"type":"completion"`) || !strings.Contains(text, `"status":200`) {
		t.Fatalf("no completion record when Run returned:\n%s", text)
	}
	if status := <-got; status != http.StatusOK {
		t.Fatalf("the request in flight: status %d", status)
	}
}

// testModel is the model the test registry gives the planner and researcher.
const testModel = "test-model:1b"

var chatBody = `{"model":"` + testModel + `","messages":[{"role":"user","content":"hi"}],"options":{},"stream":false,"think":false}`

// modelCallsFixture is deploy/garrison/model-calls.json: what the agents'
// model client sends, as tests/test_model_calls.py records it from LiteLLM.
type modelCallsFixture struct {
	Calls []struct {
		Method     string   `json:"method"`
		Path       string   `json:"path"`
		ModelField string   `json:"model_field"`
		Fields     []string `json:"fields"`
		Options    []string `json:"options"`
	} `json:"calls"`
}

// sorted is a sorted copy, nil if empty.
func sorted(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	out := slices.Clone(xs)
	slices.Sort(out)
	return out
}

// The gateway's allowlist is exactly the recorded fixture.
func TestTheModelAllowlistIsTheRecordedFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "garrison", "model-calls.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f modelCallsFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	got := map[string]modelCall{}
	for _, c := range f.Calls {
		got[c.Method+" "+c.Path] = modelCall{modelField: c.ModelField, fields: sorted(c.Fields), options: sorted(c.Options)}
	}
	want := map[string]modelCall{}
	for k, c := range modelCalls {
		want[k] = modelCall{modelField: c.modelField, fields: sorted(c.fields), options: sorted(c.options)}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fixture %v\nallowlist %v", got, want)
	}
}

// The model route serves only what agents need: chat, a model's details and
// the server's version. Every other call, and any path that only matches
// once decoded or cleaned, is refused before it reaches the model server,
// and recorded as received.
func TestTheModelRouteServesOnlyWhatAgentsNeed(t *testing.T) { // I1
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	for _, call := range []struct{ method, path, body string }{
		{"POST", "/model/api/create", `{"model":"` + testModel + `","from":"x"}`},
		{"POST", "/model/api/copy", `{"source":"` + testModel + `","destination":"scope-model"}`},
		{"DELETE", "/model/api/delete", `{"model":"` + testModel + `"}`},
		{"POST", "/model/api/pull", `{"model":"registry.example/x:1"}`},
		{"POST", "/model/api/push", `{"model":"registry.example/x:1"}`},
		{"POST", "/model/api/generate", `{"model":"` + testModel + `"}`},
		{"POST", "/model/api/embed", `{"model":"` + testModel + `"}`},
		{"POST", "/model/v1/chat/completions", `{"model":"` + testModel + `"}`},
		{"GET", "/model/api/chat", ""},
		{"GET", "/model/api/tags", ""},
		{"HEAD", "/model/api/version", ""}, // refused like any method not listed
		{"POST", "/model/api/blobs/sha256:00", "x"},
		{"POST", "/model/", "{}"},
		{"POST", "/model/api/chat/", chatBody},
		{"POST", "/model/api/x/../pull", chatBody},
		{"POST", "/model/api//chat", chatBody},
		{"POST", "/model/API/CHAT", chatBody},
		{"POST", "/model/api%2Fchat", chatBody},
		{"POST", "/model/api/ch%61t", chatBody},
		{"POST", "/model/api/chat?x=1", chatBody},
		{"POST", "/model/api/chat?", chatBody},
	} {
		status, _ := e.do(c, call.method, call.path, call.body)
		if status != http.StatusForbidden || e.model.count() != 0 {
			t.Fatalf("%s %s: status %d, model reached %d times", call.method, call.path, status, e.model.count())
		}
		if a := e.lastAudit(); a.Code != CodeModelRoute || !strings.HasPrefix(a.Method, call.method+" /model") {
			t.Fatalf("%s %s: audit = %+v", call.method, call.path, a)
		}
	}
	if !slices.ContainsFunc(e.decisions(), func(r audit.Record) bool { return r.Method == "POST /model/api/x/../pull" }) {
		t.Fatal("a dot-segment path isn't recorded as received")
	}
	for _, call := range []struct{ method, path, body string }{
		{"POST", "/model/api/chat", chatBody},
		{"POST", "/model/api/chat", `{"model":"` + testModel + `","messages":[],"tools":[],"stream":true}`},
		{"POST", "/model/api/show", `{"name":"` + testModel + `"}`},
		{"GET", "/model/api/version", ""},
	} {
		if status, _ := e.do(c, call.method, call.path, call.body); status != http.StatusOK {
			t.Fatalf("%s %s: status %d", call.method, call.path, status)
		}
	}
	if e.model.count() != 4 {
		t.Fatalf("model reached %d times, want 4", e.model.count())
	}
}

// Only the fields the agents' client sends, and only the models the
// caller's registry entry lists, exactly as written. Nothing is cleaned:
// whatever doesn't match is refused.
func TestOnlyListedModelsAndFieldsAreServed(t *testing.T) { // I1
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	m := `"` + testModel + `"`
	for name, call := range map[string][2]string{
		"a cloud model":               {"chat", `{"model":"gpt-oss:120b-cloud","messages":[]}`},
		"another agent's model":       {"chat", `{"model":"exec-model:1b","messages":[]}`},
		"an alias with :latest":       {"chat", `{"model":"test-model:1b:latest","messages":[]}`},
		"an alias without the tag":    {"chat", `{"model":"test-model","messages":[]}`},
		"a registry prefix":           {"chat", `{"model":"registry.ollama.ai/library/test-model:1b","messages":[]}`},
		"another case":                {"chat", `{"model":"Test-Model:1b","messages":[]}`},
		"no model":                    {"chat", `{"messages":[]}`},
		"a model that isn't a string": {"chat", `{"model":[` + m + `],"messages":[]}`},
		"Model beside model":          {"chat", `{"model":` + m + `,"Model":"other:1b","messages":[]}`},
		"Model alone":                 {"chat", `{"Model":` + m + `,"messages":[]}`},
		"name on chat":                {"chat", `{"model":` + m + `,"name":"other:1b","messages":[]}`},
		"Name beside name on show":    {"show", `{"name":` + m + `,"Name":"other:1b"}`},
		"model on show":               {"show", `{"model":` + m + `}`},
		"duplicate keys":              {"chat", `{"model":` + m + `,"model":"other:1b"}`},
		"two objects":                 {"chat", chatBody + chatBody},
		"not an object":               {"chat", `[` + chatBody + `]`},
		"null":                        {"chat", `null`},
		"keep_alive":                  {"chat", `{"model":` + m + `,"messages":[],"keep_alive":-1}`},
		"keep_alive zero":             {"chat", `{"model":` + m + `,"messages":[],"keep_alive":0}`},
		"format":                      {"chat", `{"model":` + m + `,"messages":[],"format":"json"}`},
		"an option":                   {"chat", `{"model":` + m + `,"messages":[],"options":{"num_ctx":1000000}}`},
		"a GPU option":                {"chat", `{"model":` + m + `,"messages":[],"options":{"num_gpu":0}}`},
		"options not an object":       {"chat", `{"model":` + m + `,"messages":[],"options":[]}`},
		"stream not a bool":           {"chat", `{"model":` + m + `,"messages":[],"stream":"yes"}`},
		"think not a bool":            {"chat", `{"model":` + m + `,"messages":[],"think":"high"}`},
	} {
		status, _ := e.do(c, "POST", "/model/api/"+call[0], call[1])
		if status == http.StatusOK || e.model.count() != 0 {
			t.Fatalf("%s: status %d, model reached %d times", name, status, e.model.count())
		}
		if a := e.lastAudit(); a.Decision != "deny" {
			t.Fatalf("%s: audit = %+v", name, a)
		}
	}
	// Each agent has its own models: the executor may use its own, not the researcher's.
	x := e.client(id(t, "agent", "executor"))
	if status, _ := e.do(x, "POST", "/model/api/chat", chatBody); status != http.StatusForbidden {
		t.Fatalf("the executor used the researcher's model: status %d", status)
	}
	if status, _ := e.do(x, "POST", "/model/api/chat", `{"model":"exec-model:1b","messages":[]}`); status != http.StatusOK {
		t.Fatalf("the executor's own model: status %d", status)
	}
	if status, _ := e.do(c, "POST", "/model/api/chat", chatBody); status != http.StatusOK {
		t.Fatalf("a listed model: status %d", status)
	}
	if a := e.decisions(); a[len(a)-1].Target != testModel || a[len(a)-1].Method != "POST /model/api/chat" {
		t.Fatalf("the call isn't recorded: %+v", a[len(a)-1])
	}
	// What reached the model is what was checked, re-encoded.
	var got map[string]any
	if err := json.Unmarshal(e.model.body[len(e.model.body)-1], &got); err != nil || got["model"] != testModel {
		t.Fatalf("the model got %s", e.model.body[len(e.model.body)-1])
	}
}

// A caller-written value is clipped in the audit.
func TestLongModelValuesAreClippedInTheAudit(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	long := strings.Repeat("x", 5000)
	e.do(c, "POST", "/model/"+long, "{}")
	if a := e.lastAudit(); len(a.Method) > maxAuditValue+64 || len(a.Reason) > 2*maxAuditValue {
		t.Fatalf("a long path: method %d bytes, reason %d bytes", len(a.Method), len(a.Reason))
	}
	e.do(c, "POST", "/model/api/chat", `{"model":"`+long+`","messages":[]}`)
	if a := e.lastAudit(); len(a.Target) > maxAuditValue+64 || len(a.Reason) > 2*maxAuditValue {
		t.Fatalf("a long model: target %d bytes, reason %d bytes", len(a.Target), len(a.Reason))
	}
}

// A body over the operator's limit is refused with request.too_large, at,
// just under and just over the limit, whether or not it declares its length.
func TestModelBodiesOverTheLimitAreRefused(t *testing.T) {
	const max = 1 << 10
	e := setupWith(t, func(c *Config) { c.ModelMaxBody = max })
	c := e.client(id(t, "agent", "researcher"))
	body := func(n int) string { // a chat body of exactly n bytes
		head := `{"model":"` + testModel + `","messages":[{"role":"user","content":"`
		return head + strings.Repeat("a", n-len(head)-len(`"}]}`)) + `"}]}`
	}
	for _, n := range []int{max - 1, max} {
		if status, _ := e.do(c, "POST", "/model/api/chat", body(n)); status != http.StatusOK {
			t.Fatalf("%d bytes: status %d", n, status)
		}
	}
	if status, _ := e.do(c, "POST", "/model/api/chat", body(max+1)); status != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d bytes: status %d", max+1, status)
	}
	if a := e.lastAudit(); a.Code != CodeRequestTooLarge {
		t.Fatalf("audit = %+v", a)
	}
	// Without a declared length (chunked), the limit holds as it's read.
	req, _ := http.NewRequest("POST", e.gwURL+"/model/api/chat", io.MultiReader(strings.NewReader(body(max+1))))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge || e.model.count() != 2 {
		t.Fatalf("chunked: status %d, model reached %d times", resp.StatusCode, e.model.count())
	}
	reg, err := registry.Parse([]byte("trust_domain: garrison.test\nupstreams: {model: http://m, tools: http://t}\nagents:\n  a: {models: [m:1b]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Registry: reg, ModelMaxBody: -1}); err == nil {
		t.Fatal("a negative limit was accepted")
	}
}

// A streamed chat reaches the agent as it's produced, not when it ends.
func TestModelResponsesStream(t *testing.T) {
	e := setup(t)
	release := make(chan struct{})
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		fmt.Fprintln(w, `{"message":{"content":"first"},"done":false}`)
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprintln(w, `{"done":true}`)
	}
	req, _ := http.NewRequest("POST", e.gwURL+"/model/api/chat",
		strings.NewReader(`{"model":"`+testModel+`","messages":[],"stream":true}`))
	resp, err := e.client(id(t, "agent", "researcher")).Do(req)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first, err := bufio.NewReader(resp.Body).ReadString('\n')
	close(release) // only now may the model finish
	if err != nil || !strings.Contains(first, "first") {
		t.Fatalf("first line %q, %v", first, err)
	}
}

// The model server never sees a task token.
func TestTheModelGetsNoTaskToken(t *testing.T) {
	e := setup(t)
	e.do(e.client(id(t, "agent", "researcher")), "POST", "/model/api/chat", chatBody, tasktoken.Header, "a-token")
	if e.model.count() != 1 || e.model.reqs[0].Header.Get(tasktoken.Header) != "" {
		t.Fatalf("the model saw the task token")
	}
}

// TestModelBodyMemory measures what checking one body at the default cap
// holds at its peak, for DefaultModelMaxCalls' sizing. It reports, and
// fails only if the peak is far above what that sizing assumes.
func TestModelBodyMemory(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	head := `{"model":"` + testModel + `","messages":[`
	var b strings.Builder
	b.WriteString(head)
	for i := 0; b.Len() < DefaultModelMaxBody-200; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"role":"user","content":"` + strings.Repeat("é", 40) + `"}`)
	}
	b.WriteString("]}")
	body := b.String()
	runtime.GC()
	var before, peak runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	done := make(chan uint64)
	go func() {
		var max uint64
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				done <- max
				return
			default:
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > max {
				max = m.HeapInuse
			}
			time.Sleep(time.Millisecond)
		}
	}()
	status, _ := e.do(c, "POST", "/model/api/chat", body)
	close(stop)
	peak.HeapInuse = <-done
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	held := int64(peak.HeapInuse) - int64(before.HeapInuse)
	t.Logf("a %d-byte model body: about %d MiB in use at the peak (test client and fake server included)", len(body), held>>20)
	if held > 120<<20 {
		t.Fatalf("checking one body held %d MiB", held>>20)
	}
}

// h2client is client over HTTP/2. Every response it gets is checked to be
// HTTP/2, so a test can't pass over HTTP/1.1 by mistake.
func (e *env) h2client(as spiffeid.ID) *http.Client {
	src := e.ca.For(e.t, as)
	return &http.Client{Transport: h2only{e.t, &http.Transport{
		TLSClientConfig:   tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(e.gwID)),
		ForceAttemptHTTP2: true,
	}}}
}

type h2only struct {
	t  *testing.T
	rt http.RoundTripper
}

func (h h2only) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := h.rt.RoundTrip(r)
	if err == nil && resp.ProtoMajor != 2 {
		h.t.Errorf("%s %s went over %s, not HTTP/2", r.Method, r.URL.Path, resp.Proto)
	}
	return resp, err
}

// shortReads shortens the body read deadline for a test to about d, whatever
// the body's size.
func shortReads(t *testing.T, d time.Duration) {
	base, rate := bodyReadBase, minBodyRate
	bodyReadBase, minBodyRate = d, 1<<30
	t.Cleanup(func() { bodyReadBase, minBodyRate = base, rate })
}

// slowChat starts a chat whose body stops after its first bytes, and returns
// a channel with the status it ends with (0 if no answer arrived).
func slowChat(t *testing.T, e *env, c *http.Client) chan int {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	req, _ := http.NewRequest("POST", e.gwURL+"/model/api/chat", pr)
	out := make(chan int, 1)
	go func() {
		resp, err := c.Do(req)
		if err != nil {
			out <- 0
			return
		}
		resp.Body.Close()
		out <- resp.StatusCode
	}()
	_, _ = pw.Write([]byte(`{"model":`))
	return out
}

// An agent sending bodies slowly holds only its own share of model calls:
// another agent's chat is served at once; the slow agent's next call waits
// its bounded time, then gets model.busy; the slow bodies get 408 at their
// read deadline, and the agent is served again. Over HTTP/1.1 and HTTP/2.
func TestASlowAgentCantStarveTheOthers(t *testing.T) {
	shortReads(t, 500*time.Millisecond)
	for name, client := range map[string]func(*env, spiffeid.ID) *http.Client{
		"HTTP/1.1": (*env).client, "HTTP/2": (*env).h2client,
	} {
		t.Run(name, func(t *testing.T) {
			e := setupWith(t, func(c *Config) { c.ModelMaxBody = 1 << 10; c.ModelWait = 200 * time.Millisecond })
			slow, planner := client(e, id(t, "agent", "researcher")), client(e, id(t, "agent", "planner"))
			first, second := slowChat(t, e, slow), slowChat(t, e, slow)
			time.Sleep(100 * time.Millisecond) // both have their slots
			start := time.Now()
			if status, _ := e.do(planner, "POST", "/model/api/chat", chatBody); status != http.StatusOK || time.Since(start) > 2*time.Second {
				t.Fatalf("the planner waited %s, status %d", time.Since(start), status)
			}
			start = time.Now()
			if status, _ := e.do(slow, "POST", "/model/api/chat", chatBody); status != http.StatusTooManyRequests {
				t.Fatalf("a third call from the slow agent: status %d", status)
			}
			if d := time.Since(start); d < 150*time.Millisecond {
				t.Fatalf("the third call was refused after %s, without waiting", d)
			}
			if a := e.lastAudit(); a.Code != CodeModelBusy {
				t.Fatalf("audit = %+v", a)
			}
			for _, ch := range []chan int{first, second} {
				select {
				case status := <-ch:
					if status != http.StatusRequestTimeout {
						t.Fatalf("a slow body ended with status %d, want the 408 received", status)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("no answer to a slow body by its read deadline")
				}
			}
			if status, _ := e.do(slow, "POST", "/model/api/chat", chatBody); status != http.StatusOK {
				t.Fatalf("after the slow bodies, the agent's chat: status %d", status)
			}
		})
	}
}

// A call over its agent's share waits for one of its slots, and gets it when
// a call ends; the line of waiting calls is bounded.
func TestAModelCallWaitsForItsAgentsShare(t *testing.T) {
	e := setupWith(t, func(c *Config) {
		c.ModelMaxCallsPerAgent, c.ModelMaxWaitingPerAgent, c.ModelWait = 1, 1, 5*time.Second
	})
	release := make(chan struct{})
	var calls atomic.Int32
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if calls.Add(1) == 1 {
			<-release // the first call is slow
		}
		fmt.Fprint(w, "ok")
	}
	c := e.client(id(t, "agent", "researcher"))
	done := make(chan int, 2)
	go func() { s, _ := e.do(c, "POST", "/model/api/chat", chatBody); done <- s }()
	for e.model.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	go func() { s, _ := e.do(c, "POST", "/model/api/chat", chatBody); done <- s }() // waits
	time.Sleep(100 * time.Millisecond)
	// The line is full: a third is refused at once.
	start := time.Now()
	if s, _ := e.do(c, "POST", "/model/api/chat", chatBody); s != http.StatusTooManyRequests || time.Since(start) > time.Second {
		t.Fatalf("a call past the line: status %d after %s", s, time.Since(start))
	}
	// Another agent isn't held up by any of it.
	if s, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/model/api/chat", chatBody); s != http.StatusOK {
		t.Fatalf("another agent: status %d", s)
	}
	close(release)
	for i := 0; i < 2; i++ {
		if s := <-done; s != http.StatusOK {
			t.Fatalf("a call that waited: status %d", s)
		}
	}
}

// A call holds its slot until the model's reply ends, not only while it's
// checked: the cap bounds the bodies held while the model works.
func TestACallHoldsItsSlotUntilTheReplyEnds(t *testing.T) {
	e := setupWith(t, func(c *Config) { c.ModelMaxCallsPerAgent, c.ModelWait = 1, 100*time.Millisecond })
	release := make(chan struct{})
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		<-release
		fmt.Fprint(w, "ok")
	}
	c := e.client(id(t, "agent", "researcher"))
	done := make(chan int, 1)
	go func() { s, _ := e.do(c, "POST", "/model/api/chat", chatBody); done <- s }()
	for e.model.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if s, _ := e.do(c, "POST", "/model/api/chat", chatBody); s != http.StatusTooManyRequests {
		close(release)
		t.Fatalf("a second call while the first was with the model: status %d", s)
	}
	close(release)
	if s := <-done; s != http.StatusOK {
		t.Fatalf("the first call: status %d", s)
	}
	if s, _ := e.do(c, "POST", "/model/api/chat", chatBody); s != http.StatusOK {
		t.Fatalf("after the first call ended: status %d", s)
	}
}

// Every agent's share must fit in the total.
func TestModelSharesMustFitTheTotal(t *testing.T) {
	reg, err := registry.Parse([]byte("trust_domain: garrison.test\nupstreams: {model: http://m, tools: http://t}\nagents:\n" +
		"  a: {models: [m:1b]}\n  b: {models: [m:1b]}\n  c: {models: [m:1b]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Registry: reg, ModelMaxCalls: 5, ModelMaxCallsPerAgent: 2}); err == nil {
		t.Fatal("3 agents at 2 calls each were accepted with a total of 5")
	}
	if _, err := New(Config{Registry: reg, ModelMaxCalls: 6, ModelMaxCallsPerAgent: 2}); err != nil {
		t.Fatal(err)
	}
}

// rawH1 sends an HTTP/1.1 request as agent over its own TLS connection:
// headers, then first, then nothing more (or, with trickle, a byte every
// 100 ms). It returns the status the client actually received within 5 s
// (0 if none) and whether the gateway then closed the connection.
func rawH1(t *testing.T, e *env, as spiffeid.ID, method, path, length string, first string, trickle bool) (int, bool) {
	t.Helper()
	src := e.ca.For(t, as)
	cfg := tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(e.gwID))
	cfg.NextProtos = []string{"http/1.1"}
	conn, err := tls.Dial("tcp", strings.TrimPrefix(e.gwURL, "https://"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	head := method + " " + path + " HTTP/1.1\r\nHost: gw\r\nContent-Type: application/json\r\n"
	if length == "chunked" {
		head += "Transfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n%s", len(first), first)
	} else {
		head += "Content-Length: " + length + "\r\n\r\n" + first
	}
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	if trickle {
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
					if _, err := conn.Write([]byte("x")); err != nil {
						return
					}
				}
			}
		}()
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = br.ReadByte()
	return resp.StatusCode, err == io.EOF
}

// Whenever the gateway answers without having read the whole body (a body
// that stalls or trickles past its deadline, or a refusal before the body is
// read), the client gets the answer promptly and the connection closes: no
// one waits on the rest of the body. Declared lengths small and large,
// chunked, over HTTP/1.1, on the model and tools routes.
func TestAnAnswerWithoutTheBodyClosesTheConnection(t *testing.T) {
	shortReads(t, 300*time.Millisecond)
	e := setupWith(t, func(c *Config) { c.ModelMaxBody = 1 << 20 })
	researcher, silent := id(t, "agent", "researcher"), id(t, "agent", "silent")
	cases := []struct {
		name, method, path string
		as                 spiffeid.ID
		want               int
	}{
		{"model, during the read", "POST", "/model/api/chat", researcher, http.StatusRequestTimeout},
		{"tools, during the read", "POST", "/mcp", researcher, http.StatusRequestTimeout},
		{"model, refused before the read", "POST", "/model/api/pull", researcher, http.StatusForbidden},
		{"tools, refused before the read", "POST", "/mcp", silent, http.StatusForbidden},
		{"an unknown route", "POST", "/nowhere", researcher, http.StatusNotFound},
	}
	for _, c := range cases {
		for _, length := range []string{"500", "900000", "chunked"} {
			for _, trickle := range []bool{false, true} {
				name := fmt.Sprintf("%s, %s, trickle=%v", c.name, length, trickle)
				start := time.Now()
				status, closed := rawH1(t, e, c.as, c.method, c.path, length, `{"x":`, trickle)
				if status != c.want || !closed || time.Since(start) > 4*time.Second {
					t.Errorf("%s: status %d received, closed %v, after %s", name, status, closed, time.Since(start))
				}
			}
		}
	}
}

// Over HTTP/2 the answer arrives promptly too, for declared and chunked bodies.
func TestAnAnswerWithoutTheBodyArrivesOverHTTP2(t *testing.T) {
	shortReads(t, 300*time.Millisecond)
	e := setupWith(t, func(c *Config) { c.ModelMaxBody = 1 << 20 })
	c := e.h2client(id(t, "agent", "researcher"))
	for _, path := range []string{"/model/api/chat", "/mcp", "/model/api/pull"} {
		for _, length := range []int64{-1, 500, 900000} {
			pr, pw := io.Pipe()
			req, _ := http.NewRequest("POST", e.gwURL+path, pr)
			req.ContentLength = length
			got := make(chan int, 1)
			go func() {
				resp, err := c.Do(req)
				if err != nil {
					got <- 0
					return
				}
				resp.Body.Close()
				got <- resp.StatusCode
			}()
			_, _ = pw.Write([]byte(`{"x":`))
			select {
			case status := <-got:
				if status == 0 || status == http.StatusOK {
					t.Errorf("%s, length %d: status %d", path, length, status)
				}
			case <-time.After(4 * time.Second):
				t.Errorf("%s, length %d: no answer", path, length)
			}
			pw.Close()
		}
	}
}

// The read deadline covers the request body only: a reply that streams for
// longer than it reaches the agent whole.
func TestALongReplyOutlivesTheReadDeadline(t *testing.T) {
	shortReads(t, 100*time.Millisecond)
	for name, client := range map[string]func(*env, spiffeid.ID) *http.Client{
		"HTTP/1.1": (*env).client, "HTTP/2": (*env).h2client,
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
				for i := 0; i < 4; i++ {
					fmt.Fprintf(w, "chunk %d\n", i)
					w.(http.Flusher).Flush()
					time.Sleep(200 * time.Millisecond)
				}
			}
			status, body := e.do(client(e, id(t, "agent", "researcher")), "POST", "/model/api/chat",
				`{"model":"`+testModel+`","messages":[],"stream":true}`)
			if status != http.StatusOK || strings.Count(body, "chunk") != 4 {
				t.Fatalf("status %d, body %q", status, body)
			}
		})
	}
}

// A call that takes no body is refused with one, declared or chunked.
func TestABodyOnTheVersionCallIsRefused(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher"))
	if status, _ := e.do(c, "GET", "/model/api/version", "x"); status != http.StatusBadRequest {
		t.Fatalf("a declared body: status %d", status)
	}
	req, _ := http.NewRequest("GET", e.gwURL+"/model/api/version", io.MultiReader(strings.NewReader(strings.Repeat("x", 5<<20))))
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("a chunked body: status %d", resp.StatusCode)
		}
	}
	if e.model.count() != 0 {
		t.Fatal("a body reached the model server")
	}
	if status, _ := e.do(c, "GET", "/model/api/version", ""); status != http.StatusOK || e.model.count() != 1 {
		t.Fatalf("no body: status %d", status)
	}
}

// While the gateway stops, a body still trickling in is cut at its read
// deadline, its caller gets the answer, and the stop doesn't wait on it.
// Over HTTP/1.1 and HTTP/2.
func TestASlowBodyIsAnsweredWhileTheGatewayStops(t *testing.T) {
	shortReads(t, 300*time.Millisecond)
	for name, client := range clients {
		t.Run(name, func(t *testing.T) { slowBodyWhileStopping(t, client) })
	}
}

func slowBodyWhileStopping(t *testing.T, client func(*env, spiffeid.ID) *http.Client) {
	e := setup(t)
	stop, ran := serveStopping(t, e)
	slow := slowChat(t, e, client(e, id(t, "agent", "researcher")))
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	stop()
	select {
	case status := <-slow:
		if status != http.StatusRequestTimeout {
			t.Fatalf("the slow body: status %d", status)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no answer to the slow body while stopping")
	}
	select {
	case err := <-ran:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the stop waited on the slow body")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stopping took %s", d)
	}
}

// waitingFor reports how many of agent's model calls are waiting for a slot.
func (e *env) waitingFor(agent string) int {
	a := e.gw.modelCalls.agent(agent)
	e.gw.modelCalls.mu.Lock()
	defer e.gw.modelCalls.mu.Unlock()
	return a.waiting
}

// A waiting model call whose client gives up: over HTTP/2 the stream's reset
// cancels it, and its place is freed at once. Over HTTP/1.1, net/http doesn't
// see the connection close until the body has been read, and the wait comes
// before the read, so the place is kept until the call's wait ends. That is
// the bound: one agent's line, at most ModelMaxWaitingPerAgent places, for at
// most ModelWait. This test pins both, so a change in either shows.
func TestAWaitingCallWhoseClientGivesUp(t *testing.T) {
	const wait = 600 * time.Millisecond
	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			e := setupWith(t, func(c *Config) { c.ModelMaxCallsPerAgent, c.ModelMaxWaitingPerAgent, c.ModelWait = 1, 1, wait })
			release := make(chan struct{})
			defer close(release)
			e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) { <-release }
			c := client(e, id(t, "agent", "researcher"))
			go func() {
				if resp, err := c.Post(e.gwURL+"/model/api/chat", "application/json", strings.NewReader(chatBody)); err == nil {
					resp.Body.Close()
				}
			}()
			for e.model.count() == 0 {
				time.Sleep(10 * time.Millisecond)
			}
			ctx, cancel := context.WithCancel(context.Background())
			req, _ := http.NewRequestWithContext(ctx, "POST", e.gwURL+"/model/api/chat", strings.NewReader(chatBody))
			go func() {
				if resp, err := c.Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			for e.waitingFor("researcher") == 0 {
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			time.Sleep(150 * time.Millisecond)
			if name == "HTTP/2" {
				if n := e.waitingFor("researcher"); n != 0 {
					t.Fatalf("a canceled HTTP/2 call still waits (%d)", n)
				}
				return
			}
			if n := e.waitingFor("researcher"); n != 1 {
				t.Fatalf("over HTTP/1.1, %d waiting after the client gave up: the documented bound changed", n)
			}
			time.Sleep(wait)
			if n := e.waitingFor("researcher"); n != 0 {
				t.Fatalf("over HTTP/1.1, the place was still kept after its wait ended (%d)", n)
			}
		})
	}
}

// Over HTTP/2, one connection carries an agent's calls. An early answer on
// one stream closes the connection for new calls (GOAWAY), but a reply
// already streaming on another stream of it arrives whole, and the next call
// goes on a new connection.
func TestAnEarlyAnswerDoesntCutAnotherStreamOnTheConnection(t *testing.T) {
	shortReads(t, 300*time.Millisecond)
	e := setup(t)
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		for i := 0; i < 5; i++ {
			fmt.Fprintf(w, "chunk %d\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(150 * time.Millisecond)
		}
	}
	c := e.h2client(id(t, "agent", "researcher"))
	streamed := make(chan string, 1)
	go func() {
		resp, err := c.Post(e.gwURL+"/model/api/chat", "application/json",
			strings.NewReader(`{"model":"`+testModel+`","messages":[],"stream":true}`))
		if err != nil {
			streamed <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		streamed <- string(b)
	}()
	for e.model.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	// On the same connection: a body that stalls, answered early.
	if status := <-slowChat(t, e, c); status != http.StatusRequestTimeout {
		t.Fatalf("the stalled body: status %d", status)
	}
	if body := <-streamed; strings.Count(body, "chunk") != 5 {
		t.Fatalf("the streaming reply on the same connection: %q", body)
	}
	if status, _ := e.do(c, "POST", "/model/api/chat", chatBody); status != http.StatusOK {
		t.Fatalf("the next call: status %d", status)
	}
}

// switchHeaders are ways a request can ask to switch protocols.
var switchHeaders = map[string][]string{
	"Upgrade, with Connection: Upgrade": {"Connection", "Upgrade", "Upgrade", "websocket"},
	"Connection in mixed case, listed":  {"Connection", "keep-alive, uPgRaDe", "Upgrade", "h2c"},
	"Upgrade alone":                     {"Upgrade", "websocket"},
	"Connection: upgrade alone":         {"Connection", "upgrade"},
}

// No route switches protocols. A request asking to (an Upgrade header, a
// Connection header naming upgrade in any form, or CONNECT) is refused for
// every caller and route before anything is forwarded, and recorded.
func TestNoRequestSwitchesProtocols(t *testing.T) {
	e := setup(t)
	for _, route := range []struct {
		as, path string
		reached  *upstream
	}{
		{"planner", "/a2a/executor/", e.executor},
		{"researcher", "/model/api/chat", e.model},
		{"researcher", "/mcp", e.tools},
	} {
		for name, hdr := range switchHeaders {
			status, _ := e.do(e.client(id(t, "agent", route.as)), "POST", route.path, chatBody, hdr...)
			if status != http.StatusBadRequest || route.reached.count() != 0 {
				t.Fatalf("%s, %s: status %d, upstream reached %d times", route.path, name, status, route.reached.count())
			}
			if a := e.lastAudit(); a.Code != CodeProtocolSwitch || a.Decision != "deny" {
				t.Fatalf("%s, %s: audit = %+v", route.path, name, a)
			}
		}
	}
	req, _ := http.NewRequest(http.MethodConnect, e.gwURL+"/a2a/executor/", nil)
	resp, err := e.client(id(t, "agent", "planner")).Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("CONNECT: status %d", resp.StatusCode)
		}
	}
	if e.executor.count() != 0 {
		t.Fatal("CONNECT reached the agent")
	}
}

// The approver's routes refuse it too.
func TestTheApprovalRoutesDontSwitchProtocols(t *testing.T) {
	te := setupHolds(t, time.Second, 5)
	for name, hdr := range switchHeaders {
		status, _ := te.do(te.approver(), "GET", "/approvals", "", hdr...)
		if status != http.StatusBadRequest || te.lastAudit().Code != CodeProtocolSwitch {
			t.Fatalf("%s: status %d", name, status)
		}
	}
}

// An upstream that answers an ordinary request by switching protocols (101)
// gets no tunnel: the caller gets an error, never the switched connection.
func TestAnUpstreamCantSwitchProtocols(t *testing.T) {
	switchTo := func(t *testing.T) func(http.ResponseWriter, *http.Request, []byte) {
		return func(w http.ResponseWriter, r *http.Request, _ []byte) {
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("the upstream couldn't answer 101: %v", err)
				return
			}
			defer conn.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			rw.Flush()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.Copy(conn, conn) // an echo, if anything got through
		}
	}
	for _, route := range []struct {
		name, path, body string
		up               func(*env) *upstream
	}{
		{"model", "/model/api/chat", chatBody, func(e *env) *upstream { return e.model }},
		{"tools", "/mcp", toolCall("read_file"), func(e *env) *upstream { return e.tools }},
	} {
		t.Run(route.name, func(t *testing.T) {
			e := setup(t)
			route.up(e).respond = switchTo(t)
			c := e.client(id(t, "agent", "researcher"))
			c.Timeout = 5 * time.Second // a tunnel that got through fails the test, not hangs it
			status, _ := e.do(c, "POST", route.path, route.body)
			if status != http.StatusBadGateway {
				t.Fatalf("an upstream's 101: status %d", status)
			}
		})
	}
}

// The response writer every handler gets can't be taken over: it offers a
// read deadline and Flush of what's beneath it, never Hijack.
func TestTheRecorderCantBeHijacked(t *testing.T) {
	var hijackable atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		rc := http.NewResponseController(rec)
		if _, _, err := rc.Hijack(); err == nil {
			hijackable.Store(true)
			return
		}
		if rc.SetReadDeadline(time.Now().Add(time.Second)) != nil || rc.Flush() != nil {
			hijackable.Store(true) // what it should offer, it doesn't
		}
	}))
	defer srv.Close()
	if resp, err := http.Get(srv.URL); err == nil {
		resp.Body.Close()
	}
	if hijackable.Load() {
		t.Fatal("the recorder can be hijacked, or lost its deadline or Flush")
	}
}

// lastDecision returns the last decision record.
func (e *env) lastDecision() audit.Record {
	e.t.Helper()
	var last audit.Record
	for _, r := range e.auditRecords() {
		if r.Type == audit.Decision {
			last = r
		}
	}
	return last

}

// An agent's A2A route serves its card and messages to it, nothing else:
// no other path or method, and no JSON-RPC method but sending a message
// (reading or listing tasks, cancelling, push-notification settings).
// With task tokens and without.
func TestTheA2ARouteServesOnlyCardsAndMessages(t *testing.T) {
	check := func(t *testing.T, e *env, as string, reached *upstream) {
		c := e.client(id(t, "agent", as))
		before := reached.count()
		for _, call := range []struct{ method, path, body string }{
			{"GET", "/a2a/executor/", ""},
			{"GET", "/a2a/executor/.well-known/agent.json", ""},
			{"GET", "/a2a/executor/tasks/1", ""},
			{"POST", "/a2a/executor/rpc", sendMessage("hi")},
			{"POST", "/a2a/executor/.well-known/agent-card.json", sendMessage("hi")},
			{"PUT", "/a2a/executor/", sendMessage("hi")},
			{"DELETE", "/a2a/executor/", ""},
		} {
			if status, _ := e.do(c, call.method, call.path, call.body); status != http.StatusForbidden || e.lastAudit().Code != CodeA2ARoute {
				t.Fatalf("%s %s: status %d, audit %+v", call.method, call.path, status, e.lastAudit())
			}
		}
		for _, method := range []string{"tasks/get", "GetTask", "ListTasks", "tasks/cancel", "CancelTask",
			"CreateTaskPushNotificationConfig", "tasks/pushNotificationConfig/set", "SubscribeToTask", "tasks/resubscribe",
			"GetExtendedAgentCard", ""} {
			body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"id":"t1"}}`
			if status, _ := e.do(c, "POST", "/a2a/executor/", body); status != http.StatusForbidden || e.lastAudit().Code != CodeA2AMethod {
				t.Fatalf("method %q: status %d, audit %+v", method, status, e.lastAudit())
			}
		}
		if reached.count() != before {
			t.Fatalf("refused calls reached the agent (%d)", reached.count()-before)
		}
		if status, _ := e.do(c, "GET", "/a2a/executor/.well-known/agent-card.json", ""); status != http.StatusOK {
			t.Fatalf("the agent card: status %d", status)
		}
	}
	t.Run("identity only", func(t *testing.T) {
		e := setup(t)
		check(t, e, "planner", e.executor)
		if status, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/", sendMessage("hi")); status != http.StatusOK {
			t.Fatalf("a message: status %d", status)
		}
	})
	t.Run("with task tokens", func(t *testing.T) {
		te := setupTasks(t, scopeReadAndSendToDana)
		check(t, te.env, "planner", te.agents["executor"])
		te.delegate(te.start(), "executor")
	})
}

// A caller's Connection header can't strip a header the gateway adds: the
// task token reaches the agent it was minted for whatever the caller lists.
func TestACallerCantStripTheGatewaysHeaders(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	root := te.start()
	status, _ := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/", sendMessage("do it"),
		tasktoken.Header, root, "Connection", "Garrison-Task")
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	w := te.agents["worker"]
	if w.reqs[len(w.reqs)-1].Header.Get(tasktoken.Header) == "" {
		t.Fatal("the caller's Connection header stripped the task token the gateway added")
	}
}
