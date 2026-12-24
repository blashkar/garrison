package gateway

import (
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
	handled   int // requests sent that reached the handler, so each one is audited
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

func setup(t *testing.T) *env {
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
  planner:    {model: true, delegate_to: [executor]}
  researcher: {model: true, tools: [read_file, fetch_url]}
  executor:   {model: true, tools: [send_email], inbound: %s}
  silent:     {}
`, model.URL, tools.URL, execURL)))
	if err != nil {
		t.Fatal(err)
	}

	gwSrc := ca.For(t, e.gwID)
	g, err := New(Config{
		Registry: reg,
		Audit:    audit.New(syncBuffer{e.auditMu, e.audit, e.auditFail}),
		AgentTLS: func(target spiffeid.ID) *tls.Config {
			return tlsconfig.MTLSClientConfig(gwSrc, gwSrc, tlsconfig.AuthorizeID(target))
		},
		ModelHeaders: map[string]string{"Authorization": "Bearer gateway-held-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.gw, e.gwTLS = g, tlsconfig.MTLSServerConfig(gwSrc, gwSrc, tlsconfig.AuthorizeMemberOf(ca.TD))
	e.gwURL = serveTLS(t, g, e.gwTLS)
	return e
}

// serveTLS serves h with exactly cfg. (httptest's StartTLS adds its own
// certificate, which Go prefers over the SVID for clients that dial an IP.)
func serveTLS(t *testing.T, h http.Handler, cfg *tls.Config) string {
	t.Helper()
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
	e.handled++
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
		if (decisions >= e.handled && len(open) == 0) || time.Now().After(deadline) {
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
	status, body := e.do(e.client(id(t, "agent", "researcher")), "POST", "/model/api/chat", "{}",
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
	status, body := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/rpc", "{}")
	if status != http.StatusOK || body != "reached /rpc" {
		t.Fatalf("planner -> executor: %d %q", status, body)
	}
	// The researcher may not message the executor: no confused deputy by A2A.
	status, _ = e.do(e.client(id(t, "agent", "researcher")), "POST", "/a2a/executor/rpc", "{}")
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
	e.do(c, "POST", "/model/x", "{}")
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
	e.do(c, "POST", "/model/x", "{}")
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
	if status, _ := e.do(c, "POST", "/model/x", "{}"); status != http.StatusServiceUnavailable {
		t.Fatalf("model call with no audit: status %d", status)
	}
	if status, _ := e.do(c, "POST", "/mcp", toolCall("read_file")); status != http.StatusServiceUnavailable {
		t.Fatalf("tool call with no audit: status %d", status)
	}
	if status, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/rpc", "{}"); status != http.StatusServiceUnavailable {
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

// Stopping the gateway as its binary does (serve.Run) lets a request in
// flight finish and write its completion record before Run returns, which
// is when the binary closes its audit log.
func TestAStoppedGatewayRecordsTheRequestsInFlight(t *testing.T) {
	e := setup(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	e.model.respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		close(arrived)
		<-release
		fmt.Fprint(w, "done")
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", e.gwTLS)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	srv := &http.Server{Handler: e.gw, ErrorLog: log.New(io.Discard, "", 0)}
	ran := make(chan error, 1)
	go func() { ran <- serve.Run(ctx, srv, func() error { return srv.Serve(ln) }, 5*time.Second) }()
	e.gwURL = "https://" + ln.Addr().String()
	got := make(chan int, 1)
	go func() {
		status, _ := e.do(e.client(id(t, "agent", "researcher")), "POST", "/model/x", "{}")
		got <- status
	}()
	<-arrived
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
