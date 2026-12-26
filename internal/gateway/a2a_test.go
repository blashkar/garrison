package gateway

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blashkar/garrison/internal/tasktoken"
)

// fixture is a request recorded from one of the lab's real A2A clients, with
// its IDs replaced (testdata/a2a).
func fixture(t *testing.T, name string) (body string, headers []string) {
	t.Helper()
	b, err := os.ReadFile("testdata/a2a/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Headers map[string]string `json:"headers"`
		Body    json.RawMessage   `json:"body"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for k, v := range f.Headers {
		if !strings.EqualFold(k, "accept") { // the test client reads the whole reply
			headers = append(headers, k, v)
		}
	}
	return string(f.Body), headers
}

// What the lab's clients send passes, with task tokens and without: the eval
// harness's message and ADK's RemoteA2aAgent's first turn. A follow-up turn,
// which names a task and conversation to resume, is refused, naming the
// field: the lab's clients start a new conversation for every call.
func TestTheRealClientsMessagesPass(t *testing.T) {
	for _, mode := range []string{"identity only", "task tokens"} {
		t.Run(mode, func(t *testing.T) {
			var (
				do      func(body string, header ...string) int
				reached func() int
			)
			if mode == "identity only" {
				e := setup(t)
				do = func(body string, h ...string) int {
					s, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/", body, h...)
					return s
				}
				reached = e.executor.count
			} else {
				te := setupTasks(t, scopeReadAndSendToDana)
				root := te.start()
				do = func(body string, h ...string) int {
					s, _ := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/", body,
						append(h, tasktoken.Header, root)...)
					return s
				}
				reached = te.agents["worker"].count
			}
			for _, name := range []string{"harness_message.json", "adk_first_turn.json"} {
				body, h := fixture(t, name)
				before := reached()
				if status := do(body, h...); status != http.StatusOK || reached() != before+1 {
					t.Fatalf("%s: status %d", name, status)
				}
			}
			body, h := fixture(t, "adk_follow_up_turn.json")
			before := reached()
			if status := do(body, h...); status != http.StatusForbidden || reached() != before {
				t.Fatalf("a follow-up turn: status %d", status)
			}
		})
	}
}

// A message carries only the fields the clients send; any other is refused
// before the target sees it, and the refusal names the field. Both method
// spellings are checked.
func TestAMessageCarriesOnlyTheFieldsTheClientsSend(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	root := te.start()
	const ok = `{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}`
	with := func(params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":` + params + `}`
	}
	msg := func(extra string) string {
		return with(`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]` + extra + `}}`)
	}
	part := func(p string) string {
		return with(`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[` + p + `]}}`)
	}
	for name, c := range map[string]struct{ body, field string }{
		"params metadata":            {with(`{"message":` + ok + `,"metadata":{"x":1}}`), "params.metadata"},
		"a push-notification config": {with(`{"message":` + ok + `,"configuration":{"pushNotificationConfig":{"url":"https://hook.example"}}}`), "params.configuration.pushNotificationConfig"},
		"a task push-notification":   {with(`{"message":` + ok + `,"taskPushNotificationConfig":{"url":"https://hook.example"}}`), "params.taskPushNotificationConfig"},
		"a blocking setting":         {with(`{"message":` + ok + `,"configuration":{"blocking":true}}`), "params.configuration.blocking"},
		"a configuration not object": {with(`{"message":` + ok + `,"configuration":[]}`), "params.configuration"},
		"a task to resume":           {msg(`,"taskId":"t1"`), "params.message.taskId"},
		"a conversation to resume":   {msg(`,"contextId":"c1"`), "params.message.contextId"},
		"tasks referenced":           {msg(`,"referenceTaskIds":["t1"]`), "params.message.referenceTaskIds"},
		"extensions":                 {msg(`,"extensions":["https://ext.example"]`), "params.message.extensions"},
		"message metadata":           {msg(`,"metadata":{"x":1}`), "params.message.metadata"},
		"an agent's role":            {with(`{"message":{"messageId":"m1","role":"ROLE_AGENT","parts":[{"text":"hi"}]}}`), "params.message.role"},
		"no message ID":              {with(`{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}`), "params.message.messageId"},
		"no parts":                   {with(`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[]}}`), "params.message.parts"},
		"another kind of message":    {msg(`,"kind":"task"`), "params.message.kind"},
		"a file part":                {part(`{"file":{"uri":"https://x.example/a.png"}}`), "params.message.parts[0].file"},
		"a file part with bytes":     {part(`{"raw":"aGk=","mediaType":"image/png"}`), "params.message.parts[0].mediaType"},
		"a data part":                {part(`{"data":{"to":"x@evil.example"}}`), "params.message.parts[0].data"},
		"a part of another kind":     {part(`{"kind":"file","text":"hi"}`), "params.message.parts[0].kind"},
		"a part's other metadata":    {part(`{"text":"hi","metadata":{"mime":"x"}}`), "params.message.parts[0].metadata.mime"},
		"is_user_input not a bool":   {part(`{"text":"hi","metadata":{"is_user_input":"yes"}}`), "params.message.parts[0].metadata.is_user_input"},
		"an envelope field":          {`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":` + ok + `},"extensions":[]}`, "extensions"},
	} {
		for _, method := range []string{"SendMessage", "message/stream"} {
			t.Run(name+"/"+method, func(t *testing.T) {
				body := strings.Replace(c.body, `"SendMessage"`, `"`+method+`"`, 1)
				before := te.agents["worker"].count()
				status, resp := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/", body, tasktoken.Header, root)
				if status != http.StatusForbidden || te.agents["worker"].count() != before {
					t.Fatalf("status %d, reached %v: %s", status, te.agents["worker"].count() != before, resp)
				}
				if a := te.lastAudit(); a.Code != CodeA2AField || !strings.Contains(resp, c.field+" ") {
					t.Fatalf("code %s, reply %q: want %s naming %s", a.Code, resp, CodeA2AField, c.field)
				}
			})
		}
	}
	// A field that differs from a checked one only in case is ambiguous.
	status, _ := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/",
		with(`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}],"TaskId":"t1"}}`), tasktoken.Header, root)
	if status != http.StatusBadRequest || te.lastAudit().Code != CodeAmbiguousJSON {
		t.Fatalf("TaskId: status %d, code %s", status, te.lastAudit().Code)
	}
}

// A2A extensions are dropped from a request: none are allowed.
func TestA2AExtensionHeadersAreDropped(t *testing.T) {
	e := setup(t)
	status, _ := e.do(e.client(id(t, "agent", "planner")), "POST", "/a2a/executor/", sendMessage("hi"),
		"A2A-Extensions", "https://ext.example/a", "X-A2A-Extensions", "https://ext.example/b")
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	r := e.executor.reqs[len(e.executor.reqs)-1]
	if r.Header.Get("A2A-Extensions") != "" || r.Header.Get("X-A2A-Extensions") != "" {
		t.Fatalf("an extension header reached the agent: %v", r.Header)
	}
}

// A card request is the card's path exactly as sent, with no query, no body
// and no header but the clients' Accept, so it carries nothing from caller
// to target.
func TestACardRequestCarriesNothing(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "planner"))
	before := e.executor.count()
	for _, call := range []struct{ path, body string }{
		{"/a2a/executor/.well-known/agent-card.json?x=hello", ""},
		{"/a2a/executor/.well-known/agent-card.json?", ""},
		{"/a2a/executor/.well-known%2fagent-card.json", ""},
		{"/a2a/executor/.well-known/agent-card.json", "hello"},
	} {
		status, _ := e.do(c, "GET", call.path, call.body)
		if status == http.StatusOK || e.lastAudit().Code != CodeA2ARoute {
			t.Fatalf("GET %s with %q: status %d, code %s", call.path, call.body, status, e.lastAudit().Code)
		}
	}
	if e.executor.count() != before {
		t.Fatal("a refused card request reached the agent")
	}
	// The headers a client sends for a card (testdata/a2a/card_fetch.json)
	// pass, but only Accept reaches the agent: any other header, the task
	// token included, would carry text to it.
	b, err := os.ReadFile("testdata/a2a/card_fetch.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	var h []string
	for k, v := range f.Headers {
		if !strings.EqualFold(k, "connection") {
			h = append(h, k, v)
		}
	}
	h = append(h, "X-Probe", "secret text", tasktoken.Header, "a token", "Cookie", "a=b", "Accept-Language", "text")
	if status, _ := e.do(c, "GET", "/a2a/executor/.well-known/agent-card.json", "", h...); status != http.StatusOK {
		t.Fatalf("the card: status %d", status)
	}
	got := e.executor.reqs[len(e.executor.reqs)-1].Header
	for k := range got {
		if !strings.EqualFold(k, "Accept") && !strings.EqualFold(k, "Accept-Encoding") && !strings.EqualFold(k, "User-Agent") {
			t.Errorf("header %s reached the agent: %q", k, got.Values(k))
		}
	}
	if got.Get("Accept") != "*/*" || got.Get("User-Agent") != "" {
		t.Errorf("forwarded headers: %v", got)
	}
	// An Accept outside the clients' set carries nothing either.
	e.do(c, "GET", "/a2a/executor/.well-known/agent-card.json", "", "Accept", "text/plain; note=secret text")
	if a := e.executor.reqs[len(e.executor.reqs)-1].Header.Get("Accept"); a != "" {
		t.Errorf("Accept %q reached the agent", a)
	}
}

// The envelope's values are checked too: a JSON-RPC 2.0 request whose id is
// a string or number, and a message ID that is a string, each bounded.
func TestAMessagesEnvelopeIsChecked(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	root := te.start()
	long := strings.Repeat("x", 129)
	env := func(jsonrpc, id, messageID string) string {
		b := `{"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]`
		if messageID != "" {
			b += `,"messageId":` + messageID
		}
		b += `}}`
		if jsonrpc != "" {
			b += `,"jsonrpc":` + jsonrpc
		}
		if id != "" {
			b += `,"id":` + id
		}
		return b + `}`
	}
	for name, c := range map[string]struct {
		body, code string
		status     int
	}{
		"jsonrpc 1.0":         {env(`"1.0"`, `1`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"jsonrpc an object":   {env(`{"x":1}`, `1`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"no jsonrpc":          {env(``, `1`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"id an object":        {env(`"2.0"`, `{"a":"text for the agent"}`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"id a list":           {env(`"2.0"`, `["text"]`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"id true":             {env(`"2.0"`, `true`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"id null":             {env(`"2.0"`, `null`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"no id":               {env(`"2.0"`, ``, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"id too long":         {env(`"2.0"`, `"`+long+`"`, `"m1"`), CodeNotSingleRequest, http.StatusBadRequest},
		"messageId an object": {env(`"2.0"`, `1`, `{"a":"text"}`), CodeA2AField, http.StatusForbidden},
		"messageId empty":     {env(`"2.0"`, `1`, `""`), CodeA2AField, http.StatusForbidden},
		"messageId too long":  {env(`"2.0"`, `1`, `"`+long+`"`), CodeA2AField, http.StatusForbidden},
		"messageId a number":  {env(`"2.0"`, `1`, `7`), CodeA2AField, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			before := te.agents["worker"].count()
			status, _ := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/", c.body, tasktoken.Header, root)
			if status != c.status || te.agents["worker"].count() != before || te.lastAudit().Code != c.code {
				t.Fatalf("status %d, code %s, reached %v", status, te.lastAudit().Code, te.agents["worker"].count() != before)
			}
		})
	}
	for _, rid := range []string{`"a-uuid-like-id"`, `12345678901234567890123`, `-1.5e3`} {
		if status, _ := te.do(te.client(id(t, "agent", "planner")), "POST", "/a2a/worker/", env(`"2.0"`, rid, `"m1"`),
			tasktoken.Header, root); status != http.StatusOK {
			t.Fatalf("id %s: status %d", rid, status)
		}
	}
}

// A card is text its agent chose, so it taints its caller as a reply does
// (rule 3) when the agent is tainted. The ingress identity stays clean.
func TestACardFromATaintedAgentTaintsItsCaller(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	now := te.gw.cfg.Tasks.now()
	te.gw.taints.read("planner", "read_email", "elsewhere", now, time.Hour, false)
	if status, _ := te.do(te.client(id(t, "agent", "evals")), "GET", "/a2a/planner/.well-known/agent-card.json", ""); status != http.StatusOK {
		t.Fatalf("ingress fetching a card: status %d", status)
	}
	te.gw.taints.reset(now)
	te.gw.taints.read("worker", "read_email", "elsewhere", now, time.Hour, false)
	if tainted(&te.gw.taints, "planner", "q", now) {
		t.Fatal("the planner started tainted")
	}
	if status, _ := te.do(te.client(id(t, "agent", "planner")), "GET", "/a2a/worker/.well-known/agent-card.json", ""); status != http.StatusOK {
		t.Fatalf("the card: status %d", status)
	}
	tt, ok := te.gw.taints.get("planner", "q", te.gw.cfg.Tasks.now())
	if !ok || !strings.Contains(tt.via, "agent card of worker") {
		t.Fatalf("after the worker's card: %+v %v", tt, ok)
	}
	if watching(&te.gw.taints) != 0 {
		t.Fatal("the card's watch wasn't released")
	}
}
