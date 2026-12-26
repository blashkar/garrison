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

// A card request is the card's path exactly as sent, with no query and no
// body, so it carries nothing from caller to target.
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
	if status, _ := e.do(c, "GET", "/a2a/executor/.well-known/agent-card.json", ""); status != http.StatusOK {
		t.Fatalf("the card: status %d", status)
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
