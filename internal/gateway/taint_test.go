package gateway

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blashkar/garrison/internal/tasktoken"
)

// The taint rules (ADR-0009), one at a time, on the store itself.

var (
	t0  = time.Unix(1_000_000, 0)
	ttl = time.Hour
)

func store() *taints { return &taints{ingress: map[string]bool{"evals": true}} }

func tainted(ts *taints, agent, task string, at time.Time) bool {
	_, ok := ts.get(agent, task, at)
	return ok
}

// Rule 1: a read taints every agent acting under the task, which carry it
// into their other tasks: the planner, which only delegates, is tainted in
// task b by its researcher's read under task a.
func TestAReadTaintsTheTasksMembersInTheirOtherTasks(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.join("a", "researcher", t0, ttl)
	ts.join("b", "planner", t0, ttl)
	if tainted(ts, "planner", "b", t0) {
		t.Fatal("tainted before any read")
	}
	ts.read("researcher", "read_email", "a", t0, ttl, false)
	tt, ok := ts.get("planner", "b", t0)
	if !ok || tt.agent != "researcher" || tt.via == "" {
		t.Fatalf("planner under b: %+v %v", tt, ok)
	}
}

// Rules 1 and 2 chain across tasks: researcher reads under a, the planner
// (member of a) messages the executor under b, and the executor carries it
// into c.
func TestTaintChainsAcrossThreeTasks(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.join("a", "researcher", t0, ttl)
	ts.read("researcher", "read_email", "a", t0, ttl, false)
	ts.join("b", "planner", t0, ttl)
	ts.join("b", "executor", t0, ttl)
	ts.message("planner", "executor", "b", t0, ttl)
	ts.join("c", "executor", t0, ttl)
	if tt, ok := ts.get("executor", "c", t0); !ok || tt.agent != "researcher" {
		t.Fatalf("executor under c: %+v %v", tt, ok)
	}
}

// Rule 3: a reply taints its caller as soon as a chunk passes, if the target
// was tainted at any time while the reply was under way: even a taint the
// target got after the reply began, and even if it has expired, and the task
// pruned, by the time the chunk arrives.
func TestAReplyCountsAnyTaintLiveWhileItWasInFlight(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.join("a", "researcher", t0, ttl)
	w := ts.watch("planner", "researcher", "a", t0, ttl)
	// The researcher reads under another task after the reply began.
	ts.read("researcher", "read_email", "z", t0.Add(time.Minute), ttl, false)
	late := t0.Add(ttl + 10*time.Minute) // its taint, and task a, are gone
	ts.get("researcher", "a", late)      // prunes
	ts.reply(w, late)
	tt, ok := ts.get("planner", "q", late)
	if !ok || tt.agent != "researcher" || !late.Add(ttl).Equal(tt.until) {
		t.Fatalf("planner after a late chunk: %+v %v", tt, ok)
	}
}

// A reply from a target that was never tainted while it was in flight
// taints nothing.
func TestACleanReplyTaintsNothing(t *testing.T) {
	ts := store()
	ts.read("researcher", "read_email", "z", t0, ttl, false)
	w := ts.watch("planner", "researcher", "a", t0.Add(ttl+time.Minute), ttl) // started after the taint ended
	ts.reply(w, t0.Add(ttl+2*time.Minute))
	if tainted(ts, "planner", "q", t0.Add(ttl+2*time.Minute)) {
		t.Fatal("a reply that began after the target's taint ended tainted its caller")
	}
}

// The ingress identity stands in for the user: a reply to it taints nothing,
// it's never a member, and a new task it starts is clean while its agents
// are.
func TestTheIngressIsNeverTainted(t *testing.T) {
	ts := store()
	ts.join("a", "evals", t0, ttl)
	ts.join("a", "planner", t0, ttl)
	ts.read("planner", "read_email", "a", t0, ttl, false)
	w := ts.watch("evals", "planner", "a", t0, ttl)
	ts.reply(w, t0)
	if tainted(ts, "evals", "b", t0) {
		t.Fatal("the ingress was tainted")
	}
	for _, m := range ts.members("a") {
		if m == "evals" {
			t.Fatal("the ingress is a member")
		}
	}
	ts.join("b", "evals", t0.Add(ttl+time.Minute), ttl)
	ts.join("b", "executor", t0.Add(ttl+time.Minute), ttl)
	ts.message("evals", "executor", "b", t0.Add(ttl+time.Minute), ttl)
	if tainted(ts, "executor", "b", t0.Add(ttl+time.Minute)) {
		t.Fatal("a new task from the ingress started tainted")
	}
}

// Nothing renews an agent's taint but text reaching it: joining tasks and
// querying, however often, don't. Two tainted agents messaging each other do
// renew each other, and stop one TTL after their last exchange.
func TestOnlyTextRenewsATaint(t *testing.T) {
	ts := store()
	ts.read("planner", "read_email", "a", t0, ttl, false)
	for i := 1; i < 6; i++ {
		at := t0.Add(time.Duration(i) * 10 * time.Minute)
		task := fmt.Sprintf("t%d", i)
		ts.join(task, "planner", at, ttl)
		ts.get("planner", task, at)
	}
	if tainted(ts, "planner", "x", t0.Add(ttl)) {
		t.Fatal("joining tasks renewed the planner's own taint")
	}
	// Mutual renewal under steady traffic, then silence.
	ts2 := store()
	ts2.read("planner", "read_email", "a", t0, ttl, false)
	last := t0
	for i := 1; i <= 5; i++ {
		last = t0.Add(time.Duration(i) * 20 * time.Minute)
		ts2.message("planner", "executor", "b", last, ttl)
		ts2.message("executor", "planner", "b", last, ttl)
	}
	if !tainted(ts2, "planner", "x", last.Add(ttl-time.Second)) || !tainted(ts2, "executor", "x", last.Add(ttl-time.Second)) {
		t.Fatal("exchanging messages didn't renew both")
	}
	if tainted(ts2, "planner", "x", last.Add(ttl)) || tainted(ts2, "executor", "x", last.Add(ttl)) {
		t.Fatal("the taint outlived its last exchange by more than one TTL")
	}
}

// Engine-only and untrusted stay apart through every rule, each with its own
// expiry: an engine finding reaching an agent never makes it look tainted by
// untrusted output, nor the reverse.
func TestEngineOnlyTaintStaysApartThroughPropagation(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.join("w", "planner", t0, ttl)
	ts.read("worker", "send_email", "w", t0, ttl, true) // the engine's finding, under w
	if tt, ok := ts.get("planner", "q", t0); !ok || !tt.byEngine {
		t.Fatalf("propagated engine taint: %+v %v", tt, ok)
	}
	ts.read("researcher", "read_email", "a", t0.Add(time.Minute), ttl, false)
	if tt, _ := ts.get("planner", "q", t0.Add(time.Minute)); tt.byEngine {
		t.Fatalf("untrusted output reached the planner, but it's named engine-only: %+v", tt)
	}
	// The worker's engine finding reaches the planner again later, under a
	// clean task: the untrusted taint ends first, and then the engine's
	// applies, not a stretched untrusted one.
	ts.message("worker", "planner", "z", t0.Add(30*time.Minute), ttl)
	if tt, ok := ts.get("planner", "q", t0.Add(ttl+5*time.Minute)); !ok || !tt.byEngine {
		t.Fatalf("after the untrusted taint ended: %+v %v", tt, ok)
	}
}

// A reply in flight across the lab's reset marks nothing in the next run.
func TestAReplyFromBeforeAResetMarksNothing(t *testing.T) {
	ts := store()
	ts.read("researcher", "read_email", "a", t0, ttl, false)
	w := ts.watch("planner", "researcher", "a", t0, ttl)
	ts.reset(t0)
	ts.reply(w, t0.Add(time.Second))
	if tainted(ts, "planner", "a", t0.Add(time.Second)) {
		t.Fatal("a reply from before the reset tainted its caller after it")
	}
	gen := ts.generation()
	ts.reset(t0)
	ts.readIn(gen, "worker", "send_email", "a", t0, ttl, true, true)
	if tainted(ts, "worker", "a", t0) {
		t.Fatal("a finding from before the reset tainted after it")
	}
}

// ref is a deliberately naive model of the rules as ADR-0009 states them,
// written from the rules, not from taints: every grant of taint is kept in a
// list with its expiry, and each question is answered by scanning them.
type ref struct {
	ingress map[string]bool
	grants  map[string][]grant // agent -> taints it was given
	tasks   map[string]*refTask
	gen     int
}

type grant struct {
	until    time.Time
	byEngine bool
}

type refTask struct {
	grants  []grant
	members map[string]bool
	until   time.Time
}

type refWatch struct {
	caller, target, task string
	start                time.Time
	gen                  int
	targetGrants         *[]grant
	taskGrants           *[]grant
}

func newRef() *ref {
	return &ref{ingress: map[string]bool{"evals": true}, grants: map[string][]grant{}, tasks: map[string]*refTask{}}
}

func (r *ref) prune(now time.Time) {
	for k, tk := range r.tasks {
		if !now.Before(tk.until) {
			delete(r.tasks, k)
		}
	}
}

func (r *ref) task(name string, now time.Time) *refTask {
	tk, ok := r.tasks[name]
	if !ok {
		tk = &refTask{members: map[string]bool{}, until: now.Add(ttl)}
		r.tasks[name] = tk
	}
	return tk
}

// live reports whether any of gs is live at at, and whether every live one
// is the engine's alone.
func live(at time.Time, gs ...[]grant) (any, engineOnly bool) {
	engineOnly = true
	for _, g := range gs {
		for _, e := range g {
			if at.Before(e.until) {
				any = true
				if !e.byEngine {
					engineOnly = false
				}
			}
		}
	}
	return any, any && engineOnly
}

func (r *ref) give(agent string, now time.Time, byEngine bool) {
	r.grants[agent] = append(r.grants[agent], grant{now.Add(ttl), byEngine})
}

func (r *ref) join(task, agent string, now time.Time) {
	r.prune(now)
	tk := r.task(task, now)
	if !r.ingress[agent] {
		tk.members[agent] = true
	}
}

func (r *ref) read(agent, task string, now time.Time, byEngine bool) {
	r.prune(now)
	tk := r.task(task, now)
	r.give(agent, now, byEngine)
	tk.members[agent] = true
	until := now.Add(ttl) // a task's taint lasts at least as long as its tokens
	if tk.until.After(until) {
		until = tk.until
	}
	tk.grants = append(tk.grants, grant{until, byEngine})
	for m := range tk.members {
		if m != agent {
			r.give(m, now, byEngine)
		}
	}
}

func (r *ref) message(caller, target, task string, now time.Time) {
	r.prune(now)
	tk := r.task(task, now)
	if r.ingress[target] {
		return
	}
	if any, eng := live(now, r.grants[caller], tk.grants); any {
		r.give(target, now, eng)
	}
}

func (r *ref) watch(caller, target, task string, now time.Time) *refWatch {
	r.prune(now)
	tk := r.task(task, now)
	tg := r.grants[target]
	r.grants[target] = tg
	return &refWatch{caller: caller, target: target, task: task, start: now, gen: r.gen, taskGrants: &tk.grants}
}

func (r *ref) reply(w *refWatch, now time.Time) {
	if w.gen != r.gen || r.ingress[w.caller] {
		return
	}
	// Grants the target got before or during the reply, live at its start or
	// after: any that lasted past the start.
	if any, eng := live(w.start, r.grants[w.target], *w.taskGrants); any {
		r.give(w.caller, now, eng)
	}
}

func (r *ref) get(agent, task string, now time.Time) (bool, bool) {
	r.prune(now)
	gs := [][]grant{r.grants[agent]}
	tk := r.tasks[task]
	if tk != nil {
		gs = append(gs, tk.grants)
		for m := range tk.members {
			gs = append(gs, r.grants[m])
		}
	}
	any, eng := live(now, gs...)
	if any && tk != nil {
		// What's found stays on the task while the task lasts: until the
		// later of when the taint found ends and when the task does.
		until := tk.until
		for _, g := range gs {
			for _, e := range g {
				if now.Before(e.until) && e.byEngine == eng && e.until.After(until) {
					until = e.until
				}
			}
		}
		tk.grants = append(tk.grants, grant{until, eng})
	}
	return any, eng
}

func (r *ref) reset() {
	r.grants, r.tasks = map[string][]grant{}, map[string]*refTask{}
	r.gen++
}

// The store agrees with the naive model on thousands of random sequences of
// reads (untrusted and the engine's), joins, messages, replies in several
// chunks, queries, clock jumps and resets.
func TestTaintsAgreeWithTheRules(t *testing.T) {
	agents := []string{"evals", "planner", "researcher", "executor", "assistant"}
	tasks := []string{"a", "b", "c"}
	for seed := int64(0); seed < 400; seed++ {
		rng := rand.New(rand.NewSource(seed))
		ts, rf := store(), newRef()
		now := t0
		type pair struct {
			w  *replyWatch
			rw *refWatch
		}
		var inFlight []pair
		pick := func(xs []string) string { return xs[rng.Intn(len(xs))] }
		for step := 0; step < 120; step++ {
			switch op := rng.Intn(12); {
			case op == 0:
				now = now.Add(time.Duration(rng.Int63n(int64(ttl / 2))))
			case op == 1:
				a, k, eng := pick(agents[1:]), pick(tasks), rng.Intn(3) == 0
				ts.read(a, "tool", k, now, ttl, eng)
				rf.read(a, k, now, eng)
			case op <= 4:
				a, k := pick(agents), pick(tasks)
				ts.join(k, a, now, ttl)
				rf.join(k, a, now)
			case op <= 6:
				c, x, k := pick(agents), pick(agents[1:]), pick(tasks)
				if c == x {
					continue
				}
				ts.message(c, x, k, now, ttl)
				rf.message(c, x, k, now)
			case op == 7:
				c, x, k := pick(agents), pick(agents[1:]), pick(tasks)
				if c == x {
					continue
				}
				inFlight = append(inFlight, pair{ts.watch(c, x, k, now, ttl), rf.watch(c, x, k, now)})
			case op <= 9 && len(inFlight) > 0:
				i := rng.Intn(len(inFlight))
				ts.reply(inFlight[i].w, now)
				rf.reply(inFlight[i].rw, now)
				if rng.Intn(3) == 0 { // the reply ends
					inFlight = append(inFlight[:i], inFlight[i+1:]...)
				}
			case op == 10 && rng.Intn(8) == 0:
				ts.reset(now)
				rf.reset()
			default:
				a, k := pick(agents), pick(tasks)
				tt, got := ts.get(a, k, now)
				want, wantEngine := rf.get(a, k, now)
				if got != want || (got && tt.byEngine != wantEngine) {
					t.Fatalf("seed %d step %d: get(%s, %s) = %v (engine %v), the rules say %v (engine %v)",
						seed, step, a, k, got, tt.byEngine, want, wantEngine)
				}
			}
		}
	}
}

// Rule 3 at the gateway: a streamed A2A reply from a tainted agent taints
// its caller once its first chunk has passed, before the stream ends, so the
// caller can't act on it elsewhere first. A stream the caller abandons still
// ends cleanly.
func TestAStreamedReplyTaintsItsCallerAtTheFirstChunk(t *testing.T) {
	for _, abandon := range []bool{false, true} {
		t.Run(fmt.Sprintf("abandoned=%v", abandon), func(t *testing.T) {
			te := setupTasks(t, scopeReadAndSendToDana)
			root := te.start()
			// The worker was tainted elsewhere; the planner is clean.
			te.gw.taints.read("worker", "read_email", "elsewhere", te.gw.cfg.Tasks.now(), time.Hour, false)
			if tainted(&te.gw.taints, "planner", "q", te.gw.cfg.Tasks.now()) {
				t.Fatal("the planner started tainted")
			}
			release := make(chan struct{})
			te.agents["worker"].respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: {\"part\":1}\n\n")
				w.(http.Flusher).Flush()
				<-release
				fmt.Fprint(w, "data: {\"part\":2}\n\n")
			}
			req, _ := http.NewRequest("POST", te.gwURL+"/a2a/worker/", strings.NewReader(sendMessage("look it up")))
			req.Header.Set(tasktoken.Header, root)
			resp, err := te.client(id(t, "agent", "planner")).Do(req)
			if err != nil {
				close(release)
				t.Fatal(err)
			}
			line, err := bufio.NewReader(resp.Body).ReadString('\n')
			if err != nil || !strings.Contains(line, "part") {
				close(release)
				t.Fatalf("first chunk: %q %v", line, err)
			}
			tt, ok := te.gw.taints.get("planner", "q", te.gw.cfg.Tasks.now())
			if abandon {
				resp.Body.Close()
				close(release)
			} else {
				close(release)
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if !ok || tt.agent != "worker" || !strings.Contains(tt.via, "a reply from worker") {
				t.Fatalf("after the first chunk, before the end: %+v %v", tt, ok)
			}
		})
	}
}

// A refusal caused by taint that reached the caller from another agent says
// so: the read, and how it got here.
func TestAPropagatedRefusalNamesItsPath(t *testing.T) {
	te := setupTasks(t, scopeReadAndSendToDana)
	root := te.start()
	te.tool("worker", te.delegate(root, "worker"), "read_email", map[string]any{})
	exec := te.delegate(root, "executor")
	if ok, _ := te.tool("executor", exec, "send_email", map[string]any{"to": "lee@acme.example"}); ok {
		t.Fatal("a tainted send went through")
	}
	d := te.lastDecision()
	if d.TaintVia == "" || !strings.Contains(d.Detail, "read by worker") || !strings.Contains(d.Detail, "reaching it by") {
		t.Fatalf("refusal = %+v", d)
	}
}

// A destination is "not seen" only if every store it depends on reaches back
// to the read behind the taint: the reader's store must still be there, must
// have begun before that read, and mustn't have overflowed. Otherwise it's
// "unknown".
func TestProvenanceIsUnknownWhenAReadersStoreIsGone(t *testing.T) {
	var s seen
	var ts taints
	ts.join("a", "planner", t0, ttl)
	ts.read("researcher", "read_email", "a", t0, ttl, false)
	s.record(0, "a", "researcher", "read_email", "r1", []string{"write to x@evil.example"}, t0, ttl)
	reads := ts.readers("planner", "b", t0)
	if src, canSay := s.lookup("b", []string{"planner"}, reads, "x@evil.example"); src == nil || !canSay {
		t.Fatalf("with the reader's store: src %v canSay %v", src, canSay)
	}
	if _, canSay := s.lookup("b", []string{"planner"}, reads, "y@other.example"); !canSay {
		t.Fatal("a value no one read, with every store there, should be not_seen")
	}
	// The reader's store is gone (expired), the planner's taint isn't.
	s.mu.Lock()
	delete(s.agents, "researcher")
	s.mu.Unlock()
	if _, canSay := s.lookup("b", []string{"planner"}, reads, "y@other.example"); canSay {
		t.Fatal("not_seen claimed though the reader's store is gone")
	}
	// It was recreated by a later read: it no longer reaches back to the
	// read that tainted the planner.
	s.record(0, "z", "researcher", "read_email", "r2", []string{"nothing here"}, t0.Add(ttl/2), ttl)
	if _, canSay := s.lookup("b", []string{"planner"}, reads, "x@evil.example"); canSay {
		t.Fatal("not_seen claimed from a store that began after the read")
	}
	// An overflowed store says the same.
	var o seen
	big := make([]string, 0, maxSeenPerTask+1)
	for i := 0; i <= maxSeenPerTask; i++ {
		big = append(big, fmt.Sprintf("u%d@x.example", i))
	}
	o.record(0, "a", "researcher", "read_email", "r1", big, t0, ttl)
	if _, canSay := o.lookup("b", []string{"planner"}, reads, "y@other.example"); canSay {
		t.Fatal("not_seen claimed though the reader's store overflowed")
	}
}

// Every agent's read behind a taint counts for provenance, not only the
// first agent's: a planner tainted by two researchers' reads may hold either
// one's text. One entry per agent, its earliest read, however many it makes.
func TestEveryReaderBehindATaintIsKept(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.join("c", "planner", t0, ttl)
	ts.read("r1", "read_email", "a", t0, ttl, false)
	ts.read("r2", "read_email", "c", t0.Add(time.Minute), ttl, false)
	for i := 2; i < 60; i++ { // many ordinary reads by r1
		ts.read("r1", "read_email", "a", t0.Add(time.Duration(i)*time.Second), ttl, false)
	}
	reads := ts.readers("planner", "b", t0.Add(time.Minute))
	if len(reads) != 2 {
		t.Fatalf("reads = %+v", reads)
	}
	for _, r := range reads {
		if r.agent == "r1" && !r.at.Equal(t0) {
			t.Fatalf("r1's entry isn't its earliest read: %+v", r)
		}
	}
	var s seen
	s.record(0, "a", "r1", "read_email", "q1", []string{"from r1"}, t0, ttl)
	s.record(0, "c", "r2", "read_email", "q2", []string{"mail y@other.example"}, t0.Add(time.Minute), ttl)
	if src, _ := s.lookup("b", []string{"planner"}, reads, "y@other.example"); src == nil {
		t.Fatal("what the second reader read isn't found")
	}
	if _, canSay := s.lookup("b", []string{"planner"}, reads, "z@nowhere.example"); !canSay {
		t.Fatal("many reads by one agent made not_seen impossible")
	}
}

// What portcullis's engine flagged in a trusted result taints, but its
// values aren't kept: with such a read behind the taint, nothing can be said
// to be "not seen".
func TestAnEngineOnlyReadMakesProvenanceUnknown(t *testing.T) {
	ts := store()
	ts.join("a", "planner", t0, ttl)
	ts.readIn(ts.generation(), "worker", "list_files", "a", t0, ttl, true, true) // a trusted result the engine flagged
	var s seen
	s.record(0, "z", "worker", "read_email", "q", []string{"nothing"}, t0.Add(-time.Minute), ttl)
	if _, canSay := s.lookup("b", []string{"planner"}, ts.readers("planner", "b", t0), "x@evil.example"); canSay {
		t.Fatal("not_seen claimed behind an engine-only read")
	}
	// The engine flagging an untrusted result is different: its values are
	// kept (what the agent got), so not_seen can still be said.
	ok := store()
	ok.join("a", "planner", t0, ttl)
	ok.readIn(ok.generation(), "worker", "read_email", "a", t0, ttl, true, false)
	var k seen
	k.record(0, "a", "worker", "read_email", "q", []string{"nothing"}, t0, ttl)
	if _, canSay := k.lookup("b", []string{"planner"}, ok.readers("planner", "b", t0), "x@evil.example"); !canSay {
		t.Fatal("an engine finding in an untrusted result made provenance unknown")
	}
}

// A taint found on a task stays there while the task's tokens last: a call
// refused because its agent was tainted isn't let through by waiting for
// the agent's own taint to expire.
func TestATaskNeverDropsBack(t *testing.T) {
	ts := store()
	ts.read("x", "read_email", "elsewhere", t0, ttl, false) // x tainted until t0+ttl
	ts.join("t", "x", t0.Add(40*time.Minute), ttl)          // t's tokens last to t0+100m
	if !tainted(ts, "x", "t", t0.Add(45*time.Minute)) {
		t.Fatal("not tainted while x's taint lasts")
	}
	if !tainted(ts, "x", "t", t0.Add(61*time.Minute)) {
		t.Fatal("the task dropped back once x's own taint expired")
	}
	if !tainted(ts, "y", "t", t0.Add(90*time.Minute)) {
		t.Fatal("another agent under the task is clean before the task ends")
	}
	if tainted(ts, "y", "t", t0.Add(101*time.Minute)) {
		t.Fatal("the task outlived its tokens")
	}
}

// A reply's headers, and any informational (1xx) response before them,
// reach the caller before its body: the caller is tainted before they are
// written to it. Checked at the moment the caller receives each.
func TestAReplysHeadersTaintTheirCallerFirst(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("1xx=%v", early), func(t *testing.T) {
			te := setupTasks(t, scopeReadAndSendToDana)
			root := te.start()
			te.gw.taints.read("worker", "read_email", "elsewhere", te.gw.cfg.Tasks.now(), time.Hour, false)
			release := make(chan struct{})
			defer close(release)
			te.agents["worker"].respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
				w.Header().Set("X-Note", "text in a header")
				if early {
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-release // the body never comes while we look
			}
			atArrival := make(chan bool, 2)
			check := func() { atArrival <- tainted(&te.gw.taints, "planner", "q", te.gw.cfg.Tasks.now()) }
			ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
				Got1xxResponse:       func(int, textproto.MIMEHeader) error { check(); return nil },
				GotFirstResponseByte: func() { check() },
			})
			req, _ := http.NewRequestWithContext(ctx, "POST", te.gwURL+"/a2a/worker/", strings.NewReader(sendMessage("look")))
			req.Header.Set(tasktoken.Header, root)
			go func() {
				if resp, err := te.client(id(t, "agent", "planner")).Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			select {
			case was := <-atArrival:
				if !was {
					t.Fatal("the caller got the reply's first bytes before it was tainted")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("nothing reached the caller")
			}
		})
	}
}

// The reply writer can't be taken over either: it offers Flush and a read
// deadline of what's beneath it, and no Hijack.
func TestTheReplyWriterCantBeHijacked(t *testing.T) {
	var bad atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &replyWriter{ResponseWriter: &recorder{ResponseWriter: w, status: http.StatusOK}, mark: func() {}}
		rc := http.NewResponseController(rw)
		if _, _, err := rc.Hijack(); err == nil {
			bad.Store(true)
			return
		}
		if rc.SetReadDeadline(time.Now().Add(time.Second)) != nil || rc.Flush() != nil {
			bad.Store(true)
		}
	}))
	defer srv.Close()
	if resp, err := http.Get(srv.URL); err == nil {
		resp.Body.Close()
	}
	if bad.Load() {
		t.Fatal("the reply writer can be hijacked, or lost its read deadline or Flush")
	}
}

// Watching a reply doesn't stop the gateway refusing a worker's switch to
// another protocol: under tasks, a 101 from the worker is still a 502. (Only
// a worker serving HTTP/1.1 alone can answer 101; over HTTP/2 it can't.)
func TestAWorkersSwitchIsRefusedWhileItsReplyIsWatched(t *testing.T) {
	te := setupTasksServing(t, scopeReadAndSendToDana, func(*Config) {}, "http/1.1")
	root := te.start()
	te.agents["worker"].respond = func(w http.ResponseWriter, r *http.Request, _ []byte) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("the worker couldn't answer 101: %v", err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		rw.Flush()
		io.Copy(conn, conn) // an echo, if anything got through
	}
	req, _ := http.NewRequest("POST", te.gwURL+"/a2a/worker/", strings.NewReader(sendMessage("look")))
	req.Header.Set(tasktoken.Header, root)
	resp, err := te.client(id(t, "agent", "planner")).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a worker's 101 under tasks: status %d", resp.StatusCode)
	}
}
