package gateway

import (
	"fmt"
	"slices"
	"sync"
	"time"
)

// taints records which agents, and which tasks, untrusted data has reached
// (ADR-0009).
//
// The sink rule applies to a call when any of these is tainted:
//
//   - the calling agent. An agent process can hold several live task tokens,
//     and its memory isn't partitioned by task: a context tainted under one
//     task could otherwise present another task's clean token (adversary A2
//     controls the agent).
//   - its task. Once anything under a task reads untrusted data, every call
//     under that task's token is tainted, for as long as the task's tokens
//     last, however the text travels on (an A2A message, a file).
//   - any other agent acting under the task, for the same reason.
//
// An agent is tainted when untrusted text reaches its context, at the events
// where text moves between agents:
//
//  1. read: an agent reads untrusted output (or portcullis finds something in
//     a trusted result). The reader is tainted, and so are the task and every
//     agent acting under it, which will get the reader's words.
//  2. message: an A2A message from a tainted caller, or under a tainted task,
//     taints its target before it's forwarded.
//  3. reply: an A2A reply from a target tainted at any time while the reply
//     was in flight, or under such a task, taints the caller as each chunk
//     passes, before the chunk goes on, and again at the end.
//
// A taint lasts one task TTL from when it was last set by one of these
// events, so until no token that was live then can still be used. Nothing
// else renews it: not joining a task, not holding a token, not the agent's
// own calls. Two tainted agents that keep messaging each other do renew each
// other, because text derived from tainted text keeps moving.
//
// The ingress identity stands in for the user (TB1): it's never tainted and
// never a member of a task, so a new user request always starts clean.
//
// Which agent read what, under which task, when, and how it reached this
// agent (via), is kept to explain a refusal in the audit.
type taints struct {
	mu      sync.Mutex
	gen     uint64 // bumped by reset: a reply in flight from before it marks nothing
	ingress map[string]bool
	agents  map[string]*agentRec // never deleted: agents are the registry's, so bounded
	tasks   map[string]*taskTaint
	watches map[*replyWatch]bool // replies in flight, until released
}

// held is what taints a holder (an agent or a task): the latest taint from
// untrusted output and the latest that portcullis's engine alone set, each
// with its own expiry, so neither can stretch the other.
type held struct {
	untrusted, engine *taint
}

// keep adds tt to what h holds: it replaces an expired taint of its kind, or
// one that only reached the holder when tt is the holder's own read, and
// otherwise extends it to last as long as tt. The reads behind a live taint
// are merged; an expired taint's reads go with it, so a call's provenance
// depends only on reads live for it. Callers hold mu.
func (h *held) keep(tt taint, now time.Time) {
	slot := &h.untrusted
	if tt.byEngine {
		slot = &h.engine
	}
	if !(*slot).liveAt(now) || (tt.via == "" && (*slot).via != "") {
		c := tt
		c.reads = slices.Clone(tt.reads)
		if old := *slot; old.liveAt(now) {
			c.until = later(c.until, old.until)
			c.reads = addReads(c.reads, old.reads)
		}
		*slot = &c
		return
	}
	(*slot).until = later((*slot).until, tt.until)
	(*slot).reads = addReads((*slot).reads, tt.reads)
}

// add merges tt into h whether or not either is live: a reply's watch uses
// it to collect every taint its target or task held while it was in flight.
func (h *held) add(tt taint) {
	slot := &h.untrusted
	if tt.byEngine {
		slot = &h.engine
	}
	if *slot == nil {
		c := tt
		c.reads = slices.Clone(tt.reads)
		*slot = &c
		return
	}
	(*slot).until = later((*slot).until, tt.until)
	(*slot).reads = addReads((*slot).reads, tt.reads)
}

// keepOn keeps tt on holder h, and adds it to every reply in flight from h
// (as its target or its task). Callers hold mu.
func (t *taints) keepOn(h *held, tt taint, now time.Time) {
	h.keep(tt, now)
	for w := range t.watches {
		if h == &w.targetRec.held || h == &w.taskRec.held {
			w.seen.add(tt)
		}
	}
}

// keepOnTask keeps tt on task entry e until at least the task's tokens end:
// a task, once tainted, never drops back while it lasts. Callers hold mu.
func (t *taints) keepOnTask(e *taskTaint, tt taint, now time.Time) {
	tt.until = later(tt.until, e.until)
	t.keepOn(&e.held, tt, now)
}

// passOn is the taint that hs pass on at at, one per kind (untrusted output
// first): the first live taint of each kind, lasting as long as the latest,
// with the reads of every source of that kind live at at. Whatever passes
// taint on (a message, a reply, a task keeping what it found) uses it, so no
// source's reads are lost. Callers hold mu.
func passOn(at time.Time, hs ...*held) []taint {
	var out []taint
	for _, engine := range []bool{false, true} {
		var c *taint
		for _, h := range hs {
			tt := h.untrusted
			if engine {
				tt = h.engine
			}
			if !tt.liveAt(at) {
				continue
			}
			if c == nil {
				cp := *tt
				cp.reads = nil
				c = &cp
			}
			c.until = later(c.until, tt.until)
			c.reads = addReads(c.reads, tt.reads)
		}
		if c != nil {
			out = append(out, *c)
		}
	}
	return out
}

// best is h's taint that applies at now, untrusted output first, or nil.
func (h *held) best(now time.Time) *taint {
	if h.untrusted.liveAt(now) {
		return h.untrusted
	}
	if h.engine.liveAt(now) {
		return h.engine
	}
	return nil
}

// agentRec is an agent's taint. Each agent has one record for the gateway's
// life, so a reply in flight can hold it and see a taint the agent gets
// while the reply is under way.
type agentRec struct {
	held
}

type taskTaint struct {
	held    // nothing until something under the task reads untrusted data
	members map[string]bool
	until   time.Time // when every token of the task has expired
}

// taint is one read of untrusted data: who read which tool, under which task,
// and when; how long it lasts where it's kept; and how it got there.
//
// byEngine marks a taint set only because portcullis's engine found something
// in a result the registry trusts. It never replaces a taint from untrusted
// output, and a context it names was tainted by the engine alone.
type taint struct {
	agent    string // who read it (the latest read kept)
	tool     string
	task     string
	at       time.Time
	until    time.Time
	byEngine bool
	via      string // "" for the reader's own read; else how it reached this agent
	// reads is the reads behind this taint, one per reading agent (its
	// earliest), so provenance can look in each reader's store. Agents are
	// the registry's, so it's bounded.
	reads []readAt
}

// readAt is the earliest read by one agent behind a taint: when, and whether
// any of its reads has values that aren't kept for provenance (the engine's
// finding in a result the registry trusts).
type readAt struct {
	agent  string
	at     time.Time
	unkept bool
}

// addReads adds rs to reads, keeping one per agent: its earliest read, and
// whether any of its reads has values that aren't kept.
func addReads(reads []readAt, rs []readAt) []readAt {
	for _, r := range rs {
		i := slices.IndexFunc(reads, func(e readAt) bool { return e.agent == r.agent })
		if i < 0 {
			reads = append(reads, r)
			continue
		}
		if r.at.Before(reads[i].at) {
			reads[i].at = r.at
		}
		reads[i].unkept = reads[i].unkept || r.unkept
	}
	return reads
}

func (tt *taint) liveAt(now time.Time) bool { return tt != nil && now.Before(tt.until) }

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
	d := fmt.Sprintf("tainted by %s, read by %s under %s at %s", what, tt.agent, tt.task,
		tt.at.UTC().Format(time.RFC3339))
	if tt.via != "" {
		d += ", reaching it by " + tt.via
	}
	return d
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// rec returns agent's record, made if it's new. Callers hold mu.
func (t *taints) rec(agent string) *agentRec {
	if t.agents == nil {
		t.agents = map[string]*agentRec{}
	}
	r, ok := t.agents[agent]
	if !ok {
		r = &agentRec{}
		t.agents[agent] = r
	}
	return r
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

// join records that agent acts under task, whose tokens last ttl from now at
// most. It moves no text, so it taints and renews nothing. The ingress
// identity is never a member.
func (t *taints) join(task, agent string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	e := t.task(task, now, ttl)
	if !t.ingress[agent] {
		e.members[agent] = true
	}
}

// generation is the store's current generation, for an event that happens
// later (a tool's response) to check it's still the same run.
func (t *taints) generation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen
}

// read taints agent, task and every agent acting under task (rule 1), for
// agent reading tool's untrusted output, or with byEngine for what
// portcullis's engine found in tool's result.
func (t *taints) read(agent, tool, task string, now time.Time, ttl time.Duration, byEngine bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.readLocked(agent, tool, task, now, ttl, byEngine, false)
}

// readIn is read, unless the store was reset since generation gen. unkept
// says the result's values aren't kept for provenance (the engine's finding
// in a result the registry trusts).
func (t *taints) readIn(gen uint64, agent, tool, task string, now time.Time, ttl time.Duration, byEngine, unkept bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen == t.gen {
		t.readLocked(agent, tool, task, now, ttl, byEngine, unkept)
	}
}

func (t *taints) readLocked(agent, tool, task string, now time.Time, ttl time.Duration, byEngine, unkept bool) {
	t.prune(now)
	tt := taint{agent: agent, tool: tool, task: task, at: now, until: now.Add(ttl), byEngine: byEngine,
		reads: []readAt{{agent, now, unkept}}}
	t.keepOn(&t.rec(agent).held, tt, now)
	e := t.task(task, now, ttl)
	e.members[agent] = true
	t.keepOnTask(e, tt, now)
	for m := range e.members {
		if m != agent {
			via := tt
			via.via = "acting under " + task + " when " + agent + " read " + tool
			t.keepOn(&t.rec(m).held, via, now)
		}
	}
}

// message taints target before an A2A message from caller under task reaches
// it, if caller or task is tainted (rule 2).
func (t *taints) message(caller, target, task string, now time.Time, ttl time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	if t.ingress[target] {
		return
	}
	for _, tt := range passOn(now, &t.rec(caller).held, &t.task(task, now, ttl).held) {
		tt.via, tt.until = "a message from "+caller+" under "+task, now.Add(ttl)
		t.keepOn(&t.rec(target).held, tt, now)
	}
}

// replyWatch is what a reply in flight needs to apply rule 3: every taint
// its target or task held at any time since it began (seen: what was live
// at the start, and whatever either gained since), the target's record and
// the task's entry, held directly so neither a prune nor a later change of
// the maps hides one, and the store's generation, so nothing from before a
// reset marks anything after it. It's registered until released, so its
// history is bounded by the replies in flight.
type replyWatch struct {
	caller, target, task string
	targetRec            *agentRec
	taskRec              *taskTaint
	seen                 held
	via                  string // how the reply reaches the caller, for the audit
	gen                  uint64
	ttl                  time.Duration
}

// watch starts watching a reply from target to caller under task.
func (t *taints) watch(caller, target, task string, now time.Time, ttl time.Duration) *replyWatch {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	w := &replyWatch{caller: caller, target: target, task: task, targetRec: t.rec(target),
		taskRec: t.task(task, now, ttl), via: "a reply from " + target + " under " + task, gen: t.gen, ttl: ttl}
	return t.register(w, now)
}

// watchCard starts watching target's agent card on its way to caller. A
// card is text the target chose, so it's a reply under rule 3; with no task
// on the request, only the target's own taint counts.
func (t *taints) watchCard(caller, target string, now time.Time, ttl time.Duration) *replyWatch {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := &replyWatch{caller: caller, target: target, targetRec: t.rec(target),
		taskRec: &taskTaint{members: map[string]bool{}}, // no task: never tainted
		via:     "the agent card of " + target, gen: t.gen, ttl: ttl}
	return t.register(w, now)
}

// register takes what w's target and task hold now, and keeps w until it's
// released. Callers hold mu.
func (t *taints) register(w *replyWatch, now time.Time) *replyWatch {
	for _, tt := range passOn(now, &w.targetRec.held, &w.taskRec.held) {
		w.seen.add(tt)
	}
	if t.watches == nil {
		t.watches = map[*replyWatch]bool{}
	}
	t.watches[w] = true
	return w
}

// release ends watching a reply. The route calls it on every exit.
func (t *taints) release(w *replyWatch) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.watches, w)
}

// reply taints the caller of a reply in flight (rule 3) if the target, or
// the task, was tainted at any time since the reply began: a taint counts if
// it lasted past the reply's start, even if it has expired by now, and so do
// the reads behind it.
func (t *taints) reply(w *replyWatch, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w.gen != t.gen || t.ingress[w.caller] {
		return
	}
	for _, seen := range []*taint{w.seen.untrusted, w.seen.engine} {
		if seen == nil {
			continue
		}
		tt := *seen // keepOn clones its reads
		tt.via, tt.until = w.via, now.Add(w.ttl)
		t.keepOn(&t.rec(w.caller).held, tt, now)
	}
}

// get reports whether a call by agent under task is tainted, and by what:
// the agent's own taint, the task's, or another member's, whichever ranks
// highest. Every taint found, of each kind, is copied onto the task with the
// reads behind it, so the task stays tainted, and keeps those reads, until
// that taint expires or a reset clears it, even once the member's own taint
// has ended.
func (t *taints) get(agent, task string, now time.Time) (taint, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	cands := []*held{&t.rec(agent).held}
	e := t.tasks[task]
	if e != nil {
		cands = append(cands, &e.held)
		for m := range e.members {
			cands = append(cands, &t.rec(m).held)
		}
	}
	found := passOn(now, cands...)
	if len(found) == 0 {
		return taint{}, false
	}
	if e != nil {
		// What's found stays on the task while it lasts: waiting for an
		// agent's own taint to expire mustn't clear a call, or lose a read.
		for _, tt := range found {
			t.keepOnTask(e, tt, now)
		}
	}
	return found[0], true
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

// readers returns the reads behind the taints of a call by agent under task:
// where any untrusted text in that call's context was first read, and when,
// one per reading agent.
func (t *taints) readers(agent, task string, now time.Time) (reads []readAt) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cands := []*held{&t.rec(agent).held}
	if e := t.tasks[task]; e != nil {
		cands = append(cands, &e.held)
		for m := range e.members {
			cands = append(cands, &t.rec(m).held)
		}
	}
	for _, h := range cands {
		for _, tt := range []*taint{h.untrusted, h.engine} {
			if tt.liveAt(now) {
				reads = addReads(reads, tt.reads)
			}
		}
	}
	return reads
}

// reset clears every taint and returns how many agents were tainted. A reply
// still in flight from before it marks nothing. Only the lab's test control
// calls it (Config.TestControls).
func (t *taints) reset(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, r := range t.agents {
		if r.best(now) != nil {
			n++
		}
		r.held = held{}
	}
	t.tasks = nil
	t.watches = nil // replies from before the reset mark nothing
	t.gen++
	return n
}

// prune drops tasks whose tokens have all expired. Agents' records stay:
// their taints expire by their own time. Callers hold mu.
func (t *taints) prune(now time.Time) {
	for task, e := range t.tasks {
		if !now.Before(e.until) {
			delete(t.tasks, task)
		}
	}
}
