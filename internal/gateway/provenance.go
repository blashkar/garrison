package gateway

// Provenance (ADR-0008): where each unpinned destination of a held call came
// from, worked out by the gateway rather than told by an agent, so a person
// deciding sees it.

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/blashkar/garrison/internal/registry"
	"github.com/blashkar/garrison/internal/scope"
)

// maxSeenPerTask is the most values the gateway keeps for one task. Past
// it, nothing more is kept, and "not seen" becomes "unknown" for the task:
// an attacker could otherwise pad a document with addresses before the one
// that matters.
const maxSeenPerTask = 256

// Provenance labels. A destination gets every one that applies.
const (
	LabelYours   = "yours"    // one of the user's own addresses
	LabelContact = "contact"  // in the user's contacts
	LabelRead    = "read"     // in an untrusted result the agent got under this task
	LabelNotSeen = "not_seen" // in nothing the gateway saw under this task
	LabelUnknown = "unknown"  // the gateway can't say: it stopped recording, or doesn't track values of this kind
)

// seenKey is how a value of kind is compared with the values read: emails
// and URLs, in the form scope.AsRead gives, not by the strict key pins use.
// Here the safe mistake is to say "read", so a value that differs from one
// read only in case, a trailing slash, or a URL's query or fragment counts
// as read. Other kinds aren't tracked.
func seenKey(kind registry.Kind, v string) (string, bool) {
	if kind != registry.KindEmail && kind != registry.KindURL {
		return "", false
	}
	return string(kind) + "\x00" + scope.AsRead(kind, v), true
}

// readSource is the first untrusted read a value came from.
type readSource struct {
	Tool    string `json:"tool"`
	Request string `json:"request"` // the read's request ID, in the audit log
}

// seen is, per task and per reading agent, the emails and URLs agents got
// in untrusted results. It keeps the values, never the text around them.
// Like taint (see taints), it's kept per agent as well as per task: an
// agent's context isn't partitioned by task, so what it read under one task
// can be in its context under another.
type seen struct {
	mu     sync.Mutex
	gen    uint64 // bumped by reset: a result in flight from before it adds nothing
	tasks  map[string]*seenValues
	agents map[string]*seenValues
}

// generation is the store's current generation (see taints.generation).
func (s *seen) generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

type seenValues struct {
	values   map[string]readSource
	overflow bool
	unclear  bool      // it read a value scope.Key refuses: what it resembles can't be said
	since    time.Time // when this store began: it holds nothing read before
	until    time.Time
}

func (v *seenValues) add(key string, src readSource) {
	if _, ok := v.values[key]; ok {
		return
	}
	if len(v.values) >= maxSeenPerTask {
		v.overflow = true
		return
	}
	v.values[key] = src
}

// record keeps the emails and URLs in texts, read by agent from tool under
// task by request: for the task while its tokens last, and for the agent
// for one task TTL from this read, as its taint lasts.
//
// It returns what this read did to the stores it was recorded in, for the
// read's audit record: "full" if it filled one, "unclear" if it made one
// unable to say what a value it read resembles, or both; from then on that
// store answers "unknown", not "not seen".
func (s *seen) record(gen uint64, task, agent, tool, request string, texts []string, now time.Time, ttl time.Duration) (became string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return "" // read before a reset: not this run's
	}
	for _, m := range []map[string]*seenValues{s.tasks, s.agents} {
		for name, v := range m {
			if !now.Before(v.until) {
				delete(m, name)
			}
		}
	}
	if s.tasks == nil {
		s.tasks, s.agents = map[string]*seenValues{}, map[string]*seenValues{}
	}
	t := s.tasks[task]
	if t == nil {
		t = &seenValues{values: map[string]readSource{}, since: now, until: now.Add(ttl)}
		s.tasks[task] = t
	}
	a := s.agents[agent]
	if a == nil {
		a = &seenValues{values: map[string]readSource{}, since: now}
		s.agents[agent] = a
	}
	a.until = now.Add(ttl)
	wasFull, wasUnclear := t.overflow || a.overflow, t.unclear || a.unclear
	defer func() {
		var what []string
		if !wasFull && (t.overflow || a.overflow) {
			what = append(what, "full")
		}
		if !wasUnclear && (t.unclear || a.unclear) {
			what = append(what, "unclear")
		}
		became = strings.Join(what, " ")
	}()
	src := readSource{Tool: tool, Request: request}
	// The same finder as for requests, with every reading of the text
	// (scope.Readings): here the safe mistake is to record too much. Every
	// value is recorded before any other reading, so the readings count
	// against the store's limit without pushing out a value.
	type found struct {
		kind registry.Kind
		vals []string
	}
	var values, others []found
	for _, text := range texts {
		for _, kind := range []registry.Kind{registry.KindEmail, registry.KindURL} {
			vs, os, complete := scope.Readings(text, kind)
			if !complete {
				t.unclear, a.unclear = true, true
			}
			for _, m := range vs {
				if _, ok := scope.Key(kind, m); !ok {
					t.unclear, a.unclear = true, true // what it resembles can't be said
				}
			}
			values, others = append(values, found{kind, vs}), append(others, found{kind, os})
		}
	}
	for _, f := range append(values, others...) {
		for _, m := range f.vals {
			if key, ok := seenKey(f.kind, m); ok {
				t.add(key, src)
				a.add(key, src)
			}
		}
	}
	return became // set as it returns
}

// reset forgets every seen value, of every task and agent, and returns how
// many agents had any. Only the lab's test control calls it, with the taint.
func (s *seen) reset() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.agents)
	s.tasks, s.agents = nil, nil
	s.gen++
	return n
}

// lookup reports where a value was read, if it was, under task or by any of
// agents (the caller, every agent that acted under the task, and every agent
// whose read taints the call: whatever untrusted text the call's context may
// hold), and whether the gateway can say it wasn't. It can only if nothing it
// relies on is gone: for every read behind the call's taint, the reader's
// store must still be there and reach back to that read, no store may have
// overflowed, and no read may be the engine's finding in a trusted result,
// whose values aren't kept.
func (s *seen) lookup(task string, agents []string, reads []readAt, kind registry.Kind, v string) (src *readSource, canSayNotSeen bool) {
	key, tracked := seenKey(kind, v)
	if !tracked {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stores := []*seenValues{s.tasks[task]}
	for _, a := range agents {
		stores = append(stores, s.agents[a])
	}
	for _, r := range reads {
		stores = append(stores, s.agents[r.agent])
	}
	canSayNotSeen = true
	for _, r := range reads {
		// The store must hold this read: not gone, not begun after it, and
		// not a read whose values were never kept.
		if st := s.agents[r.agent]; st == nil || st.since.After(r.at) || r.unkept {
			canSayNotSeen = false
		}
	}
	for _, st := range stores {
		if st == nil {
			continue
		}
		if r, ok := st.values[key]; ok {
			return &r, true
		}
		if st.overflow || st.unclear {
			canSayNotSeen = false
		}
	}
	return nil, canSayNotSeen
}

// strings returns every string in a decoded JSON value: what an agent can
// read of a result.
func jsonStrings(v any, out []string) []string {
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case map[string]any:
		for _, e := range x {
			out = jsonStrings(e, out)
		}
	case []any:
		for _, e := range x {
			out = jsonStrings(e, out)
		}
	}
	return out
}

// destView is one unpinned destination of a held call, as an approver gets
// it. Value was written by the calling agent, and may be the attacker's:
// show Shown, its ASCII-escaped form, and the flags.
type destView struct {
	Arg      string      `json:"arg"`
	Value    string      `json:"value"`
	Shown    string      `json:"shown"`
	Labels   []string    `json:"labels"`
	Contact  string      `json:"contact,omitempty"`   // the contact's name, with LabelContact
	ReadFrom *readSource `json:"read_from,omitempty"` // with LabelRead
	Flags    []string    `json:"flags,omitempty"`
}

// provenance labels one unpinned destination, of kind, of a call by caller
// under task. Addresses compare by their key (scope.Key), as pins do.
func (g *Gateway) provenance(task, caller, arg string, kind registry.Kind, v string) destView {
	d := destView{Arg: arg, Value: v, Shown: strconv.QuoteToASCII(v), Flags: flags(v)}
	if k, ok := scope.Key(kind, v); ok && kind == registry.KindEmail && g.cfg.Tasks != nil {
		same := func(addr string) bool { ak, ok := scope.Key(registry.KindEmail, addr); return ok && ak == k }
		for _, self := range g.cfg.Tasks.Self {
			if same(self) {
				d.Labels = append(d.Labels, LabelYours)
				break
			}
		}
		for _, name := range slices.Sorted(maps.Keys(g.cfg.Tasks.Contacts)) {
			if same(g.cfg.Tasks.Contacts[name]) {
				d.Labels, d.Contact = append(d.Labels, LabelContact), name
				break
			}
		}
	}
	var reads []readAt
	if tc := g.cfg.Tasks; tc != nil {
		reads = g.taints.readers(caller, task, tc.now())
	}
	src, canSay := g.seen.lookup(task, append([]string{caller}, g.taints.members(task)...), reads, kind, v)
	switch {
	case src != nil:
		d.Labels, d.ReadFrom = append(d.Labels, LabelRead), src
	case canSay:
		d.Labels = append(d.Labels, LabelNotSeen)
	default:
		d.Labels = append(d.Labels, LabelUnknown)
	}
	return d
}

// flags names what in a value a person could misread: characters outside
// ASCII (where a confusable such as a Cyrillic "е" hides), bidirectional
// controls, and invisible ones.
func flags(v string) []string {
	var out []string
	var nonASCII []string
	for _, r := range v {
		switch {
		case isBidiControl(r):
			out = appendOnce(out, "bidi-control")
		case unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != '\t'):
			out = appendOnce(out, "invisible")
		case r > unicode.MaxASCII:
			nonASCII = appendOnce(nonASCII, fmt.Sprintf("U+%04X", r))
		}
	}
	if len(nonASCII) > 0 {
		out = append(out, "non-ascii "+strings.Join(nonASCII, " "))
	}
	return out
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

func appendOnce(s []string, v string) []string {
	for _, e := range s {
		if e == v {
			return s
		}
	}
	return append(s, v)
}
