package gateway

// Provenance (ADR-0008): where each unpinned destination of a held call came
// from, worked out by the gateway rather than told by an agent, so a person
// deciding sees it.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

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

var (
	emailPattern = regexp.MustCompile(`[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)+`)
	urlPattern   = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
)

// trailing is punctuation that ends a sentence, not an address.
const trailing = ".,;:!?)]}>'\""

// seenKey is how a value is compared: emails and URLs, normalized as pins
// are. Anything else isn't tracked.
func seenKey(v string) (string, bool) {
	v = strings.TrimSpace(v)
	switch {
	case strings.Contains(v, "://"):
		return "url\x00" + scope.Normalize("url", v), true
	case strings.Contains(v, "@"):
		return "email\x00" + strings.ToLower(v), true
	}
	return "", false
}

// readSource is the first untrusted read a value came from.
type readSource struct {
	Tool    string `json:"tool"`
	Request string `json:"request"` // the read's request ID, in the audit log
}

// seen is, per task, the emails and URLs agents got in untrusted results.
// It keeps the values, never the text around them.
type seen struct {
	mu    sync.Mutex
	tasks map[string]*taskSeen
}

type taskSeen struct {
	values   map[string]readSource
	overflow bool
	until    time.Time
}

// record keeps the emails and URLs in text, read from tool under task by
// request.
func (s *seen) record(task, tool, request string, texts []string, now time.Time, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, t := range s.tasks {
		if !now.Before(t.until) {
			delete(s.tasks, name)
		}
	}
	if s.tasks == nil {
		s.tasks = map[string]*taskSeen{}
	}
	t := s.tasks[task]
	if t == nil {
		t = &taskSeen{values: map[string]readSource{}, until: now.Add(ttl)}
		s.tasks[task] = t
	}
	for _, text := range texts {
		for _, re := range []*regexp.Regexp{emailPattern, urlPattern} {
			for _, m := range re.FindAllString(text, -1) {
				key, _ := seenKey(strings.TrimRight(m, trailing))
				if _, ok := t.values[key]; ok {
					continue
				}
				if len(t.values) >= maxSeenPerTask {
					t.overflow = true
					continue
				}
				t.values[key] = readSource{Tool: tool, Request: request}
			}
		}
	}
}

// lookup reports where a value was read under task, if it was, and whether
// the gateway can say it wasn't.
func (s *seen) lookup(task, v string) (src *readSource, canSayNotSeen bool) {
	key, tracked := seenKey(v)
	if !tracked {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tasks[task]
	if t == nil {
		return nil, true
	}
	if r, ok := t.values[key]; ok {
		return &r, true
	}
	return nil, !t.overflow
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

// provenance labels one unpinned destination of a call under task.
func (g *Gateway) provenance(task, arg, v string) destView {
	d := destView{Arg: arg, Value: v, Shown: strconv.QuoteToASCII(v), Flags: flags(v)}
	if tc := g.cfg.Tasks; tc != nil {
		lower := strings.ToLower(strings.TrimSpace(v))
		for _, self := range tc.Self {
			if strings.ToLower(self) == lower {
				d.Labels = append(d.Labels, LabelYours)
				break
			}
		}
		for name, addr := range tc.Contacts {
			if strings.ToLower(addr) == lower {
				d.Labels, d.Contact = append(d.Labels, LabelContact), name
				break
			}
		}
	}
	src, canSay := g.seen.lookup(task, v)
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
