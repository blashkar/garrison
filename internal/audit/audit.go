// Package audit records every decision the gateway makes (I9). Only the
// gateway writes it; agents have no access to it.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Record types. Every request gets one decision record. A request the
// gateway forwards gets it before anything is forwarded, and a completion
// record, with the same ID, once the response is done. A decision with no
// completion means the request never finished (a crash, a timeout, a client
// that went away). A user's request at ingress also gets a scope record,
// with the same ID, before the request is sent to the scope model: the
// first time anything leaves the gateway for it. A tool call held for a
// person's approval gets a hold record, with the same ID, before it waits:
// a hold with no decision means the gateway stopped while it waited.
const (
	Decision   = "decision"
	Completion = "completion"
	Scope      = "scope"
	Hold       = "hold"
)

// Record is one audit record: a decision, or the completion of a forwarded
// request.
type Record struct {
	ID       string    `json:"id"`   // one per request, shared by its decision and completion
	Type     string    `json:"type"` // Decision, Completion, Scope or Hold
	Time     time.Time `json:"time"`
	Caller   string    `json:"caller"`             // SPIFFE ID from the verified certificate, or "" if none
	Route    string    `json:"route"`              // model, tools, a2a, or unknown
	Target   string    `json:"target,omitempty"`   // agent name for a2a, tool name for tools
	Method   string    `json:"method,omitempty"`   // JSON-RPC method for tools
	Task     string    `json:"task,omitempty"`     // the task the request belongs to (with task tokens)
	Detail   string    `json:"detail,omitempty"`   // the scope minted, or what tainted a denied call
	Decision string    `json:"decision,omitempty"` // allow or deny; empty in a completion
	Code     string    `json:"code,omitempty"`     // for a deny: a fixed reason code, e.g. sink.unpinned_destination
	Reason   string    `json:"reason,omitempty"`   // why, for a deny
	// TaintBy is "portcullis" on a refused or held sink call whose context
	// was tainted only by what portcullis's engine found in results the
	// registry trusts (a finding, or a guard that couldn't judge): no
	// untrusted output had been read.
	TaintBy string `json:"taint_by,omitempty"`
	// TaintVia is how the taint of a refused or held sink call's context
	// reached it from the agent that read the data (ADR-0009): empty when
	// that agent is the caller itself.
	TaintVia string `json:"taint_via,omitempty"`
	// For every denied tool call, whatever the reason, the arguments that
	// decide where its effect would have gone (the catalog's destinations;
	// {} if it has none), so a refusal shows what the call was aimed at even
	// when it was refused before they were checked.
	Args   map[string]any `json:"args,omitzero"`
	Status int            `json:"status,omitempty"` // HTTP status returned to the caller
	Millis int64          `json:"ms"`
	// Portcullis is what portcullis's engine decided, when it runs: on a
	// decision, about the call; on a completion, about the tool's response.
	Portcullis *Engine `json:"portcullis,omitempty"`
	// Approval is how a call garrison held for a person ended (ADR-0008).
	Approval *Approval `json:"approval,omitempty"`
	// Seen, on an untrusted read's completion, is what the read did to the
	// store of values read for its task or reader (ADR-0008): "full" if it
	// filled one, "unclear" if it held a value whose form can't be said, or
	// both. From then on, that store's "not seen" is "unknown".
	Seen string `json:"seen,omitempty"`
}

// Engine is one of portcullis's decisions, as returned by its engine: codes,
// the rule and finding kinds, never a secret or a withheld result.
type Engine struct {
	Code     string   `json:"code"`
	Rule     string   `json:"rule,omitempty"`
	Findings []string `json:"findings,omitempty"`
	// Digest is the SHA-256 of a screened tool result or error message as
	// the agent got it, redacted, but without a warning the engine put in
	// front: the same text has the same digest whatever the verdict, so it
	// can be recognized across runs and setups without keeping it.
	Digest string `json:"sha256,omitempty"`
	// ArgsDigest is the SHA-256 of the call's arguments as forwarded,
	// encoded with sorted keys and no spaces, so a result can be matched to
	// the call that asked for it, whatever order calls finish in.
	ArgsDigest string    `json:"args_sha256,omitempty"`
	Would      string    `json:"would,omitempty"` // what a log_only rule would have done
	Approval   *Approval `json:"approval,omitempty"`
}

// Approval is how a call that needed a person's approval ended.
type Approval struct {
	Outcome  string `json:"outcome"`
	By       string `json:"by,omitempty"`    // who decided, by registry name
	ByID     string `json:"by_id,omitempty"` // and SPIFFE ID, when garrison knows it
	WaitedMs int64  `json:"waited_ms"`
}

// Log writes records as JSON lines. Safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	w    io.Writer
	sync func() error
	// torn is set after a failed write, which may have left part of a
	// record: the next record starts on a new line, so a reader skips only
	// the broken one.
	torn bool
}

// New returns a log writing to w. A write returns once w has the record: for
// a file, once the OS has it, not once it's on disk.
func New(w io.Writer) *Log { return &Log{w: w} }

// NewSynced returns a log that also calls sync (a file's Sync) after every
// record, so a write returns only once the record is on disk. Slower; it
// keeps records through a machine or kernel crash, not only a gateway crash.
func NewSynced(w io.Writer, sync func() error) *Log {
	return &Log{w: w, sync: sync}
}

// Write appends a record. An audit failure is returned so the caller can fail
// closed rather than act unrecorded.
func (l *Log) Write(r Record) error {
	// Each record is encoded and written on its own: a json.Encoder keeps
	// its first write error and fails every later write, so one transient
	// error would stop all traffic until a restart.
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append(line, '\n')
	if l.torn {
		out = append([]byte{'\n'}, out...)
	}
	if _, err := l.w.Write(out); err != nil {
		l.torn = true
		return err
	}
	l.torn = false
	if l.sync != nil {
		return l.sync()
	}
	return nil
}
