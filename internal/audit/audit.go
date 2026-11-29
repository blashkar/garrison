// Package audit records every decision the gateway makes (I9). Only the
// gateway writes it; agents have no access to it.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Record is one decision.
type Record struct {
	Time     time.Time `json:"time"`
	Caller   string    `json:"caller"`           // SPIFFE ID from the verified certificate, or "" if none
	Route    string    `json:"route"`            // model, tools, a2a, or unknown
	Target   string    `json:"target,omitempty"` // agent name for a2a, tool name for tools
	Method   string    `json:"method,omitempty"` // JSON-RPC method for tools
	Task     string    `json:"task,omitempty"`   // the task the request belongs to (with task tokens)
	Detail   string    `json:"detail,omitempty"` // the scope minted, or what tainted a denied call
	Decision string    `json:"decision"`         // allow or deny
	Reason   string    `json:"reason,omitempty"` // why, for a deny
	// For every denied tool call, whatever the reason, the arguments that
	// decide where its effect would have gone (the catalog's destinations;
	// {} if it has none), so a refusal shows what the call was aimed at even
	// when it was refused before they were checked.
	Args map[string]any `json:"args,omitzero"`
	Status   int       `json:"status,omitempty"` // HTTP status returned to the caller
	Millis   int64     `json:"ms"`
}

// Log writes records as JSON lines. Safe for concurrent use.
type Log struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// New returns a log writing to w.
func New(w io.Writer) *Log { return &Log{enc: json.NewEncoder(w)} }

// Write appends a record. An audit failure is returned so the caller can fail
// closed rather than act unrecorded.
func (l *Log) Write(r Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enc.Encode(r)
}
