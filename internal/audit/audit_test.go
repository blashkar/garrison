package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type flaky struct {
	buf  bytes.Buffer
	fail bool
}

// Write fails like a full disk: part of the record goes out, then an error.
func (f *flaky) Write(p []byte) (int, error) {
	if f.fail {
		n, _ := f.buf.Write(p[:len(p)/2])
		return n, errors.New("disk full")
	}
	return f.buf.Write(p)
}

func TestAWriteErrorIsReturnedAndTheLogRecovers(t *testing.T) {
	w := &flaky{}
	l := New(w)
	w.fail = true
	if err := l.Write(Record{ID: "a", Type: Decision}); err == nil {
		t.Fatal("a failed write returned no error")
	}
	w.fail = false
	if err := l.Write(Record{ID: "b", Type: Decision}); err != nil {
		t.Fatalf("the log didn't recover after the error: %v", err)
	}
	// The half-written record is a line of its own; the next one is whole.
	lines := strings.Split(strings.TrimSpace(w.buf.String()), "\n")
	var r Record
	if len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &r) != nil || r.ID != "b" {
		t.Fatalf("log = %q", w.buf.String())
	}
}

func TestASyncedLogReportsASyncFailure(t *testing.T) {
	var buf bytes.Buffer
	l := NewSynced(&buf, func() error { return errors.New("fsync failed") })
	if err := l.Write(Record{ID: "a", Type: Decision}); err == nil {
		t.Fatal("a failed sync returned no error")
	}
}
