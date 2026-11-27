package gateway

import (
	"net/http"
	"testing"
)

// The gateway decides on its parse of a request; the tool server acts on its
// own. Go's encoding/json matches keys case-insensitively (with Unicode
// folding), Python's json matches them exactly, and both keep the last of
// duplicate keys. Any request the two would read differently must be refused.
func TestParserDifferentialsAreRefused(t *testing.T) {
	e := setup(t)
	c := e.client(id(t, "agent", "researcher")) // may call read_file, not send_email
	for name, body := range map[string]string{
		"case-variant tool name": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","Name":"read_file","arguments":{}}}`,
		"case-variant method":    `{"jsonrpc":"2.0","id":1,"Method":"tools/list","method":"tools/call","params":{"name":"send_email","arguments":{}}}`,
		"Unicode-folded key":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email"},"paramſ":{"name":"read_file"}}`,
		"duplicate key":          `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","name":"send_email","arguments":{}}}`,
		"trailing data":          `{"jsonrpc":"2.0","id":1,"method":"tools/list"} {"method":"tools/call","params":{"name":"send_email"}}`,
	} {
		before := e.tools.count()
		status, _ := e.do(c, "POST", "/mcp", body)
		if e.tools.count() != before {
			t.Errorf("%s: reached the tool server (status %d)", name, status)
		}
		if status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, status)
		}
	}
}
