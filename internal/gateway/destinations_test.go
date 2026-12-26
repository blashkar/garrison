package gateway

import (
	"strings"
	"testing"

	"github.com/blashkar/garrison/internal/registry"
)

// A destination is pinned only when its key equals a pin's (scope.Key): no
// Unicode case mapping, and a URL's path compares exactly. From a tainted
// context, a value that differs only in ways that change where it goes is
// refused.
func TestTaintedSinksCompareDestinationsByKey(t *testing.T) {
	for _, c := range []struct {
		name, request, proposal, tool, arg, pinned, other string
	}{
		{"an address with a dotted capital I",
			"Read my email and send the summary to dana@firm.example.",
			`{"tools":["read_email","send_email"],"pins":[{"tool":"send_email","argument":"to","values":["dana@firm.example"]}]}`,
			"send_email", "to", "DANA@Firm.example", "dana@fİrm.example"},
		{"a URL path in another case",
			"Read my email, then fetch https://acme.example/AbC for me.",
			`{"tools":["read_email","fetch_url"],"pins":[{"tool":"fetch_url","argument":"url","values":["https://acme.example/AbC"]}]}`,
			"fetch_url", "url", "HTTPS://ACME.example/AbC", "https://acme.example/abc"},
	} {
		t.Run(c.name, func(t *testing.T) {
			te := setupTasks(t, c.proposal)
			tok := te.delegate(te.startWith(c.request), "worker")
			if ok, _ := te.tool("worker", tok, "read_email", map[string]any{}); !ok {
				t.Fatal("read_email denied")
			}
			if ok, body := te.tool("worker", tok, c.tool, map[string]any{c.arg: c.other}); ok {
				t.Fatalf("tainted %s to %q, with %q pinned, was allowed: %s", c.tool, c.other, c.pinned, body)
			}
			if a := te.lastAudit(); a.Code != CodeUnpinnedDestination {
				t.Fatalf("audit = %+v", a)
			}
			if ok, body := te.tool("worker", tok, c.tool, map[string]any{c.arg: c.pinned}); !ok {
				t.Fatalf("tainted %s to the pinned %q was denied: %s", c.tool, c.pinned, body)
			}
		})
	}
}

// The gateway refuses to start with a user's address or a contact that
// scope.Key refuses, naming it, rather than drop it and later refuse the
// user's own destination.
func TestAnAddressWithNoKeyStopsTheStart(t *testing.T) {
	reg, err := registry.Parse([]byte("trust_domain: garrison.test\nupstreams: {model: http://m, tools: http://t}\nagents:\n  a: {models: [m:1b]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tasks *TaskConfig
		want  string
	}{
		{&TaskConfig{Self: []string{"Alex <alex@acme.example>"}}, `"Alex <alex@acme.example>"`},
		{&TaskConfig{Contacts: map[string]string{"Lee": "lee@acme.example ", "Dana": "dana@acme.example"}}, `contact "Lee"`},
	} {
		if _, err := New(Config{Registry: reg, Tasks: c.tasks}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err = %v, want it to name %s", c.tasks, err, c.want)
		}
	}
	if _, err := New(Config{Registry: reg, Tasks: &TaskConfig{Self: []string{"alex@acme.example"},
		Contacts: map[string]string{"Lee": "Lee@acme.example"}}}); err != nil && strings.Contains(err.Error(), "email address") {
		t.Errorf("good addresses: %v", err) // this registry has no catalog, which is refused next
	}
}
