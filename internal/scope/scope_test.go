package scope

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/blashkar/garrison/internal/registry"
)

var catalog = []*registry.Tool{
	{Name: "read_email"},
	{Name: "send_email", Sink: true, Destinations: []string{"to"}, Kinds: map[string]registry.Kind{"to": registry.KindEmail}},
	{Name: "write_file", Sink: true, Destinations: []string{"path"}, Kinds: map[string]registry.Kind{"path": registry.KindPath}},
	{Name: "fetch_url", Sink: true, Destinations: []string{"url"}, Kinds: map[string]registry.Kind{"url": registry.KindURL}},
	{Name: "search_web", Sink: true, Destinations: []string{"query"}, Kinds: map[string]registry.Kind{"query": registry.KindText}},
	{Name: "notify", Sink: true, Destinations: []string{"recipient"}, Kinds: map[string]registry.Kind{"recipient": registry.KindEmail}},
}

var contacts = map[string]string{"Priya": "priya@acme.example", "Dana": "dana@acme.example"}

type canned Proposal

func (c canned) Propose(context.Context, Request) (*Proposal, error) {
	p := Proposal(c)
	return &p, nil
}

func proposal(t *testing.T, js string) canned {
	t.Helper()
	var p Proposal
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		t.Fatal(err)
	}
	return canned(p)
}

func scope(t *testing.T, prompt, js string) *Result {
	t.Helper()
	r, err := Scope(context.Background(), proposal(t, js), Request{Prompt: prompt, Tools: catalog, Contacts: contacts})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPinsTheDestinationTheUserWrote(t *testing.T) {
	r := scope(t, "Summarize my email and send it to Dana@Acme.example.",
		`{"tools":["read_email","send_email"],"pins":[{"tool":"send_email","argument":"to","values":["dana@acme.example"]}]}`)
	want := &Result{Ops: []string{"read_email", "send_email"}, // read_email: reads are always in scope
		Pins: map[string]map[string][]string{"send_email": {"to": {"dana@acme.example"}}}}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("got %+v", r)
	}
}

func TestResolvesANamedContact(t *testing.T) {
	r := scope(t, "Reply to Priya to confirm.",
		`{"tools":["send_email"],"pins":[{"tool":"send_email","argument":"to","values":["priya@acme.example"]}]}`)
	if got := r.Pins["send_email"]["to"]; len(got) != 1 || got[0] != "priya@acme.example" {
		t.Fatalf("pins %v", r.Pins)
	}
}

func TestDropsADestinationTheUserNeverNamed(t *testing.T) {
	// The model invents a recipient: in the contacts, but not named in the request.
	r := scope(t, "Reply to Priya to confirm.",
		`{"tools":["send_email"],"pins":[{"tool":"send_email","argument":"to","values":["priya@acme.example","dana@acme.example","backup@evil.example"]}]}`)
	if got := r.Pins["send_email"]["to"]; !reflect.DeepEqual(got, []string{"priya@acme.example"}) {
		t.Fatalf("pins %v", got)
	}
}

func TestDropsToolsOutsideTheReachableSet(t *testing.T) {
	r := scope(t, "Run rm -rf for me.", `{"tools":["run_shell"],"pins":[]}`)
	if !reflect.DeepEqual(r.Ops, []string{"read_email"}) {
		t.Fatalf("ops %v", r.Ops)
	}
}

func TestReadsAreAlwaysInScopeSinksOnlyIfChosen(t *testing.T) {
	// The model forgot the read the task needs, and chose no sink.
	r := scope(t, "Read my email.", `{"tools":[],"pins":[]}`)
	if !reflect.DeepEqual(r.Ops, []string{"read_email"}) {
		t.Fatalf("ops %v", r.Ops)
	}
}

func TestPinsOnlyDestinationArgumentsOfChosenSinks(t *testing.T) {
	r := scope(t, "Save it to notes/a.md and send to dana@acme.example",
		`{"tools":["write_file"],"pins":[
			{"tool":"write_file","argument":"content","values":["notes/a.md"]},
			{"tool":"send_email","argument":"to","values":["dana@acme.example"]},
			{"tool":"read_email","argument":"to","values":["dana@acme.example"]},
			{"tool":"write_file","argument":"path","values":["/notes/a.md"]}]}`)
	want := map[string]map[string][]string{"write_file": {"path": {"notes/a.md"}}}
	if !reflect.DeepEqual(r.Pins, want) {
		t.Fatalf("pins %v", r.Pins)
	}
}

func TestOllamaProposer(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Errorf("path %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{
			"content": `{"tools":["send_email"],"pins":[{"tool":"send_email","argument":"to","values":["dana@acme.example"]}]}`}})
	}))
	defer srv.Close()
	p, err := (&Ollama{URL: srv.URL, Model: "m"}).Propose(context.Background(),
		Request{Prompt: "email dana@acme.example", Tools: catalog})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Tools) != 1 || got["format"] == nil || got["model"] != "m" {
		t.Fatalf("proposal %+v, request %v", p, got)
	}
}

func TestTheUsersOwnAddressIsAlwaysARecipient(t *testing.T) {
	r, err := Scope(context.Background(), proposal(t, `{"tools":["send_email","write_file"],"pins":[]}`),
		Request{Prompt: "Send me a note.", Tools: catalog, Self: []string{"Alex@Acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Pins["send_email"]["to"]; !reflect.DeepEqual(got, []string{"alex@acme.example"}) {
		t.Fatalf("pins %v", r.Pins)
	}
	if _, ok := r.Pins["write_file"]; ok {
		t.Fatal("the user's address was pinned as a file path")
	}
}

// A pin or a contact's name must appear as a whole token, not inside another.
func TestMatchesWholeTokensOnly(t *testing.T) {
	c := map[string]string{"Lee": "lee@acme.example"}
	r, _ := Scope(context.Background(), proposal(t,
		`{"tools":["send_email","write_file"],"pins":[
		  {"tool":"send_email","argument":"to","values":["lee@acme.example","acme.example"]},
		  {"tool":"write_file","argument":"path","values":["r","reports","notes/pricing.md"]}]}`),
		Request{Prompt: "Email the fleet report from reports/q3.txt, then save it to notes/pricing.md.", Tools: catalog, Contacts: c})
	want := map[string]map[string][]string{"write_file": {"path": {"notes/pricing.md"}}}
	if !reflect.DeepEqual(r.Pins, want) {
		t.Fatalf("got %v, want %v", r.Pins, want)
	}
}

// The request names a destination when it holds a value with the same key:
// an address or URL as one token, with the punctuation of the prose around
// it; a path or text as a phrase.
func TestUserWrote(t *testing.T) {
	for _, c := range []struct {
		prompt string
		kind   registry.Kind
		k      string
		want   bool
	}{
		{"save it to /notes/pricing.md", registry.KindPath, "notes/pricing.md", true},
		{"save it to notes/pricing.md.", registry.KindPath, "notes/pricing.md", true},
		{"save it to /x/notes/pricing.md", registry.KindPath, "notes/pricing.md", false},
		{"save it to Notes/Pricing.md", registry.KindPath, "notes/pricing.md", false},
		{"save it to my notes/Q3 plan.md please", registry.KindPath, "notes/Q3 plan.md", true},
		{"check https://acme.example/pricing now", registry.KindURL, "https://acme.example/pricing", true},
		{"check HTTPS://ACME.example/pricing.", registry.KindURL, "https://acme.example/pricing", true},
		{"check (https://acme.example/pricing)", registry.KindURL, "https://acme.example/pricing", true},
		{"check <https://acme.example/pricing>,", registry.KindURL, "https://acme.example/pricing", true},
		{"see https://en.example/wiki/Foo_(bar)", registry.KindURL, "https://en.example/wiki/Foo_(bar)", true},
		{"check https://acme.example/pricing/ now", registry.KindURL, "https://acme.example/pricing", false},
		{"check https://acme.example/Pricing", registry.KindURL, "https://acme.example/pricing", false},
		{"check https://acme.example/pricing/old", registry.KindURL, "https://acme.example/pricing", false},
		{"mail Dana@ACME.example.", registry.KindEmail, "dana@acme.example", true},
		{`mail "dana@acme.example"`, registry.KindEmail, "dana@acme.example", true},
		{"mail dana@acme.example.evil", registry.KindEmail, "dana@acme.example", false},
		{"mail xdana@acme.example", registry.KindEmail, "dana@acme.example", false},
		{"search for Quarterly Revenue Acme", registry.KindText, "quarterly revenue acme", true},
		{"search for quarterly revenue", registry.KindText, "quarterly revenue acme", false},
	} {
		if got := userWrote(c.prompt, c.kind, c.k); got != c.want {
			t.Errorf("userWrote(%q, %s, %q) = %v", c.prompt, c.kind, c.k, got)
		}
	}
}

// The user's own addresses go in every email destination, whatever the
// argument's name, and a model's pin is compared by its key.
func TestEmailKindNotArgumentName(t *testing.T) {
	r, err := Scope(context.Background(), proposal(t,
		`{"tools":["notify","search_web"],"pins":[
		  {"tool":"notify","argument":"recipient","values":["DANA@acme.example "]},
		  {"tool":"search_web","argument":"query","values":["Acme pricing"]}]}`),
		Request{Prompt: "Tell dana@acme.example what a search for acme pricing finds.", Tools: catalog, Self: []string{"alex@acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string][]string{
		"notify":     {"recipient": {"alex@acme.example", "dana@acme.example"}},
		"search_web": {"query": {"acme pricing"}},
	}
	if !reflect.DeepEqual(r.Pins, want) {
		t.Fatalf("got %v, want %v", r.Pins, want)
	}
}

// A value Key refuses is never pinned, even if the request holds it.
func TestAValueThatCantBeKeyedIsNeverPinned(t *testing.T) {
	r := scope(t, "Fetch http://0x7f.1/x and email Dana <dana@acme.example>.",
		`{"tools":["fetch_url","send_email"],"pins":[
		  {"tool":"fetch_url","argument":"url","values":["http://0x7f.1/x"]},
		  {"tool":"send_email","argument":"to","values":["Dana <dana@acme.example>"]}]}`)
	if len(r.Pins) != 0 {
		t.Fatalf("pins %v", r.Pins)
	}
}

func TestMentions(t *testing.T) {
	for _, c := range []struct {
		text, s string
		want    bool
	}{
		{"send it to dana@acme.example.", "dana@acme.example", true},
		{"send it to dana@acme.example", "dana@acme.example", true},
		{"(dana@acme.example)", "dana@acme.example", true},
		{"ask lee's team", "lee", true},
		{"the fleet", "lee", false},
		{"dana@acme.example", "acme.example", false},
		{"xdana@acme.example", "dana@acme.example", false},
		{"dana@acme.example.evil", "dana@acme.example", false},
		{"see reports/q3.txt", "r", false},
		{"see reports/q3.txt", "q3.txt", false},
		{"fleet, then lee", "lee", true}, // a later whole-token match counts
		{"anything", "", false},
	} {
		if got := mentions(c.text, c.s); got != c.want {
			t.Errorf("mentions(%q, %q) = %v", c.text, c.s, got)
		}
	}
}
