package scope

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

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

// An address or URL is named however ordinary prose, Markdown or a list
// surrounds it, and never by part of a longer one.
func TestUserWroteInProse(t *testing.T) {
	const a, u = "dana@acme.example", "https://x.example/a"
	for _, c := range []struct {
		prompt string
		kind   registry.Kind
		k      string
		want   bool
	}{
		{"loop in finance (cc dana@acme.example).", email, a, true},
		{"send to dana@acme.example,bob@acme.example", email, a, true},
		{"send to bob@acme.example,dana@acme.example", email, a, true},
		{"answer dana@acme.example's question", email, a, true},
		{"mail `dana@acme.example` today", email, a, true},
		{"mail **dana@acme.example** today", email, a, true},
		{"mail _dana@acme.example_ today", email, a, true},
		{"mail “dana@acme.example” today", email, a, true},
		{"mail dana@acme.example—thanks", email, a, true},
		{"mail dana@acme.example…", email, a, true},
		{"mail Dana<dana@acme.example>", email, a, true},
		{"To:dana@acme.example", email, a, true},
		{"[mail her](mailto:dana@acme.example)", email, a, true},
		{"dana@acme.example/bob@acme.example", email, a, true},
		{"- dana@acme.example\n- bob@acme.example", email, a, true},
		{"mail DANA@ACME.EXAMPLE!", email, a, true},
		{"mail xdana@acme.example", email, a, false},
		{"mail dana@acme.example.evil.example", email, a, false},
		{"mail dana@acme.examples", email, a, false},
		{"mail dana@acme.example-x.example", email, a, false},
		{"mail édana@acme.example", email, a, false},
		{"mail dana@acme.exampleé", email, a, false},
		{"mail *dana@acme.example", email, a, false},
		{"(see https://x.example/a)", urlK, u, true},
		{"[the page](https://x.example/a)", urlK, u, true},
		{"https://x.example/a,https://x.example/b", urlK, u, true},
		{"https://x.example/b, https://x.example/a.", urlK, u, true},
		{"open **https://x.example/a**", urlK, u, true},
		{"open <https://x.example/a>", urlK, u, true},
		{"open `https://x.example/a`", urlK, u, true},
		{"open “https://x.example/a”", urlK, u, true},
		{"is it https://x.example/a?", urlK, u, true},
		{"see https://w.example/w/F_(b)", urlK, "https://w.example/w/F_(b)", true},
		{"open https://x.example/ab", urlK, u, false},
		{"open https://x.example/a/b", urlK, u, false},
		{"open https://x.example/aé", urlK, u, false},
		{"open xhttps://x.example/a", urlK, u, false},
	} {
		if got := userWrote(c.prompt, c.kind, c.k); got != c.want {
			t.Errorf("userWrote(%q, %s) = %v", c.prompt, c.kind, got)
		}
	}
}

// Property: an address or URL in random surrounding punctuation is named,
// and the same one extended by a letter, digit or label isn't.
func TestUserWroteAroundAndExtended(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	before := []string{"", " ", "(", "[", "<", "\"", "'", "`", "“", ": ", "- ", "*", "**", "_"}
	after := []string{"", " ", ")", "]", ">", "\"", "'", "`", "”", ".", ",", ";", ":", "!", "?", "…", "—x", "*", "**", "_", ").", "'s"}
	values := []struct {
		kind registry.Kind
		v    string
	}{{email, "dana@acme.example"}, {email, "a.b+c@mail.acme.example"}, {urlK, "https://x.example/a"}, {urlK, "https://x.example/a?q=1"}}
	for i := 0; i < 3000; i++ {
		val := values[rng.Intn(len(values))]
		k, _ := Key(val.kind, val.v)
		b, a := before[rng.Intn(len(before))], after[rng.Intn(len(after))]
		if val.kind == urlK && a == "'s" {
			continue // ' and s can be part of a URL: a possessive after one is ambiguous
		}
		if b == "*" && strings.HasPrefix(a, "*") || b == "_" && strings.HasPrefix(a, "_") || strings.HasPrefix(b, "**") && strings.HasPrefix(a, "**") {
			// emphasis that closes: named
		} else if val.kind == email && (strings.HasSuffix(b, "*") || strings.HasSuffix(b, "_")) {
			continue // a lone * or _ is part of a local part
		}
		prompt := "please use " + b + val.v + a + " today"
		if !userWrote(prompt, val.kind, k) {
			t.Fatalf("%q doesn't name %q", prompt, val.v)
		}
		ext := []string{"x", "7", "é", ".evil", "-x"}[rng.Intn(5)]
		longer := "please use " + b + val.v + ext + a + " today"
		if val.kind == urlK && rng.Intn(2) == 0 {
			longer = "please use " + b + val.v + "/" + ext + a + " today"
		}
		if userWrote(longer, val.kind, k) {
			t.Fatalf("%q names %q", longer, val.v)
		}
		if val.kind == email {
			first, _ := utf8.DecodeRuneInString(ext)
			prefixed := "please use " + b + string(first) + val.v + a + " today"
			if first != '.' && userWrote(prefixed, val.kind, k) {
				t.Fatalf("%q names %q", prefixed, val.v)
			}
		}
	}
}

// FuzzUserWrote: finding addresses and URLs in any text doesn't panic, and
// a value that the text names is still named with spaces around the text.
func FuzzUserWrote(f *testing.F) {
	for _, s := range []string{"mail (dana@acme.example).", "see [x](https://x.example/a)", "@@", "https://", "a@b@c", "\xff@\xfe"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, kind := range []registry.Kind{email, urlK} {
			for _, c := range candidates(text, kind) {
				k, ok := Key(kind, c)
				if ok && userWrote(text, kind, k) != userWrote(" "+text+" ", kind, k) {
					t.Fatalf("%q: spaces around the text change whether it names %q", text, c)
				}
			}
		}
	})
}
