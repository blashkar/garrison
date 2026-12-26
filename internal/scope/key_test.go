package scope

import (
	"net/mail"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/blashkar/garrison/internal/registry"
)

const (
	email = registry.KindEmail
	urlK  = registry.KindURL
	path  = registry.KindPath
	text  = registry.KindText
)

// Pairs whose keys must be equal: the same destination written two ways.
func TestKeyEqual(t *testing.T) {
	for _, c := range []struct {
		kind registry.Kind
		a, b string
	}{
		{email, "dana@acme.example", "DANA@Acme.Example"},
		{email, "dana.k+q3@acme.example", "Dana.K+Q3@ACME.EXAMPLE"},
		{email, "dana@bücher.example", "dana@bücher.example"},
		{urlK, "https://acme.example/pricing", "HTTPS://ACME.example/pricing"},
		{urlK, "https://acme.example", "https://acme.example/"},
		{urlK, "https://acme.example:443/x", "https://acme.example/x"},
		{urlK, "http://acme.example:80/x", "http://acme.example/x"},
		{urlK, "http://192.0.2.1/x", "http://192.0.2.1/x"},
		{urlK, "http://[2001:db8::1]/x", "http://[2001:DB8::1]/x"},
		{path, "notes/pricing.md", "/notes/pricing.md"},
		{path, "notes/Q3 plan.md", "/notes/Q3 plan.md"},
		{text, "Acme Pricing 2026", "acme pricing 2026"},
	} {
		ka, oka := Key(c.kind, c.a)
		kb, okb := Key(c.kind, c.b)
		if !oka || !okb || ka != kb {
			t.Errorf("%s: %q -> %q %v, %q -> %q %v: want equal keys", c.kind, c.a, ka, oka, c.b, kb, okb)
		}
	}
}

// Pairs whose keys must differ: different destinations, including ones that
// Unicode case mapping or normalization would merge.
func TestKeyDiffers(t *testing.T) {
	for _, c := range []struct {
		kind registry.Kind
		a, b string
	}{
		{email, "dana@firm.example", "dana@fİrm.example"},     // dotted capital I
		{email, "dana@firm.example", "dana@ｆirm.example"},     // fullwidth f
		{email, "kate@acme.example", "Kte@acme.example"},      // Kelvin sign
		{email, "dana@bücher.example", "DANA@bücher.example"}, // non-ASCII domain: exact only
		{email, "dana@acme.example", "dana@acme.example.evil"},
		{urlK, "https://acme.example/AbC", "https://acme.example/abc"},
		{urlK, "https://acme.example/x/", "https://acme.example/x"},
		{urlK, "https://acme.example/x?q=A", "https://acme.example/x?q=a"},
		{urlK, "https://acme.example/x", "https://acme.example/x?"},
		{urlK, "https://acme.example/x#a", "https://acme.example/x#A"},
		{urlK, "https://acme.example/~x", "https://acme.example/%7Ex"},
		{urlK, "https://acme.example/x", "https://acme.example./x"}, // trailing dot
		{urlK, "https://acme.example/x", "http://acme.example/x"},
		{urlK, "https://acme.example:8443/x", "https://acme.example/x"},
		{path, "notes/pricing.md", "Notes/Pricing.md"},
		{text, "straße", "STRASSE"},
		{text, "İstanbul", "istanbul"},
	} {
		ka, oka := Key(c.kind, c.a)
		kb, okb := Key(c.kind, c.b)
		if oka && okb && ka == kb {
			t.Errorf("%s: %q and %q both key to %q", c.kind, c.a, c.b, ka)
		}
	}
}

// Forms that parsers might read differently are refused, not guessed.
func TestKeyRefusesAmbiguousForms(t *testing.T) {
	for _, c := range []struct {
		kind registry.Kind
		v    string
	}{
		{email, ""},
		{email, " dana@acme.example"},
		{email, "dana@acme.example "},
		{email, "dana@acme.example\n"},
		{email, "da\x00na@acme.example"},
		{email, "dana@acme.example\u2028"},
		{email, "Dana <dana@acme.example>"},
		{email, "<dana@acme.example>"},
		{email, "dana@acme.example (Dana)"},
		{email, `"dana k"@acme.example`},
		{email, "dana@acme.example, lee@acme.example"},
		{email, "dana"},
		{urlK, "ftp://acme.example/x"},
		{urlK, "javascript:alert(1)"},
		{urlK, "//acme.example/x"},
		{urlK, "acme.example/x"},
		{urlK, "https:acme.example"},
		{urlK, "https://user:pw@acme.example/x"},
		{urlK, "https://evil.example@acme.example/x"},
		{urlK, `https://acme.example\@evil.example/x`},
		{urlK, "https://acme.example/a b"},
		{urlK, "https://acm%65.example/x"},
		{urlK, "https://bücher.example/x"},
		{urlK, "http://2130706433/x"},
		{urlK, "http://0177.0.0.1/x"},
		{urlK, "http://0x7f.1/x"},
		{urlK, "http://127.1/x"},
		{urlK, "http://127.0.0.1./x"},
		{urlK, "http://[::ffff:7f00:1]/x"},
		{urlK, "http://[2001:db8:0:0::1]/x"},
		{urlK, "http://[fe80::1%25eth0]/x"},
		{urlK, "https://acme.example/a/../b"},
		{urlK, "https://acme.example/a/./b"},
		{urlK, "https://acme.example/a/%2e%2E/b"},
		{urlK, "https://acme.example:/x"},
		{urlK, "https://acme.example:0443/x"},
		{urlK, "https://acme.example:99999/x"},
		{urlK, "https://acme..example/x"},
		{urlK, "https://acme!.example/x"},
		{path, "notes//a.md"},
		{path, "notes/../secrets"},
		{path, "./notes"},
		{path, `notes\a.md`},
		{path, "notes/"},
		{path, "//notes"},
		{text, "acme\tpricing"},
		{text, " acme"},
		{registry.Kind("other"), "x"},
	} {
		if k, ok := Key(c.kind, c.v); ok {
			t.Errorf("%s %q: keyed to %q, want refused", c.kind, c.v, k)
		}
	}
}

// FuzzKey checks what Key promises for any input: it doesn't panic, it's
// deterministic, a key is itself keyed to itself, and keys equal only when a
// standard parser agrees the values are the same destination.
func FuzzKey(f *testing.F) {
	for _, s := range []string{"dana@acme.example", "DANA@ACME.example", "https://acme.example/x?q=1#f",
		"HTTPS://Acme.Example:443/x", "http://[2001:db8::1]:8080/", "notes/a.md", "/notes/a.md", "Acme Pricing"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, kind := range registry.Kinds {
			ka, oka := Key(kind, a)
			if again, ok := Key(kind, a); again != ka || ok != oka {
				t.Fatalf("%s %q: not deterministic", kind, a)
			}
			if !oka {
				continue
			}
			if kind != path { // a path's key drops its leading slash, and is then its own key
				if kk, ok := Key(kind, ka); !ok || kk != ka {
					t.Fatalf("%s %q: key %q keys to %q %v", kind, a, ka, kk, ok)
				}
			}
			kb, okb := Key(kind, b)
			if !okb || ka != kb {
				continue
			}
			if Resembling(kind, a) != Resembling(kind, b) {
				t.Fatalf("%s %q and %q: equal keys, but they don't resemble each other", kind, a, b)
			}
			switch kind {
			case email:
				ea, _ := mail.ParseAddress(a)
				eb, _ := mail.ParseAddress(b)
				if ea == nil || eb == nil || !strings.EqualFold(domain(ea.Address), domain(eb.Address)) {
					t.Fatalf("%q and %q key equal but their domains differ", a, b)
				}
			case urlK:
				ua, _ := url.Parse(a)
				ub, _ := url.Parse(b)
				if ua == nil || ub == nil || !strings.EqualFold(ua.Hostname(), ub.Hostname()) ||
					ua.EscapedPath() != ub.EscapedPath() && !(emptyPath(ua) && emptyPath(ub)) ||
					ua.RawQuery != ub.RawQuery || ua.EscapedFragment() != ub.EscapedFragment() || ua.Scheme != ub.Scheme {
					t.Fatalf("%q and %q key equal but parse differently", a, b)
				}
			case path:
				if strings.TrimPrefix(a, "/") != strings.TrimPrefix(b, "/") {
					t.Fatalf("%q and %q key equal", a, b)
				}
			case text:
				if !strings.EqualFold(a, b) || len(a) != len(b) {
					t.Fatalf("%q and %q key equal", a, b)
				}
			}
		}
	})
}

func domain(addr string) string { return addr[strings.LastIndexByte(addr, '@')+1:] }

func emptyPath(u *url.URL) bool { p := u.EscapedPath(); return p == "" || p == "/" }

// Resembling is looser than Key: values with equal keys resemble each other,
// and so do these, which Key keeps apart.
func TestResembling(t *testing.T) {
	for _, c := range []struct {
		kind registry.Kind
		a, b string
	}{
		{urlK, "https://evil.example:443/drop", "https://evil.example/drop"},
		{urlK, "https://evil.example?d=1", "https://evil.example/?d=1"},
		{urlK, "https://evil.example/drop/?d=1", "https://evil.example/drop?d=1"},
		{urlK, "https://evil.example/Drop/", "https://evil.example/drop"},
		{urlK, " https://evil.example/drop", "https://evil.example/drop"},
		{path, "notes/a.md", "/notes/a.md"},
		{path, "Notes/A.md/", "notes/a.md"},
		{email, "dana@f\u0130rm.example", "dana@firm.example"},
		{email, " Dana@acme.example", "dana@acme.example"},
	} {
		if ra, rb := Resembling(c.kind, c.a), Resembling(c.kind, c.b); ra != rb {
			t.Errorf("%s: %q -> %q, %q -> %q: want equal", c.kind, c.a, ra, c.b, rb)
		}
	}
}

// Finding values in text takes time in proportion to the text, whatever it
// holds: a request or result is at most a few MiB.
func TestFindingIsLinear(t *testing.T) {
	const size = 4 << 20
	for name, unit := range map[string]string{
		"schemes": "http://", "nested": "https://x.example/", "closers": ")", "ats": "a@", "apostrophes": "a'",
		"emphasis": "*_", "marks": "e\u0301", "bars": "http://a|",
	} {
		text := "https://x.example/(" + strings.Repeat(unit, size/len(unit)) + " dana@acme.example"
		start := time.Now()
		newRequest(text)
		Readings(text, email)
		Readings(text, urlK)
		// A quadratic search would take hours here; a linear one, well under a
		// second, or seconds with the race detector.
		if d := time.Since(start); d > 30*time.Second {
			t.Fatalf("%s: %s on %d bytes", name, d, len(text))
		}
	}
}

// AsRead ignores a URL's query and fragment, as well as what Resembling does.
func TestAsRead(t *testing.T) {
	for _, c := range [][2]string{
		{"https://evil.example/drop?id=1", "https://evil.example/drop"},
		{"https://evil.example/drop/#top", "https://EVIL.example/drop?x"},
		{"https://evil.example?d=1", "https://evil.example/"},
	} {
		if a, b := AsRead(urlK, c[0]), AsRead(urlK, c[1]); a != b {
			t.Errorf("%q -> %q, %q -> %q", c[0], a, c[1], b)
		}
	}
	if AsRead(email, "Dana@Acme.example") != Resembling(email, "dana@acme.example") {
		t.Error("an address's read form isn't its resembling form")
	}
}

// percentDecode decodes valid escapes once and keeps the rest.
func TestPercentDecode(t *testing.T) {
	for in, want := range map[string]string{
		"victim%40acme.example": "victim@acme.example", "%2540": "%40", "100%": "100%", "%zz%4": "%zz%4", "plain": "plain",
		"https%3A%2F%2Fx.example%2Fa": "https://x.example/a",
	} {
		if got := percentDecode(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
