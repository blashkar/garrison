package strictjson

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var fields = Fields{"jsonrpc", "id", "method", "params", "name", "arguments"}

func TestAccepts(t *testing.T) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a"}}}`,
		`[1, {"a": [true, null, "x"]}]`,
		`  {"to": ["a", "b"]}  `,
		`{"A": 1, "b": 2}`,
	} {
		if err := CheckFields([]byte(s), fields); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"duplicate key":              `{"name":"a","name":"b"}`,
		"case-variant keys":          `{"name":"a","Name":"b"}`,
		"Unicode-folded keys":        `{"params":1,"paramſ":2}`,
		"Kelvin sign":                `{"k":1,"K":2}`,
		"nested ambiguity":           `{"params":{"arguments":{"to":"a","TO":"b"}}}`,
		"lone fold-match of a field": `{"Method":"tools/call"}`,
		"lone Unicode fold of field": `{"paramſ":{}}`,
		"trailing value":             `{"a":1} {"b":2}`,
		"not JSON":                   `{"a":`,
	} {
		if err := CheckFields([]byte(s), fields); err == nil {
			t.Errorf("%s: accepted %s", name, s)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	deep := ""
	for i := 0; i < 100; i++ {
		deep += "["
	}
	for i := 0; i < 100; i++ {
		deep += "]"
	}
	if err := Check([]byte(deep)); err == nil {
		t.Fatal("accepted 100 levels of nesting")
	}
}

func TestCheckDuplicatesAllowsKeysThatDifferOnlyByCase(t *testing.T) {
	if err := CheckDuplicates([]byte(`{"ID":1,"id":2,"Name":{"name":"x"}}`)); err != nil {
		t.Fatalf("fold-equal keys refused: %v", err)
	}
	for _, bad := range []string{`{"id":1,"id":2}`, `{"a":{"k":1,"k":2}}`, `{"id":1} x`, strings.Repeat("[", 70) + strings.Repeat("]", 70)} {
		if err := CheckDuplicates([]byte(bad)); err == nil {
			t.Fatalf("%.40s: accepted", bad)
		}
	}
	if err := Check([]byte(`{"ID":1,"id":2}`)); err == nil {
		t.Fatal("Check accepted fold-equal keys")
	}
}

// String values are data: one that happens to spell a field name, in any
// case, isn't an ambiguous key.
func TestValuesThatSpellAFieldAreAccepted(t *testing.T) {
	for _, s := range []string{
		`{"params":{"arguments":{"q":"Name"}}}`,
		`{"q":"ID"}`,
		`{"q":["Method","PARAMS","paramſ"]}`,
		`{"name":"Name"}`,
	} {
		if err := CheckFields([]byte(s), fields); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// Checking takes time in proportion to the data, however many keys one object
// has, at the largest body any route reads (16 MiB): one hostile request or
// tool response mustn't hold a CPU.
func TestManyKeysAreCheckedInLinearTime(t *testing.T) {
	const size = 16 << 20
	var b strings.Builder
	b.Grow(size + 64)
	b.WriteString("{")
	for i := 0; b.Len() < size-32; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":0`)
	}
	b.WriteString("}")
	data := []byte(b.String())
	for name, check := range map[string]func([]byte) error{
		"Check": Check, "CheckDuplicates": CheckDuplicates,
		"CheckFields": func(d []byte) error { return CheckFields(d, fields) },
	} {
		start := time.Now()
		if err := check(data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The old comparison of each key with every earlier one would take
		// hours here (about 10^12 comparisons); a linear one takes seconds,
		// even with the race detector.
		if d := time.Since(start); d > 60*time.Second {
			t.Fatalf("%s took %s on %d bytes", name, d, len(data))
		}
	}
	// The last key's duplicate, at the end of the object, is still found.
	dup := strings.TrimSuffix(b.String(), "}") + `,"K0":1}`
	if err := Check([]byte(dup)); err == nil {
		t.Fatal("a fold-equal key at the end of a large object was accepted")
	}
}

// Fold gives two strings the same form exactly when strings.EqualFold reports
// them equal, so a set of folded keys finds every pair the old pairwise
// comparison did.
func FuzzFoldMatchesEqualFold(f *testing.F) {
	for _, pair := range [][2]string{
		{"params", "paramſ"}, {"k", "K"}, {"K", "K"}, {"ID", "id"}, {"ß", "ẞ"},
		{"σ", "ς"}, {"Σ", "ς"}, {"İ", "i"}, {"ı", "I"}, {"name", "nameX"}, {"", ""}, {"Ǆ", "ǅ"},
	} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if !utf8.ValidString(a) || !utf8.ValidString(b) {
			t.Skip() // the JSON decoder hands keys over as valid UTF-8
		}
		if same, fold := Fold(a) == Fold(b), strings.EqualFold(a, b); same != fold {
			t.Fatalf("Fold(%q)=%q, Fold(%q)=%q, EqualFold=%v", a, Fold(a), b, Fold(b), fold)
		}
		// And Check refuses an object with both keys exactly when they fold alike.
		ka, _ := json.Marshal(a)
		kb, _ := json.Marshal(b)
		err := Check([]byte("{" + string(ka) + ":1," + string(kb) + ":2}"))
		if (err != nil) != strings.EqualFold(a, b) {
			t.Fatalf("keys %q and %q: err = %v, EqualFold = %v", a, b, err, strings.EqualFold(a, b))
		}
	})
}
