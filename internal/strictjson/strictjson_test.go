package strictjson

import (
	"strings"
	"testing"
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
