// Package strictjson refuses JSON that two parsers could read differently.
//
// The gateway decides on its own parse of a request, and the server behind it
// acts on its own. Go's encoding/json matches object keys to struct fields
// case-insensitively, with Unicode simple folding ("paramſ" is "params"), and
// keeps the last of duplicate keys; Python's json matches keys exactly. A
// request with keys that differ only by case or folding, or with duplicate
// keys, can mean one thing to the gateway and another to the tool server. So
// such a request isn't inspected: it's refused (I8).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Check returns an error if data is not exactly one JSON value whose objects
// all have keys that are distinct even under case folding.
func Check(data []byte) error { return check(data, true, nil) }

// CheckDuplicates is Check without the folding rule: keys need only be
// distinct exactly. It's for JSON read only into generic maps, never into
// structs, where "ID" and "id" stay two keys for every reader; exact
// duplicates, trailing data and deep nesting are still refused.
func CheckDuplicates(data []byte) error { return check(data, false, nil) }

// check walks data once. Each object's keys are kept in a set, so checking
// takes time in proportion to the data, however many keys an object has.
// fields maps a field name's folded form to the name.
func check(data []byte, fold bool, fields map[string]string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, 0, fold, fields); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("strictjson: data after the JSON value")
	}
	return nil
}

const maxDepth = 64

func walk(dec *json.Decoder, depth int, fold bool, fields map[string]string) error {
	if depth > maxDepth {
		return errors.New("strictjson: nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("strictjson: %w", err)
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]string{} // the key as compared -> the key as written
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return fmt.Errorf("strictjson: %w", err)
			}
			key := k.(string)
			as := key
			if fold {
				as = Fold(key) // the folding encoding/json uses for field names
			}
			if prev, dup := seen[as]; dup {
				return fmt.Errorf("strictjson: keys %q and %q are ambiguous", prev, key)
			}
			seen[as] = key
			if f, ok := fields[as]; ok && f != key {
				return fmt.Errorf("strictjson: key %q is read as %q by the gateway but not by the server", key, f)
			}
			if err := walk(dec, depth+1, fold, fields); err != nil {
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	case json.Delim('['):
		for dec.More() {
			if err := walk(dec, depth+1, fold, fields); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ']'
		return err
	default:
		return nil
	}
}

// Fields is the set of struct field names a caller decodes into. Known reports
// whether key would be matched to one of them by encoding/json without being
// that exact name: a key the server behind the gateway wouldn't recognize.
type Fields []string

// CheckFields is Check, plus: no object key anywhere may fold-match one of
// fields without equaling it exactly. String values are data, not keys, and
// aren't compared.
func CheckFields(data []byte, fields Fields) error {
	folded := make(map[string]string, len(fields))
	for _, f := range fields {
		folded[Fold(f)] = f
	}
	return check(data, true, folded)
}

// Fold returns the form of s that encoding/json compares when it matches a
// key to a struct field: each rune replaced by the smallest rune in its
// Unicode simple-folding orbit, as encoding/json's foldName does. Two strings
// have the same Fold exactly when strings.EqualFold reports them equal, so a
// set of folded keys finds every pair EqualFold would.
func Fold(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToUpper(s) // in ASCII, the smallest of a letter's orbit is its upper case
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

// foldRune returns the smallest rune in r's simple-folding orbit.
func foldRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}
