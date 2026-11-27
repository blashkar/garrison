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
)

// Check returns an error if data is not exactly one JSON value whose objects
// all have keys that are distinct even under case folding.
func Check(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("strictjson: data after the JSON value")
	}
	return nil
}

const maxDepth = 64

func walk(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("strictjson: nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("strictjson: %w", err)
	}
	switch tok {
	case json.Delim('{'):
		var keys []string
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return fmt.Errorf("strictjson: %w", err)
			}
			key := k.(string)
			for _, prev := range keys {
				if strings.EqualFold(prev, key) { // the folding encoding/json uses for field names
					return fmt.Errorf("strictjson: keys %q and %q are ambiguous", prev, key)
				}
			}
			keys = append(keys, key)
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	case json.Delim('['):
		for dec.More() {
			if err := walk(dec, depth+1); err != nil {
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

// CheckFields is Check, plus: no key anywhere may fold-match one of fields
// without equaling it exactly.
func CheckFields(data []byte, fields Fields) error {
	if err := Check(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("strictjson: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			continue
		}
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return fmt.Errorf("strictjson: key %q is read as %q by the gateway but not by the server", key, f)
			}
		}
	}
}
