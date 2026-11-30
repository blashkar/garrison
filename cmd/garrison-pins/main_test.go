package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// approved is what a pin file approves, per tool: its hash and definition.
// The approval times differ from run to run and aren't compared.
func approved(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var f struct {
		Tools map[string]struct {
			Server     string `json:"server"`
			Hash       string `json:"hash"`
			Definition any    `json:"definition"`
			Pending    any    `json:"pending"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for name, e := range f.Tools {
		if e.Pending != nil {
			t.Errorf("%s: a reviewed pin file has nothing pending", name)
		}
		out[name] = []any{e.Server, e.Hash, e.Definition}
	}
	return out
}

// The committed pin file must be exactly what the committed listing pins,
// and that listing is checked against simworld's source (tests/test_simworld.py).
// So the definitions the gateway approves are the reviewed source's, whatever
// passed through the lab VM.
func TestTheCommittedPinsComeFromTheReviewedListing(t *testing.T) {
	dir := filepath.Join("..", "..", "deploy", "garrison")
	tools, err := readListing(filepath.Join(dir, "simworld-tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) == 0 {
		t.Fatal("an empty listing")
	}
	want, err := pinsFor(tools, "simworld", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	w, g := approved(t, want), approved(t, got)
	if len(w) != len(tools) {
		t.Fatalf("%d of %d tools pinned: the scanner holds some of the honest listing", len(w), len(tools))
	}
	if !reflect.DeepEqual(w, g) {
		t.Fatalf("deploy/garrison/pins.json isn't what the listing pins; regenerate it with make portcullis-pins\nwant %v\ngot  %v", w, g)
	}
}
