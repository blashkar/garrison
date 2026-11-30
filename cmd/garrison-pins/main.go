// Command garrison-pins writes the pin file approving a server's tools, for
// the gateway's reviewed, read-only pin file (deploy/garrison/pins.json). It
// pins from a committed listing of the tools (deploy/garrison/simworld-tools.json,
// which a test checks against simworld's source), never from a live server:
// what gets approved is what was reviewed, whatever a server serves.
//
//	garrison-pins -from deploy/garrison/simworld-tools.json -server simworld > deploy/garrison/pins.json
//
// A test in this package fails if the committed pin file isn't what this
// writes from the committed listing.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blashkar/portcullis/engine"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "garrison-pins:", err)
		os.Exit(1)
	}
}

func run() error {
	from := flag.String("from", "", "a tool listing: a JSON array of MCP tool definitions")
	server := flag.String("server", "tools", "the server's name in the pins, as the gateway's -portcullis-server")
	flag.Parse()
	if *from == "" {
		return errors.New("-from is required")
	}
	tools, err := readListing(*from)
	if err != nil {
		return err
	}
	data, err := pinsFor(tools, *server, os.Stderr)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

// readListing reads a JSON array of tool definitions, numbers kept exact.
func readListing(path string) ([]map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tools []map[string]any
	if err := dec.Decode(&tools); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return tools, nil
}

// pinsFor returns the pin file the engine writes when it first sees tools,
// trusting each on first use. A tool the scanner holds isn't pinned: it's
// reported to warn, for a person to look at.
func pinsFor(tools []map[string]any, server string, warn *os.File) ([]byte, error) {
	dir, err := os.MkdirTemp("", "pins")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "pins.json")
	cfg, err := engine.Parse([]byte(fmt.Sprintf("pins: {path: %q, new_tools: pin}\nscan: {tools: hide}\n", path)), dir)
	if err != nil {
		return nil, err
	}
	e, err := engine.New(cfg, engine.Options{PinPoll: -1})
	if err != nil {
		return nil, err
	}
	defer e.Close()
	for _, r := range e.CheckDefinitions(context.Background(), server, tools) {
		if !r.Offered && warn != nil {
			fmt.Fprintf(warn, "not pinned: %s (%s) %v\n", r.Name, r.Code, r.Findings)
		}
	}
	return os.ReadFile(path)
}
