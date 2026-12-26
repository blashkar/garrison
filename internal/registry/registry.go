// Package registry loads the list of workloads garrison knows: each agent's
// SPIFFE ID, what it may reach (models, which tools, which agents), and where
// its sidecar accepts traffic. Anything not listed is refused (I2).
package registry

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"gopkg.in/yaml.v3"
)

// Tool describes one MCP tool, for task scoping and the sink rule (I6).
type Tool struct {
	Name         string
	Description  string
	Sink         bool            // sends, writes, fetches or otherwise acts on the world
	Untrusted    bool            // its output can carry text written by someone else
	Destinations []string        // for a sink, the arguments that decide where its effect goes, sorted
	Kinds        map[string]Kind // each destination's kind, which decides how its values compare
	Args         []string        // every argument it takes; a call with any other is refused
}

// Kind is what a destination argument holds, and so how two of its values
// compare (scope.Key).
type Kind string

const (
	KindEmail Kind = "email" // one bare email address
	KindURL   Kind = "url"   // an absolute http or https URL
	KindPath  Kind = "path"  // a path in the user's workspace
	KindText  Kind = "text"  // free text, such as a search query
)

// Kinds is every kind a destination may declare.
var Kinds = []Kind{KindEmail, KindURL, KindPath, KindText}

// Agent is one registered workload. Name is also the last segment of its
// SPIFFE ID: spiffe://<trust domain>/agent/<name>.
type Agent struct {
	Name       string
	ID         spiffeid.ID
	Models     []string // model names it may use on the model route; empty means no model access
	Tools      []string // MCP tools it may call; empty means none
	DelegateTo []string // agents it may send A2A messages to
	Inbound    string   // URL of its sidecar's inbound listener; empty if it accepts no A2A traffic
	Ingress    bool     // stands in for the user: its A2A requests start new tasks
}

// MayUseModel reports whether the agent may use the named model: exactly as
// listed, never an alias of it.
func (a *Agent) MayUseModel(name string) bool { return slices.Contains(a.Models, name) }

// MayCallTool reports whether the agent may call the named MCP tool.
func (a *Agent) MayCallTool(name string) bool { return slices.Contains(a.Tools, name) }

// MayDelegateTo reports whether the agent may send A2A messages to the named agent.
func (a *Agent) MayDelegateTo(name string) bool { return slices.Contains(a.DelegateTo, name) }

// Approver is a workload that decides calls held for a person's approval
// (ADR-0008): spiffe://<trust domain>/approver/<name>. It is nothing else:
// not an agent, not the ingress, with no model, tools or peers, so no agent
// can approve its own call.
type Approver struct {
	Name string // at most MaxApproverName bytes: portcullis records it as who decided
	ID   spiffeid.ID
}

// MaxModelName is the longest model name an agent may be given.
const MaxModelName = 256

// MaxApproverName is the longest approver name: portcullis takes who decided
// as at most 64 bytes of printable text.
const MaxApproverName = 64

// Registry is the loaded, validated registry. It is read-only after Load.
type Registry struct {
	TrustDomain spiffeid.TrustDomain
	GatewayID   spiffeid.ID
	ModelURL    string
	ToolsURL    string
	byID        map[spiffeid.ID]*Agent
	byName      map[string]*Agent
	tools       map[string]*Tool
	approvers   map[spiffeid.ID]*Approver
}

type file struct {
	TrustDomain string `yaml:"trust_domain"`
	Upstreams   struct {
		Model string `yaml:"model"`
		Tools string `yaml:"tools"`
	} `yaml:"upstreams"`
	Tools map[string]struct {
		Description     string          `yaml:"description"`
		Effect          string          `yaml:"effect"`
		UntrustedOutput bool            `yaml:"untrusted_output"`
		Destinations    map[string]Kind `yaml:"destinations"` // argument -> kind
		Args            *[]string       `yaml:"args"`
	} `yaml:"tools"`
	Agents map[string]struct {
		Model      *bool    `yaml:"model"` // the old form, refused with a pointer to models
		Models     []string `yaml:"models"`
		Tools      []string `yaml:"tools"`
		DelegateTo []string `yaml:"delegate_to"`
		Inbound    string   `yaml:"inbound"`
		Ingress    bool     `yaml:"ingress"`
	} `yaml:"agents"`
	Approvers []string `yaml:"approvers"`
}

// Load reads and validates a registry file. Unknown fields are errors, so a
// typo can't silently grant or drop a permission.
func Load(path string) (*Registry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("registry %s: %w", path, err)
	}
	return r, nil
}

// Parse validates a registry from YAML.
func Parse(data []byte) (*Registry, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw file
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	return build(raw)
}

func build(raw file) (*Registry, error) {
	td, err := spiffeid.TrustDomainFromString(raw.TrustDomain)
	if err != nil {
		return nil, fmt.Errorf("trust_domain: %w", err)
	}
	gw, err := spiffeid.FromSegments(td, "gateway")
	if err != nil {
		return nil, err
	}
	r := &Registry{
		TrustDomain: td, GatewayID: gw,
		ModelURL: raw.Upstreams.Model, ToolsURL: raw.Upstreams.Tools,
		byID: map[spiffeid.ID]*Agent{}, byName: map[string]*Agent{}, tools: map[string]*Tool{},
		approvers: map[spiffeid.ID]*Approver{},
	}
	for name, t := range raw.Tools {
		switch t.Effect {
		case "read", "sink":
		default:
			return nil, fmt.Errorf("tool %q: effect must be read or sink, not %q", name, t.Effect)
		}
		if t.Effect == "read" && len(t.Destinations) > 0 {
			return nil, fmt.Errorf("tool %q: only a sink has destinations", name)
		}
		if t.Effect == "sink" && len(t.Destinations) == 0 {
			return nil, fmt.Errorf("tool %q: a sink must name the arguments that decide where its effect goes", name)
		}
		if t.Args == nil {
			return nil, fmt.Errorf("tool %q: args must list every argument it takes (empty if none)", name)
		}
		var dests []string
		for d, kind := range t.Destinations {
			if !slices.Contains(*t.Args, d) {
				return nil, fmt.Errorf("tool %q: destination %q is not one of its args", name, d)
			}
			if !slices.Contains(Kinds, kind) {
				return nil, fmt.Errorf("tool %q: destination %q must declare its kind (%v), not %q", name, d, Kinds, kind)
			}
			dests = append(dests, d)
		}
		sort.Strings(dests)
		r.tools[name] = &Tool{Name: name, Description: t.Description, Sink: t.Effect == "sink",
			Untrusted: t.UntrustedOutput, Destinations: dests, Kinds: t.Destinations, Args: *t.Args}
	}
	for name, a := range raw.Agents {
		id, err := spiffeid.FromSegments(td, "agent", name)
		if err != nil {
			return nil, fmt.Errorf("agent %q: %w", name, err)
		}
		if len(r.tools) > 0 {
			for _, tool := range a.Tools {
				if r.tools[tool] == nil {
					return nil, fmt.Errorf("agent %q: tool %q isn't in the tools catalog", name, tool)
				}
			}
		}
		if a.Model != nil {
			return nil, fmt.Errorf("agent %q: model: is replaced by models: [<model names it may use>]", name)
		}
		for i, m := range a.Models {
			if m == "" || len(m) > MaxModelName || strings.TrimSpace(m) != m || slices.Contains(a.Models[:i], m) {
				return nil, fmt.Errorf("agent %q: model %q must be a distinct, non-empty name of at most %d bytes", name, m, MaxModelName)
			}
		}
		agent := &Agent{Name: name, ID: id, Models: a.Models, Tools: a.Tools, DelegateTo: a.DelegateTo,
			Inbound: a.Inbound, Ingress: a.Ingress}
		r.byID[id], r.byName[name] = agent, agent
	}
	for _, a := range r.byName {
		for _, peer := range a.DelegateTo {
			target, ok := r.byName[peer]
			if !ok {
				return nil, fmt.Errorf("agent %q delegates to unknown agent %q", a.Name, peer)
			}
			if target.Inbound == "" {
				return nil, fmt.Errorf("agent %q delegates to %q, which has no inbound address", a.Name, peer)
			}
		}
	}
	for _, name := range raw.Approvers {
		// The path segment keeps an approver apart from every agent: an
		// agent's ID is under /agent/, an approver's under /approver/.
		id, err := spiffeid.FromSegments(td, "approver", name)
		if err != nil {
			return nil, fmt.Errorf("approver %q: %w", name, err)
		}
		if len(name) > MaxApproverName {
			return nil, fmt.Errorf("approver %q: a name is at most %d bytes", name, MaxApproverName)
		}
		if r.approvers[id] != nil {
			return nil, fmt.Errorf("approver %q is listed twice", name)
		}
		r.approvers[id] = &Approver{Name: name, ID: id}
	}
	return r, nil
}

// ApproverNamed returns the approver with this name, or nil.
func (r *Registry) ApproverNamed(name string) *Approver {
	for _, a := range r.approvers {
		if a.Name == name {
			return a
		}
	}
	return nil
}

// HasApprovers reports whether any approver is registered.
func (r *Registry) HasApprovers() bool { return len(r.approvers) > 0 }

// Approver returns the approver with this SPIFFE ID, or nil.
func (r *Registry) Approver(id spiffeid.ID) *Approver { return r.approvers[id] }

// ByID returns the agent with this SPIFFE ID, or nil.
func (r *Registry) ByID(id spiffeid.ID) *Agent { return r.byID[id] }

// ByName returns the agent with this name, or nil.
func (r *Registry) ByName(name string) *Agent { return r.byName[name] }

// Names returns every agent's name, sorted.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.byName))
	for n := range r.byName {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Tool returns the catalog entry for a tool, or nil.
func (r *Registry) Tool(name string) *Tool { return r.tools[name] }

// ToolNames returns every catalog tool's name, sorted.
func (r *Registry) ToolNames() []string {
	names := make([]string, 0, len(r.tools))
	for n := range r.tools {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// HasCatalog reports whether the registry describes its tools, which task
// scoping needs.
func (r *Registry) HasCatalog() bool { return len(r.tools) > 0 }

// Reachable returns the tools a task given to this agent could use: its own,
// and those of the agents it may delegate to.
func (r *Registry) Reachable(a *Agent) []string {
	seen := map[string]bool{}
	for _, t := range a.Tools {
		seen[t] = true
	}
	for _, peer := range a.DelegateTo {
		for _, t := range r.byName[peer].Tools {
			seen[t] = true
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
