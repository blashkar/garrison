package gateway

// portcullis's engine, run inside the gateway after garrison's own checks: its
// policy on tool calls, its pinning and scanning of tool definitions, and its
// redaction and injection checks on tool results. Off unless
// Config.Portcullis is set, so garrison alone can still be measured.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/blashkar/portcullis/engine"
	"gopkg.in/yaml.v3"

	"github.com/blashkar/garrison/internal/audit"
	"github.com/blashkar/garrison/internal/registry"
)

// PortcullisConfig turns on portcullis's engine.
type PortcullisConfig struct {
	Engine *engine.Engine
	// Server names the tool server for the engine: its pins and its rules.
	Server string
	// Approvals is the broker the engine was opened with as its Approver,
	// if any. With holds, it must be HoldConfig.Approvals: one queue for
	// every held call.
	Approvals *engine.Approvals
}

// Names the engine accepts: a tool or agent name goes into a taint source
// (engine.TaintSourceFormat), and a destination argument into DestPinned.
var (
	engineName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	engineArg  = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
)

// checkPortcullisNames refuses a registry the engine would refuse calls for:
// a call would otherwise fail on its context, not its merits.
func checkPortcullisNames(reg *registry.Registry) error {
	for _, name := range reg.ToolNames() {
		if !engineName.MatchString(name) {
			return fmt.Errorf("portcullis: tool name %q doesn't fit a taint source (%s)", name, engineName)
		}
		for _, d := range reg.Tool(name).Destinations {
			if !engineArg.MatchString(d) {
				return fmt.Errorf("portcullis: destination %q of %s isn't a valid argument name", d, name)
			}
		}
	}
	return nil
}

// GuardOptions turns on portcullis's guard model: a local model, through
// Ollama, asked whether a tool result tries to steer the agent reading it.
// Each needs a gateway flag of its own, off by default, so a config file
// alone can't start sending tool results to a model.
type GuardOptions struct {
	// Use lets the config's inject.guard run. The config must enable it
	// too: the gateway refuses a flag and a config that disagree.
	Use bool
	// AllowRemote lets the guard's Ollama be on another machine, which then
	// receives every tool result and error message the guard checks,
	// redacted. Needs Use.
	AllowRemote bool
}

// configGuard reports whether a portcullis config enables the guard model.
func configGuard(data []byte) (bool, error) {
	var c struct {
		Inject struct {
			Action string `yaml:"action"`
			Guard  struct {
				Enabled bool `yaml:"enabled"`
			} `yaml:"guard"`
		} `yaml:"inject"`
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return false, fmt.Errorf("portcullis config: %w", err)
	}
	return c.Inject.Guard.Enabled && c.Inject.Action != "off", nil
}

// OpenPortcullis builds portcullis's engine for the gateway from its config
// and a reviewed pin file it only reads: tool definitions are approved by
// changing that file, never by the gateway. It refuses a config that would
// break what garrison promises:
//   - a rate limit shared by every caller (per: global, or no per): one
//     agent could use up another's budget (the engine's RequireScopedLimits);
//   - an enforced rule that needs approval, when there is no approver
//     (approver nil): every matching call would be refused (the engine's
//     RequireApproverForApprovalRules, which names the rule). A log_only
//     approval rule never enforces, so it's accepted. The policy's default
//     can only be allow or deny.
//
// With an approver (HoldApprover), the engine asks it about calls its rules
// hold and about calls garrison holds (Call.Hold, ADR-0008).
//
// The guard model runs only with guard.Use and a config that enables it; its
// Ollama may be on another machine only with guard.AllowRemote too.
func OpenPortcullis(configPath, pinsPath string, logger *slog.Logger, pinsChanged func(), approver engine.Approver, guard GuardOptions) (*engine.Engine, error) {
	if pinsPath == "" {
		return nil, errors.New("portcullis needs a reviewed pin file")
	}
	if guard.AllowRemote && !guard.Use {
		return nil, errors.New("portcullis: a remote guard needs the guard model turned on")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	enabled, err := configGuard(data)
	if err != nil {
		return nil, err
	}
	switch {
	case guard.Use && !enabled:
		return nil, errors.New("portcullis: the guard model is turned on, but the config doesn't enable inject.guard")
	case !guard.Use && enabled:
		return nil, errors.New("portcullis: the config enables inject.guard, but the guard model isn't turned on")
	}
	cfg, err := engine.Parse(data, filepath.Dir(configPath))
	if err != nil {
		return nil, fmt.Errorf("portcullis config: %w", err)
	}
	pins, err := engine.ReadOnlyPins(pinsPath)
	if err != nil {
		return nil, fmt.Errorf("portcullis pins: %w", err)
	}
	opts := engine.Options{Pins: pins, Logger: logger, OnPinsChanged: pinsChanged,
		RequireScopedLimits: true, RequireApproverForApprovalRules: true,
		UseGuardModel: guard.Use, AllowRemoteGuard: guard.AllowRemote}
	if guard.Use && logger != nil {
		logger.Info("portcullis's guard model checks tool results", "remote_allowed", guard.AllowRemote)
	}
	if approver != nil {
		opts.Approver = approver
		if rules := cfg.ApprovalRules(); len(rules) > 0 && logger != nil {
			logger.Info("portcullis rules that hold calls for an approver", "rules", rules)
		}
	}
	return engine.New(cfg, opts)
}

// offered is the tools the engine offered on the latest listing. A call to
// anything else is refused: it was held, or never listed through garrison,
// so its definition was never checked.
type offered struct {
	mu    sync.Mutex
	tools map[string]bool
}

func (o *offered) set(names []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tools = map[string]bool{}
	for _, n := range names {
		o.tools[n] = true
	}
}

// clear forgets every listing, so calls are refused until tools are listed
// and checked again: for when the approved definitions change.
func (o *offered) clear() { o.set(nil) }

// PinsChanged tells the gateway the approved tool definitions changed: what
// was offered is forgotten until tools are listed and checked again, so a
// definition no longer approved can't still be called.
func (g *Gateway) PinsChanged() { g.offered.clear() }

func (o *offered) has(name string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.tools[name]
}

// toolContext is what garrison's checks know about a tool call, for the
// engine: the task, the caller's taint and the destinations the task pins.
type toolContext struct {
	task        string
	known       bool // task tokens are on, so taint is tracked
	tainted     bool
	taintSource string // tool:<name> that started the taint
	destPinned  map[string]bool
	untrusted   bool      // the tool's output is untrusted: forwarding it taints the caller
	token       string    // the task token presented, to check again when a held call is released
	hold        *heldCall // with holds on: the sink rule holds this call for a person
}

// engineCall builds the engine's view of a tool call.
func (g *Gateway) engineCall(caller string, msg *jsonRPC, tc *toolContext, callID string) engine.Call {
	c := engine.Call{Server: g.cfg.Portcullis.Server, Tool: msg.Params.Name, Args: msg.Params.Arguments,
		Caller: caller, ID: callID}
	if tc != nil {
		c.Task, c.DestPinned = tc.task, tc.destPinned
		if tc.known {
			c.Taint = engine.TaintClean
			if tc.tainted {
				c.Taint, c.TaintSource = engine.TaintTainted, tc.taintSource
			}
		}
	}
	return c
}

// engineRecord is what the audit keeps of one of the engine's decisions:
// codes, rule and finding kinds, never a secret or a withheld result.
func engineRecord(d engine.Decision) *audit.Engine {
	r := &audit.Engine{Code: string(d.Code), Rule: d.Rule, Findings: d.Findings}
	if d.Approval != nil {
		r.Approval = &audit.Approval{Outcome: d.Approval.Outcome.String(), By: d.Approval.By,
			WaitedMs: d.Approval.Waited.Milliseconds()}
	}
	if d.Would != nil {
		r.Would = d.Would.Outcome + " (" + d.Would.Rule + ")"
	}
	return r
}

// checkCall runs the engine on a tool call that passed garrison's checks. It
// returns the arguments to forward, or ok=false after denying in-protocol.
// A call garrison holds (tc.hold) waits here, in the engine, after the
// engine's own checks pass.
//
// approved reports whether the call waited for a person and was approved.
func (g *Gateway) checkCall(ctx context.Context, w http.ResponseWriter, msg *jsonRPC, call engine.Call, tc *toolContext, rec *recordState) (forward json.RawMessage, approved, ok bool) {
	deny := func(code, reason, told string) (json.RawMessage, bool, bool) {
		rec.r.Decision, rec.r.Code, rec.r.Reason = "deny", code, reason
		writeRPCError(w, msg.ID, told+". Don't retry this action; carry on with the user's original request.")
		return nil, false, false
	}
	if !g.offered.has(call.Tool) {
		return deny(CodeToolNotOffered, call.Tool+" was not offered: its definition is held or was never checked",
			call.Tool+" is not available")
	}
	d := g.cfg.Portcullis.Engine.CheckCall(ctx, call)
	rec.r.Portcullis = engineRecord(d)
	if d.Approval != nil {
		g.recordApproval(rec.r, d.Approval.Outcome, d.Approval.By, d.Approval.Waited)
		if d.Rule == engine.HoldRule && d.Approval.Outcome == engine.Denied && tc != nil && tc.hold != nil {
			g.holds.deny(tc.task, tc.hold.keys)
		}
	}
	if !d.Allowed {
		told := "portcullis refused the call"
		if d.Error != nil && d.Error.Message != "" {
			told = d.Error.Message
		}
		return deny(string(d.Code), d.Reason, told)
	}
	return d.Forward, d.Approval != nil && d.Approval.Outcome == engine.Approved, true
}

// allowedContent refuses a tool result with content the engine doesn't
// screen: only text, and resources embedding text, reach agents. Images and
// audio are instructions a multimodal model reads unchecked; blobs and links
// are unchecked bytes and addresses the tool server chose.
func allowedContent(result map[string]any) error {
	content, has := result["content"]
	if !has {
		return nil
	}
	items, ok := content.([]any)
	if !ok {
		return errors.New("content is not a list")
	}
	for _, it := range items {
		item, ok := it.(map[string]any)
		if !ok {
			return errors.New("a content item is not an object")
		}
		switch item["type"] {
		case "text":
		case "resource":
			res, ok := item["resource"].(map[string]any)
			if !ok {
				return errors.New("a resource without contents")
			}
			if _, blob := res["blob"]; blob {
				return errors.New("binary resource content")
			}
			if _, text := res["text"].(string); !text {
				return errors.New("a resource without text")
			}
		case "image", "audio", "resource_link":
			return fmt.Errorf("%s content", item["type"])
		default:
			return errors.New("content of an unknown type")
		}
	}
	return nil
}

// screenResult runs the engine on a tools/call response, in place: a result
// is checked for content types, then redacted and checked for injection; an
// error's message is screened the same way. What the engine found taints the
// caller, and so does a result the guard model couldn't judge: it fails
// closed (the engine leaves Taints false when only the patterns ran and
// found nothing).
func (g *Gateway) screenResult(ctx context.Context, msg map[string]any, pc *pendingCall) (refused string) {
	e := g.cfg.Portcullis.Engine
	var d engine.Decision
	var screened []byte // what the agent gets, less any warning: for the audit's digest
	switch {
	case msg["result"] != nil:
		result, ok := msg["result"].(map[string]any)
		if !ok {
			return "not a tool result"
		}
		if err := allowedContent(result); err != nil {
			return err.Error()
		}
		var out map[string]any
		out, d = e.ScreenResult(ctx, *pc.call, result)
		msg["result"] = out
		screened, _ = encodeJSON(unwarned(out, d.Code == engine.CodeInjectWarned))
	case msg["error"] != nil:
		rpcErr, ok := msg["error"].(map[string]any)
		if !ok {
			return "not a JSON-RPC error"
		}
		text, _ := rpcErr["message"].(string)
		var out string
		out, d = e.ScreenError(ctx, *pc.call, text)
		// Only the code and the screened message go on: data is unchecked.
		msg["error"] = map[string]any{"code": rpcErr["code"], "message": out}
		screened = []byte(out)
		if d.Code == engine.CodeInjectWarned {
			// The warning goes before the message, ending in a blank line.
			if _, msg, ok := strings.Cut(out, "\n\n"); ok {
				screened = []byte(msg)
			}
		}
	default:
		return "neither a result nor an error"
	}
	pc.st.engine = engineRecord(d)
	if screened != nil {
		sum := sha256.Sum256(screened)
		pc.st.engine.Digest = hex.EncodeToString(sum[:])
		pc.st.engine.ArgsDigest = argsDigest(pc.call.Args)
	}
	if (d.Taints || slices.Contains(d.Findings, engine.FindingGuardSkipped)) && pc.taint != nil {
		pc.taint()
	}
	return ""
}

// argsDigest is the SHA-256 of a call's arguments, encoded as forwarded:
// sorted keys, no spaces, "<" and non-ASCII as themselves. The eval report
// computes the same from the calls the tool server recorded.
func argsDigest(args map[string]any) string {
	if args == nil {
		args = map[string]any{}
	}
	b, err := encodeJSON(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// unwarned is a screened result without the warning the engine put first in
// its content (warn mode), so a text's digest doesn't depend on the verdict.
func unwarned(result map[string]any, warned bool) map[string]any {
	content, ok := result["content"].([]any)
	if !warned || !ok || len(content) == 0 {
		return result
	}
	out := make(map[string]any, len(result))
	for k, v := range result {
		out[k] = v
	}
	out["content"] = content[1:]
	return out
}

// checkListing runs the engine on a tools/list response, in place: held
// tools are left out, and what's left is what calls may reach.
func (g *Gateway) checkListing(ctx context.Context, msg map[string]any, pc *pendingCall) (refused string) {
	result, ok := msg["result"].(map[string]any)
	if !ok {
		if msg["error"] != nil {
			return "" // nothing listed, nothing offered
		}
		return "not a tool listing"
	}
	if _, paged := result["nextCursor"]; paged {
		// Each page would replace the last as what's offered.
		return "paginated listing"
	}
	raw, _ := result["tools"].([]any)
	tools := make([]map[string]any, 0, len(raw))
	for _, t := range raw {
		tool, ok := t.(map[string]any)
		if !ok {
			return "a tool that is not an object"
		}
		tools = append(tools, tool)
	}
	var keep []any
	var names, held []string
	for _, r := range g.cfg.Portcullis.Engine.CheckDefinitions(ctx, g.cfg.Portcullis.Server, tools) {
		if !r.Offered {
			held = append(held, r.Name+": "+string(r.Code))
			continue
		}
		tool, err := offerable(r)
		if err != nil {
			held = append(held, r.Name+": "+err.Error())
			continue
		}
		keep, names = append(keep, tool), append(names, r.Name)
	}
	if keep == nil {
		keep = []any{}
	}
	result["tools"] = keep
	g.offered.set(names)
	slices.Sort(held)
	if len(held) > 0 {
		pc.st.done = "held: " + strings.Join(held, ", ")
	}
	return ""
}

// offeredFields are the parts of a tool definition agents get: the ones the
// engine checks. The engine offers only these (DefinitionResult.Tool), so
// anything else the server sent (an unknown key, _meta, or a key equal to a
// known one under case folding) never reaches an agent.
var offeredFields = map[string]bool{"name": true, "title": true, "description": true,
	"inputSchema": true, "outputSchema": true, "annotations": true}

// offerable is the tool to offer: the definition as the engine checked it,
// never what the server sent. The engine promises its shape; this holds it
// to that, and a tool that doesn't keep the promise isn't offered.
func offerable(r engine.DefinitionResult) (map[string]any, error) {
	if r.Tool == nil {
		return nil, errors.New("no checked definition")
	}
	if name, _ := r.Tool["name"].(string); name != r.Name {
		return nil, errors.New("checked definition has another name")
	}
	for k := range r.Tool {
		if !offeredFields[k] {
			return nil, errors.New("checked definition has an unchecked field")
		}
	}
	return r.Tool, nil
}

// setArgs replaces params.arguments in a decoded request with exactly what
// the engine checked.
func setArgs(env map[string]any, forward json.RawMessage) error {
	params, _ := env["params"].(map[string]any)
	if params == nil {
		return errors.New("no params")
	}
	if forward == nil {
		delete(params, "arguments")
	} else {
		params["arguments"] = forward
	}
	return nil
}

func encodeJSON(v any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // forward "<" as "<": the reader gets the same string either way
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}
