// Package tasktoken mints, narrows and checks task tokens: Biscuit tokens that
// carry what one user request is allowed to do (ADR-0003).
//
// A token is one block, signed by the gateway: the task's operations, pinned
// destination values, its holder and its expiry. Authorize checks the holder
// on every use, from that signed fact, and refuses any token with appended
// blocks: whoever holds a token can append a block, so an appended block can
// never be what binds a token to its holder.
//
// Only the gateway delegates. It checks the delegator's token and signs a new
// one for the delegate (Delegate): the same task, pins, user and expiry, the
// operations narrowed to what both allow, and marked delegated. A delegated
// token can't be delegated again, so work moves one hop: from the agent the
// user's request went to, to a worker. Deeper delegation is future work (M5).
//
// Values that come from a model's output (operations, pinned values) are put
// into facts as typed terms, never by formatting Datalog text, so a crafted
// value can't inject Datalog.
package tasktoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

// Header carries the token between agents and the gateway.
const Header = "Garrison-Task"

// DelegateOp is the operation checked when an agent hands work to another.
// Whether it may at all is the registry's decision; the token only has to
// still be valid and held by the caller.
const DelegateOp = "delegate"

// Scope is what a task may do.
type Scope struct {
	Task      string
	User      string
	Holder    string                         // SPIFFE ID of the agent that may present the token
	Ops       []string                       // tools the task may call
	Pins      map[string]map[string][]string // tool -> argument -> allowed values
	Expires   time.Time
	Delegated bool // handed on by an agent: can't be delegated again
}

func fact(name string, terms ...string) biscuit.Fact {
	ids := make([]biscuit.Term, len(terms))
	for i, t := range terms {
		ids[i] = biscuit.String(t)
	}
	return biscuit.Fact{Predicate: biscuit.Predicate{Name: name, IDs: ids}}
}

// Mint signs a new token for s.
func Mint(root ed25519.PrivateKey, s Scope) (string, error) {
	if s.Task == "" || s.Holder == "" {
		return "", errors.New("tasktoken: task and holder are required")
	}
	b := biscuit.NewBuilder(root)
	facts := []biscuit.Fact{fact("task", s.Task), fact("user", s.User), fact("holder", s.Holder),
		{Predicate: biscuit.Predicate{Name: "expires", IDs: []biscuit.Term{biscuit.Date(s.Expires)}}}}
	if s.Delegated {
		facts = append(facts, fact("delegated", "true"))
	}
	for _, op := range s.Ops {
		facts = append(facts, fact("op", op))
	}
	for tool, args := range s.Pins {
		for arg, values := range args {
			for _, v := range values {
				facts = append(facts, fact("pin", tool, arg, v))
			}
		}
	}
	for _, f := range facts {
		if err := b.AddAuthorityFact(f); err != nil {
			return "", err
		}
	}
	exp, err := parser.FromStringCheckWithParams(`check if time($t), $t < {expires}`,
		parser.ParametersMap{"expires": biscuit.Date(s.Expires)})
	if err != nil {
		return "", err
	}
	if err := b.AddAuthorityCheck(exp); err != nil {
		return "", err
	}
	tok, err := b.Build()
	if err != nil {
		return "", err
	}
	return encode(tok)
}

// Delegate signs a new token handing g's task to holder, with its operations
// narrowed to those in both g and ops: the same task, user, pins and expiry,
// marked delegated. g must come from Authorize. A delegated token can't be
// delegated again. Only the gateway, which holds the root key, delegates.
func Delegate(root ed25519.PrivateKey, g *Grant, holder string, ops []string) (string, error) {
	if g.Delegated {
		return "", errors.New("tasktoken: a delegated token can't be delegated again")
	}
	var narrowed []string
	for _, op := range ops {
		if slices.Contains(g.Ops, op) && !slices.Contains(narrowed, op) {
			narrowed = append(narrowed, op)
		}
	}
	return Mint(root, Scope{Task: g.Task, User: g.User, Holder: holder, Ops: narrowed, Pins: g.Pins,
		Expires: g.Expires, Delegated: true})
}

// Grant is what a verified token says.
type Grant struct {
	Task      string
	User      string
	Ops       []string                       // operations the token allows
	Pins      map[string]map[string][]string // tool -> argument -> allowed values
	Expires   time.Time
	Delegated bool
}

// Pinned reports whether value is pinned for the tool's argument.
func (g *Grant) Pinned(tool, arg, value string) bool {
	for _, v := range g.Pins[tool][arg] {
		if v == value {
			return true
		}
	}
	return false
}

// Authorize verifies the token's signatures and every block's checks for peer
// performing operation at now, and returns what it grants. Any failure is an
// error: callers deny (I8).
func Authorize(root ed25519.PublicKey, token, peer, operation string, now time.Time) (*Grant, error) {
	tok, err := decode(token)
	if err != nil {
		return nil, err
	}
	if tok.BlockCount() > 0 { // BlockCount counts appended blocks, not the authority block
		// Anyone holding a token can append a block; only the gateway's
		// signature says who holds it.
		return nil, errors.New("tasktoken: a token with appended blocks isn't accepted")
	}
	az, err := tok.Authorizer(root)
	if err != nil {
		return nil, fmt.Errorf("tasktoken: signature: %w", err)
	}
	az.AddFact(fact("peer", peer))
	az.AddFact(fact("operation", operation))
	az.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "time", IDs: []biscuit.Term{biscuit.Date(now)}}})
	policies, err := parser.FromStringAuthorizer(`
		allow if operation("delegate");
		allow if operation($o), op($o);
		deny if true;
	`)
	if err != nil {
		return nil, err
	}
	az.AddAuthorizer(policies)
	if err := az.Authorize(); err != nil {
		return nil, fmt.Errorf("tasktoken: %w", err)
	}

	g := &Grant{Pins: map[string]map[string][]string{}}
	// The token is bound to its holder by the signed fact, on every use.
	holder, err := queryOne(az, `h($x) <- holder($x)`)
	if err != nil {
		return nil, err
	}
	if holder != peer {
		return nil, fmt.Errorf("tasktoken: held by %s, presented by %s", holder, peer)
	}
	exp, err := query(az, `e($x) <- expires($x)`)
	if err != nil {
		return nil, err
	}
	if len(exp) != 1 {
		return nil, errors.New("tasktoken: no single expiry")
	}
	d, ok := exp[0].IDs[0].(biscuit.Date)
	if !ok {
		return nil, errors.New("tasktoken: the expiry isn't a date")
	}
	g.Expires = time.Time(d)
	delegated, err := query(az, `d($x) <- delegated($x)`)
	if err != nil {
		return nil, err
	}
	g.Delegated = len(delegated) > 0
	if g.Task, err = queryOne(az, `t($x) <- task($x)`); err != nil {
		return nil, err
	}
	if g.User, err = queryOne(az, `u($x) <- user($x)`); err != nil {
		return nil, err
	}
	ops, err := query(az, `o($x) <- op($x)`)
	if err != nil {
		return nil, err
	}
	for _, f := range ops {
		g.Ops = append(g.Ops, str(f, 0))
	}
	sort.Strings(g.Ops)
	pins, err := query(az, `p($t, $a, $v) <- pin($t, $a, $v)`)
	if err != nil {
		return nil, err
	}
	for _, f := range pins {
		tool, arg := str(f, 0), str(f, 1)
		if g.Pins[tool] == nil {
			g.Pins[tool] = map[string][]string{}
		}
		g.Pins[tool][arg] = append(g.Pins[tool][arg], str(f, 2))
	}
	return g, nil
}

func query(az biscuit.Authorizer, rule string) (biscuit.FactSet, error) {
	r, err := parser.FromStringRule(rule)
	if err != nil {
		return nil, err
	}
	return az.Query(r)
}

func queryOne(az biscuit.Authorizer, rule string) (string, error) {
	fs, err := query(az, rule)
	if err != nil {
		return "", err
	}
	if len(fs) != 1 {
		return "", fmt.Errorf("tasktoken: want one result for %q, got %d", rule, len(fs))
	}
	return str(fs[0], 0), nil
}

func str(f biscuit.Fact, i int) string {
	if s, ok := f.IDs[i].(biscuit.String); ok {
		return string(s)
	}
	return f.IDs[i].String()
}

func encode(tok *biscuit.Biscuit) (string, error) {
	b, err := tok.Serialize()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decode(token string) (*biscuit.Biscuit, error) {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("tasktoken: encoding: %w", err)
	}
	tok, err := biscuit.Unmarshal(b)
	if err != nil {
		return nil, fmt.Errorf("tasktoken: %w", err)
	}
	return tok, nil
}
