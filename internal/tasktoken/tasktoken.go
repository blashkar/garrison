// Package tasktoken mints, narrows and checks task tokens: Biscuit tokens that
// carry what one user request is allowed to do (ADR-0003).
//
// The authority block, signed by the gateway at ingress, holds the task's
// operations, pinned destination values, and first holder. A delegation
// appends a block that checks the next holder and narrows the operations.
// Biscuit blocks can only add checks, so a delegated token never allows more
// than its parent (I5).
//
// Because checks accumulate, a holder check in the authority block would still
// apply after delegation. So the first holder is a signed fact, enforced while
// the token has only its authority block, and a token can be delegated once:
// from the agent the user's request went to, to a worker. A second hop would
// need the earlier holder check to stop applying, which Biscuit can't express
// without third-party blocks.
//
// Values that come from a model's output (operations, pinned values) are put
// into facts as typed terms, never by formatting Datalog text, so a crafted
// value can't inject Datalog.
package tasktoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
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
	Task    string
	User    string
	Holder  string                         // SPIFFE ID of the first agent to hold the token
	Ops     []string                       // tools the task may call
	Pins    map[string]map[string][]string // tool -> argument -> allowed values
	Expires time.Time
}

func fact(name string, terms ...string) biscuit.Fact {
	ids := make([]biscuit.Term, len(terms))
	for i, t := range terms {
		ids[i] = biscuit.String(t)
	}
	return biscuit.Fact{Predicate: biscuit.Predicate{Name: name, IDs: ids}}
}

// holderCheck binds a block to the workload that may present it.
func holderCheck(holder string) (biscuit.Check, error) {
	return parser.FromStringCheckWithParams(`check if peer($p), $p == {holder}`,
		parser.ParametersMap{"holder": biscuit.String(holder)})
}

func opsCheck(ops []string) (biscuit.Check, error) {
	set := biscuit.Set{biscuit.String(DelegateOp)}
	for _, op := range ops {
		set = append(set, biscuit.String(op))
	}
	return parser.FromStringCheckWithParams(`check if operation($op), {ops}.contains($op)`,
		parser.ParametersMap{"ops": set})
}

// Mint signs a new token for s.
func Mint(root ed25519.PrivateKey, s Scope) (string, error) {
	if s.Task == "" || s.Holder == "" {
		return "", errors.New("tasktoken: task and holder are required")
	}
	b := biscuit.NewBuilder(root)
	facts := []biscuit.Fact{fact("task", s.Task), fact("user", s.User), fact("holder", s.Holder)}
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

// Delegate appends a block that hands the token to holder and narrows its
// operations to ops. It needs no key: any holder can narrow a token, nobody
// can widen one.
func Delegate(token, holder string, ops []string) (string, error) {
	tok, err := decode(token)
	if err != nil {
		return "", err
	}
	if tok.BlockCount() > 0 { // BlockCount counts appended blocks, not the authority block
		return "", errors.New("tasktoken: a delegated token can't be delegated again")
	}
	blk := tok.CreateBlock()
	hc, err := holderCheck(holder)
	if err != nil {
		return "", err
	}
	oc, err := opsCheck(ops)
	if err != nil {
		return "", err
	}
	for _, c := range []biscuit.Check{hc, oc} {
		if err := blk.AddCheck(c); err != nil {
			return "", err
		}
	}
	next, err := tok.Append(rand.Reader, blk.Build())
	if err != nil {
		return "", err
	}
	return encode(next)
}

// Grant is what a verified token says.
type Grant struct {
	Task string
	User string
	Ops  []string                       // operations in the authority block (before narrowing)
	Pins map[string]map[string][]string // tool -> argument -> allowed values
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
	// Undelegated, the token is bound to its first holder by the signed fact.
	// Delegated, each block's own check binds it (enforced by Authorize above).
	if tok.BlockCount() == 0 {
		holder, err := queryOne(az, `h($x) <- holder($x)`)
		if err != nil {
			return nil, err
		}
		if holder != peer {
			return nil, fmt.Errorf("tasktoken: held by %s, presented by %s", holder, peer)
		}
	}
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
