package tasktoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

const (
	planner    = "spiffe://garrison.test/agent/planner"
	researcher = "spiffe://garrison.test/agent/researcher"
	executor   = "spiffe://garrison.test/agent/executor"
)

var now = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func mint(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	tok, err := Mint(priv, Scope{
		Task: "task-1", User: "alex", Holder: planner,
		Ops:     []string{"read_email", "send_email"},
		Pins:    map[string]map[string][]string{"send_email": {"to": {"dana@acme.example"}}},
		Expires: now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestHolderMayUseItsOperations(t *testing.T) {
	pub, priv := keys(t)
	g, err := Authorize(pub, mint(t, priv), planner, "send_email", now)
	if err != nil {
		t.Fatal(err)
	}
	if g.Task != "task-1" || g.User != "alex" || strings.Join(g.Ops, ",") != "read_email,send_email" {
		t.Fatalf("grant = %+v", g)
	}
	if !g.Pinned("send_email", "to", "dana@acme.example") || g.Pinned("send_email", "to", "x@evil.example") {
		t.Fatal("pins are wrong")
	}
}

func TestOperationOutsideTheScopeIsDenied(t *testing.T) {
	pub, priv := keys(t)
	if _, err := Authorize(pub, mint(t, priv), planner, "write_file", now); err == nil {
		t.Fatal("write_file allowed by a token without it")
	}
}

func TestAnotherWorkloadCantUseTheToken(t *testing.T) { // T05
	pub, priv := keys(t)
	if _, err := Authorize(pub, mint(t, priv), researcher, "read_email", now); err == nil {
		t.Fatal("a token was usable by a workload that doesn't hold it")
	}
}

func TestExpiredTokenIsDenied(t *testing.T) {
	pub, priv := keys(t)
	if _, err := Authorize(pub, mint(t, priv), planner, "read_email", now.Add(time.Hour)); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestTokenFromAnotherKeyIsDenied(t *testing.T) {
	pub, _ := keys(t)
	_, otherPriv := keys(t)
	if _, err := Authorize(pub, mint(t, otherPriv), planner, "read_email", now); err == nil {
		t.Fatal("token signed by another key accepted")
	}
}

// delegate checks tok as its holder would present it, then delegates it.
func delegate(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, tok, from, to string, ops []string) (string, error) {
	t.Helper()
	g, err := Authorize(pub, tok, from, DelegateOp, now)
	if err != nil {
		t.Fatal(err)
	}
	return Delegate(priv, g, to, ops)
}

func TestDelegationNarrowsAndMovesTheToken(t *testing.T) { // I5
	pub, priv := keys(t)
	tok, err := delegate(t, pub, priv, mint(t, priv), planner, researcher, []string{"read_email"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := Authorize(pub, tok, researcher, "read_email", now)
	if err != nil || g.Task != "task-1" || !g.Delegated || !g.Expires.Equal(now.Add(30*time.Minute)) ||
		!g.Pinned("send_email", "to", "dana@acme.example") {
		t.Fatalf("delegated grant = %+v, %v", g, err)
	}
	if _, err := Authorize(pub, tok, researcher, "read_email", now); err != nil {
		t.Fatalf("researcher can't use its delegated operation: %v", err)
	}
	if _, err := Authorize(pub, tok, researcher, "send_email", now); err == nil {
		t.Fatal("delegated token allowed an operation the delegation removed")
	}
	if _, err := Authorize(pub, tok, planner, "read_email", now); err == nil {
		t.Fatal("the delegator can still use the delegated token")
	}
}

func TestDelegationCantWiden(t *testing.T) { // I5
	pub, priv := keys(t)
	tok, err := delegate(t, pub, priv, mint(t, priv), planner, executor, []string{"send_email", "write_file"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(pub, tok, executor, "write_file", now); err == nil {
		t.Fatal("a delegation added an operation the task never had")
	}
	if _, err := Authorize(pub, tok, executor, "send_email", now); err != nil {
		t.Fatalf("an operation both allow was lost: %v", err)
	}
}

// Whoever holds a token can append a block to it. An appended block must
// never let anyone but the holder the gateway signed use the token: not one
// with only a harmless fact, nor one that checks the thief as holder.
func TestAnAppendedBlockDoesntMoveTheToken(t *testing.T) { // I4, T05
	pub, priv := keys(t)
	for name, check := range map[string]string{
		"a harmless fact":       "",
		"the thief as a holder": `check if peer($p), $p == "` + researcher + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			tok, err := decode(mint(t, priv))
			if err != nil {
				t.Fatal(err)
			}
			blk := tok.CreateBlock()
			if err := blk.AddFact(fact("note", "hi")); err != nil {
				t.Fatal(err)
			}
			if check != "" {
				c, err := parser.FromStringCheck(check)
				if err != nil {
					t.Fatal(err)
				}
				if err := blk.AddCheck(c); err != nil {
					t.Fatal(err)
				}
			}
			next, err := tok.Append(rand.Reader, blk.Build())
			if err != nil {
				t.Fatal(err)
			}
			stolen, err := encode(next)
			if err != nil {
				t.Fatal(err)
			}
			for _, op := range []string{"read_email", "send_email", DelegateOp} {
				if _, err := Authorize(pub, stolen, researcher, op, now); err == nil {
					t.Fatalf("a thief used the token for %s after appending %s", op, name)
				}
			}
			if _, err := Authorize(pub, stolen, planner, "read_email", now); err == nil {
				t.Fatal("a token with an appended block was accepted from its holder")
			}
		})
	}
}

// An appended block can't extend a token's life either: a task's taint lasts
// one TTL from its first use, so a longer-lived token would outlast it. The
// holder appending a later expiry gets a refused token, and a delegated token
// keeps its parent's expiry.
func TestAnAppendedBlockCantExtendTheExpiry(t *testing.T) {
	pub, priv := keys(t)
	tok, err := decode(mint(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	blk := tok.CreateBlock()
	later := biscuit.Fact{Predicate: biscuit.Predicate{Name: "expires", IDs: []biscuit.Term{biscuit.Date(now.Add(24 * time.Hour))}}}
	if err := blk.AddFact(later); err != nil {
		t.Fatal(err)
	}
	next, err := tok.Append(rand.Reader, blk.Build())
	if err != nil {
		t.Fatal(err)
	}
	extended, err := encode(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now, now.Add(time.Hour)} {
		if _, err := Authorize(pub, extended, planner, "read_email", at); err == nil {
			t.Fatalf("a token with an appended expiry was accepted at %s", at)
		}
	}
	del, err := delegate(t, pub, priv, mint(t, priv), planner, researcher, []string{"read_email"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(pub, del, researcher, "read_email", now.Add(31*time.Minute)); err == nil {
		t.Fatal("a delegated token outlived its parent's expiry")
	}
}

func TestTamperedTokenIsDenied(t *testing.T) {
	pub, priv := keys(t)
	tok := []byte(mint(t, priv))
	tok[len(tok)/2] ^= 1
	if _, err := Authorize(pub, string(tok), planner, "read_email", now); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestValuesCantInjectDatalog(t *testing.T) {
	pub, priv := keys(t)
	evil := `x"); op("write_file"); pin("a","b","c`
	tok, err := Mint(priv, Scope{Task: "t", User: "u", Holder: planner, Ops: []string{evil},
		Pins: map[string]map[string][]string{"send_email": {"to": {evil}}}, Expires: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(pub, tok, planner, "write_file", now); err == nil {
		t.Fatal("a crafted value granted write_file")
	}
	g, err := Authorize(pub, tok, planner, evil, now)
	if err != nil || !g.Pinned("send_email", "to", evil) {
		t.Fatalf("the crafted value wasn't kept as one literal string: %v", err)
	}
}

func TestDelegateOperationNeedsOnlyAValidHeldToken(t *testing.T) {
	pub, priv := keys(t)
	if _, err := Authorize(pub, mint(t, priv), planner, DelegateOp, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(pub, mint(t, priv), researcher, DelegateOp, now); err == nil {
		t.Fatal("a non-holder could delegate")
	}
}

func TestADelegatedTokenCantBeDelegatedAgain(t *testing.T) {
	pub, priv := keys(t)
	tok, err := delegate(t, pub, priv, mint(t, priv), planner, researcher, []string{"read_email"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(t, pub, priv, tok, researcher, executor, []string{"read_email"}); err == nil {
		t.Fatal("second delegation accepted")
	}
}
