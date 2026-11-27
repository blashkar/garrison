package tasktoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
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

func TestDelegationNarrowsAndMovesTheToken(t *testing.T) { // I5
	pub, priv := keys(t)
	tok, err := Delegate(mint(t, priv), researcher, []string{"read_email"})
	if err != nil {
		t.Fatal(err)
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
	tok, err := Delegate(mint(t, priv), executor, []string{"send_email", "write_file"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(pub, tok, executor, "write_file", now); err == nil {
		t.Fatal("a delegation added an operation the task never had")
	}
	// Narrowing twice keeps only what both allow.
	tok2, _ := Delegate(tok, researcher, []string{"read_email"})
	for _, op := range []string{"read_email", "send_email"} {
		if _, err := Authorize(pub, tok2, researcher, op, now); err == nil {
			t.Fatalf("%s allowed after two narrowings that don't share it", op)
		}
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
	_, priv := keys(t)
	tok, err := Delegate(mint(t, priv), researcher, []string{"read_email"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Delegate(tok, executor, []string{"read_email"}); err == nil {
		t.Fatal("second delegation accepted")
	}
}
