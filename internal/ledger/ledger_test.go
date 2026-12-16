package ledger

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func signWith(t *testing.T, e *Entry, private ed25519.PrivateKey) {
	t.Helper()
	e.Hash = ComputeHash(*e)
	e.Sig = hex.EncodeToString(ed25519.Sign(private, []byte(e.Hash)))
}

func TestVerifyHashChainDetectsModification(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(nil)
	a := Entry{Number: 1, Kind: "in", Amount: 100000, Description: "dues"}
	signWith(t, &a, k)
	b := Entry{Number: 2, Kind: "out", Amount: 20000, Description: "supplies", PrevHash: a.Hash}
	signWith(t, &b, k)
	list := []Entry{a, b}

	if n := VerifyHashChain(list); n != 0 {
		t.Fatalf("intact chain reported broken at %d", n)
	}
	if !authVerify(k.Public().(ed25519.PublicKey), list[0]) {
		t.Fatal("valid signature reported invalid")
	}
	// attacker changes data and recomputes the hash, but has no signing key
	list[0].Amount = 1
	list[0].Hash = ComputeHash(list[0])
	// entry 1's recomputed hash is self-consistent, so the chain only
	// breaks at entry 2, whose prev_hash no longer matches
	if n := VerifyHashChain(list); n != 2 {
		t.Fatalf("rewritten chain not detected, got %d", n)
	}
	if authVerify(k.Public().(ed25519.PublicKey), list[0]) {
		t.Fatal("forged entry signature reported valid")
	}
}

func authVerify(public ed25519.PublicKey, e Entry) bool {
	sig, err := hex.DecodeString(e.Sig)
	return err == nil && ed25519.Verify(public, []byte(e.Hash), sig)
}

func TestBalanceHandlesLegacyKinds(t *testing.T) {
	entries := []Entry{
		{Kind: "masuk", Amount: 100},
		{Kind: "out", Amount: 30},
		{Kind: "keluar", Amount: 20},
		{Kind: "in", Amount: 50},
	}
	if got := Balance(entries); got != 100 {
		t.Fatalf("balance = %d, want 100", got)
	}
}
