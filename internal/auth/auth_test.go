package auth

import (
	"crypto/ed25519"
	"os"
	"testing"
)

func TestLoadKeyAndSignatures(t *testing.T) {
	origDir, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	key, err := LoadKey(false)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, err = %v", info.Mode().Perm(), err)
	}
	// an existing key must be reused, never regenerated
	again, err := LoadKey(true)
	if err != nil {
		t.Fatal(err)
	}
	if string(key) != string(again) {
		t.Fatal("loadKey regenerated an existing key")
	}

	hash := "abc123"
	sig := Sign(key, hash)
	public := key.Public().(ed25519.PublicKey)
	if !Verify(public, hash, sig) {
		t.Fatal("valid signature reported invalid")
	}
	if Verify(public, "tampered", sig) {
		t.Fatal("signature accepted for a different hash")
	}
}

func TestLoadKeyRefusesNewKeyForSignedLedger(t *testing.T) {
	origDir, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	if _, err := LoadKey(true); err == nil {
		t.Fatal("expected error when key is missing for signed data")
	}
}
