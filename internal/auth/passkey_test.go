package auth

import (
	"bytes"
	"crypto/ed25519"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestPasskeyStoreRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passkeys.json")
	data := passkeyData{
		UserID: []byte("user-id-12345678"),
		Credentials: []webauthn.Credential{
			{ID: []byte("cred-id-1"), PublicKey: []byte("fake-cose-key")},
		},
	}
	if err := savePasskeyFile(path, data); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadPasskeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.UserID, data.UserID) {
		t.Fatalf("user id mismatch: %q", loaded.UserID)
	}
	if len(loaded.Credentials) != 1 || !bytes.Equal(loaded.Credentials[0].ID, data.Credentials[0].ID) {
		t.Fatalf("credentials mismatch: %+v", loaded.Credentials)
	}
}

func TestRPForRequest(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	a := New("password123456", key)

	req := httptest.NewRequest("POST", "https://kas-trans.duckdns.org/passkey/login/begin", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rp, err := a.rpForRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Config.RPID != "kas-trans.duckdns.org" {
		t.Fatalf("RPID = %q", rp.Config.RPID)
	}

	ipReq := httptest.NewRequest("POST", "https://213.163.198.70/passkey/login/begin", nil)
	if _, err := a.rpForRequest(ipReq); err == nil {
		t.Fatal("expected error for IP host")
	}
}
