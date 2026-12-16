// Package auth handles the treasurer's Ed25519 key, signatures, and
// password login sessions.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"sync"
	"time"
)

const keyFile = "kas.key"

// LoadKey reads the treasurer key, or creates it on first use.
func LoadKey(hasSignedData bool) (ed25519.PrivateKey, error) {
	seed, err := os.ReadFile(keyFile)
	if errors.Is(err, fs.ErrNotExist) {
		// never silently create a new key for an already-signed ledger
		if hasSignedData {
			return nil, errors.New("kas.key not found, restore it from backup")
		}
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		err = os.WriteFile(keyFile, seed, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("kas.key corrupt")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Sign returns the hex signature of hash under the given private key.
func Sign(private ed25519.PrivateKey, hash string) string {
	return hex.EncodeToString(ed25519.Sign(private, []byte(hash)))
}

// Verify reports whether sigHex is a valid signature of hash under public.
func Verify(public ed25519.PublicKey, hash, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	return err == nil && ed25519.Verify(public, []byte(hash), sig)
}

// Authenticator holds the treasurer key, the login password, and sessions.
type Authenticator struct {
	private  ed25519.PrivateKey
	public   ed25519.PublicKey
	password string

	sessionsMu sync.Mutex
	sessions   map[string]time.Time // token -> expiry

	loginMu sync.Mutex

	passkeyFile string
	pendingMu   sync.Mutex
	pending     map[string]pendingCeremony
}

func New(password string, private ed25519.PrivateKey) *Authenticator {
	return &Authenticator{
		private:     private,
		public:      private.Public().(ed25519.PublicKey),
		password:    password,
		sessions:    map[string]time.Time{},
		passkeyFile: passkeyFile,
		pending:     map[string]pendingCeremony{},
	}
}

func (a *Authenticator) PublicKey() ed25519.PublicKey { return a.public }

func (a *Authenticator) PublicKeyHex() string { return hex.EncodeToString(a.public) }

// SignHash signs hash with the treasurer key.
func (a *Authenticator) SignHash(hash string) string { return Sign(a.private, hash) }

func (a *Authenticator) LoggedIn(r *http.Request) bool {
	c, err := r.Cookie("session")
	if err != nil {
		return false
	}
	a.sessionsMu.Lock()
	defer a.sessionsMu.Unlock()
	return time.Now().Before(a.sessions[c.Value])
}

func (a *Authenticator) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request) {
	a.loginMu.Lock() // one attempt at a time
	defer a.loginMu.Unlock()

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	x := sha256.Sum256([]byte(r.FormValue("password")))
	y := sha256.Sum256([]byte(a.password))
	if subtle.ConstantTimeCompare(x[:], y[:]) != 1 {
		time.Sleep(time.Second) // slow down guessing
		http.Error(w, "wrong password", http.StatusUnauthorized)
		return
	}
	if err := a.startSession(w); err != nil {
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// startSession creates a login session and sets its cookie.
func (a *Authenticator) startSession(w http.ResponseWriter) error {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	token := hex.EncodeToString(buf)
	a.sessionsMu.Lock()
	a.sessions[token] = time.Now().Add(8 * time.Hour)
	a.sessionsMu.Unlock()
	a.setCookie(w, token, 8*3600)
	return nil
}

func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		a.sessionsMu.Lock()
		delete(a.sessions, c.Value)
		a.sessionsMu.Unlock()
	}
	a.setCookie(w, "", -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
