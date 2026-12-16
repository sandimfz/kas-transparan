package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const passkeyFile = "passkeys.json"

// passkeyData is the on-disk passkey store for the single owner account.
type passkeyData struct {
	UserID      []byte                `json:"user_id"`
	Credentials []webauthn.Credential `json:"credentials"`
}

// passkeyUser adapts the stored data to the webauthn.User interface.
type passkeyUser struct {
	id          []byte
	credentials []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte          { return u.id }
func (u *passkeyUser) WebAuthnName() string        { return "owner" }
func (u *passkeyUser) WebAuthnDisplayName() string { return "Kas Transparan Owner" }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

type pendingCeremony struct {
	data    webauthn.SessionData
	expires time.Time
}

func loadPasskeyFile(path string) (passkeyData, error) {
	var data passkeyData
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return data, nil
	}
	if err != nil {
		return data, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return data, nil
	}
	return data, json.Unmarshal(b, &data)
}

func savePasskeyFile(path string, data passkeyData) error {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// PasskeyCount reports how many passkeys are registered.
func (a *Authenticator) PasskeyCount() int {
	data, err := loadPasskeyFile(a.passkeyFile)
	if err != nil {
		return 0
	}
	return len(data.Credentials)
}

// rpForRequest builds a WebAuthn relying party for this request's host.
// Passkeys need a registrable domain (or localhost); IP hosts are rejected.
func (a *Authenticator) rpForRequest(r *http.Request) (*webauthn.WebAuthn, error) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if net.ParseIP(host) != nil {
		return nil, errors.New("passkeys are only available on the Kas Transparan domain (or localhost)")
	}
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: "Kas Transparan",
		RPID:          host,
		RPOrigins:     []string{scheme + "://" + r.Host},
	})
}

func (a *Authenticator) putPending(data webauthn.SessionData) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	now := time.Now()
	for key, item := range a.pending {
		if now.After(item.expires) {
			delete(a.pending, key)
		}
	}
	a.pending[id] = pendingCeremony{data: data, expires: now.Add(5 * time.Minute)}
	return id, nil
}

func (a *Authenticator) takePending(r *http.Request) (webauthn.SessionData, error) {
	c, err := r.Cookie("passkey_pending")
	if err != nil {
		return webauthn.SessionData{}, err
	}
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	item, ok := a.pending[c.Value]
	if !ok {
		return webauthn.SessionData{}, errors.New("passkey ceremony expired, please try again")
	}
	delete(a.pending, c.Value)
	if time.Now().After(item.expires) {
		return webauthn.SessionData{}, errors.New("passkey ceremony expired, please try again")
	}
	return item.data, nil
}

func (a *Authenticator) setPendingCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "passkey_pending", Value: id, Path: "/", MaxAge: 300,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func writePasskeyError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writePasskeyJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// RegisterPasskeyBegin starts adding a passkey. The caller must already
// be logged in (e.g. with the password), so enrollment cannot be hijacked.
func (a *Authenticator) RegisterPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if !a.LoggedIn(r) {
		writePasskeyError(w, http.StatusUnauthorized, "must be logged in to add a passkey")
		return
	}
	rp, err := a.rpForRequest(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := loadPasskeyFile(a.passkeyFile)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to read passkey store")
		return
	}
	if len(data.UserID) == 0 {
		data.UserID = make([]byte, 16)
		if _, err := rand.Read(data.UserID); err != nil {
			writePasskeyError(w, http.StatusInternalServerError, "failed to create user id")
			return
		}
		if err := savePasskeyFile(a.passkeyFile, data); err != nil {
			writePasskeyError(w, http.StatusInternalServerError, "failed to save user id")
			return
		}
	}
	user := &passkeyUser{id: data.UserID, credentials: data.Credentials}
	selection := protocol.AuthenticatorSelection{
		AuthenticatorAttachment: protocol.Platform,
		ResidentKey:             protocol.ResidentKeyRequirementPreferred,
		UserVerification:        protocol.VerificationRequired,
	}
	options, session, err := rp.BeginRegistration(user, webauthn.WithAuthenticatorSelection(selection))
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to start passkey registration")
		return
	}
	id, err := a.putPending(*session)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to start passkey registration")
		return
	}
	a.setPendingCookie(w, id)
	writePasskeyJSON(w, options)
}

// RegisterPasskeyFinish completes adding a passkey.
func (a *Authenticator) RegisterPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if !a.LoggedIn(r) {
		writePasskeyError(w, http.StatusUnauthorized, "must be logged in to add a passkey")
		return
	}
	rp, err := a.rpForRequest(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	session, err := a.takePending(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := loadPasskeyFile(a.passkeyFile)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to read passkey store")
		return
	}
	user := &passkeyUser{id: data.UserID, credentials: data.Credentials}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	credential, err := rp.FinishRegistration(user, session, r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, "passkey registration failed")
		return
	}
	replaced := false
	for i := range data.Credentials {
		if bytes.Equal(data.Credentials[i].ID, credential.ID) {
			data.Credentials[i] = *credential
			replaced = true
		}
	}
	if !replaced {
		data.Credentials = append(data.Credentials, *credential)
	}
	if err := savePasskeyFile(a.passkeyFile, data); err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to save passkey")
		return
	}
	writePasskeyJSON(w, map[string]any{"ok": true, "count": len(data.Credentials)})
}

// LoginPasskeyBegin starts a usernameless (discoverable credential) login.
func (a *Authenticator) LoginPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	data, err := loadPasskeyFile(a.passkeyFile)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to read passkey store")
		return
	}
	if len(data.Credentials) == 0 {
		writePasskeyError(w, http.StatusBadRequest, "no passkey registered yet; log in with the password and add one first")
		return
	}
	rp, err := a.rpForRequest(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	options, session, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to start passkey login")
		return
	}
	id, err := a.putPending(*session)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to start passkey login")
		return
	}
	a.setPendingCookie(w, id)
	writePasskeyJSON(w, options)
}

// LoginPasskeyFinish completes a passkey login and starts a normal session.
func (a *Authenticator) LoginPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	rp, err := a.rpForRequest(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	session, err := a.takePending(r)
	if err != nil {
		writePasskeyError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := loadPasskeyFile(a.passkeyFile)
	if err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to read passkey store")
		return
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		for _, cred := range data.Credentials {
			if bytes.Equal(cred.ID, rawID) {
				if len(userHandle) > 0 && len(data.UserID) > 0 && !bytes.Equal(userHandle, data.UserID) {
					return nil, errors.New("credential belongs to a different user")
				}
				return &passkeyUser{id: data.UserID, credentials: data.Credentials}, nil
			}
		}
		return nil, errors.New("unknown passkey credential")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_, credential, err := rp.FinishPasskeyLogin(handler, session, r)
	if err != nil {
		writePasskeyError(w, http.StatusUnauthorized, "passkey login failed")
		return
	}
	// Persist the updated authenticator counter (clone detection).
	for i := range data.Credentials {
		if bytes.Equal(data.Credentials[i].ID, credential.ID) {
			data.Credentials[i] = *credential
		}
	}
	if err := savePasskeyFile(a.passkeyFile, data); err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "failed to save passkey state")
		return
	}
	if err := a.startSession(w); err != nil {
		writePasskeyError(w, http.StatusInternalServerError, "login failed")
		return
	}
	writePasskeyJSON(w, map[string]any{"ok": true})
}
