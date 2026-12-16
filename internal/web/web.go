// Package web serves the HTTP handlers and templates.
package web

import (
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"kas/internal/auth"
	"kas/internal/ledger"
	"kas/internal/storage"
)

const maxReceipt = 5 << 20 // 5 MB

// Server holds the dependencies of the HTTP handlers.
type Server struct {
	auth *auth.Authenticator
	mu   sync.Mutex
}

func New(a *auth.Authenticator) *Server {
	return &Server{auth: a}
}

// Handler returns the routed HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", s.auth.Login)
	mux.HandleFunc("POST /logout", s.auth.Logout)
	mux.HandleFunc("POST /passkey/register/begin", s.auth.RegisterPasskeyBegin)
	mux.HandleFunc("POST /passkey/register/finish", s.auth.RegisterPasskeyFinish)
	mux.HandleFunc("POST /passkey/login/begin", s.auth.LoginPasskeyBegin)
	mux.HandleFunc("POST /passkey/login/finish", s.auth.LoginPasskeyFinish)
	mux.HandleFunc("GET /{$}", s.show)
	mux.HandleFunc("POST /record", s.record)
	mux.Handle("GET /receipts/", http.StripPrefix("/receipts/", http.FileServer(http.Dir(storage.ReceiptDir))))
	return mux
}

var page = template.Must(template.New("p").Funcs(template.FuncMap{
	"formatTime": formatTime,
}).Parse(`<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kas Transparan</title>
<h1>Kas Transparan</h1>
<p><b>Balance: Rp{{.Balance}}</b></p>
{{if .BrokenAt}}<p style="color:red">CORRUPT DATA starting at entry number {{.BrokenAt}}</p>
{{else}}<p style="color:green">Hash chain and signatures match</p>{{end}}
<p>Treasurer public key: <code style="word-break:break-all">{{.PublicKey}}</code></p>
{{if .LoggedIn}}<form method="post" action="/logout"><button>Log out</button></form>
<p>Passkeys registered: {{.PasskeyCount}} <button type="button" id="passkeyRegister" hidden>Add passkey</button></p>
<form method="post" action="/record" enctype="multipart/form-data">
  <select name="kind"><option value="in">in</option><option value="out">out</option></select>
  <input name="amount" type="number" min="1" placeholder="Amount" required>
  <input name="description" placeholder="Description" required>
  <label>Receipt photo <input name="receipt" type="file" accept="image/jpeg,image/png"></label>
  <button>Save</button>
</form>
{{else}}<button type="button" id="passkeyLogin" hidden>Log in with passkey</button>
<form method="post" action="/login">
  <input name="password" type="password" placeholder="Treasurer password" required>
  <button>Log in</button>
</form>{{end}}
<ul>{{range .Entries}}
  <li>#{{.Number}} <time datetime="{{.Time}}" data-time>{{formatTime .Time}}</time> | {{.Kind}} Rp{{.Amount}} | {{.Description}} | <code>{{printf "%.12s" .Hash}}</code>{{if .Receipt}} | <a href="/receipts/{{.Receipt}}">receipt</a>{{end}}</li>
{{end}}</ul>
<script>document.querySelectorAll("time[data-time]").forEach(function (el) {
  var d = new Date(el.getAttribute("datetime"));
  if (isNaN(d)) return;
  var text = new Intl.DateTimeFormat("en-GB", {day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short"}).format(d);
  var label = {"Asia/Jakarta": "WIB", "Asia/Makassar": "WITA", "Asia/Jayapura": "WIT"}[Intl.DateTimeFormat().resolvedOptions().timeZone];
  el.textContent = label ? text.replace(/GMT[+-]\d+$/, label) : text;
});</script>
<script>
(function () {
  var supported = !!(window.PublicKeyCredential && window.isSecureContext);
  document.querySelectorAll("#passkeyLogin,#passkeyRegister").forEach(function (el) { if (supported) el.hidden = false; });
  if (!supported) return;
  function b64ToBuf(v) {
    if (Array.isArray(v)) return Uint8Array.from(v).buffer;
    var s = String(v).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  function credList(list) {
    return (list || []).map(function (c) { return {type: c.type || "public-key", id: b64ToBuf(c.id)}; });
  }
  async function postJSON(url, body) {
    var res = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json"}, body: body ? JSON.stringify(body) : undefined});
    var data = await res.json().catch(function () { return {error: "request failed"}; });
    if (!res.ok) throw new Error(data.error || "request failed");
    return data;
  }
  var loginBtn = document.getElementById("passkeyLogin");
  if (loginBtn) loginBtn.addEventListener("click", async function () {
    try {
      var options = await postJSON("/passkey/login/begin");
      options.publicKey.challenge = b64ToBuf(options.publicKey.challenge);
      options.publicKey.allowCredentials = credList(options.publicKey.allowCredentials);
      var credential = await navigator.credentials.get({publicKey: options.publicKey});
      await postJSON("/passkey/login/finish", credential.toJSON());
      location.href = "/";
    } catch (e) { alert(e.message); }
  });
  var registerBtn = document.getElementById("passkeyRegister");
  if (registerBtn) registerBtn.addEventListener("click", async function () {
    try {
      var options = await postJSON("/passkey/register/begin");
      var pk = options.publicKey;
      pk.challenge = b64ToBuf(pk.challenge);
      pk.user.id = b64ToBuf(pk.user.id);
      pk.excludeCredentials = credList(pk.excludeCredentials);
      var credential = await navigator.credentials.create({publicKey: pk});
      await postJSON("/passkey/register/finish", credential.toJSON());
      location.reload();
    } catch (e) { alert(e.message); }
  });
})();
</script>`))

// jakarta is the default display timezone when the visitor's browser
// does not run the conversion script, and a fixed UTC+7 fallback when
// tzdata is unavailable.
var jakarta = func() *time.Location {
	loc, err := time.LoadLocation("Asia/Jakarta")
	if err != nil {
		return time.FixedZone("WIB", 7*60*60)
	}
	return loc
}()

// formatTime renders a stored RFC3339 timestamp for display in
// Asia/Jakarta (WIB), e.g. "2026-12-16T03:44:22Z" -> "16 Dec 2026, 10:44 WIB".
// The inline script in the page then converts it to the viewer's own
// timezone automatically. Display only: the stored value (and therefore
// its hash) never changes.
func formatTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.In(jakarta).Format("02 Jan 2006, 15:04 MST")
}

// verifyAll checks the hash chain, receipt contents, and signatures.
// It returns the number of the first broken entry, or 0 if all intact.
func (s *Server) verifyAll(entries []ledger.Entry) int {
	if n := ledger.VerifyHashChain(entries); n != 0 {
		return n
	}
	for i, e := range entries {
		if !storage.ReceiptIntact(e.Receipt) {
			return i + 1
		}
	}
	for i, e := range entries {
		if !auth.Verify(s.auth.PublicKey(), e.Hash, e.Sig) {
			return i + 1
		}
	}
	return 0
}

func (s *Server) show(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := storage.Load()
	if err != nil {
		http.Error(w, "failed to read data", http.StatusInternalServerError)
		return
	}
	// Display copy only: translate legacy kind values to English for the UI;
	// the stored data and its hashes stay untouched.
	display := make([]ledger.Entry, len(entries))
	copy(display, entries)
	for i := range display {
		switch display[i].Kind {
		case "masuk":
			display[i].Kind = "in"
		case "keluar":
			display[i].Kind = "out"
		}
	}
	err = page.Execute(w, map[string]any{"Entries": display, "Balance": ledger.Balance(entries),
		"BrokenAt": s.verifyAll(entries), "LoggedIn": s.auth.LoggedIn(r), "PublicKey": s.auth.PublicKeyHex(),
		"PasskeyCount": s.auth.PasskeyCount()})
	if err != nil {
		log.Println(err)
	}
}

func (s *Server) record(w http.ResponseWriter, r *http.Request) {
	if !s.auth.LoggedIn(r) {
		http.Error(w, "must be logged in", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReceipt)
	if err := r.ParseMultipartForm(maxReceipt); err != nil {
		http.Error(w, "invalid form or photo too large", http.StatusBadRequest)
		return
	}
	amount, err := strconv.ParseInt(r.FormValue("amount"), 10, 64)
	kind := r.FormValue("kind")
	desc := strings.TrimSpace(r.FormValue("description"))
	if err != nil || amount <= 0 || desc == "" || (kind != "in" && kind != "out") {
		http.Error(w, "invalid input", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := storage.Load()
	if err != nil || s.verifyAll(entries) != 0 {
		http.Error(w, "data corrupt, recording stopped", http.StatusConflict)
		return
	}
	receiptName, err := s.saveReceipt(r)
	if err != nil {
		http.Error(w, "failed to save receipt: "+err.Error(), http.StatusBadRequest)
		return
	}
	e := ledger.Entry{Receipt: receiptName, Number: len(entries) + 1, Time: time.Now().Format(time.RFC3339),
		Kind: kind, Amount: amount, Description: desc}
	if len(entries) > 0 {
		e.PrevHash = entries[len(entries)-1].Hash
	}
	e.Hash = ledger.ComputeHash(e)
	e.Sig = s.auth.SignHash(e.Hash)
	if err := storage.Save(append(entries, e)); err != nil {
		http.Error(w, "failed to save", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// saveReceipt reads the optional receipt photo from the form and stores it.
func (s *Server) saveReceipt(r *http.Request) (string, error) {
	f, _, err := r.FormFile("receipt")
	if errors.Is(err, http.ErrMissingFile) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return storage.SaveReceiptBytes(b)
}
