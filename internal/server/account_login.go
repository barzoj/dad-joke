package server

import (
	"errors"
	"html/template"
	"net/http"
	"strings"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/store"
)

type accountLoginView struct {
	CSRF  string
	Next  string
	Error string
	Email string
}

var accountLoginTmpl = template.Must(template.New("account-login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Sign in</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; --err:#b00020; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; display:flex; align-items:center; justify-content:center; padding:1.5rem; }
  main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.75rem; box-shadow:0 8px 30px rgba(0,0,0,.06); }
  h1 { font-size:1.35rem; margin:0 0 .35rem; }
  .brand { font-weight:700; letter-spacing:.02em; }
  p { margin:.35rem 0 1rem; color:var(--muted); font-size:.95rem; line-height:1.4; }
  label { display:block; font-size:.85rem; margin:.75rem 0 .3rem; }
  input[type=email], input[type=password] { width:100%; padding:.65rem .75rem; border:1px solid var(--line); border-radius:8px; font-size:1rem; }
  button { margin-top:1.1rem; width:100%; padding:.75rem 1rem; border:0; border-radius:8px; background:var(--accent); color:#fff; font-size:1rem; font-weight:600; cursor:pointer; }
  button:hover { filter:brightness(1.05); }
  .err { background:#fdecef; color:var(--err); padding:.6rem .75rem; border-radius:8px; font-size:.9rem; margin-bottom:.75rem; }
  .meta { font-size:.8rem; color:var(--muted); margin-top:1rem; }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Sign in</h1>
  <p>Sign in with your parent account to manage personal access tokens.</p>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="/account/login" autocomplete="on">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <input type="hidden" name="next" value="{{.Next}}">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required autocomplete="username" value="{{.Email}}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password" minlength="8">
    <button type="submit">Sign in</button>
  </form>
  <p class="meta">Sessions last 7 days. After signing in you return to your tokens page.</p>
</main>
</body>
</html>`))

func (c *ControlAPI) handleAccountLoginGet(w http.ResponseWriter, r *http.Request) {
	next := safeAccountNext(r.URL.Query().Get("next"))
	if ses, user, err := c.loadAccountSession(r); err == nil && ses != nil && user != nil {
		http.Redirect(w, r, accountTokensPath, http.StatusFound)
		return
	}
	csrf, err := newAccountCSRF()
	if err != nil {
		http.Error(w, "csrf failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, c.accountCSRFCookie(csrf, c.now().Add(accountCSRFTTL)))
	c.renderAccountLogin(w, http.StatusOK, accountLoginView{CSRF: csrf, Next: next})
}

func (c *ControlAPI) handleAccountLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !c.checkAccountCSRF(r) {
		writeAccountCSRFError(w)
		return
	}
	next := safeAccountNext(r.FormValue("next"))
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pass := r.FormValue("password")
	ip := clientIP(r)
	ipKey := "loginfail:ip:" + ip
	emailKey := "loginfail:email:" + email

	renderErr := func(msg string) {
		csrf, _ := newAccountCSRF()
		http.SetCookie(w, c.accountCSRFCookie(csrf, c.now().Add(accountCSRFTTL)))
		c.renderAccountLogin(w, http.StatusOK, accountLoginView{CSRF: csrf, Next: next, Error: msg, Email: email})
	}

	if c.LoginFailures != nil {
		if _, exceeded := c.LoginFailures.Exceeded(ipKey); exceeded {
			renderErr("too many login attempts")
			return
		}
		if email != "" {
			if _, exceeded := c.LoginFailures.Exceeded(emailKey); exceeded {
				renderErr("too many login attempts")
				return
			}
		}
	}

	user, err := c.Store.Users().GetByEmail(r.Context(), email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	hash := ""
	if user != nil {
		hash = user.PasswordHash
	}
	if !password.VerifyOrDummy(hash, pass) {
		c.recordLoginFailure(ipKey, emailKey)
		renderErr("invalid email or password")
		return
	}

	fresh, err := c.Store.Users().GetByID(r.Context(), user.TenantID, user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			renderErr("invalid email or password")
			return
		}
		http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	if fresh.PasswordHash != hash {
		renderErr("invalid email or password")
		return
	}
	user = fresh

	sess, raw, err := createuser.IssueSession(r.Context(), c.Store, user, user.CredentialIssueTime(c.now()), createuser.SessionTTL)
	if err != nil {
		http.Error(w, "session create failed", http.StatusInternalServerError)
		return
	}
	again, aerr := c.Store.Users().GetByID(r.Context(), user.TenantID, user.ID)
	if aerr != nil || again.PasswordHash != hash {
		_ = c.Store.Sessions().Revoke(r.Context(), sess.ID, c.now())
		if aerr != nil && !errors.Is(aerr, store.ErrNotFound) {
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		renderErr("invalid email or password")
		return
	}

	http.SetCookie(w, c.httpSessionCookie(raw, sess.ExpiresAt))
	http.SetCookie(w, c.clearAccountCSRFCookie())
	// Destination is the allowlisted constant only (safeAccountNext never returns
	// attacker-controlled paths); keeps gosec G710 closed.
	http.Redirect(w, r, accountTokensPath, http.StatusFound)
}

func (c *ControlAPI) renderAccountLogin(w http.ResponseWriter, status int, v accountLoginView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = accountLoginTmpl.Execute(w, v)
}
