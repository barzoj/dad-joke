package oauth

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/store"
)

const sessionCookieName = "dj_session"

type signupView struct {
	ClientName          string
	RedirectHost        string
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Scope               string
	CSRF                string
	Error               string
	LoginURL            string
	HasAuthorize        bool
	Email               string
}

func signupViewFromParams(client *store.OAuthClient, p authorizeParams, csrf, errMsg, email string, hasAuthorize bool) signupView {
	name := "MCP client"
	if client != nil && client.Name != "" {
		name = client.Name
	}
	v := signupView{
		ClientName:          name,
		RedirectHost:        redirectHost(p.RedirectURI),
		ClientID:            p.ClientID,
		RedirectURI:         p.RedirectURI,
		State:               p.State,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		Resource:            p.Resource,
		Scope:               p.Scope,
		CSRF:                csrf,
		Error:               errMsg,
		HasAuthorize:        hasAuthorize,
		Email:               email,
	}
	if hasAuthorize {
		v.LoginURL = "/oauth/authorize?" + authorizeQuery(p).Encode()
	}
	return v
}

var signupTmpl = template.Must(template.New("oauth-signup").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Sign up</title>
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
  .login { margin-top:1rem; font-size:.9rem; }
  .login a { color:var(--accent); }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Create parent account</h1>
  {{if .HasAuthorize}}<p>After signup you will authorize <strong>{{.ClientName}}</strong> (redirects to <strong>{{.RedirectHost}}</strong>).</p>{{else}}<p>Create a parent account for this Dad Joke install.</p>{{end}}
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/signup" autocomplete="on">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="state" value="{{.State}}">
    <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
    <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
    <input type="hidden" name="resource" value="{{.Resource}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required autocomplete="username" value="{{.Email}}">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="new-password" minlength="8">
    <label for="password_confirm">Confirm password</label>
    <input id="password_confirm" name="password_confirm" type="password" required autocomplete="new-password" minlength="8">
    <button type="submit">Create account</button>
  </form>
  {{if .HasAuthorize}}<p class="login"><a href="{{.LoginURL}}">Already have an account? Sign in</a></p>{{end}}
  <p class="meta">Passwords must be at least 8 characters. No email verification is required.</p>
</main>
</body>
</html>`))

var signupDisabledTmpl = template.Must(template.New("oauth-signup-disabled").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Signups disabled</title>
</head>
<body>
<main>
  <h1>Signups are disabled</h1>
  <p>Self-serve registration is turned off on this install (ALLOW_SIGNUP).</p>
</main>
</body>
</html>`))

var signupSuccessTmpl = template.Must(template.New("oauth-signup-ok").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Account created</title>
</head>
<body>
<main>
  <h1>Account created</h1>
  <p>You are signed in. You can close this window.</p>
</main>
</body>
</html>`))

func (s *Server) handleSignupGet(w http.ResponseWriter, r *http.Request) {
	if !s.allowSignup {
		s.renderSignupDisabled(w)
		return
	}
	p, client, hasAuthorize, errResp := s.loadOptionalAuthorizeParams(r, r.URL.Query())
	if errResp != nil {
		s.writeAuthorizeError(w, r, errResp)
		return
	}
	csrf, err := newCSRF()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "csrf failed")
		return
	}
	http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
	s.renderSignup(w, http.StatusOK, signupViewFromParams(client, p, csrf, "", "", hasAuthorize))
}

func (s *Server) handleSignupPost(w http.ResponseWriter, r *http.Request) {
	if !s.allowSignup {
		s.renderSignupDisabled(w)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	if !s.checkCSRF(r) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "csrf mismatch")
		return
	}

	p, client, hasAuthorize, errResp := s.loadOptionalAuthorizeParams(r, r.Form)
	if errResp != nil {
		s.writeAuthorizeError(w, r, errResp)
		return
	}

	if s.registrations != nil {
		ipKey := "oauthdcr:ip:" + clientIP(r)
		if retry, ok := s.registrations.Allow(ipKey); !ok {
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			secs := int(retry / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			s.renderSignup(w, http.StatusTooManyRequests, signupViewFromParams(client, p, csrf, "too many registration attempts", r.FormValue("email"), hasAuthorize))
			return
		}
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pass := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	if pass != confirm {
		csrf, _ := newCSRF()
		http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
		s.renderSignup(w, http.StatusOK, signupViewFromParams(client, p, csrf, "passwords do not match", email, hasAuthorize))
		return
	}

	user, err := createuser.CreateParent(r.Context(), s.store, email, pass, "", s.now())
	if err != nil {
		switch {
		case errors.Is(err, createuser.ErrInvalidEmail),
			errors.Is(err, createuser.ErrPasswordTooShort),
			errors.Is(err, createuser.ErrEmailTaken),
			errors.Is(err, createuser.ErrTenantNameTaken):
			msg := err.Error()
			if errors.Is(err, createuser.ErrTenantNameTaken) {
				// Same public message as POST /v1/auth/register email conflict.
				msg = createuser.ErrEmailTaken.Error()
			}
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderSignup(w, http.StatusOK, signupViewFromParams(client, p, csrf, msg, email, hasAuthorize))
			return
		case strings.Contains(err.Error(), "hash password"):
			s.logf("oauth signup hash: %v", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "password hash failed")
			return
		default:
			s.logf("oauth signup create: %v", err)
			writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "registration unavailable")
			return
		}
	}

	sess, raw, err := createuser.IssueSession(r.Context(), s.store, user, user.CredentialIssueTime(s.now()), createuser.SessionTTL)
	if err != nil {
		s.logf("oauth signup session: %v", err)
		createuser.RollbackParent(r.Context(), s.store, user)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "session create failed")
		return
	}
	http.SetCookie(w, s.sessionCookie(raw, sess.ExpiresAt))
	http.SetCookie(w, s.clearCSRFCookie())

	if hasAuthorize {
		s.issueAuthCodeAndRedirect(w, r, client, p, user, user.PasswordHash)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = signupSuccessTmpl.Execute(w, nil)
}

// loadOptionalAuthorizeParams loads authorize params when client_id is present.
// Without client_id, signup is standalone (account + session only).
func (s *Server) loadOptionalAuthorizeParams(r *http.Request, values interface {
	Get(string) string
}) (authorizeParams, *store.OAuthClient, bool, *authorizeError) {
	if strings.TrimSpace(values.Get("client_id")) == "" {
		return authorizeParams{}, nil, false, nil
	}
	p, client, errResp := s.loadAuthorizeParams(r, values)
	if errResp != nil {
		return p, client, true, errResp
	}
	return p, client, true, nil
}

func (s *Server) renderSignup(w http.ResponseWriter, status int, v signupView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = signupTmpl.Execute(w, v)
}

func (s *Server) renderSignupDisabled(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = signupDisabledTmpl.Execute(w, nil)
}

func (s *Server) sessionCookie(raw string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     sessionCookieName,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cookieSecure,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}
