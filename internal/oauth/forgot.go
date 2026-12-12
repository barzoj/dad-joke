package oauth

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/pwreset"
)

type forgotView struct {
	CSRF    string
	Error   string
	Sent    bool
	LoginURL string
}

type resetView struct {
	CSRF    string
	Token   string
	Error   string
	LoginURL string
}

var forgotTmpl = template.Must(template.New("oauth-forgot").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Forgot password</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; --err:#b00020; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; display:flex; align-items:center; justify-content:center; padding:1.5rem; }
  main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.75rem; box-shadow:0 8px 30px rgba(0,0,0,.06); }
  h1 { font-size:1.35rem; margin:0 0 .35rem; }
  .brand { font-weight:700; letter-spacing:.02em; }
  p { margin:.35rem 0 1rem; color:var(--muted); font-size:.95rem; line-height:1.4; }
  label { display:block; font-size:.85rem; margin:.75rem 0 .3rem; }
  input[type=email] { width:100%; padding:.65rem .75rem; border:1px solid var(--line); border-radius:8px; font-size:1rem; }
  button { margin-top:1.1rem; width:100%; padding:.75rem 1rem; border:0; border-radius:8px; background:var(--accent); color:#fff; font-size:1rem; font-weight:600; cursor:pointer; }
  button:hover { filter:brightness(1.05); }
  .err { background:#fdecef; color:var(--err); padding:.6rem .75rem; border-radius:8px; font-size:.9rem; margin-bottom:.75rem; }
  .ok { background:#e8f5e9; color:#1b5e20; padding:.6rem .75rem; border-radius:8px; font-size:.9rem; margin-bottom:.75rem; }
  .login { margin-top:1rem; font-size:.9rem; }
  .login a { color:var(--accent); }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Forgot password</h1>
  <p>Enter your parent account email. If it is registered, we will send a reset link.</p>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  {{if .Sent}}<div class="ok" role="status">If that email is registered, a reset link is on its way.</div>{{end}}
  {{if not .Sent}}
  <form method="post" action="/oauth/forgot-password" autocomplete="on">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" required autocomplete="username">
    <button type="submit">Send reset link</button>
  </form>
  {{end}}
  <p class="login"><a href="{{.LoginURL}}">Back to sign in</a></p>
</main>
</body>
</html>`))

var resetTmpl = template.Must(template.New("oauth-reset").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Set new password</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; --err:#b00020; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; display:flex; align-items:center; justify-content:center; padding:1.5rem; }
  main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.75rem; box-shadow:0 8px 30px rgba(0,0,0,.06); }
  h1 { font-size:1.35rem; margin:0 0 .35rem; }
  .brand { font-weight:700; letter-spacing:.02em; }
  p { margin:.35rem 0 1rem; color:var(--muted); font-size:.95rem; line-height:1.4; }
  label { display:block; font-size:.85rem; margin:.75rem 0 .3rem; }
  input[type=password] { width:100%; padding:.65rem .75rem; border:1px solid var(--line); border-radius:8px; font-size:1rem; }
  button { margin-top:1.1rem; width:100%; padding:.75rem 1rem; border:0; border-radius:8px; background:var(--accent); color:#fff; font-size:1rem; font-weight:600; cursor:pointer; }
  button:hover { filter:brightness(1.05); }
  .err { background:#fdecef; color:var(--err); padding:.6rem .75rem; border-radius:8px; font-size:.9rem; margin-bottom:.75rem; }
  .meta { font-size:.8rem; color:var(--muted); margin-top:1rem; }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Set new password</h1>
  <p>Choose a new password for your parent account.</p>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/reset-password" autocomplete="on">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <input type="hidden" name="token" value="{{.Token}}">
    <label for="password">New password</label>
    <input id="password" name="password" type="password" required autocomplete="new-password" minlength="8">
    <label for="password_confirm">Confirm password</label>
    <input id="password_confirm" name="password_confirm" type="password" required autocomplete="new-password" minlength="8">
    <button type="submit">Update password</button>
  </form>
  <p class="meta">Passwords must be at least 8 characters. After a successful reset you will sign in again.</p>
</main>
</body>
</html>`))

var resetDisabledTmpl = template.Must(template.New("oauth-reset-disabled").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Password reset disabled</title>
</head>
<body>
<main>
  <h1>Password reset is disabled</h1>
  <p>Email delivery is not configured on this install.</p>
</main>
</body>
</html>`))

var resetSuccessTmpl = template.Must(template.New("oauth-reset-ok").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="0;url={{.LoginURL}}">
<title>Dad Joke — Password updated</title>
</head>
<body>
<main>
  <h1>Password updated</h1>
  <p>Your password was changed. All web sessions and OAuth tokens for this account were revoked. <a href="{{.LoginURL}}">Sign in</a>.</p>
</main>
</body>
</html>`))

func (s *Server) passwordResetEnabled() bool {
	return s.pwreset != nil && s.pwreset.Enabled()
}

func (s *Server) handleForgotGet(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetEnabled() {
		s.renderResetDisabled(w)
		return
	}
	csrf, err := newCSRF()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "csrf failed")
		return
	}
	http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
	s.renderForgot(w, http.StatusOK, forgotView{CSRF: csrf, LoginURL: "/oauth/authorize"})
}

func (s *Server) handleForgotPost(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetEnabled() {
		s.renderResetDisabled(w)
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

	if s.pwresetLimit != nil {
		ipKey := "pwreset:ip:" + clientIP(r)
		if retry, ok := s.pwresetLimit.Allow(ipKey); !ok {
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			secs := int(retry / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			s.renderForgot(w, http.StatusTooManyRequests, forgotView{
				CSRF: csrf, Error: "too many reset requests", LoginURL: "/oauth/authorize",
			})
			return
		}
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	err := s.pwreset.Request(r.Context(), email)
	if err != nil {
		switch {
		case errors.Is(err, pwreset.ErrInvalidEmail):
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderForgot(w, http.StatusOK, forgotView{
				CSRF: csrf, Error: err.Error(), LoginURL: "/oauth/authorize",
			})
			return
		case errors.Is(err, pwreset.ErrDisabled):
			s.renderResetDisabled(w)
			return
		default:
			s.logf("oauth forgot-password: %v", err)
			writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "reset unavailable")
			return
		}
	}
	http.SetCookie(w, s.clearCSRFCookie())
	s.renderForgot(w, http.StatusOK, forgotView{Sent: true, LoginURL: "/oauth/authorize"})
}

func (s *Server) handleResetGet(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetEnabled() {
		s.renderResetDisabled(w)
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing token")
		return
	}
	csrf, err := newCSRF()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "csrf failed")
		return
	}
	http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
	s.renderResetForm(w, http.StatusOK, resetView{CSRF: csrf, Token: token, LoginURL: "/oauth/authorize"})
}

func (s *Server) handleResetPost(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetEnabled() {
		s.renderResetDisabled(w)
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
	token := strings.TrimSpace(r.FormValue("token"))
	pass := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	err := s.pwreset.Confirm(r.Context(), token, pass, confirm)
	if err != nil {
		switch {
		case errors.Is(err, pwreset.ErrInvalidToken),
			errors.Is(err, pwreset.ErrPasswordMismatch),
			errors.Is(err, pwreset.ErrPasswordTooShort):
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderResetForm(w, http.StatusOK, resetView{
				CSRF: csrf, Token: token, Error: err.Error(), LoginURL: "/oauth/authorize",
			})
			return
		case errors.Is(err, pwreset.ErrDisabled):
			s.renderResetDisabled(w)
			return
		default:
			s.logf("oauth reset-password: %v", err)
			writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "reset unavailable")
			return
		}
	}
	http.SetCookie(w, s.clearCSRFCookie())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = resetSuccessTmpl.Execute(w, resetView{LoginURL: "/oauth/authorize"})
}

func (s *Server) renderForgot(w http.ResponseWriter, status int, v forgotView) {
	if v.LoginURL == "" {
		v.LoginURL = "/oauth/authorize"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = forgotTmpl.Execute(w, v)
}

func (s *Server) renderResetForm(w http.ResponseWriter, status int, v resetView) {
	if v.LoginURL == "" {
		v.LoginURL = "/oauth/authorize"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = resetTmpl.Execute(w, v)
}

func (s *Server) renderResetDisabled(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = resetDisabledTmpl.Execute(w, nil)
}
