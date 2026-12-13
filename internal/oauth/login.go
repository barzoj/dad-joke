package oauth

import (
	"html/template"
	"net/http"
	"net/url"

	"github.com/barzoj/dad-joke/internal/store"
)

type loginView struct {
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
	AllowSignup         bool
	SignupURL           string
	AllowPasswordReset  bool
	ForgotURL           string
}

func loginViewFromParams(client *store.OAuthClient, p authorizeParams, csrf, errMsg string, allowSignup, allowPasswordReset bool) loginView {
	name := "MCP client"
	if client != nil && client.Name != "" {
		name = client.Name
	}
	v := loginView{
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
		AllowSignup:         allowSignup,
		AllowPasswordReset:  allowPasswordReset,
	}
	if allowSignup {
		v.SignupURL = "/oauth/signup?" + authorizeQuery(p).Encode()
	}
	if allowPasswordReset {
		v.ForgotURL = "/oauth/forgot-password?" + authorizeQuery(p).Encode()
	}
	return v
}

func authorizeQuery(p authorizeParams) url.Values {
	q := url.Values{}
	q.Set("response_type", "code")
	if p.ClientID != "" {
		q.Set("client_id", p.ClientID)
	}
	if p.RedirectURI != "" {
		q.Set("redirect_uri", p.RedirectURI)
	}
	if p.State != "" {
		q.Set("state", p.State)
	}
	if p.CodeChallenge != "" {
		q.Set("code_challenge", p.CodeChallenge)
	}
	if p.CodeChallengeMethod != "" {
		q.Set("code_challenge_method", p.CodeChallengeMethod)
	}
	if p.Resource != "" {
		q.Set("resource", p.Resource)
	}
	if p.Scope != "" {
		q.Set("scope", p.Scope)
	}
	return q
}

var loginTmpl = template.Must(template.New("oauth-login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Authorize</title>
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
  .signup { margin-top:1rem; font-size:.9rem; }
  .signup a { color:var(--accent); }
  .forgot { margin-top:.75rem; font-size:.9rem; }
  .forgot a { color:var(--accent); }
  /* Extension point for optional IdP buttons (e.g. Google) in a later release. */
  .alt-signin { margin-top:1rem; }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Authorize {{.ClientName}}</h1>
  <p>Sign in with your parent account to allow this assistant to use Dad Joke MCP. Redirects to <strong>{{.RedirectHost}}</strong>.</p>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/authorize" autocomplete="on">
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
    <input id="email" name="email" type="email" required autocomplete="username">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password" minlength="8">
    <button type="submit">Allow access</button>
    <button type="submit" name="decision" value="deny" formnovalidate style="margin-top:.6rem;background:transparent;color:var(--ink);border:1px solid var(--line);">Deny</button>
  </form>
  {{if .AllowPasswordReset}}<p class="forgot"><a href="{{.ForgotURL}}">Forgot password?</a></p>{{end}}
  {{if .AllowSignup}}<p class="signup"><a href="{{.SignupURL}}">No account? Sign up</a></p>{{end}}
  <div class="alt-signin" hidden></div>
  <p class="meta">Only approve clients you trust. You can revoke access by rotating credentials on the server.</p>
</main>
</body>
</html>`))

func (s *Server) renderLogin(w http.ResponseWriter, v loginView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = loginTmpl.Execute(w, v)
}
