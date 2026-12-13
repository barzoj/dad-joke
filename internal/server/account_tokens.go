package server

import (
	"html/template"
	"net/http"
	"time"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/google/uuid"
)

type accountTokenRow struct {
	ID         string
	Name       string
	Prefix     string
	CreatedAt  string
	LastUsedAt string
	Revoked    bool
}

type accountTokensView struct {
	CSRF         string
	Error        string
	CreatedRaw   string
	CreatedName  string
	CreatedPref  string
	Tokens       []accountTokenRow
	HasTokens    bool
}

var accountTokensTmpl = template.Must(template.New("account-tokens").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Personal access tokens</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; --err:#b00020; --ok:#0a7a3e; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; padding:1.5rem; }
  main { width:100%; max-width:720px; margin:0 auto; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.75rem; box-shadow:0 8px 30px rgba(0,0,0,.06); }
  h1 { font-size:1.35rem; margin:0 0 .35rem; }
  h2 { font-size:1.05rem; margin:1.5rem 0 .5rem; }
  .brand { font-weight:700; letter-spacing:.02em; }
  p { margin:.35rem 0 1rem; color:var(--muted); font-size:.95rem; line-height:1.4; }
  label { display:block; font-size:.85rem; margin:.75rem 0 .3rem; }
  input[type=text] { width:100%; max-width:28rem; padding:.65rem .75rem; border:1px solid var(--line); border-radius:8px; font-size:1rem; }
  button, .btn { margin-top:.75rem; padding:.65rem 1rem; border:0; border-radius:8px; background:var(--accent); color:#fff; font-size:.95rem; font-weight:600; cursor:pointer; }
  button.danger { background:#b00020; }
  button:hover, .btn:hover { filter:brightness(1.05); }
  .err { background:#fdecef; color:var(--err); padding:.6rem .75rem; border-radius:8px; font-size:.9rem; margin-bottom:.75rem; }
  .notice { background:#e8f7ee; color:var(--ok); padding:.75rem 1rem; border-radius:8px; font-size:.9rem; margin:1rem 0; }
  .notice code { display:block; margin-top:.5rem; word-break:break-all; font-size:.85rem; color:var(--ink); background:#f4f4f4; padding:.5rem; border-radius:6px; }
  table { width:100%; border-collapse:collapse; font-size:.9rem; margin-top:.5rem; }
  th, td { text-align:left; padding:.55rem .4rem; border-bottom:1px solid var(--line); vertical-align:middle; }
  th { color:var(--muted); font-weight:600; font-size:.8rem; }
  .muted { color:var(--muted); }
  .revoke-form { display:inline; margin:0; }
  .revoke-form button { margin-top:0; padding:.35rem .7rem; font-size:.8rem; }
  .meta { font-size:.8rem; color:var(--muted); margin-top:1.25rem; }
</style>
</head>
<body>
<main>
  <div class="brand">Dad Joke</div>
  <h1>Personal access tokens</h1>
  <p>Create a <code>dj_pat_…</code> for MCP clients that only accept a static bearer token. The raw value is shown once at creation.</p>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  {{if .CreatedRaw}}
  <div class="notice" role="status">
    <strong>Copy now — this value will not be shown again.</strong>
    Token <strong>{{.CreatedName}}</strong> (prefix <code>{{.CreatedPref}}</code>):
    <code id="created-token">{{.CreatedRaw}}</code>
  </div>
  {{end}}

  <h2>Create token</h2>
  <form method="post" action="/account/tokens" autocomplete="off">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <label for="label">Label</label>
    <input id="label" name="label" type="text" required maxlength="128" placeholder="e.g. laptop-mcp">
    <button type="submit">Create token</button>
  </form>

  <h2>Your tokens</h2>
  {{if not .HasTokens}}
  <p class="muted">No personal access tokens yet.</p>
  {{else}}
  <table>
    <thead>
      <tr><th>Label</th><th>Prefix</th><th>Created</th><th>Last used</th><th></th></tr>
    </thead>
    <tbody>
      {{range .Tokens}}
      <tr>
        <td>{{.Name}}</td>
        <td><code>{{.Prefix}}</code></td>
        <td>{{.CreatedAt}}</td>
        <td>{{if .LastUsedAt}}{{.LastUsedAt}}{{else}}—{{end}}</td>
        <td>
          {{if not .Revoked}}
          <form class="revoke-form" method="post" action="/account/tokens/revoke">
            <input type="hidden" name="csrf" value="{{$.CSRF}}">
            <input type="hidden" name="id" value="{{.ID}}">
            <button type="submit" class="danger">Revoke</button>
          </form>
          {{else}}
          <span class="muted">Revoked</span>
          {{end}}
        </td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{end}}
  <p class="meta">Agent tokens (<code>dj_agt_…</code>) and browser sessions are managed separately and do not appear here. Prefer OAuth when your assistant supports it.</p>
</main>
</body>
</html>`))

func (c *ControlAPI) handleAccountTokensGet(w http.ResponseWriter, r *http.Request) {
	ses, _, ok := c.requireAccountSession(w, r)
	if !ok {
		return
	}
	r = c.withAccountAuth(r, ses)
	c.renderAccountTokens(w, r, "", "", "", "")
}

func (c *ControlAPI) handleAccountTokensCreate(w http.ResponseWriter, r *http.Request) {
	ses, _, ok := c.requireAccountSession(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !c.checkAccountCSRF(r) {
		writeAccountCSRFError(w)
		return
	}
	r = c.withAccountAuth(r, ses)

	name, nameErr := validateApiKeyName(r.FormValue("label"))
	if nameErr != "" {
		c.renderAccountTokens(w, r, nameErr, "", "", "")
		return
	}

	resp, err := c.CreateApiKey(r.Context(), controlapi.CreateApiKeyRequestObject{
		Body: &controlapi.CreateApiKeyJSONRequestBody{Name: name},
	})
	if err != nil {
		http.Error(w, "create failed", http.StatusInternalServerError)
		return
	}
	switch v := resp.(type) {
	case controlapi.CreateApiKey201JSONResponse:
		c.renderAccountTokens(w, r, "", v.Token, v.Name, v.Prefix)
	case controlapi.CreateApiKey400JSONResponse:
		c.renderAccountTokens(w, r, v.Message, "", "", "")
	case controlapi.CreateApiKey401JSONResponse:
		http.Redirect(w, r, accountLoginRedirectURL(), http.StatusFound)
	default:
		http.Error(w, "create failed", http.StatusInternalServerError)
	}
}

func (c *ControlAPI) handleAccountTokensRevoke(w http.ResponseWriter, r *http.Request) {
	ses, _, ok := c.requireAccountSession(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !c.checkAccountCSRF(r) {
		writeAccountCSRFError(w)
		return
	}
	r = c.withAccountAuth(r, ses)

	idStr := r.FormValue("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		// Unknown / malformed id: safe no-op redirect (no existence leak).
		http.Redirect(w, r, AccountTokensPath, http.StatusSeeOther)
		return
	}
	resp, err := c.DeleteApiKey(r.Context(), controlapi.DeleteApiKeyRequestObject{Id: id})
	if err != nil {
		http.Error(w, "revoke failed", http.StatusInternalServerError)
		return
	}
	switch resp.(type) {
	case controlapi.DeleteApiKey204Response, controlapi.DeleteApiKey404JSONResponse:
		// Success and not-found / cross-tenant look the same to the parent.
		http.Redirect(w, r, AccountTokensPath, http.StatusSeeOther)
	case controlapi.DeleteApiKey401JSONResponse:
		http.Redirect(w, r, accountLoginRedirectURL(), http.StatusFound)
	default:
		http.Error(w, "revoke failed", http.StatusInternalServerError)
	}
}

func (c *ControlAPI) renderAccountTokens(w http.ResponseWriter, r *http.Request, errMsg, createdRaw, createdName, createdPref string) {
	// After a successful create, never drop the one-time secret on a secondary
	// failure (CSRF mint / list). Fall back to an empty list + empty CSRF so the
	// parent can still copy the raw value once.
	mustShowSecret := createdRaw != ""

	csrf, err := newAccountCSRF()
	if err != nil {
		if !mustShowSecret {
			http.Error(w, "csrf failed", http.StatusInternalServerError)
			return
		}
		csrf = ""
	} else {
		http.SetCookie(w, c.accountCSRFCookie(csrf, c.now().Add(accountCSRFTTL)))
	}

	rows := []accountTokenRow{}
	listResp, err := c.ListApiKeys(r.Context(), controlapi.ListApiKeysRequestObject{})
	if err == nil {
		if listed, ok := listResp.(controlapi.ListApiKeys200JSONResponse); ok {
			rows = make([]accountTokenRow, 0, len(listed))
			for _, tok := range listed {
				row := accountTokenRow{
					ID:        tok.Id.String(),
					Name:      tok.Name,
					Prefix:    tok.Prefix,
					CreatedAt: tok.CreatedAt.UTC().Format(time.RFC3339),
					Revoked:   tok.RevokedAt != nil,
				}
				if tok.LastUsedAt != nil {
					row.LastUsedAt = tok.LastUsedAt.UTC().Format(time.RFC3339)
				}
				rows = append(rows, row)
			}
		} else if !mustShowSecret {
			http.Error(w, "list failed", http.StatusInternalServerError)
			return
		}
	} else if !mustShowSecret {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}

	v := accountTokensView{
		CSRF:        csrf,
		Error:       errMsg,
		CreatedRaw:  createdRaw,
		CreatedName: createdName,
		CreatedPref: createdPref,
		Tokens:      rows,
		HasTokens:   len(rows) > 0,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = accountTokensTmpl.Execute(w, v)
}
