package publicsite

import (
	"bytes"
	"html/template"
)

type landingView struct {
	ShowSignupCTA bool
	NavHTML       template.HTML
}

// Landing copy matches README positioning without instance-specific hostnames.
var landingTmpl = template.Must(template.New("landing").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dad Joke — Parental control for Windows via MCP</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; }
  header { border-bottom:1px solid var(--line); background:rgba(255,255,255,.85); }
  .wrap { max-width:720px; margin:0 auto; padding:1rem 1.25rem; }
  .brand { font-weight:700; letter-spacing:.02em; font-size:1.25rem; }
  .brand a { color:inherit; text-decoration:none; }
  nav { display:flex; flex-wrap:wrap; gap:.75rem 1.1rem; margin-top:.65rem; font-size:.9rem; }
  nav a { color:var(--accent); text-decoration:none; }
  nav a:hover { text-decoration:underline; }
  main.wrap { padding-top:2rem; padding-bottom:3rem; }
  h1 { font-size:1.85rem; margin:0 0 .75rem; line-height:1.25; }
  .lede { font-size:1.05rem; color:var(--muted); line-height:1.55; margin:0 0 1.5rem; max-width:38rem; }
  .cta { display:flex; flex-wrap:wrap; gap:.75rem; margin:0 0 2rem; }
  .cta a { display:inline-block; padding:.7rem 1.1rem; border-radius:8px; font-weight:600; text-decoration:none; font-size:.95rem; }
  .cta .primary { background:var(--accent); color:#fff; }
  .cta .secondary { background:var(--card); color:var(--ink); border:1px solid var(--line); }
  section { margin:1.75rem 0; }
  section h2 { font-size:1.15rem; margin:0 0 .5rem; }
  section p, section li { color:var(--muted); line-height:1.5; margin:.35rem 0; }
  section a { color:var(--accent); }
  code { font-size:.9em; background:#f0f0f0; padding:.1em .35em; border-radius:4px; }
  pre { overflow:auto; background:#f0f0f0; padding:.75rem 1rem; border-radius:8px; font-size:.85rem; }
  ul.docs { list-style:none; padding:0; margin:.5rem 0 0; }
  ul.docs li { margin:.4rem 0; }
</style>
</head>
<body>
<header>
  <div class="wrap">
    <div class="brand"><a href="/">Dad Joke</a></div>
    <nav>{{.NavHTML}}</nav>
  </div>
</header>
<main class="wrap">
  <h1>Dad Joke</h1>
  <p class="lede">Open-source parental control for Windows. A small hardened agent on the PC enforces native Windows limits; you manage machines, policies, and usage by talking to the AI assistant you already use — or via the HTTP API. Run the control plane yourself, or use a hosted deployment of the same software.</p>
  <div class="cta">
    {{if .ShowSignupCTA}}
    <a class="primary" href="/oauth/signup">Create parent account</a>
    <a class="secondary" href="/account/login">Sign in</a>
    {{else}}
    <a class="primary" href="/account/login">Sign in</a>
    {{end}}
    <a class="secondary" href="/account/tokens">Account tokens</a>
  </div>

  <section>
    <h2>Install an assistant plugin</h2>
    <p>Claude Code marketplace packages live in the <a href="https://github.com/barzoj/dad-joke-plugins">barzoj/dad-joke-plugins</a> repository:</p>
    <pre>claude plugin marketplace add barzoj/dad-joke-plugins
claude plugin install dad-joke@dad-joke-plugins</pre>
    <p>Or connect any remote-MCP client to this server’s <code>/mcp</code> endpoint (OAuth when configured).</p>
  </section>

  <section>
    <h2>Install the Windows agent</h2>
    <p>Portable binary via winget (enrollment is a separate elevated <code>install</code> step):</p>
    <pre>winget install --id Barzoj.DadJoke</pre>
    <p>Or download <code>dad-joke-windows-amd64.exe</code> from the <a href="https://github.com/barzoj/dad-joke/releases/latest">latest GitHub Release</a>.</p>
  </section>

  <section>
    <h2>Source and docs</h2>
    <ul class="docs">
      <li><a href="https://github.com/barzoj/dad-joke">GitHub repository</a></li>
      <li><a href="/privacy">Privacy</a></li>
      <li><a href="/safety">Safety</a></li>
      <li><a href="/faq">FAQ</a></li>
      <li><a href="/pricing">Pricing</a></li>
    </ul>
  </section>
</main>
</body>
</html>`))

func renderLanding(allowSignupCTA bool) ([]byte, error) {
	var buf bytes.Buffer
	err := landingTmpl.Execute(&buf, landingView{
		ShowSignupCTA: allowSignupCTA,
		NavHTML:       navHTML(allowSignupCTA),
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
