package publicsite

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"

	"github.com/russross/blackfriday/v2"
)

// GitHubBlobBase is the blob URL prefix for repo-relative links that are not
// served as HTML on this process (docs/, LICENSE, README anchors, etc.).
const GitHubBlobBase = "https://github.com/barzoj/dad-joke/blob/main/"

var (
	mdLinkRe = regexp.MustCompile(`\]\(([^)]+)\)`)
	servedMD = map[string]string{
		"PRIVACY.md": PathPrivacy,
		"SAFETY.md":  PathSafety,
		"FAQ.md":     PathFAQ,
		"PRICING.md": PathPricing,
	}
)

// RewriteMarkdownLinks maps repo-relative markdown targets to HTML routes or
// GitHub blob URLs so rendered pages stay navigable without a second prose copy.
func RewriteMarkdownLinks(md string) string {
	return mdLinkRe.ReplaceAllStringFunc(md, func(m string) string {
		inner := m[2 : len(m)-1] // strip ]( … )
		target, title := splitMDTarget(inner)
		rewritten := rewriteTarget(target)
		if title != "" {
			return "](" + rewritten + " " + title + ")"
		}
		return "](" + rewritten + ")"
	})
}

func splitMDTarget(inner string) (target, title string) {
	inner = strings.TrimSpace(inner)
	if i := strings.IndexByte(inner, ' '); i >= 0 {
		return strings.TrimSpace(inner[:i]), strings.TrimSpace(inner[i+1:])
	}
	if i := strings.IndexByte(inner, '\t'); i >= 0 {
		return strings.TrimSpace(inner[:i]), strings.TrimSpace(inner[i+1:])
	}
	return inner, ""
}

func rewriteTarget(target string) string {
	if target == "" || strings.HasPrefix(target, "#") {
		return target
	}
	if disallowedMarkdownScheme(target) {
		// Defense in depth: never leave javascript:/data:/… for the renderer.
		return "#"
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") ||
		strings.HasPrefix(target, "mailto:") {
		return target
	}
	path, frag, hasFrag := strings.Cut(target, "#")
	path = strings.TrimPrefix(path, "./")
	if path == "" && hasFrag {
		return "#" + frag
	}
	if mapped, ok := servedMD[path]; ok {
		if hasFrag {
			return mapped + "#" + frag
		}
		return mapped
	}
	// Repo-relative docs / license / readme → GitHub (not served by this binary).
	if path == "LICENSE" || path == "README.md" || strings.HasPrefix(path, "docs/") ||
		strings.HasPrefix(path, "deploy/") || path == "AGENTS.md" || path == "SECURITY.md" {
		out := GitHubBlobBase + path
		if hasFrag {
			out += "#" + frag
		}
		return out
	}
	return target
}

// disallowedMarkdownScheme reports link targets that must not become hrefs
// (javascript:, data:, vbscript:). Relative paths and http(s)/mailto are fine.
func disallowedMarkdownScheme(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	for _, p := range []string{"javascript:", "data:", "vbscript:"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// MarkdownToHTML renders markdown to an HTML fragment.
// Source is embedded repo markdown only; the renderer uses SkipHTML + Safelink
// so raw tags and unsafe schemes cannot become executable markup.
func MarkdownToHTML(md string) template.HTML {
	rewritten := RewriteMarkdownLinks(md)
	ext := blackfriday.CommonExtensions | blackfriday.AutoHeadingIDs
	flags := blackfriday.CommonHTMLFlags | blackfriday.SkipHTML | blackfriday.Safelink
	renderer := blackfriday.NewHTMLRenderer(blackfriday.HTMLRendererParameters{Flags: flags})
	out := blackfriday.Run([]byte(rewritten), blackfriday.WithExtensions(ext), blackfriday.WithRenderer(renderer))
	// #nosec G203 -- embed-only markdown; SkipHTML+Safelink strip raw HTML and unsafe hrefs
	return template.HTML(out)
}

type pageView struct {
	Title   string
	NavHTML template.HTML
	Body    template.HTML
}

var pageChrome = template.Must(template.New("public-page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — Dad Joke</title>
<style>
  :root { color-scheme: light; --ink:#1a1a1a; --muted:#5a5a5a; --line:#d0d0d0; --bg:#f7f5f1; --card:#fff; --accent:#0b5fff; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background: radial-gradient(1200px 600px at 10% -10%, #e8eefc, transparent), var(--bg); color:var(--ink); min-height:100vh; }
  header { border-bottom:1px solid var(--line); background:rgba(255,255,255,.85); backdrop-filter: blur(6px); }
  .wrap { max-width:720px; margin:0 auto; padding:1rem 1.25rem; }
  .brand { font-weight:700; letter-spacing:.02em; font-size:1.1rem; }
  .brand a { color:inherit; text-decoration:none; }
  nav { display:flex; flex-wrap:wrap; gap:.75rem 1.1rem; margin-top:.65rem; font-size:.9rem; }
  nav a { color:var(--accent); text-decoration:none; }
  nav a:hover { text-decoration:underline; }
  main.wrap { padding-top:1.5rem; padding-bottom:3rem; }
  article { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.5rem 1.6rem; box-shadow:0 8px 30px rgba(0,0,0,.05); }
  article h1 { margin-top:0; font-size:1.75rem; }
  article h2 { margin-top:1.6rem; font-size:1.25rem; }
  article p, article li { line-height:1.55; color:var(--ink); }
  article a { color:var(--accent); }
  article table { border-collapse:collapse; width:100%; margin:1rem 0; font-size:.92rem; }
  article th, article td { border:1px solid var(--line); padding:.45rem .55rem; text-align:left; vertical-align:top; }
  article code { font-size:.9em; background:#f0f0f0; padding:.1em .3em; border-radius:4px; }
  article pre { overflow:auto; background:#f0f0f0; padding:.75rem 1rem; border-radius:8px; }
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
  <article>{{.Body}}</article>
</main>
</body>
</html>`))

func navHTML(allowSignupCTA bool) template.HTML {
	var b strings.Builder
	b.WriteString(`<a href="/">Overview</a>`)
	b.WriteString(`<a href="/privacy">Privacy</a>`)
	b.WriteString(`<a href="/safety">Safety</a>`)
	b.WriteString(`<a href="/faq">FAQ</a>`)
	b.WriteString(`<a href="/pricing">Pricing</a>`)
	b.WriteString(`<a href="/account/login">Sign in</a>`)
	if allowSignupCTA {
		b.WriteString(`<a href="/oauth/signup">Sign up</a>`)
	}
	b.WriteString(`<a href="/account/tokens">Account tokens</a>`)
	return template.HTML(b.String()) // #nosec G203 -- fixed navigation markup, not request input
}

func renderDocHTML(title string, md []byte, allowSignupCTA bool) ([]byte, error) {
	var buf bytes.Buffer
	err := pageChrome.Execute(&buf, pageView{
		Title:   title,
		NavHTML: navHTML(allowSignupCTA),
		Body:    MarkdownToHTML(string(md)),
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func titleFromMarkdown(md []byte) string {
	for _, line := range strings.Split(string(md), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# "))
		}
	}
	return "Dad Joke"
}
