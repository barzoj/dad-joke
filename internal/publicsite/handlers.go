package publicsite

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/barzoj/dad-joke"
)

// Config controls which CTAs appear on public HTML pages.
type Config struct {
	// AllowSignup gates the signup CTA. Combined with OAuthEnabled: signup
	// links are shown only when both are true (otherwise /oauth/signup is
	// 403 or 404 — never linked).
	AllowSignup bool
	// OAuthEnabled reports whether OAuth HTML routes are mounted.
	OAuthEnabled bool
}

// Pages serves the landing page and markdown-backed HTML docs.
type Pages struct {
	showSignupCTA bool
	landing       []byte
	docs          map[string][]byte // path → HTML
}

// New builds Pages from embedded markdown. Call Mount to register routes.
func New(cfg Config) (*Pages, error) {
	showSignup := cfg.AllowSignup && cfg.OAuthEnabled
	landing, err := renderLanding(showSignup)
	if err != nil {
		return nil, err
	}
	docs := make(map[string][]byte, len(DocRoutes()))
	for _, r := range DocRoutes() {
		raw, err := fs.ReadFile(docpages.FS, r.File)
		if err != nil {
			return nil, err
		}
		title := titleFromMarkdown(raw)
		html, err := renderDocHTML(title, raw, showSignup)
		if err != nil {
			return nil, err
		}
		docs[r.Path] = html
	}
	return &Pages{
		showSignupCTA: showSignup,
		landing:       landing,
		docs:          docs,
	}, nil
}

// ShowSignupCTA reports whether signup links are present in rendered HTML.
func (p *Pages) ShowSignupCTA() bool {
	return p != nil && p.showSignupCTA
}

const cacheControlPublic = "public, max-age=300"

func writeHTML(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", cacheControlPublic)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (p *Pages) handleLanding(w http.ResponseWriter, _ *http.Request) {
	writeHTML(w, http.StatusOK, p.landing)
}

func (p *Pages) handleDoc(path string) http.HandlerFunc {
	body := p.docs[path]
	return func(w http.ResponseWriter, _ *http.Request) {
		writeHTML(w, http.StatusOK, body)
	}
}

func redirectCanonical(target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		loc := target
		if q := r.URL.RawQuery; q != "" {
			loc = target + "?" + q
		}
		// Relative Location only; target is a fixed DocRoutes path.
		http.Redirect(w, r, loc, http.StatusMovedPermanently) // #nosec G710 -- allowlisted relative path
	}
}

// Mount registers public HTML routes on mux. Uses GET /{$} so "/" does not
// shadow /mcp, /oauth/*, /.well-known/*, /healthz, /account/*, or /v1/*.
func Mount(mux *http.ServeMux, cfg Config) error {
	if mux == nil {
		return nil
	}
	p, err := New(cfg)
	if err != nil {
		return err
	}
	mux.HandleFunc("GET /{$}", p.handleLanding)
	for _, r := range DocRoutes() {
		mux.HandleFunc("GET "+r.Path, p.handleDoc(r.Path))
		// Exact trailing slash only (/privacy/{$}); subpaths stay 404.
		mux.HandleFunc("GET "+r.Path+"/{$}", redirectCanonical(r.Path))
	}
	return nil
}

// SameOriginHrefs returns absolute-path hrefs from an HTML document (for crawl tests).
func SameOriginHrefs(html string) []string {
	const marker = `href="`
	seen := map[string]struct{}{}
	var out []string
	rest := html
	for {
		i := strings.Index(rest, marker)
		if i < 0 {
			break
		}
		rest = rest[i+len(marker):]
		end := strings.IndexByte(rest, '"')
		if end < 0 {
			break
		}
		href := rest[:end]
		rest = rest[end+1:]
		if href == "" || strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") ||
			strings.HasPrefix(href, "mailto:") || strings.HasPrefix(href, "#") {
			continue
		}
		if !strings.HasPrefix(href, "/") {
			continue
		}
		// Drop fragments for fetch.
		path := href
		if j := strings.IndexByte(path, '#'); j >= 0 {
			path = path[:j]
		}
		if path == "" {
			continue
		}
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		out = append(out, path)
	}
	return out
}
