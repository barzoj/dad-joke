//go:build e2e && linux

package linux_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/publicsite"
	"github.com/barzoj/dad-joke/internal/server"
)

func TestE2E_PublicLanding_CrawlAndDocs(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	follow := &http.Client{} // follows redirects for crawl final status

	res, err := follow.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	landing := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", res.StatusCode, landing)
	}
	assertHTMLNotJSONError(t, res.StatusCode, landing)
	ct := res.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "text/html") {
		t.Fatalf("Content-Type=%q", ct)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("Cache-Control=%q want public, max-age=300", cc)
	}
	assertContainsAll(t, landing, "landing",
		"<h1>Dad Joke</h1>",
		"Open-source parental control for Windows",
		`href="/oauth/signup"`,
		`href="/account/login"`,
		`href="/privacy"`,
		`href="/safety"`,
		`href="/faq"`,
		`href="/pricing"`,
		"barzoj/dad-joke-plugins",
		"winget install --id Barzoj.DadJoke",
	)

	// Crawl every same-origin landing link to a final 200 (follow redirects).
	for _, path := range publicsite.SameOriginHrefs(landing) {
		u := base + path
		r, err := follow.Get(u)
		if err != nil {
			t.Fatalf("crawl %s: %v", path, err)
		}
		body := readBody(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("crawl %s final status=%d body=%s", path, r.StatusCode, body)
		}
	}

	docCases := []struct {
		path   string
		needle string
	}{
		{"/privacy", "Who operates the data"},
		{"/safety", "Child session and agent privileges"},
		{"/faq", "What is Dad Joke?"},
		{"/pricing", "No published price list"},
	}
	for _, tc := range docCases {
		r, err := follow.Get(base + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, r.StatusCode)
		}
		assertHTMLNotJSONError(t, r.StatusCode, body)
		if !strings.Contains(body, tc.needle) {
			t.Fatalf("GET %s missing distinctive content %q", tc.path, tc.needle)
		}
	}

	// Negative / edge: HEAD, non-GET, trailing slash, unknown path.
	headReq, err := http.NewRequest(http.MethodHead, base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	headRes, err := follow.Do(headReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, headRes.Body)
	_ = headRes.Body.Close()
	if headRes.StatusCode != http.StatusOK {
		t.Fatalf("HEAD / status=%d", headRes.StatusCode)
	}
	if !strings.HasPrefix(strings.ToLower(headRes.Header.Get("Content-Type")), "text/html") {
		t.Fatalf("HEAD Content-Type=%q", headRes.Header.Get("Content-Type"))
	}

	postRes, err := follow.PostForm(base+"/", url.Values{"x": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, postRes)
	if postRes.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status=%d want 405", postRes.StatusCode)
	}

	slash, err := http.NewRequest(http.MethodGet, base+"/privacy/", nil)
	if err != nil {
		t.Fatal(err)
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	slashRes, err := noFollow.Do(slash)
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, slashRes)
	if slashRes.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("GET /privacy/ status=%d want 301", slashRes.StatusCode)
	}
	if loc := slashRes.Header.Get("Location"); loc != "/privacy" {
		t.Fatalf("Location=%q", loc)
	}

	unk, err := follow.Get(base + "/no-such-public-page-" + t.Name())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, unk)
	if unk.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status=%d want 404", unk.StatusCode)
	}

	// Regression: existing surfaces unchanged.
	hz, err := follow.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	hzBody := readBody(t, hz)
	if hz.StatusCode != http.StatusOK || !strings.Contains(hzBody, `"status":"ok"`) {
		t.Fatalf("healthz=%d %s", hz.StatusCode, hzBody)
	}

	as, err := follow.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	asBody := readBody(t, as)
	if as.StatusCode != http.StatusOK || !strings.Contains(asBody, `"issuer"`) {
		t.Fatalf("AS metadata=%d %s", as.StatusCode, asBody)
	}

	auth, err := follow.Get(base + "/oauth/authorize")
	if err != nil {
		t.Fatal(err)
	}
	authBody := readBody(t, auth)
	// Missing required query → still an OAuth handler response (not landing HTML).
	if auth.StatusCode == http.StatusOK && strings.Contains(authBody, "<h1>Dad Joke</h1>") &&
		strings.Contains(authBody, "Create parent account") {
		t.Fatalf("/oauth/authorize must not be shadowed by landing: %s", authBody)
	}
	if auth.StatusCode == http.StatusNotFound {
		t.Fatalf("/oauth/authorize unexpectedly 404")
	}

	mcpReq, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpRes, err := follow.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody := readBody(t, mcpRes)
	// Unauthenticated MCP must not become landing HTML.
	if strings.Contains(mcpBody, "<h1>Dad Joke</h1>") && strings.Contains(mcpBody, "winget install") {
		t.Fatalf("/mcp shadowed by landing: %s", mcpBody)
	}
	if mcpRes.StatusCode == http.StatusOK && strings.Contains(mcpBody, "Open-source parental control") {
		t.Fatalf("/mcp returned landing HTML")
	}
}

func TestE2E_PublicLanding_SignupDisabled(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	off := false
	base := startLiveServerOAuthCfg(t, st, rec, nil, &server.Config{AllowSignup: &off})

	follow := &http.Client{}
	res, err := follow.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", res.StatusCode)
	}
	if strings.Contains(body, "/oauth/signup") {
		t.Fatalf("signup link must be absent when ALLOW_SIGNUP=false: %s", body)
	}
	if !strings.Contains(body, `href="/account/login"`) {
		t.Fatalf("expected sign-in CTA: %s", body)
	}
	for _, path := range publicsite.SameOriginHrefs(body) {
		r, err := follow.Get(base + path)
		if err != nil {
			t.Fatalf("crawl %s: %v", path, err)
		}
		b := readBody(t, r)
		if r.StatusCode == http.StatusNotFound || r.StatusCode == http.StatusForbidden {
			t.Fatalf("landing link %s → %d (no dead 404/403 links) body=%s", path, r.StatusCode, b)
		}
		if r.StatusCode != http.StatusOK {
			t.Fatalf("crawl %s final status=%d body=%s", path, r.StatusCode, b)
		}
	}
}
