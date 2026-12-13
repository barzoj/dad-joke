package publicsite_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/publicsite"
)

func TestMount_LandingAndDocs(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{AllowSignup: true, OAuthEnabled: true}); err != nil {
		t.Fatal(err)
	}

	res := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, res)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "text/html") {
		t.Fatalf("Content-Type=%q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("Cache-Control=%q", cc)
	}
	body := rec.Body.String()
	for _, needle := range []string{
		"<h1>Dad Joke</h1>",
		`href="/oauth/signup"`,
		`href="/account/login"`,
		`href="/privacy"`,
		`href="/safety"`,
		`href="/faq"`,
		`href="/pricing"`,
		"barzoj/dad-joke-plugins",
		"winget install --id Barzoj.DadJoke",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("landing missing %q", needle)
		}
	}

	cases := []struct {
		path   string
		needle string
	}{
		{"/privacy", "Who operates the data"},
		{"/safety", "Child session and agent privileges"},
		{"/faq", "What is Dad Joke?"},
		{"/pricing", "No published price list"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, w.Code)
		}
		if !strings.Contains(w.Body.String(), tc.needle) {
			t.Fatalf("GET %s missing %q", tc.path, tc.needle)
		}
	}
}

func TestMount_SignupDisabledHidesCTA(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{AllowSignup: false, OAuthEnabled: true}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if strings.Contains(body, "/oauth/signup") {
		t.Fatalf("signup CTA must be hidden when AllowSignup=false: %s", body)
	}
	if !strings.Contains(body, `href="/account/login"`) {
		t.Fatal("expected sign-in link when signup disabled")
	}
}

func TestMount_OAuthOffHidesSignupCTA(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{AllowSignup: true, OAuthEnabled: false}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(rec.Body.String(), "/oauth/signup") {
		t.Fatal("signup CTA must be hidden when OAuth is off")
	}
}

func TestMount_TrailingSlashRedirect(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/privacy/?ref=directory", nil))
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status=%d want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/privacy?ref=directory" {
		t.Fatalf("Location=%q", loc)
	}

	// Subpaths under /privacy/ must stay 404 (exact /{$} match only).
	miss := httptest.NewRecorder()
	mux.ServeHTTP(miss, httptest.NewRequest(http.MethodGet, "/privacy/missing", nil))
	if miss.Code != http.StatusNotFound {
		t.Fatalf("GET /privacy/missing status=%d want 404", miss.Code)
	}
}

func TestMount_NonGET(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{}); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/", nil)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s / status=%d want 405", method, rec.Code)
		}
	}
}

func TestMount_HEAD(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	if err := publicsite.Mount(mux, publicsite.Config{AllowSignup: true, OAuthEnabled: true}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD / status=%d", rec.Code)
	}
	if !strings.HasPrefix(strings.ToLower(rec.Header().Get("Content-Type")), "text/html") {
		t.Fatalf("Content-Type=%q", rec.Header().Get("Content-Type"))
	}
	// Body may be empty for HEAD depending on ResponseRecorder; ensure no panic.
	_, _ = io.ReadAll(rec.Result().Body)
}

func TestRewriteMarkdownLinks(t *testing.T) {
	t.Parallel()
	in := `See [Safety](SAFETY.md) and [model](docs/SECURITY_MODEL.md#x).`
	out := publicsite.RewriteMarkdownLinks(in)
	if !strings.Contains(out, "](/safety)") {
		t.Fatalf("SAFETY.md not rewritten: %s", out)
	}
	if !strings.Contains(out, "github.com/barzoj/dad-joke/blob/main/docs/SECURITY_MODEL.md#x") {
		t.Fatalf("docs link not rewritten: %s", out)
	}
}

func TestMarkdownToHTML_NeutralizesXSS(t *testing.T) {
	t.Parallel()
	md := strings.Join([]string{
		`Hello <script>alert(1)</script> world`,
		`<img src=x onerror=alert(1)>`,
		`<a href="javascript:alert(1)">click</a>`,
		`[js](javascript:alert(1))`,
		`[data](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)`,
		`[ok](https://example.com/safe)`,
		`[rel](/privacy)`,
		`[mail](mailto:ops@example.com)`,
		`## Safe heading`,
	}, "\n\n")
	out := string(publicsite.MarkdownToHTML(md))
	lower := strings.ToLower(out)

	for _, bad := range []string{
		"<script",
		"</script",
		"javascript:",
		"data:text/html",
		"onerror=",
		"onclick=",
	} {
		if strings.Contains(lower, bad) {
			t.Fatalf("output still contains %q:\n%s", bad, out)
		}
	}
	// Safe links remain real anchors.
	for _, want := range []string{
		`href="https://example.com/safe"`,
		`href="/privacy"`,
		`href="mailto:ops@example.com"`,
		`id="safe-heading"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("safe markup missing %q:\n%s", want, out)
		}
	}
}

func TestRewriteMarkdownLinks_RejectsUnsafeSchemes(t *testing.T) {
	t.Parallel()
	out := publicsite.RewriteMarkdownLinks(`[x](javascript:alert(1)) [y](data:text/html,hi) [z](vbscript:msgbox(1))`)
	for _, bad := range []string{"javascript:", "data:", "vbscript:"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Fatalf("rewriter left %q in %q", bad, out)
		}
	}
	if !strings.Contains(out, "](#)") {
		t.Fatalf("expected unsafe targets rewritten to #, got %q", out)
	}
}

func TestSameOriginHrefs(t *testing.T) {
	t.Parallel()
	html := `<a href="/privacy">p</a><a href="https://example.com/x">e</a><a href="/faq#top">f</a>`
	got := publicsite.SameOriginHrefs(html)
	want := map[string]bool{"/privacy": true, "/faq": true}
	if len(got) != 2 {
		t.Fatalf("got %#v", got)
	}
	for _, h := range got {
		if !want[h] {
			t.Fatalf("unexpected %q in %#v", h, got)
		}
	}
}
