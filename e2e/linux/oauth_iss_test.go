//go:build e2e && linux

package linux_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/google/uuid"
)

// assertAuthorizeRedirectIss checks RFC 9207: Location lands on redirect_uri,
// carries exactly one iss equal to the AS issuer (metadata issuer / PublicBaseURL),
// and preserves state when expected.
func assertAuthorizeRedirectIss(t *testing.T, loc, redirectURI, issuer, wantState string) *url.URL {
	t.Helper()
	if loc == "" {
		t.Fatal("missing Location")
	}
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location: %v loc=%s", err, loc)
	}
	if !strings.HasPrefix(loc, redirectURI) {
		t.Fatalf("Location must land on redirect_uri=%q got %q", redirectURI, loc)
	}
	issVals := lu.Query()["iss"]
	if len(issVals) != 1 {
		t.Fatalf("want exactly one iss query param, got %v loc=%s", issVals, loc)
	}
	if issVals[0] != issuer {
		t.Fatalf("iss=%q want issuer %q loc=%s", issVals[0], issuer, loc)
	}
	// Decoded value must equal issuer; RawQuery must URL-encode special chars.
	if !strings.Contains(lu.RawQuery, "iss=") {
		t.Fatalf("RawQuery missing iss=: %s", lu.RawQuery)
	}
	if strings.Contains(issuer, "://") && strings.Contains(lu.RawQuery, "iss=http://") {
		t.Fatalf("iss must be URL-encoded in Location RawQuery: %s", loc)
	}
	if wantState != "" && lu.Query().Get("state") != wantState {
		t.Fatalf("state=%q want %q loc=%s", lu.Query().Get("state"), wantState, loc)
	}
	if wantState == "" && lu.Query().Get("state") != "" {
		t.Fatalf("invented state on Location: %s", loc)
	}
	return lu
}

// TestE2E_OAuth_AuthorizationResponseIss covers RFC 9207 end-to-end: metadata
// flag + issuer equality, success code+PKCE Location iss, error redirects
// (access_denied / invalid_scope / PKCE) carrying iss, clients that ignore iss
// still completing token exchange, and encoding / state / no-duplicate edge cases.
func TestE2E_OAuth_AuthorizationResponseIss(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	// Metadata: flag true and issuer equals PublicBaseURL (listen origin).
	as, err := http.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	asBody := readBody(t, as)
	if as.StatusCode != 200 {
		t.Fatalf("AS metadata status=%d body=%s", as.StatusCode, asBody)
	}
	meta := decodeJSONMap(t, asBody)
	issuer, _ := meta["issuer"].(string)
	if issuer != base {
		t.Fatalf("issuer=%q want %q", issuer, base)
	}
	flag, ok := meta["authorization_response_iss_parameter_supported"].(bool)
	if !ok || !flag {
		t.Fatalf("authorization_response_iss_parameter_supported=%v want true", meta["authorization_response_iss_parameter_supported"])
	}

	email := "oauth-iss-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	// Success: full code + PKCE; Location carries iss; ignoring iss still exchanges.
	redir := "http://127.0.0.1:39120/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "iss-ok-" + uuid.NewString()[:8]
	code, loc := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state)
	lu := assertAuthorizeRedirectIss(t, loc, redir, issuer, state)
	if lu.Query().Get("code") != code || code == "" {
		t.Fatalf("success Location missing code: %s", loc)
	}
	// Client that does not inspect iss still completes token exchange + MCP.
	tokens := exchangeCodeE2E(t, base, clientID, redir, code, verifier)
	mcpSession := mcpConnect(t, base, tokens.AccessToken)
	res := callTool(t, mcpSession, "list_machines", map[string]any{})
	if decodeToolJSON(t, res) == nil {
		t.Fatal("list_machines empty after iss-ignored token exchange")
	}

	resource := e2eResource(base)
	c := cookieClient()

	// Denied consent → access_denied redirect with iss + preserved state.
	denyState := "iss-deny-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, resource, denyState)
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if !strings.Contains(loginBody, `name="decision"`) || !strings.Contains(loginBody, "Deny") {
		t.Fatalf("login page missing Deny control: %s", loginBody)
	}
	csrf := htmlFormValue(loginBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}
	denyPost, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "decision": {"deny"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, denyPost)
	if denyPost.StatusCode != http.StatusFound {
		t.Fatalf("deny status=%d", denyPost.StatusCode)
	}
	denyLoc := denyPost.Header.Get("Location")
	denyU := assertAuthorizeRedirectIss(t, denyLoc, redir, issuer, denyState)
	if denyU.Query().Get("error") != "access_denied" {
		t.Fatalf("deny error=%q want access_denied loc=%s", denyU.Query().Get("error"), denyLoc)
	}
	if denyU.Query().Get("code") != "" {
		t.Fatalf("deny must not issue code: %s", denyLoc)
	}

	// invalid_scope → error redirect with iss + state.
	scopeState := "iss-scope-" + uuid.NewString()[:8]
	badScope, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource}, "scope": {"mcp admin"}, "state": {scopeState},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, badScope)
	if badScope.StatusCode != http.StatusFound {
		t.Fatalf("invalid_scope status=%d", badScope.StatusCode)
	}
	scopeLoc := badScope.Header.Get("Location")
	scopeU := assertAuthorizeRedirectIss(t, scopeLoc, redir, issuer, scopeState)
	if scopeU.Query().Get("error") != "invalid_scope" {
		t.Fatalf("scope error=%q want invalid_scope loc=%s", scopeU.Query().Get("error"), scopeLoc)
	}

	// Existing PKCE error redirect also carries iss (every authorization response).
	plainState := "iss-plain-" + uuid.NewString()[:8]
	plain, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"plain"},
		"resource": {resource}, "state": {plainState},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, plain)
	if plain.StatusCode != http.StatusFound {
		t.Fatalf("plain PKCE status=%d", plain.StatusCode)
	}
	plainLoc := plain.Header.Get("Location")
	plainU := assertAuthorizeRedirectIss(t, plainLoc, redir, issuer, plainState)
	if plainU.Query().Get("error") == "" {
		t.Fatalf("plain PKCE missing error: %s", plainLoc)
	}

	// Edge: registered redirect_uri already has iss=attacker — AS overwrites; no duplicate.
	redirWithIss := "http://127.0.0.1:39121/callback?iss=attacker&keep=1"
	clientDup := e2eRegisterClient(t, base, redirWithIss)
	dupState := "iss-dup-" + uuid.NewString()[:8]
	dupCode, dupLoc := completeAuthCodeE2E(t, base, clientDup, redirWithIss, challenge, email, pass, dupState)
	dupU := assertAuthorizeRedirectIss(t, dupLoc, "http://127.0.0.1:39121/callback", issuer, dupState)
	if dupU.Query().Get("keep") != "1" {
		t.Fatalf("pre-existing redirect query keep= dropped: %s", dupLoc)
	}
	if dupU.Query().Get("code") != dupCode || dupCode == "" {
		t.Fatalf("dup-iss Location missing code: %s", dupLoc)
	}
	if strings.Count(dupLoc, "iss=") != 1 {
		t.Fatalf("duplicate iss= in Location: %s", dupLoc)
	}

	// Edge: issuer includes host:port; Location query encodes it; decoded equals metadata issuer.
	// (PublicBaseURL is origin-only — path rejected — so encoding coverage is scheme/host/port.)
	if !strings.Contains(issuer, ":") {
		t.Fatalf("expected issuer with port for encoding check, got %q", issuer)
	}
	encIss := url.QueryEscape(issuer)
	if !strings.Contains(dupU.RawQuery, "iss="+encIss) && dupU.Query().Get("iss") != issuer {
		t.Fatalf("iss encoding mismatch: raw=%q issuer=%q", dupU.RawQuery, issuer)
	}
}
