//go:build e2e && linux

package linux_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

type e2eTokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
}

func e2eResource(base string) string {
	return strings.TrimRight(base, "/") + "/mcp"
}

func decodeJSONMap(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("json decode: %v body=%s", err, body)
	}
	return m
}

func oauthErrorCode(t *testing.T, body string) string {
	t.Helper()
	m := decodeJSONMap(t, body)
	if e, _ := m["error"].(string); e != "" {
		return e
	}
	if e, _ := m["code"].(string); e != "" {
		return e
	}
	t.Fatalf("missing error/code in %s", body)
	return ""
}

func completeAuthCodeE2E(t *testing.T, base, clientID, redir, challenge, email, pass, state string) (code, loc string) {
	t.Helper()
	c := cookieClient()
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), state)
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if !strings.Contains(loginBody, "Dad Joke") {
		t.Fatalf("login page missing brand: %s", loginBody)
	}
	csrf := htmlFormValue(loginBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on login form")
	}
	post, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	postBody := readBody(t, post)
	if post.StatusCode != http.StatusFound {
		t.Fatalf("authorize post status=%d body=%s", post.StatusCode, postBody)
	}
	loc = post.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	wantRedir, err := url.Parse(redir)
	if err != nil {
		t.Fatal(err)
	}
	if lu.Scheme != wantRedir.Scheme || lu.Host != wantRedir.Host || lu.EscapedPath() != wantRedir.EscapedPath() {
		t.Fatalf("code Location must land on redirect_uri=%q (scheme/host/path) got %q", redir, loc)
	}
	code = lu.Query().Get("code")
	if code == "" {
		t.Fatalf("code redirect missing code: %s", loc)
	}
	if state != "" && lu.Query().Get("state") != state {
		t.Fatalf("code redirect state=%q want %q loc=%s", lu.Query().Get("state"), state, loc)
	}
	if state == "" && lu.Query().Get("state") != "" {
		t.Fatalf("code redirect invented state: %s", loc)
	}
	// RFC 9207: every authorization response includes iss equal to the AS issuer.
	issVals := lu.Query()["iss"]
	if len(issVals) != 1 || issVals[0] != base {
		t.Fatalf("code redirect iss=%v want exactly [%q] loc=%s", issVals, base, loc)
	}
	return code, loc
}

func exchangeCodeE2E(t *testing.T, base, clientID, redir, code, verifier string) e2eTokenPair {
	t.Helper()
	resp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
		"resource": {e2eResource(base)},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("token status=%d body=%s", resp.StatusCode, body)
	}
	var tokens e2eTokenPair
	if err := json.Unmarshal([]byte(body), &tokens); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tokens.AccessToken, "dj_oat_") {
		t.Fatalf("access prefix: %q", tokens.AccessToken)
	}
	if !strings.HasPrefix(tokens.RefreshToken, "dj_ort_") {
		t.Fatalf("refresh prefix: %q", tokens.RefreshToken)
	}
	return tokens
}

func bearerGET(t *testing.T, url, bearer string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, readBody(t, resp)
}

func bearerPOST(t *testing.T, url, bearer string, body io.Reader, contentType string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	hdr := resp.Header.Clone()
	return resp.StatusCode, hdr, readBody(t, resp)
}

// TestE2E_OAuth_Metadata covers protected-resource and authorization-server
// discovery against the live server (issuer/resource match PublicBaseURL).
func TestE2E_OAuth_Metadata(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	as, err := http.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	asBody := readBody(t, as)
	if as.StatusCode != 200 {
		t.Fatalf("AS metadata status=%d body=%s", as.StatusCode, asBody)
	}
	meta := decodeJSONMap(t, asBody)
	if meta["issuer"] != base {
		t.Fatalf("issuer=%v want %s", meta["issuer"], base)
	}
	if meta["authorization_endpoint"] != base+"/oauth/authorize" {
		t.Fatalf("authorization_endpoint=%v", meta["authorization_endpoint"])
	}
	if meta["token_endpoint"] != base+"/oauth/token" {
		t.Fatalf("token_endpoint=%v", meta["token_endpoint"])
	}
	if meta["registration_endpoint"] != base+"/oauth/register" {
		t.Fatalf("registration_endpoint=%v", meta["registration_endpoint"])
	}
	methods, _ := meta["code_challenge_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("code_challenge_methods_supported=%v", methods)
	}
	issFlag, ok := meta["authorization_response_iss_parameter_supported"].(bool)
	if !ok || !issFlag {
		t.Fatalf("authorization_response_iss_parameter_supported=%v want true", meta["authorization_response_iss_parameter_supported"])
	}
	cimdFlag, ok := meta["client_id_metadata_document_supported"].(bool)
	if !ok || !cimdFlag {
		t.Fatalf("client_id_metadata_document_supported=%v want true", meta["client_id_metadata_document_supported"])
	}

	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
	} {
		prm, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		prmBody := readBody(t, prm)
		if prm.StatusCode != 200 {
			t.Fatalf("%s status=%d body=%s", path, prm.StatusCode, prmBody)
		}
		pr := decodeJSONMap(t, prmBody)
		if pr["resource"] != e2eResource(base) {
			t.Fatalf("%s resource=%v want %s", path, pr["resource"], e2eResource(base))
		}
		servers, _ := pr["authorization_servers"].([]any)
		if len(servers) != 1 || servers[0] != base {
			t.Fatalf("%s authorization_servers=%v", path, servers)
		}
	}
}

// TestE2E_OAuth_DCR covers valid registration, invalid redirect_uri, and oversized fields.
func TestE2E_OAuth_DCR(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)
	redir := "http://127.0.0.1:39101/callback"

	okBody := `{"redirect_uris":[` + jsonQuote(redir) + `],"client_name":"e2e-dcr","token_endpoint_auth_method":"none"}`
	ok, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(okBody))
	if err != nil {
		t.Fatal(err)
	}
	okRaw := readBody(t, ok)
	if ok.StatusCode != http.StatusCreated {
		t.Fatalf("valid DCR status=%d body=%s", ok.StatusCode, okRaw)
	}
	reg := decodeJSONMap(t, okRaw)
	if reg["client_id"] == nil || reg["client_id"] == "" {
		t.Fatalf("missing client_id: %s", okRaw)
	}
	uris, _ := reg["redirect_uris"].([]any)
	if len(uris) != 1 || uris[0] != redir {
		t.Fatalf("redirect_uris=%v", uris)
	}

	badRedir := `{"redirect_uris":["http://evil.example/cb"],"client_name":"bad","token_endpoint_auth_method":"none"}`
	bad, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(badRedir))
	if err != nil {
		t.Fatal(err)
	}
	badRaw := readBody(t, bad)
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid redirect status=%d body=%s", bad.StatusCode, badRaw)
	}
	if oauthErrorCode(t, badRaw) != "invalid_redirect_uri" {
		t.Fatalf("invalid redirect error=%s body=%s", oauthErrorCode(t, badRaw), badRaw)
	}

	longName := strings.Repeat("n", 200)
	over, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(
		`{"redirect_uris":[`+jsonQuote(redir)+`],"client_name":`+jsonQuote(longName)+`,"token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	overRaw := readBody(t, over)
	if over.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized name status=%d body=%s", over.StatusCode, overRaw)
	}
	if oauthErrorCode(t, overRaw) != "invalid_client_metadata" {
		t.Fatalf("oversized name error=%s body=%s", oauthErrorCode(t, overRaw), overRaw)
	}

	longURI := "http://127.0.0.1:39101/" + strings.Repeat("p", 2100)
	overURI, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(
		`{"redirect_uris":[`+jsonQuote(longURI)+`],"client_name":"x","token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	overURIRaw := readBody(t, overURI)
	if overURI.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized redirect_uri status=%d body=%s", overURI.StatusCode, overURIRaw)
	}
	if oauthErrorCode(t, overURIRaw) != "invalid_redirect_uri" {
		t.Fatalf("oversized redirect_uri error=%s body=%s", oauthErrorCode(t, overURIRaw), overURIRaw)
	}
}

// TestE2E_OAuth_AuthorizeNegatives covers missing/unknown client_id, redirect
// mismatch, missing/plain PKCE, and bad/missing state landings.
func TestE2E_OAuth_AuthorizeNegatives(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)
	redir := "http://127.0.0.1:39102/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	resource := e2eResource(base)
	c := cookieClient()

	// Missing client_id → clear JSON error (no open redirect).
	miss, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	missBody := readBody(t, miss)
	if miss.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing client_id status=%d body=%s", miss.StatusCode, missBody)
	}
	if !strings.Contains(missBody, "client_id") {
		t.Fatalf("missing client_id unclear: %s", missBody)
	}
	if miss.Header.Get("Location") != "" {
		t.Fatalf("missing client_id must not redirect: %s", miss.Header.Get("Location"))
	}

	// Unknown client_id → JSON error, no redirect.
	unk, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {uuid.NewString()},
		"redirect_uri": {redir}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	unkBody := readBody(t, unk)
	if unk.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown client_id status=%d body=%s", unk.StatusCode, unkBody)
	}
	if oauthErrorCode(t, unkBody) != "invalid_client" && !strings.Contains(strings.ToLower(unkBody), "unknown") {
		t.Fatalf("unknown client_id body=%s", unkBody)
	}
	if unk.Header.Get("Location") != "" {
		t.Fatalf("unknown client must not redirect: %s", unk.Header.Get("Location"))
	}

	// Redirect URI mismatch → JSON error (untrusted URI must not receive a redirect).
	badRedir, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri":   {"http://127.0.0.1:1/evil"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	badRedirBody := readBody(t, badRedir)
	if badRedir.StatusCode != http.StatusBadRequest {
		t.Fatalf("redirect mismatch status=%d body=%s", badRedir.StatusCode, badRedirBody)
	}
	if !strings.Contains(strings.ToLower(badRedirBody), "redirect") {
		t.Fatalf("redirect mismatch unclear: %s", badRedirBody)
	}
	if badRedir.Header.Get("Location") != "" {
		t.Fatalf("redirect mismatch must not Location-redirect: %s", badRedir.Header.Get("Location"))
	}

	// Plain PKCE → error redirect to registered redirect_uri.
	plain, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"plain"},
		"resource": {resource}, "state": {"plain-state"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, plain)
	if plain.StatusCode != http.StatusFound {
		t.Fatalf("plain PKCE status=%d", plain.StatusCode)
	}
	plainLoc := plain.Header.Get("Location")
	pu, err := url.Parse(plainLoc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plainLoc, redir) {
		t.Fatalf("plain PKCE Location must land on redirect_uri: %s", plainLoc)
	}
	if pu.Query().Get("error") == "" {
		t.Fatalf("plain PKCE missing error=: %s", plainLoc)
	}
	if pu.Query().Get("state") != "plain-state" {
		t.Fatalf("plain PKCE dropped state: %s", plainLoc)
	}
	if pu.Query().Get("iss") != base {
		t.Fatalf("plain PKCE missing iss=%q want %q loc=%s", pu.Query().Get("iss"), base, plainLoc)
	}

	// Missing PKCE challenge → error redirect.
	missing, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge_method": {"S256"}, "resource": {resource}, "state": {"miss-pkce"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, missing)
	if missing.StatusCode != http.StatusFound {
		t.Fatalf("missing PKCE status=%d", missing.StatusCode)
	}
	missLoc := missing.Header.Get("Location")
	mu, err := url.Parse(missLoc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(missLoc, redir) || mu.Query().Get("error") == "" {
		t.Fatalf("missing PKCE Location=%s", missLoc)
	}
	if mu.Query().Get("state") != "miss-pkce" {
		t.Fatalf("missing PKCE dropped state: %s", missLoc)
	}
	if mu.Query().Get("iss") != base {
		t.Fatalf("missing PKCE iss=%q want %q loc=%s", mu.Query().Get("iss"), base, missLoc)
	}

	// Missing state: still lands on HTML login (state is client CSRF, not AS-required).
	noState, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	noStateBody := readBody(t, noState)
	if noState.StatusCode != 200 {
		t.Fatalf("missing state status=%d body=%s", noState.StatusCode, noStateBody)
	}
	assertHTMLNotJSONError(t, noState.StatusCode, noStateBody)
	if htmlFormValue(noStateBody, "state") != "" {
		t.Fatalf("login form invented state: %s", noStateBody)
	}

	// Bad (empty) state with PKCE failure must not invent a state on the error Location.
	badState, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"plain"},
		"resource": {resource}, "state": {""},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, badState)
	if badState.StatusCode != http.StatusFound {
		t.Fatalf("empty state+plain status=%d", badState.StatusCode)
	}
	bsLoc := badState.Header.Get("Location")
	bsu, err := url.Parse(bsLoc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(bsLoc, redir) || bsu.Query().Get("error") == "" {
		t.Fatalf("empty state+plain Location=%s", bsLoc)
	}
	if bsu.Query().Get("state") != "" {
		t.Fatalf("empty state must not appear on error Location: %s", bsLoc)
	}
	if bsu.Query().Get("iss") != base {
		t.Fatalf("empty state+plain iss=%q want %q loc=%s", bsu.Query().Get("iss"), base, bsLoc)
	}
}

// TestE2E_OAuth_LoginNegatives covers wrong password / unknown email (same page)
// and CSRF missing/mismatch rejection.
func TestE2E_OAuth_LoginNegatives(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "login-neg-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39103/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), "login-neg")

	c := cookieClient()
	g1, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1 := readBody(t, g1)
	if g1.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", g1.StatusCode, b1)
	}
	csrf := htmlFormValue(b1, "csrf")

	wrongPass, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email}, "password": {"wrong-password"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	wrongBody := readBody(t, wrongPass)
	assertHTMLNotJSONError(t, wrongPass.StatusCode, wrongBody)
	if wrongPass.StatusCode != 200 {
		t.Fatalf("wrong password status=%d body=%s", wrongPass.StatusCode, wrongBody)
	}
	if !strings.Contains(wrongBody, "invalid email or password") {
		t.Fatalf("wrong password missing shared error: %s", wrongBody)
	}
	if htmlFormValue(wrongBody, "client_id") != clientID || htmlFormValue(wrongBody, "state") != "login-neg" {
		t.Fatalf("wrong password dropped OAuth params: %s", wrongBody)
	}
	signupHref := hrefFor(wrongBody, "No account? Sign up")
	if signupHref == "" || !strings.Contains(signupHref, "client_id=") {
		t.Fatalf("wrong password page missing signup href with params: %s", wrongBody)
	}

	csrf2 := htmlFormValue(wrongBody, "csrf")
	unkEmail, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {csrf2}, "email": {"nobody-" + uuid.NewString()[:8] + "@example.com"}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	unkBody := readBody(t, unkEmail)
	assertHTMLNotJSONError(t, unkEmail.StatusCode, unkBody)
	if unkEmail.StatusCode != 200 {
		t.Fatalf("unknown email status=%d body=%s", unkEmail.StatusCode, unkBody)
	}
	if !strings.Contains(unkBody, "invalid email or password") {
		t.Fatalf("unknown email must show same error page: %s", unkBody)
	}
	if htmlFormValue(unkBody, "client_id") != clientID {
		t.Fatalf("unknown email dropped OAuth params: %s", unkBody)
	}

	// CSRF mismatch
	csrf3 := htmlFormValue(unkBody, "csrf")
	badCSRF, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {"not-" + csrf3}, "email": {email}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	badCSRFBody := readBody(t, badCSRF)
	if badCSRF.StatusCode != http.StatusBadRequest {
		t.Fatalf("csrf mismatch status=%d body=%s", badCSRF.StatusCode, badCSRFBody)
	}
	if !strings.Contains(strings.ToLower(badCSRFBody), "csrf") {
		t.Fatalf("csrf mismatch unclear: %s", badCSRFBody)
	}
	if badCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf mismatch must not redirect: %s", badCSRF.Header.Get("Location"))
	}

	// CSRF missing
	missCSRF, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"email": {email}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	missCSRFBody := readBody(t, missCSRF)
	if missCSRF.StatusCode != http.StatusBadRequest {
		t.Fatalf("csrf missing status=%d body=%s", missCSRF.StatusCode, missCSRFBody)
	}
	if !strings.Contains(strings.ToLower(missCSRFBody), "csrf") {
		t.Fatalf("csrf missing unclear: %s", missCSRFBody)
	}
	if missCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf missing must not redirect: %s", missCSRF.Header.Get("Location"))
	}
}

// TestE2E_OAuth_AuthorizeStatePassThrough covers successful authorize with
// tampered/special-character state: Location carries exactly the client-posted
// state (unchanged/unomitted), so a mismatched state is client-detectable.
func TestE2E_OAuth_AuthorizeStatePassThrough(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "state-pass-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39109/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	resource := e2eResource(base)

	// Special characters that exercise URL encoding round-trip on Location.
	initialState := "initial-state-" + uuid.NewString()[:8]
	postedState := `tampered/state?x=1&y=2 +plus%25enc "quotes"`

	c := cookieClient()
	authQ := authorizeQueryValues(clientID, redir, challenge, resource, initialState)
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if htmlFormValue(loginBody, "state") != initialState {
		t.Fatalf("login form state=%q want initial %q", htmlFormValue(loginBody, "state"), initialState)
	}
	csrf := htmlFormValue(loginBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	// POST with a different (tampered) state than the authorize query / form seed.
	postQ := mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email}, "password": {pass},
		"state": {postedState},
	})
	authPost, err := c.PostForm(base+"/oauth/authorize", postQ)
	if err != nil {
		t.Fatal(err)
	}
	authBody := readBody(t, authPost)
	if authPost.StatusCode != http.StatusFound {
		t.Fatalf("authorize post status=%d body=%s", authPost.StatusCode, authBody)
	}
	loc := authPost.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc, redir) {
		t.Fatalf("code Location must land on redirect_uri=%q got %q", redir, loc)
	}
	gotState := lu.Query().Get("state")
	if gotState != postedState {
		t.Fatalf("Location state=%q want exactly posted %q (must not alter/omit); loc=%s", gotState, postedState, loc)
	}
	if gotState == initialState {
		t.Fatalf("Location echoed initial query state instead of posted tampered state: %s", loc)
	}
	if lu.Query().Get("code") == "" {
		t.Fatalf("code redirect missing code: %s", loc)
	}

	// Client-side: expected session state still matches the original authorize
	// query; echoed Location state differs → mismatch is detectable.
	clientExpectedState := initialState
	if gotState == clientExpectedState {
		t.Fatal("client expected state unexpectedly equals tampered Location state")
	}
	if gotState != postedState {
		t.Fatalf("client cannot rely on pass-through: got=%q posted=%q", gotState, postedState)
	}
}

// TestE2E_OAuth_HappyPathConnect covers authorize → login → code → token → MCP,
// refresh rotation, refresh reuse family revoke, token negatives, PAT alongside,
// and logout revoking OAuth access.
func TestE2E_OAuth_HappyPathConnect(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "oauth-happy-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	session := registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39104/callback"
	clientID := e2eRegisterClient(t, base, redir)
	otherClient := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "happy-state-" + uuid.NewString()[:8]

	code, loc := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state)
	lu, _ := url.Parse(loc)
	if lu.Query().Get("code") != code || lu.Query().Get("state") != state {
		t.Fatalf("code Location assertions failed: %s", loc)
	}

	tokens := exchangeCodeE2E(t, base, clientID, redir, code, verifier)

	// MCP tool call with OAuth access.
	mcpSession := mcpConnect(t, base, tokens.AccessToken)
	res := callTool(t, mcpSession, "list_machines", map[string]any{})
	decoded := decodeToolJSON(t, res)
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("list_machines want object, got %T", decoded)
	}
	machines, ok := m["machines"].([]any)
	if !ok || machines == nil {
		t.Fatalf("list_machines machines missing/null: %#v", m)
	}

	// Wrong verifier on a fresh code.
	codeBadPKCE, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state+"-pkce")
	badPKCE, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {codeBadPKCE}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badPKCEBody := readBody(t, badPKCE)
	if badPKCE.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong verifier status=%d body=%s", badPKCE.StatusCode, badPKCEBody)
	}
	if oauthErrorCode(t, badPKCEBody) != "invalid_grant" {
		t.Fatalf("wrong verifier error=%s body=%s", oauthErrorCode(t, badPKCEBody), badPKCEBody)
	}

	// Wrong client on token.
	codeWrongClient, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state+"-client")
	wrongClient, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {codeWrongClient}, "redirect_uri": {redir},
		"client_id": {otherClient}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongClientBody := readBody(t, wrongClient)
	if wrongClient.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong client status=%d body=%s", wrongClient.StatusCode, wrongClientBody)
	}
	if oauthErrorCode(t, wrongClientBody) != "invalid_grant" {
		t.Fatalf("wrong client error=%s body=%s", oauthErrorCode(t, wrongClientBody), wrongClientBody)
	}

	// Reused code revokes the family issued on first exchange.
	codeReuse, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state+"-reuse")
	first := exchangeCodeE2E(t, base, clientID, redir, codeReuse, verifier)
	replay, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {codeReuse}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	replayBody := readBody(t, replay)
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("reused code status=%d body=%s", replay.StatusCode, replayBody)
	}
	if oauthErrorCode(t, replayBody) != "invalid_grant" {
		t.Fatalf("reused code error=%s body=%s", oauthErrorCode(t, replayBody), replayBody)
	}
	meCode, _ := bearerGET(t, base+"/v1/auth/me", first.AccessToken)
	if meCode != http.StatusUnauthorized {
		t.Fatalf("access after code replay want 401 got %d", meCode)
	}

	// Refresh rotation.
	rot, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	rotBody := readBody(t, rot)
	if rot.StatusCode != 200 {
		t.Fatalf("refresh rotate status=%d body=%s", rot.StatusCode, rotBody)
	}
	var second e2eTokenPair
	if err := json.Unmarshal([]byte(rotBody), &second); err != nil {
		t.Fatal(err)
	}
	if second.AccessToken == "" || second.RefreshToken == "" || second.RefreshToken == tokens.RefreshToken {
		t.Fatalf("rotation did not issue new refresh: %#v", second)
	}
	meOK, meRaw := bearerGET(t, base+"/v1/auth/me", second.AccessToken)
	if meOK != 200 {
		t.Fatalf("rotated access me status=%d body=%s", meOK, meRaw)
	}

	// Refresh reuse revokes the rotated family.
	reuse, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	reuseBody := readBody(t, reuse)
	if reuse.StatusCode != http.StatusBadRequest {
		t.Fatalf("refresh reuse status=%d body=%s", reuse.StatusCode, reuseBody)
	}
	if oauthErrorCode(t, reuseBody) != "invalid_grant" {
		t.Fatalf("refresh reuse error=%s body=%s", oauthErrorCode(t, reuseBody), reuseBody)
	}
	meDead, _ := bearerGET(t, base+"/v1/auth/me", second.AccessToken)
	if meDead != http.StatusUnauthorized {
		t.Fatalf("family after refresh reuse want 401 got %d", meDead)
	}

	// PAT still works next to OAuth.
	pat := issuePAT(t, base, session)
	patSession := mcpConnect(t, base, pat)
	patRes := callTool(t, patSession, "list_machines", map[string]any{})
	_ = decodeToolJSON(t, patRes)

	unauthCode, unauthHdr, _ := bearerPOST(t, base+"/mcp", "", strings.NewReader(`{}`), "application/json")
	if unauthCode != http.StatusUnauthorized {
		t.Fatalf("unauth mcp want 401 got %d", unauthCode)
	}
	if !strings.Contains(unauthHdr.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("WWW-Authenticate=%q", unauthHdr.Get("WWW-Authenticate"))
	}

	// Fresh grant then logout revokes OAuth access.
	codeLogout, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, state+"-logout")
	logoutTok := exchangeCodeE2E(t, base, clientID, redir, codeLogout, verifier)
	logoutCode, _, logoutBody := bearerPOST(t, base+"/v1/auth/logout", logoutTok.AccessToken, nil, "")
	if logoutCode != http.StatusNoContent && logoutCode != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", logoutCode, logoutBody)
	}
	afterLogout, _ := bearerGET(t, base+"/v1/auth/me", logoutTok.AccessToken)
	if afterLogout != http.StatusUnauthorized {
		t.Fatalf("oauth access after logout want 401 got %d", afterLogout)
	}
}

// TestE2E_OAuth_CrossTenantIsolation ensures an OAuth token only sees its tenant.
func TestE2E_OAuth_CrossTenantIsolation(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	emailA := "tenant-a-" + uuid.NewString()[:8] + "@example.com"
	emailB := "tenant-b-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, emailA, pass, "tenant-a-"+uuid.NewString()[:8])
	sessionB := registerLogin(t, base, emailB, pass, "tenant-b-"+uuid.NewString()[:8])

	meCode, meRaw := bearerGET(t, base+"/v1/auth/me", sessionB)
	if meCode != 200 {
		t.Fatalf("me B status=%d body=%s", meCode, meRaw)
	}
	meB := decodeJSONMap(t, meRaw)
	tenantB, _ := meB["tenant_id"].(string)
	if tenantB == "" {
		t.Fatalf("missing tenant_id: %s", meRaw)
	}
	machineBID := uuid.NewString()
	if err := st.Machines().Upsert(context.Background(), &store.Machine{
		ID: machineBID, TenantID: tenantB, Hostname: "e2e-b-host",
	}); err != nil {
		t.Fatal(err)
	}

	redir := "http://127.0.0.1:39105/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)

	codeA, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, emailA, pass, "iso-a")
	tokA := exchangeCodeE2E(t, base, clientID, redir, codeA, verifier)
	codeB, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, emailB, pass, "iso-b")
	tokB := exchangeCodeE2E(t, base, clientID, redir, codeB, verifier)

	meACode, meARaw := bearerGET(t, base+"/v1/auth/me", tokA.AccessToken)
	meBCode, meBRaw := bearerGET(t, base+"/v1/auth/me", tokB.AccessToken)
	if meACode != 200 || meBCode != 200 {
		t.Fatalf("me via oauth: A=%d B=%d", meACode, meBCode)
	}
	outA := decodeJSONMap(t, meARaw)
	outB := decodeJSONMap(t, meBRaw)
	if outA["email"] == outB["email"] || outA["tenant_id"] == outB["tenant_id"] {
		t.Fatalf("expected distinct tenants: %#v %#v", outA, outB)
	}

	sessA := mcpConnect(t, base, tokA.AccessToken)
	sessB := mcpConnect(t, base, tokB.AccessToken)
	listA := decodeToolJSON(t, callTool(t, sessA, "list_machines", map[string]any{})).(map[string]any)
	listB := decodeToolJSON(t, callTool(t, sessB, "list_machines", map[string]any{})).(map[string]any)
	machinesA, _ := listA["machines"].([]any)
	machinesB, _ := listB["machines"].([]any)
	if len(machinesA) != 0 {
		t.Fatalf("tenant A must not see B machines: %#v", machinesA)
	}
	if len(machinesB) != 1 {
		t.Fatalf("tenant B machines=%#v", machinesB)
	}
	row, _ := machinesB[0].(map[string]any)
	if row["machine_id"] != machineBID {
		t.Fatalf("tenant B machine_id=%v want %s", row["machine_id"], machineBID)
	}
}

// TestE2E_OAuth_DisabledWithoutPublicBaseURL covers OAuth off when base URL empty.
func TestE2E_OAuth_DisabledWithoutPublicBaseURL(t *testing.T) {
	st := openStore(t)
	base := startLiveServer(t, st)

	as, err := http.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	asBody := readBody(t, as)
	if as.StatusCode != http.StatusNotFound {
		t.Fatalf("AS metadata status=%d want 404 body=%s", as.StatusCode, asBody)
	}

	reg, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(
		`{"redirect_uris":["http://127.0.0.1:1/cb"],"token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	regBody := readBody(t, reg)
	if reg.StatusCode != http.StatusNotFound {
		t.Fatalf("DCR status=%d want 404 body=%s", reg.StatusCode, regBody)
	}

	auth, err := http.Get(base + "/oauth/authorize")
	if err != nil {
		t.Fatal(err)
	}
	authBody := readBody(t, auth)
	if auth.StatusCode != http.StatusNotFound {
		t.Fatalf("authorize status=%d want 404 body=%s", auth.StatusCode, authBody)
	}

	// PAT/session auth still works with OAuth disabled.
	email := "oauth-off-" + uuid.NewString()[:8] + "@example.com"
	session := registerLogin(t, base, email, "password123", "tenant-"+uuid.NewString()[:8])
	pat := issuePAT(t, base, session)
	sess := mcpConnect(t, base, pat)
	_ = decodeToolJSON(t, callTool(t, sess, "list_machines", map[string]any{}))
}

// TestE2E_OAuth_SignupEnabledContinuesAuthorize covers signup link on login,
// success continuing to consent/code redirect, and landing assertions.
func TestE2E_OAuth_SignupEnabledContinuesAuthorize(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	redir := "http://127.0.0.1:39106/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "signup-cont-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), state)

	c := cookieClient()
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("login status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	signupHref := hrefFor(loginBody, "No account? Sign up")
	if signupHref == "" {
		t.Fatalf("missing signup link: %s", loginBody)
	}
	if !strings.Contains(signupHref, "/oauth/signup?") || !strings.Contains(signupHref, "client_id=") {
		t.Fatalf("signup href missing OAuth params: %q", signupHref)
	}

	signupURL := signupHref
	if strings.HasPrefix(signupHref, "/") {
		signupURL = base + signupHref
	}
	s1, err := c.Get(signupURL)
	if err != nil {
		t.Fatal(err)
	}
	sBody := readBody(t, s1)
	if s1.StatusCode != 200 {
		t.Fatalf("signup get status=%d body=%s", s1.StatusCode, sBody)
	}
	assertHTMLNotJSONError(t, s1.StatusCode, sBody)
	if htmlFormValue(sBody, "client_id") != clientID || htmlFormValue(sBody, "state") != state {
		t.Fatalf("signup form dropped OAuth params: %s", sBody)
	}
	back := hrefFor(sBody, "Already have an account? Sign in")
	if back == "" || hasBareOAuthAuthorizeTarget(sBody) {
		t.Fatalf("signup back link landing bad: href=%q body=%s", back, sBody)
	}
	csrf := htmlFormValue(sBody, "csrf")
	email := "signup-cont-" + uuid.NewString()[:8] + "@example.com"
	s2, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email},
		"password": {"password123"}, "password_confirm": {"password123"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	s2Body := readBody(t, s2)
	if s2.StatusCode != http.StatusFound {
		t.Fatalf("signup post status=%d body=%s", s2.StatusCode, s2Body)
	}
	loc := s2.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc, redir) {
		t.Fatalf("signup continue Location=%s want prefix %s", loc, redir)
	}
	code := lu.Query().Get("code")
	if code == "" || lu.Query().Get("state") != state {
		t.Fatalf("signup continue loc=%s", loc)
	}
	tokens := exchangeCodeE2E(t, base, clientID, redir, code, verifier)
	mcpSession := mcpConnect(t, base, tokens.AccessToken)
	_ = decodeToolJSON(t, callTool(t, mcpSession, "list_machines", map[string]any{}))
}

// TestE2E_OAuth_SignupDisabledFailClosed covers ALLOW_SIGNUP off.
func TestE2E_OAuth_SignupDisabledFailClosed(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	off := false
	base := startLiveServerOAuthCfg(t, st, rec, nil, &server.Config{AllowSignup: &off})

	redir := "http://127.0.0.1:39107/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), "disabled")

	c := cookieClient()
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("login status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if hrefFor(loginBody, "No account? Sign up") != "" || strings.Contains(loginBody, "/oauth/signup") {
		t.Fatalf("signup link must be hidden when disabled: %s", loginBody)
	}

	getResp, err := c.Get(base + "/oauth/signup?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	getBody := readBody(t, getResp)
	if getResp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET signup status=%d want 403 body=%s", getResp.StatusCode, getBody)
	}
	assertHTMLNotJSONError(t, getResp.StatusCode, getBody)
	if !strings.Contains(strings.ToLower(getBody), "disabled") {
		t.Fatalf("GET signup unclear: %s", getBody)
	}

	postResp, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {"x"}, "email": {"blocked-" + uuid.NewString()[:8] + "@example.com"},
		"password": {"password123"}, "password_confirm": {"password123"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	postBody := readBody(t, postResp)
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST signup status=%d want 403 body=%s", postResp.StatusCode, postBody)
	}
	if !strings.Contains(strings.ToLower(postBody), "disabled") {
		t.Fatalf("POST signup unclear: %s", postBody)
	}
}

// TestE2E_OAuth_SignupNegatives covers mismatch/weak/invalid/duplicate/CSRF
// landings; validation errors re-render with OAuth params kept.
func TestE2E_OAuth_SignupNegatives(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	redir := "http://127.0.0.1:39108/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	state := "signup-neg-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), state)

	c := cookieClient()
	g1, err := c.Get(base + "/oauth/signup?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1 := readBody(t, g1)
	if g1.StatusCode != 200 {
		t.Fatalf("signup get status=%d body=%s", g1.StatusCode, b1)
	}
	csrf := htmlFormValue(b1, "csrf")

	assertKeepsParams := func(t *testing.T, body string) {
		t.Helper()
		if htmlFormValue(body, "client_id") != clientID {
			t.Fatalf("dropped client_id: %s", body)
		}
		if htmlFormValue(body, "state") != state {
			t.Fatalf("dropped state: %s", body)
		}
		if htmlFormValue(body, "redirect_uri") != redir {
			t.Fatalf("dropped redirect_uri: %s", body)
		}
		back := hrefFor(body, "Already have an account? Sign in")
		if back == "" || hasBareOAuthAuthorizeTarget(body) {
			t.Fatalf("back link landing bad: %q body=%s", back, body)
		}
		if !strings.Contains(back, "client_id=") || !strings.Contains(back, "state=") {
			t.Fatalf("back link dropped params: %q", back)
		}
	}

	// Password mismatch
	mm, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {"mm-" + uuid.NewString()[:8] + "@example.com"},
		"password": {"password123"}, "password_confirm": {"password999"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	mmBody := readBody(t, mm)
	assertHTMLNotJSONError(t, mm.StatusCode, mmBody)
	if mm.StatusCode != 200 || !strings.Contains(strings.ToLower(mmBody), "match") {
		t.Fatalf("mismatch status=%d body=%s", mm.StatusCode, mmBody)
	}
	assertKeepsParams(t, mmBody)

	// Weak password
	csrf = htmlFormValue(mmBody, "csrf")
	weak, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {"weak-" + uuid.NewString()[:8] + "@example.com"},
		"password": {"short"}, "password_confirm": {"short"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	weakBody := readBody(t, weak)
	assertHTMLNotJSONError(t, weak.StatusCode, weakBody)
	if weak.StatusCode != 200 || !strings.Contains(strings.ToLower(weakBody), "short") {
		t.Fatalf("weak password status=%d body=%s", weak.StatusCode, weakBody)
	}
	assertKeepsParams(t, weakBody)

	// Invalid email
	csrf = htmlFormValue(weakBody, "csrf")
	inv, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {"not-an-email"},
		"password": {"password123"}, "password_confirm": {"password123"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	invBody := readBody(t, inv)
	assertHTMLNotJSONError(t, inv.StatusCode, invBody)
	if inv.StatusCode != 200 || !strings.Contains(strings.ToLower(invBody), "email") {
		t.Fatalf("invalid email status=%d body=%s", inv.StatusCode, invBody)
	}
	assertKeepsParams(t, invBody)

	// Duplicate email
	dupEmail := "dup-" + uuid.NewString()[:8] + "@example.com"
	_ = registerLogin(t, base, dupEmail, "password123", "tenant-"+uuid.NewString()[:8])
	csrf = htmlFormValue(invBody, "csrf")
	dup, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {dupEmail},
		"password": {"password123"}, "password_confirm": {"password123"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	dupBody := readBody(t, dup)
	assertHTMLNotJSONError(t, dup.StatusCode, dupBody)
	if dup.StatusCode != 200 || !strings.Contains(dupBody, "email already registered") {
		t.Fatalf("duplicate status=%d body=%s", dup.StatusCode, dupBody)
	}
	assertKeepsParams(t, dupBody)

	// CSRF mismatch / missing → rejected (JSON), no account created.
	csrf = htmlFormValue(dupBody, "csrf")
	badEmail := "csrf-" + uuid.NewString()[:8] + "@example.com"
	badPass := "password123"
	badCSRF, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {"not-the-cookie"}, "email": {badEmail},
		"password": {badPass}, "password_confirm": {badPass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	badCSRFBody := readBody(t, badCSRF)
	if badCSRF.StatusCode != http.StatusBadRequest {
		t.Fatalf("csrf mismatch status=%d body=%s", badCSRF.StatusCode, badCSRFBody)
	}
	if !strings.Contains(strings.ToLower(badCSRFBody), "csrf") {
		t.Fatalf("csrf mismatch unclear: %s", badCSRFBody)
	}
	if badCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf mismatch must not redirect: %s", badCSRF.Header.Get("Location"))
	}
	loginCode, loginBody := loginAPI(t, base, badEmail, badPass)
	if loginCode == http.StatusOK || loginCode == http.StatusCreated {
		t.Fatalf("csrf mismatch must not create account; login status=%d body=%s", loginCode, loginBody)
	}

	missEmail := "csrf-miss-" + uuid.NewString()[:8] + "@example.com"
	missCSRF, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"email": {missEmail}, "password": {badPass}, "password_confirm": {badPass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	missCSRFBody := readBody(t, missCSRF)
	if missCSRF.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(missCSRFBody), "csrf") {
		t.Fatalf("csrf missing status=%d body=%s", missCSRF.StatusCode, missCSRFBody)
	}
	if missCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf missing must not redirect: %s", missCSRF.Header.Get("Location"))
	}
	missLoginCode, missLoginBody := loginAPI(t, base, missEmail, badPass)
	if missLoginCode == http.StatusOK || missLoginCode == http.StatusCreated {
		t.Fatalf("csrf missing must not create account; login status=%d body=%s", missLoginCode, missLoginBody)
	}
}
