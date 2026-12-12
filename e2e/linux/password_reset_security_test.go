//go:build e2e && linux

package linux_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/google/uuid"
)

func issueAgentToken(t *testing.T, base, session string) string {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/agent-tokens", session, map[string]any{
		"name": "e2e-agent",
	})
	if code != http.StatusCreated {
		t.Fatalf("create agent-token: %d %s", code, raw)
	}
	var created struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "dj_agt_") {
		t.Fatalf("agent prefix: %q", created.Token)
	}
	return created.Token
}

func requestPasswordResetJSON(t *testing.T, base, email string) (int, string) {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": email,
	})
	return code, string(raw)
}

func confirmPasswordResetJSON(t *testing.T, base, token, pass string) (int, string) {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": token, "password": pass, "password_confirm": pass,
	})
	return code, string(raw)
}

func postForgotHTML(t *testing.T, c *http.Client, base, email string, authQ url.Values) (status int, location, body string) {
	t.Helper()
	path := base + "/oauth/forgot-password"
	if len(authQ) > 0 {
		path += "?" + authQ.Encode()
	}
	g, err := c.Get(path)
	if err != nil {
		t.Fatal(err)
	}
	getBody := readBody(t, g)
	if g.StatusCode != 200 {
		t.Fatalf("forgot get status=%d body=%s", g.StatusCode, getBody)
	}
	csrf := htmlFormValue(getBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on forgot form")
	}
	form := url.Values{"csrf": {csrf}, "email": {email}}
	if len(authQ) > 0 {
		form = mergeForm(authQ, form)
	}
	posted, err := c.PostForm(base+"/oauth/forgot-password", form)
	if err != nil {
		t.Fatal(err)
	}
	return posted.StatusCode, posted.Header.Get("Location"), readBody(t, posted)
}

func assertAuthErrorCode(t *testing.T, body, wantCode string) {
	t.Helper()
	m := decodeJSONMap(t, body)
	got, _ := m["code"].(string)
	if got != wantCode {
		t.Fatalf("error code=%q want %q body=%s", got, wantCode, body)
	}
}

func authorizeHTMLLogin(t *testing.T, base, clientID, redir, challenge, email, pass, state string) (int, string, string) {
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
	csrf := htmlFormValue(loginBody, "csrf")
	post, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, post)
	return post.StatusCode, post.Header.Get("Location"), body
}

func tamperToken(tok string) string {
	b := []byte(tok)
	if len(b) == 0 {
		return "tampered"
	}
	i := len(b) / 2
	if b[i] == 'a' {
		b[i] = 'b'
	} else {
		b[i] = 'a'
	}
	return string(b)
}

// TestE2E_PasswordReset_KnownUnknownSameResponse asserts anti-enumeration:
// known and unknown emails share the same HTML and JSON responses; unknown
// addresses never send mail.
func TestE2E_PasswordReset_KnownUnknownSameResponse(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	known := "reset-known-" + uuid.NewString()[:8] + "@example.com"
	unknown := "reset-unknown-" + uuid.NewString()[:8] + "@example.com"
	_ = registerLogin(t, base, known, "password123", "tenant-"+uuid.NewString()[:8])

	codeKnown, bodyKnown := requestPasswordResetJSON(t, base, known)
	codeUnknown, bodyUnknown := requestPasswordResetJSON(t, base, unknown)
	if codeKnown != 200 || codeUnknown != 200 {
		t.Fatalf("json status known=%d unknown=%d", codeKnown, codeUnknown)
	}
	if bodyKnown != bodyUnknown {
		t.Fatalf("json bodies must match known=%s unknown=%s", bodyKnown, bodyUnknown)
	}
	var ack map[string]any
	if err := json.Unmarshal([]byte(bodyKnown), &ack); err != nil || ack["ok"] != true {
		t.Fatalf("json ack=%s", bodyKnown)
	}
	if n := len(rec.Snapshot()); n != 1 {
		t.Fatalf("expected one email for known address, got %d", n)
	}

	c := cookieClient()
	statusKnown, locKnown, htmlKnown := postForgotHTML(t, c, base, known, nil)
	statusUnknown, locUnknown, htmlUnknown := postForgotHTML(t, c, base, unknown, nil)
	if statusKnown != statusUnknown {
		t.Fatalf("html status known=%d unknown=%d", statusKnown, statusUnknown)
	}
	if statusKnown != 200 {
		t.Fatalf("html status=%d (want 200) known body=%s", statusKnown, htmlKnown)
	}
	// Sent page is a 200 HTML body (no redirect); Location must match and be empty.
	if locKnown != locUnknown {
		t.Fatalf("html Location known=%q unknown=%q", locKnown, locUnknown)
	}
	if locKnown != "" {
		t.Fatalf("forgot-sent must not redirect: Location=%q", locKnown)
	}
	// handleForgotPost renders Sent with empty CSRF and no email echo, so the
	// two HTML bodies must be byte-identical (same bar as the JSON path above).
	if htmlKnown != htmlUnknown {
		t.Fatalf("html bodies must match known=%s unknown=%s", htmlKnown, htmlUnknown)
	}
	if !strings.Contains(htmlKnown, "reset link is on its way") {
		t.Fatalf("html sent copy missing: %s", htmlKnown)
	}
	if strings.Contains(htmlKnown, `role="alert"`) {
		t.Fatalf("sent page must not show an error alert: %s", htmlKnown)
	}
	if hasBareOAuthAuthorizeTarget(htmlKnown) {
		t.Fatalf("forgot-sent must not link bare authorize: %s", htmlKnown)
	}
	if n := len(rec.Snapshot()); n != 2 {
		t.Fatalf("second email only for second known request; got %d messages", n)
	}
}

// TestE2E_PasswordReset_DisabledWithoutMailer covers fail-closed HTML + JSON
// when delivery is not configured, and that login hides Forgot password?
func TestE2E_PasswordReset_DisabledWithoutMailer(t *testing.T) {
	st := openStore(t)
	base := startLiveServerOAuth(t, st, nil, nil)

	code, body := requestPasswordResetJSON(t, base, "x@example.com")
	if code != http.StatusForbidden {
		t.Fatalf("request status=%d body=%s", code, body)
	}
	assertAuthErrorCode(t, body, "forbidden")
	confirmCode, confirmBody := confirmPasswordResetJSON(t, base, "deadbeef", "password123")
	if confirmCode != http.StatusForbidden {
		t.Fatalf("confirm status=%d body=%s", confirmCode, confirmBody)
	}
	assertAuthErrorCode(t, confirmBody, "forbidden")

	forgot, err := http.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	forgotBody := readBody(t, forgot)
	if forgot.StatusCode != http.StatusForbidden {
		t.Fatalf("forgot GET status=%d body=%s", forgot.StatusCode, forgotBody)
	}
	assertHTMLNotJSONError(t, forgot.StatusCode, forgotBody)
	if !strings.Contains(strings.ToLower(forgotBody), "disabled") &&
		!strings.Contains(strings.ToLower(forgotBody), "not configured") {
		t.Fatalf("disabled page unclear: %s", forgotBody)
	}
	forgotPost, err := http.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {"x"}, "email": {"a@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	forgotPostBody := readBody(t, forgotPost)
	if forgotPost.StatusCode != http.StatusForbidden {
		t.Fatalf("forgot POST status=%d body=%s", forgotPost.StatusCode, forgotPostBody)
	}

	redir := "http://127.0.0.1:39994/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), "disabled-state")
	loginResp, err := http.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if strings.Contains(loginBody, "Forgot password") || strings.Contains(loginBody, "/oauth/forgot-password") {
		t.Fatalf("forgot link must be hidden when delivery disabled: %s", loginBody)
	}
}

// TestE2E_PasswordReset_CSRFRejected covers CSRF mismatch/missing on forgot
// and reset HTML forms (no redirect, no account change).
func TestE2E_PasswordReset_CSRFRejected(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "reset-csrf-" + uuid.NewString()[:8] + "@example.com"
	_ = registerLogin(t, base, email, "password123", "tenant-"+uuid.NewString()[:8])

	c := cookieClient()
	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1 := readBody(t, g1)
	csrf := htmlFormValue(b1, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	badForgot, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {"not-" + csrf}, "email": {email},
	})
	if err != nil {
		t.Fatal(err)
	}
	badForgotBody := readBody(t, badForgot)
	if badForgot.StatusCode != http.StatusBadRequest {
		t.Fatalf("forgot csrf mismatch status=%d body=%s", badForgot.StatusCode, badForgotBody)
	}
	if !strings.Contains(strings.ToLower(badForgotBody), "csrf") {
		t.Fatalf("forgot csrf mismatch unclear: %s", badForgotBody)
	}
	if badForgot.Header.Get("Location") != "" {
		t.Fatalf("forgot csrf mismatch must not redirect: %s", badForgot.Header.Get("Location"))
	}
	if len(rec.Snapshot()) != 0 {
		t.Fatal("csrf mismatch must not send mail")
	}

	missForgot, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"email": {email},
	})
	if err != nil {
		t.Fatal(err)
	}
	missForgotBody := readBody(t, missForgot)
	if missForgot.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(missForgotBody), "csrf") {
		t.Fatalf("forgot csrf missing status=%d body=%s", missForgot.StatusCode, missForgotBody)
	}
	if missForgot.Header.Get("Location") != "" {
		t.Fatalf("forgot csrf missing must not redirect")
	}

	// Valid forgot → email → reset form, then CSRF fail on reset.
	g2, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b2 := readBody(t, g2)
	csrf2 := htmlFormValue(b2, "csrf")
	okForgot, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {csrf2}, "email": {email},
	})
	if err != nil {
		t.Fatal(err)
	}
	okBody := readBody(t, okForgot)
	if okForgot.StatusCode != 200 || !strings.Contains(okBody, "reset link is on its way") {
		t.Fatalf("forgot post status=%d body=%s", okForgot.StatusCode, okBody)
	}
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected reset email")
	}
	tok := extractResetToken(t, msg.Body)
	resetLink := extractResetLink(t, msg.Body)

	r1, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	rb := readBody(t, r1)
	rcsrf := htmlFormValue(rb, "csrf")
	if rcsrf == "" {
		t.Fatal("missing reset csrf")
	}

	badReset, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"csrf": {"wrong"}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badResetBody := readBody(t, badReset)
	if badReset.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(badResetBody), "csrf") {
		t.Fatalf("reset csrf mismatch status=%d body=%s", badReset.StatusCode, badResetBody)
	}
	if badReset.Header.Get("Location") != "" {
		t.Fatalf("reset csrf mismatch must not redirect")
	}

	missReset, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"token": {tok}, "password": {"password456"}, "password_confirm": {"password456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	missResetBody := readBody(t, missReset)
	if missReset.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(missResetBody), "csrf") {
		t.Fatalf("reset csrf missing status=%d body=%s", missReset.StatusCode, missResetBody)
	}

	// Old password must still work — CSRF failures must not change credentials.
	oldCode, oldBody := loginAPI(t, base, email, "password123")
	if oldCode != http.StatusOK && oldCode != http.StatusCreated {
		t.Fatalf("password must be unchanged after csrf fails: %d %s", oldCode, oldBody)
	}
	newCode, _ := loginAPI(t, base, email, "password456")
	if newCode == http.StatusOK || newCode == http.StatusCreated {
		t.Fatalf("new password must not work after csrf-only posts: %d", newCode)
	}
}

// TestE2E_PasswordReset_TamperedTokenHTML covers a mutated valid-looking token
// on the HTML reset route (form error, not 500 / not JSON).
func TestE2E_PasswordReset_TamperedTokenHTML(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "reset-tamp-" + uuid.NewString()[:8] + "@example.com"
	_ = registerLogin(t, base, email, "password123", "tenant-"+uuid.NewString()[:8])

	c := cookieClient()
	_, _, sent := postForgotHTML(t, c, base, email, nil)
	if !strings.Contains(sent, "reset link is on its way") {
		t.Fatalf("forgot sent: %s", sent)
	}
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected email")
	}
	realTok := extractResetToken(t, msg.Body)
	badTok := tamperToken(realTok)
	if badTok == realTok {
		t.Fatal("tamper produced identical token")
	}

	redir := "http://127.0.0.1:39995/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), "tamp-state")

	invURL := base + "/oauth/reset-password?" + mergeForm(authQ, url.Values{"token": {badTok}}).Encode()
	invGet, err := c.Get(invURL)
	if err != nil {
		t.Fatal(err)
	}
	invGetBody := readBody(t, invGet)
	assertHTMLNotJSONError(t, invGet.StatusCode, invGetBody)
	icsrf := htmlFormValue(invGetBody, "csrf")
	invPost, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {icsrf}, "token": {badTok},
		"password": {"password999"}, "password_confirm": {"password999"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	invBody := readBody(t, invPost)
	assertHTMLNotJSONError(t, invPost.StatusCode, invBody)
	if invPost.StatusCode != 200 {
		t.Fatalf("tampered token status=%d body=%s", invPost.StatusCode, invBody)
	}
	if !strings.Contains(strings.ToLower(invBody), "invalid") && !strings.Contains(strings.ToLower(invBody), "expired") {
		t.Fatalf("tampered token missing form error: %s", invBody)
	}
	if htmlFormValue(invBody, "client_id") != clientID {
		t.Fatalf("tampered re-render dropped OAuth params: %s", invBody)
	}
	if hasMetaRefresh(invBody) || hasBareOAuthAuthorizeTarget(invBody) {
		t.Fatalf("tampered form must not meta-refresh / bare authorize: %s", invBody)
	}

	// Real token still works after tampered attempt.
	confirmCode, confirmBody := confirmPasswordResetJSON(t, base, realTok, "password456")
	if confirmCode != http.StatusNoContent {
		t.Fatalf("real token confirm status=%d body=%s", confirmCode, confirmBody)
	}
	newCode, newBody := loginAPI(t, base, email, "password456")
	if newCode != http.StatusOK && newCode != http.StatusCreated {
		t.Fatalf("new password login failed: %d %s", newCode, newBody)
	}
}

// TestE2E_PasswordReset_PostResetCredentials covers password change over HTML
// login + JSON login, and proves sessions / OAuth access+refresh issued before
// the reset are rejected while PAT and agent tokens keep working. Sibling reset
// tokens for the same user are dead after confirm.
func TestE2E_PasswordReset_PostResetCredentials(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "reset-sec-" + uuid.NewString()[:8] + "@example.com"
	oldPass := "password123"
	newPass := "password456"
	session := registerLogin(t, base, email, oldPass, "tenant-"+uuid.NewString()[:8])

	meBefore, meBeforeBody := bearerGET(t, base+"/v1/auth/me", session)
	if meBefore != 200 {
		t.Fatalf("session me before reset status=%d body=%s", meBefore, meBeforeBody)
	}

	pat := issuePAT(t, base, session)
	agentTok := issueAgentToken(t, base, session)
	patBefore, patBeforeBody := bearerGET(t, base+"/v1/machines", pat)
	if patBefore != 200 {
		t.Fatalf("PAT before reset status=%d body=%s", patBefore, patBeforeBody)
	}
	machineID := uuid.NewString()
	hbCode, hb := heartbeat(t, base, agentTok, machineID, 0)
	if hbCode != 200 {
		t.Fatalf("agent heartbeat before reset: %d %v", hbCode, hb)
	}

	redir := "http://127.0.0.1:39996/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "sec-state-" + uuid.NewString()[:8]
	code, loc := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, oldPass, state)
	if !strings.HasPrefix(loc, redir) {
		t.Fatalf("oauth code Location=%q", loc)
	}
	oauthTok := exchangeCodeE2E(t, base, clientID, redir, code, verifier)
	oatBefore, oatBeforeBody := bearerGET(t, base+"/v1/auth/me", oauthTok.AccessToken)
	if oatBefore != 200 {
		t.Fatalf("oauth access before reset status=%d body=%s", oatBefore, oatBeforeBody)
	}
	mcpBefore := mcpConnect(t, base, oauthTok.AccessToken)
	_ = decodeToolJSON(t, callTool(t, mcpBefore, "list_machines", map[string]any{}))

	// First outstanding reset token (will be replaced, then proven dead).
	code1, body1 := requestPasswordResetJSON(t, base, email)
	if code1 != 200 {
		t.Fatalf("first request status=%d body=%s", code1, body1)
	}
	msg1, ok := rec.Last()
	if !ok {
		t.Fatal("expected first reset email")
	}
	tokenA := extractResetToken(t, msg1.Body)

	// Second request replaces A; B is the live outstanding token.
	code2, body2 := requestPasswordResetJSON(t, base, email)
	if code2 != 200 {
		t.Fatalf("second request status=%d body=%s", code2, body2)
	}
	msg2, ok := rec.Last()
	if !ok {
		t.Fatal("expected second reset email")
	}
	tokenB := extractResetToken(t, msg2.Body)
	if tokenA == tokenB {
		t.Fatal("second request must mint a different token")
	}

	// A is already dead from ReplaceUnused; confirm must reject it.
	deadA, deadABody := confirmPasswordResetJSON(t, base, tokenA, newPass)
	if deadA != http.StatusBadRequest {
		t.Fatalf("replaced token A status=%d body=%s", deadA, deadABody)
	}
	assertAuthErrorCode(t, deadABody, "bad_request")
	if !strings.Contains(strings.ToLower(deadABody), "invalid") && !strings.Contains(strings.ToLower(deadABody), "expired") {
		t.Fatalf("replaced token A message: %s", deadABody)
	}

	confirmB, confirmBBody := confirmPasswordResetJSON(t, base, tokenB, newPass)
	if confirmB != http.StatusNoContent {
		t.Fatalf("confirm B status=%d body=%s", confirmB, confirmBBody)
	}

	// Reuse of B and any prior A stay dead after confirm.
	reuseB, reuseBBody := confirmPasswordResetJSON(t, base, tokenB, "password789")
	if reuseB != http.StatusBadRequest {
		t.Fatalf("reuse B status=%d body=%s", reuseB, reuseBBody)
	}
	assertAuthErrorCode(t, reuseBBody, "bad_request")
	reuseA, reuseABody := confirmPasswordResetJSON(t, base, tokenA, "password789")
	if reuseA != http.StatusBadRequest {
		t.Fatalf("post-confirm A status=%d body=%s", reuseA, reuseABody)
	}
	assertAuthErrorCode(t, reuseABody, "bad_request")

	// Old password fails on JSON login; new password works.
	oldJSON, oldJSONBody := loginAPI(t, base, email, oldPass)
	if oldJSON == http.StatusOK || oldJSON == http.StatusCreated {
		t.Fatalf("old password still works on JSON login: %d %s", oldJSON, oldJSONBody)
	}
	if oldJSON != http.StatusUnauthorized {
		t.Fatalf("old password JSON status=%d body=%s want 401", oldJSON, oldJSONBody)
	}
	assertAuthErrorCode(t, oldJSONBody, "unauthorized")
	newJSON, newJSONBody := loginAPI(t, base, email, newPass)
	if newJSON != http.StatusOK && newJSON != http.StatusCreated {
		t.Fatalf("new password JSON login failed: %d %s", newJSON, newJSONBody)
	}
	var newSess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(newJSONBody), &newSess); err != nil || !strings.HasPrefix(newSess.AccessToken, "dj_ses_") {
		t.Fatalf("new session body=%s", newJSONBody)
	}

	// Old password fails on HTML authorize login; new password lands on code redirect.
	oldHTMLStatus, oldHTMLLoc, oldHTMLBody := authorizeHTMLLogin(t, base, clientID, redir, challenge, email, oldPass, state+"-old")
	if oldHTMLStatus == http.StatusFound {
		t.Fatalf("old password HTML login must not redirect: Location=%s", oldHTMLLoc)
	}
	assertHTMLNotJSONError(t, oldHTMLStatus, oldHTMLBody)
	if oldHTMLStatus != 200 {
		t.Fatalf("old password HTML status=%d body=%s", oldHTMLStatus, oldHTMLBody)
	}
	if !strings.Contains(oldHTMLBody, "invalid email or password") {
		t.Fatalf("old password HTML missing shared error: %s", oldHTMLBody)
	}
	if hasBareOAuthAuthorizeTarget(oldHTMLBody) {
		t.Fatalf("failed HTML login bare authorize: %s", oldHTMLBody)
	}

	newHTMLStatus, newHTMLLoc, newHTMLBody := authorizeHTMLLogin(t, base, clientID, redir, challenge, email, newPass, state+"-new")
	if newHTMLStatus != http.StatusFound {
		t.Fatalf("new password HTML login status=%d body=%s", newHTMLStatus, newHTMLBody)
	}
	if !strings.HasPrefix(newHTMLLoc, redir) {
		t.Fatalf("new password HTML Location=%q want prefix %q", newHTMLLoc, redir)
	}
	lu, err := url.Parse(newHTMLLoc)
	if err != nil {
		t.Fatal(err)
	}
	if lu.Query().Get("code") == "" || lu.Query().Get("state") != state+"-new" {
		t.Fatalf("new password HTML code redirect: %s", newHTMLLoc)
	}

	// Pre-reset session rejected over HTTP.
	meAfter, meAfterBody := bearerGET(t, base+"/v1/auth/me", session)
	if meAfter != http.StatusUnauthorized {
		t.Fatalf("pre-reset session want 401 got %d body=%s", meAfter, meAfterBody)
	}
	assertAuthErrorCode(t, meAfterBody, "unauthorized")

	// Pre-reset OAuth access rejected (ControlAPI + MCP).
	oatAfter, oatAfterBody := bearerGET(t, base+"/v1/auth/me", oauthTok.AccessToken)
	if oatAfter != http.StatusUnauthorized {
		t.Fatalf("pre-reset oat want 401 got %d body=%s", oatAfter, oatAfterBody)
	}
	assertAuthErrorCode(t, oatAfterBody, "unauthorized")
	mcpCode, mcpHdr, mcpBody := bearerPOST(t, base+"/mcp", oauthTok.AccessToken, strings.NewReader(`{}`), "application/json")
	if mcpCode != http.StatusUnauthorized {
		t.Fatalf("pre-reset oat mcp want 401 got %d body=%s", mcpCode, mcpBody)
	}
	if !strings.Contains(mcpHdr.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("mcp WWW-Authenticate=%q", mcpHdr.Get("WWW-Authenticate"))
	}

	// Pre-reset refresh rejected.
	refresh, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {oauthTok.RefreshToken}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshBody := readBody(t, refresh)
	if refresh.StatusCode != http.StatusBadRequest {
		t.Fatalf("pre-reset refresh status=%d body=%s", refresh.StatusCode, refreshBody)
	}
	if oauthErrorCode(t, refreshBody) != "invalid_grant" {
		t.Fatalf("pre-reset refresh error=%s body=%s", oauthErrorCode(t, refreshBody), refreshBody)
	}

	// PAT and agent tokens keep working.
	patAfter, patAfterBody := bearerGET(t, base+"/v1/machines", pat)
	if patAfter != 200 {
		t.Fatalf("PAT after reset status=%d body=%s", patAfter, patAfterBody)
	}
	patMCP := mcpConnect(t, base, pat)
	patMachines := decodeToolJSON(t, callTool(t, patMCP, "list_machines", map[string]any{}))
	if _, ok := patMachines.(map[string]any); !ok {
		t.Fatalf("PAT mcp list_machines: %#v", patMachines)
	}
	hbAfterCode, hbAfter := heartbeat(t, base, agentTok, machineID, 0)
	if hbAfterCode != 200 {
		t.Fatalf("agent heartbeat after reset: %d %v", hbAfterCode, hbAfter)
	}

	// Fresh post-reset session works.
	freshMe, freshMeBody := bearerGET(t, base+"/v1/auth/me", newSess.AccessToken)
	if freshMe != 200 {
		t.Fatalf("fresh session me status=%d body=%s", freshMe, freshMeBody)
	}
}
