//go:build e2e && linux

package linux_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/oauth"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/google/uuid"
)

// cimdFixture is a local HTTPS metadata document server for CIMD E2E.
type cimdFixture struct {
	URL      string
	Hits     *atomic.Int64
	Server   *httptest.Server
	Handler  http.HandlerFunc
	redir    string
	clientID string
}

func startCIMDFixture(t *testing.T, redir string, mutate func(clientID string, doc map[string]any) map[string]any) *cimdFixture {
	t.Helper()
	hits := &atomic.Int64{}
	fx := &cimdFixture{Hits: hits, redir: redir}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/client-metadata.json", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fx.Handler != nil {
			fx.Handler(w, r)
			return
		}
		doc := map[string]any{
			"client_id":                   fx.clientID,
			"client_name":                 "e2e-cimd-client",
			"redirect_uris":               []string{redir},
			"grant_types":                 []string{"authorization_code", "refresh_token"},
			"response_types":              []string{"code"},
			"token_endpoint_auth_method":  "none",
		}
		if mutate != nil {
			doc = mutate(fx.clientID, doc)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	fx.Server = srv
	fx.URL = srv.URL + "/oauth/client-metadata.json"
	fx.clientID = fx.URL
	return fx
}

func startOAuthWithCIMDLoopback(t *testing.T, cimd oauth.CIMDConfig) (base string) {
	t.Helper()
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	cimd.AllowLoopback = true
	return startLiveServerOAuthCfg(t, st, rec, nil, &server.Config{CIMD: cimd})
}

func authorizeCIMDGet(t *testing.T, base, clientID, redir, challenge, resource, state string) *http.Response {
	t.Helper()
	c := cookieClient()
	q := authorizeQueryValues(clientID, redir, challenge, resource, state)
	resp, err := c.Get(base + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertAuthorizeJSONNoRedirect(t *testing.T, resp *http.Response, wantErr string) string {
	t.Helper()
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, body)
	}
	if resp.Header.Get("Location") != "" {
		t.Fatalf("must not redirect: Location=%s body=%s", resp.Header.Get("Location"), body)
	}
	got := oauthErrorCode(t, body)
	if got != wantErr {
		t.Fatalf("error=%q want %q body=%s", got, wantErr, body)
	}
	return body
}

// TestE2E_OAuth_CIMD_MetadataAdvertisesSupport pins discovery.
func TestE2E_OAuth_CIMD_MetadataAdvertisesSupport(t *testing.T) {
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
	flag, ok := meta["client_id_metadata_document_supported"].(bool)
	if !ok || !flag {
		t.Fatalf("client_id_metadata_document_supported=%v want true", meta["client_id_metadata_document_supported"])
	}
	// DCR remains advertised.
	if meta["registration_endpoint"] != base+"/oauth/register" {
		t.Fatalf("registration_endpoint=%v", meta["registration_endpoint"])
	}
}

// TestE2E_OAuth_CIMD_HappyPathConnect completes code+PKCE with a CIMD client_id
// (fixture HTTPS document), token exchange, and an MCP tool call.
func TestE2E_OAuth_CIMD_HappyPathConnect(t *testing.T) {
	redir := "http://127.0.0.1:39201/callback"
	fx := startCIMDFixture(t, redir, nil)
	base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})

	email := "cimd-happy-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	verifier, challenge := e2ePKCE(t)
	state := "cimd-state-" + uuid.NewString()[:8]
	code, loc := completeAuthCodeE2E(t, base, fx.URL, redir, challenge, email, pass, state)
	lu, _ := url.Parse(loc)
	if lu.Query().Get("code") != code || lu.Query().Get("state") != state {
		t.Fatalf("code Location assertions failed: %s", loc)
	}
	if fx.Hits.Load() < 1 {
		t.Fatal("expected CIMD document fetch during authorize")
	}

	tokens := exchangeCodeE2E(t, base, fx.URL, redir, code, verifier)
	mcpSession := mcpConnect(t, base, tokens.AccessToken)
	res := callTool(t, mcpSession, "list_machines", map[string]any{})
	decoded := decodeToolJSON(t, res)
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("list_machines want object, got %T", decoded)
	}
	if _, ok := m["machines"].([]any); !ok {
		t.Fatalf("list_machines machines missing: %#v", m)
	}
}

// TestE2E_OAuth_CIMD_Negatives covers http URL, unreachable, oversized, invalid
// JSON, redirect_uri not listed, private-network URL, client_id mismatch —
// each with the right error and landing (JSON, no Location when redirect
// cannot be trusted).
func TestE2E_OAuth_CIMD_Negatives(t *testing.T) {
	redir := "http://127.0.0.1:39202/callback"
	_, challenge := e2ePKCE(t)

	t.Run("http_url", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
		resource := e2eResource(base)
		// http Client Identifier URL must be rejected without fetch/redirect.
		resp := authorizeCIMDGet(t, base, "http://127.0.0.1:9/oauth/client-metadata.json", redir, challenge, resource, "http-state")
		body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if !strings.Contains(strings.ToLower(body), "https") {
			t.Fatalf("http URL error should mention https: %s", body)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
		resource := e2eResource(base)
		// Closed loopback port (AllowLoopback so SSRF check passes; connect fails).
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		clientID := "https://" + addr + "/oauth/client-metadata.json"
		resp := authorizeCIMDGet(t, base, clientID, redir, challenge, resource, "unreach-state")
		assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
	})

	t.Run("oversized", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{MaxBytes: 2048})
		resource := e2eResource(base)
		fx := startCIMDFixture(t, redir, nil)
		fx.Handler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"client_id":"` + fx.URL + `","client_name":"x","redirect_uris":["` + redir + `"],"pad":"`))
			_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
			_, _ = w.Write([]byte(`"}`))
		}
		resp := authorizeCIMDGet(t, base, fx.URL, redir, challenge, resource, "oversize-state")
		body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if !strings.Contains(strings.ToLower(body), "large") && !strings.Contains(strings.ToLower(body), "size") {
			t.Fatalf("oversized unclear: %s", body)
		}
	})

	t.Run("invalid_json", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
		resource := e2eResource(base)
		fx := startCIMDFixture(t, redir, nil)
		fx.Handler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{not-json`))
		}
		resp := authorizeCIMDGet(t, base, fx.URL, redir, challenge, resource, "badjson-state")
		body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if !strings.Contains(strings.ToLower(body), "json") {
			t.Fatalf("invalid JSON unclear: %s", body)
		}
	})

	t.Run("redirect_uri_not_listed", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
		resource := e2eResource(base)
		fx := startCIMDFixture(t, redir, nil)
		evil := "http://127.0.0.1:1/evil"
		resp := authorizeCIMDGet(t, base, fx.URL, evil, challenge, resource, "redir-state")
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		if resp.Header.Get("Location") != "" {
			t.Fatalf("unlisted redirect_uri must not Location-redirect: %s", resp.Header.Get("Location"))
		}
		if oauthErrorCode(t, body) != "invalid_request" && !strings.Contains(strings.ToLower(body), "redirect") {
			t.Fatalf("redirect_uri not listed body=%s", body)
		}
	})

	t.Run("private_network_url", func(t *testing.T) {
		// No AllowLoopback: private IP literal must fail closed (JSON, no redirect).
		st := openStore(t)
		rec := &mailer.RecordingMailer{}
		base := startLiveServerOAuthCfg(t, st, rec, nil, &server.Config{
			CIMD: oauth.CIMDConfig{AllowLoopback: false},
		})
		resource := e2eResource(base)
		clientID := "https://192.168.0.1/oauth/client-metadata.json"
		resp := authorizeCIMDGet(t, base, clientID, redir, challenge, resource, "priv-state")
		body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if !strings.Contains(strings.ToLower(body), "network") && !strings.Contains(strings.ToLower(body), "disallowed") {
			t.Fatalf("private network unclear: %s", body)
		}
	})

	t.Run("loopback_blocked_by_default", func(t *testing.T) {
		st := openStore(t)
		rec := &mailer.RecordingMailer{}
		base := startLiveServerOAuth(t, st, rec, nil) // AllowLoopback false
		resource := e2eResource(base)
		fx := startCIMDFixture(t, redir, nil)
		resp := authorizeCIMDGet(t, base, fx.URL, redir, challenge, resource, "loop-state")
		assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if fx.Hits.Load() != 0 {
			t.Fatalf("loopback fetch must not proceed without AllowLoopback; hits=%d", fx.Hits.Load())
		}
	})

	t.Run("client_id_mismatch", func(t *testing.T) {
		base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
		resource := e2eResource(base)
		fx := startCIMDFixture(t, redir, func(clientID string, doc map[string]any) map[string]any {
			doc["client_id"] = "https://example.com/other-client.json"
			return doc
		})
		resp := authorizeCIMDGet(t, base, fx.URL, redir, challenge, resource, "mismatch-state")
		body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
		if !strings.Contains(strings.ToLower(body), "mismatch") {
			t.Fatalf("client_id mismatch unclear: %s", body)
		}
	})
}

// TestE2E_OAuth_CIMD_CacheHit ensures a second authorize reuses cached metadata.
func TestE2E_OAuth_CIMD_CacheHit(t *testing.T) {
	redir := "http://127.0.0.1:39203/callback"
	fx := startCIMDFixture(t, redir, nil)
	base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{CacheTTL: time.Hour})

	email := "cimd-cache-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])
	_, challenge := e2ePKCE(t)

	_, _ = completeAuthCodeE2E(t, base, fx.URL, redir, challenge, email, pass, "cache-1")
	hitsAfterFirst := fx.Hits.Load()
	if hitsAfterFirst < 1 {
		t.Fatal("expected at least one CIMD fetch")
	}
	_, _ = completeAuthCodeE2E(t, base, fx.URL, redir, challenge, email, pass, "cache-2")
	hitsAfterSecond := fx.Hits.Load()
	if hitsAfterSecond != hitsAfterFirst {
		t.Fatalf("cache miss on second authorize: hits %d → %d", hitsAfterFirst, hitsAfterSecond)
	}
}

// TestE2E_OAuth_CIMD_FetchTimeout covers a slow metadata document.
func TestE2E_OAuth_CIMD_FetchTimeout(t *testing.T) {
	redir := "http://127.0.0.1:39204/callback"
	base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{FetchTimeout: time.Second})
	resource := e2eResource(base)
	_, challenge := e2ePKCE(t)

	fx := startCIMDFixture(t, redir, nil)
	fx.Handler = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": fx.URL, "client_name": "slow",
			"redirect_uris": []string{redir},
		})
	}
	resp := authorizeCIMDGet(t, base, fx.URL, redir, challenge, resource, "timeout-state")
	body := assertAuthorizeJSONNoRedirect(t, resp, "invalid_client")
	if !strings.Contains(strings.ToLower(body), "timed out") && !strings.Contains(strings.ToLower(body), "timeout") {
		t.Fatalf("timeout unclear: %s", body)
	}
}

// TestE2E_OAuth_CIMD_DCRStillWorks keeps the DCR happy path green beside CIMD.
func TestE2E_OAuth_CIMD_DCRStillWorks(t *testing.T) {
	base := startOAuthWithCIMDLoopback(t, oauth.CIMDConfig{})
	email := "cimd-dcr-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39205/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	code, _ := completeAuthCodeE2E(t, base, clientID, redir, challenge, email, pass, "dcr-beside-cimd")
	tokens := exchangeCodeE2E(t, base, clientID, redir, code, verifier)
	if !strings.HasPrefix(tokens.AccessToken, "dj_oat_") {
		t.Fatalf("access prefix: %q", tokens.AccessToken)
	}
	mcpSession := mcpConnect(t, base, tokens.AccessToken)
	_ = callTool(t, mcpSession, "list_machines", map[string]any{})
}
