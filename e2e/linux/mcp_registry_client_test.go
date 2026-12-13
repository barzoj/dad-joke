//go:build e2e && linux

package linux_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/google/uuid"
)

// TestE2E_MCPRegistryClientConfig exercises the documented remote MCP client
// config path from server.json / README (OAuth discovery via 401
// WWW-Authenticate, valid PAT bearer succeeds, bad PAT rejected).
func TestE2E_MCPRegistryClientConfig(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)
	mcpURL := strings.TrimRight(base, "/") + "/mcp"

	email := "mcp-registry-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	session := registerLogin(t, base, email, pass, "mcp-registry-"+uuid.NewString()[:8])
	pat := issuePAT(t, base, session)

	// Unauthenticated: 401 + WWW-Authenticate pointing at OAuth resource metadata.
	code, hdr, body := mcpJSONRPC(t, mcpURL, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e-registry","version":"0.0.1"}}}`)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth mcp status=%d body=%s", code, body)
	}
	wa := hdr.Get("WWW-Authenticate")
	if !strings.Contains(wa, "resource_metadata=") {
		t.Fatalf("unauth WWW-Authenticate missing resource_metadata: %q", wa)
	}
	metaURL := extractResourceMetadataURL(t, wa)
	if !strings.HasPrefix(metaURL, strings.TrimRight(base, "/")) {
		t.Fatalf("resource_metadata URL must be on this server: %q base=%q", metaURL, base)
	}
	metaResp, err := http.Get(metaURL)
	if err != nil {
		t.Fatal(err)
	}
	metaBody := readBody(t, metaResp)
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("resource metadata status=%d body=%s", metaResp.StatusCode, metaBody)
	}
	if !strings.Contains(metaBody, `"resource"`) {
		t.Fatalf("resource metadata missing resource: %s", metaBody)
	}
	asMeta, err := http.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	asBody := readBody(t, asMeta)
	if asMeta.StatusCode != http.StatusOK {
		t.Fatalf("AS metadata status=%d body=%s", asMeta.StatusCode, asBody)
	}
	if !strings.Contains(asBody, "authorization_endpoint") || !strings.Contains(asBody, "token_endpoint") {
		t.Fatalf("AS metadata incomplete: %s", asBody)
	}

	// Empty Authorization header / Bearer with empty token → still 401 + challenge.
	emptyCode, emptyHdr, emptyBody := mcpJSONRPC(t, mcpURL, " ", `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if emptyCode != http.StatusUnauthorized {
		t.Fatalf("whitespace bearer status=%d body=%s", emptyCode, emptyBody)
	}
	if !strings.Contains(emptyHdr.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("whitespace bearer WWW-Authenticate=%q", emptyHdr.Get("WWW-Authenticate"))
	}

	// Valid PAT (documented Advanced header path) → MCP session works.
	mcpSession := mcpConnect(t, base, pat)
	listed := decodeToolJSON(t, callTool(t, mcpSession, "list_machines", map[string]any{}))
	machinesObj, ok := listed.(map[string]any)
	if !ok {
		t.Fatalf("list_machines structured=%T", listed)
	}
	if _, ok := machinesObj["machines"]; !ok {
		t.Fatalf("list_machines missing machines: %#v", machinesObj)
	}

	// Bad PAT → rejected (401); must not open a session.
	bad := "dj_pat_" + strings.Repeat("0", 64)
	badCode, badHdr, badBody := mcpJSONRPC(t, mcpURL, bad, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
	if badCode != http.StatusUnauthorized {
		t.Fatalf("bad PAT status=%d body=%s", badCode, badBody)
	}
	if !strings.Contains(badHdr.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("bad PAT WWW-Authenticate=%q", badHdr.Get("WWW-Authenticate"))
	}
	_, err = mcpConnectExpectErr(t, base, bad)
	if err == nil {
		t.Fatal("bad PAT should fail MCP connect")
	}

	// Malformed Authorization scheme (not Bearer) → 401.
	req, err := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Basic "+pat)
	malRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = malRes.Body.Close() }()
	malBody, _ := io.ReadAll(malRes.Body)
	if malRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Basic auth status=%d body=%s", malRes.StatusCode, malBody)
	}

	// Agent token must not work on MCP (prefix split).
	agt := "dj_agt_" + strings.Repeat("a", 64)
	agtCode, _, agtBody := mcpJSONRPC(t, mcpURL, agt, `{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}}`)
	if agtCode != http.StatusUnauthorized {
		t.Fatalf("agent token on MCP status=%d body=%s", agtCode, agtBody)
	}
}

func mcpJSONRPC(t *testing.T, mcpURL, bearer, payload string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Clone(), string(b)
}

func extractResourceMetadataURL(t *testing.T, wwwAuthenticate string) string {
	t.Helper()
	const key = "resource_metadata="
	i := strings.Index(wwwAuthenticate, key)
	if i < 0 {
		t.Fatalf("no resource_metadata in %q", wwwAuthenticate)
	}
	rest := wwwAuthenticate[i+len(key):]
	// value may be quoted or bare until comma/space/end
	if strings.HasPrefix(rest, `"`) {
		rest = rest[1:]
		j := strings.Index(rest, `"`)
		if j < 0 {
			t.Fatalf("unclosed resource_metadata quote in %q", wwwAuthenticate)
		}
		return rest[:j]
	}
	end := len(rest)
	for _, sep := range []string{",", " ", ";"} {
		if j := strings.Index(rest, sep); j >= 0 && j < end {
			end = j
		}
	}
	return rest[:end]
}
