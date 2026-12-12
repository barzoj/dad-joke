//go:build e2e && linux

package linux_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/bootstrap"
	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/server"
	mongostore "github.com/barzoj/dad-joke/internal/store/mongo"
	"github.com/google/uuid"
)

// Exercises the self-host quickstart server-side paths (docs/SELF_HOST_QUICKSTART.md):
// signup closed (API JSON 403 + OAuth HTML 403), create-user → login → PAT → agent → MCP,
// bootstrap → PAT → agent → MCP, and AgentAPI rejection of a non-dj_agt_ bearer (PAT → 401).
func TestE2E_SelfHostQuickstart_SignupModesAndAgentToken(t *testing.T) {
	st := openStore(t)
	baseClosed := startLiveServerSignup(t, st, false)

	email := fmt.Sprintf("qs-%s@example.com", uuid.NewString()[:8])
	pass := "Quickstart!" + uuid.NewString()[:8] + "Aa1"
	tenant := "qs-" + uuid.NewString()[:8]

	t.Run("register_forbidden_when_signup_closed", func(t *testing.T) {
		code, raw := postJSON(t, http.MethodPost, baseClosed+"/v1/auth/register", "", map[string]any{
			"email": email, "password": pass, "tenant_name": tenant,
		})
		if code != http.StatusForbidden {
			t.Fatalf("register status=%d want 403 body=%s", code, raw)
		}
		assertErrorJSON(t, raw)
		var er struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(raw, &er); err != nil {
			t.Fatal(err)
		}
		if er.Code != "forbidden" || !strings.Contains(er.Message, "signups are disabled") {
			t.Fatalf("unexpected ErrorResponse: %+v", er)
		}
	})

	t.Run("oauth_signup_html_forbidden_when_signup_closed", func(t *testing.T) {
		off := false
		baseOAuth := startLiveServerOAuthCfg(t, st, &mailer.RecordingMailer{}, nil, &server.Config{AllowSignup: &off})

		getResp, err := http.Get(baseOAuth + "/oauth/signup")
		if err != nil {
			t.Fatal(err)
		}
		assertSignupDisabledHTML(t, getResp)

		postResp, err := http.PostForm(baseOAuth+"/oauth/signup", url.Values{
			"csrf": {"x"}, "email": {"blocked-" + uuid.NewString()[:8] + "@example.com"},
			"password": {"password123"}, "password_confirm": {"password123"},
		})
		if err != nil {
			t.Fatal(err)
		}
		assertSignupDisabledHTML(t, postResp)
	})

	t.Run("create_user_login_pat_agent_mcp", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := createuser.Run(ctx, st, email, pass, tenant)
		if err != nil {
			t.Fatalf("createuser.Run: %v", err)
		}
		if res.UserID == "" || res.TenantID == "" {
			t.Fatalf("empty create-user result: %+v", res)
		}

		code, raw := postJSON(t, http.MethodPost, baseClosed+"/v1/auth/login", "", map[string]any{
			"email": email, "password": pass,
		})
		if code != http.StatusOK {
			t.Fatalf("login status=%d body=%s", code, raw)
		}
		var sess struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(raw, &sess); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(sess.AccessToken, "dj_ses_") {
			t.Fatalf("want dj_ses_ session, got %q", sess.AccessToken)
		}

		pat := issuePAT(t, baseClosed, sess.AccessToken)
		assertPATRejectedOnHeartbeat(t, baseClosed, pat)

		agt := issueAgentToken(t, baseClosed, pat)
		mid := uuid.NewString()
		hbCode, _ := heartbeat(t, baseClosed, agt, mid, 0)
		if hbCode != http.StatusOK {
			t.Fatalf("heartbeat status=%d", hbCode)
		}

		sessionMCP := mcpConnect(t, baseClosed, pat)
		out := decodeToolJSON(t, callTool(t, sessionMCP, "list_machines", nil))
		assertMachineListed(t, out, mid)
	})

	t.Run("bootstrap_pat_agent_mcp", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		bootTenant := "boot-" + uuid.NewString()[:8]
		boot, err := bootstrap.Run(ctx, st, bootTenant)
		if err != nil {
			t.Fatalf("bootstrap.Run: %v", err)
		}
		if !strings.HasPrefix(boot.RawKey, "dj_pat_") {
			t.Fatalf("bootstrap key missing dj_pat_ prefix")
		}
		assertPATRejectedOnHeartbeat(t, baseClosed, boot.RawKey)

		agt := issueAgentToken(t, baseClosed, boot.RawKey)
		mid := uuid.NewString()
		hbCode, _ := heartbeat(t, baseClosed, agt, mid, 0)
		if hbCode != http.StatusOK {
			t.Fatalf("heartbeat status=%d", hbCode)
		}

		sessionMCP := mcpConnect(t, baseClosed, boot.RawKey)
		out := decodeToolJSON(t, callTool(t, sessionMCP, "list_machines", nil))
		assertMachineListed(t, out, mid)
	})
}

func startLiveServerSignup(t *testing.T, st *mongostore.Store, allowSignup bool) string {
	t.Helper()
	secure := false
	allow := allowSignup
	srv, err := server.New(server.Config{
		Addr:         "127.0.0.1:0",
		Store:        st,
		CookieSecure: &secure,
		AllowSignup:  &allow,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return "http://" + ln.Addr().String()
}

// assertSignupDisabledHTML checks GET|POST /oauth/signup when ALLOW_SIGNUP=false:
// 403, text/html Content-Type, and the Signups are disabled landing (not JSON ErrorResponse).
func assertSignupDisabledHTML(t *testing.T, res *http.Response) {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("signup status=%d want 403 body=%s", res.StatusCode, body)
	}
	ct := res.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "text/html") {
		t.Fatalf("Content-Type=%q want text/html body=%s", ct, body)
	}
	assertHTMLNotJSONError(t, res.StatusCode, body)
	if !strings.Contains(body, "Signups are disabled") {
		t.Fatalf("missing Signups are disabled heading: %s", body)
	}
	if strings.Contains(body, `"code"`) && strings.Contains(body, `"forbidden"`) {
		t.Fatalf("got JSON ErrorResponse shape, want HTML: %s", body)
	}
}

func assertPATRejectedOnHeartbeat(t *testing.T, base, pat string) {
	t.Helper()
	mid := uuid.NewString()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/heartbeat", pat, map[string]any{
		"machine_id":             mid,
		"agent_version":          "0.0.1-e2e",
		"hostname":               "e2e",
		"os_version":             "linux",
		"applied_policy_version": 0,
		"time_zone":              "UTC",
		"utc_offset_minutes":     0,
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("PAT heartbeat status=%d want 401 body=%s", code, raw)
	}
	assertErrorJSON(t, raw)
	var er struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatal(err)
	}
	if er.Code != "unauthorized" || !strings.Contains(er.Message, "missing or invalid bearer token") {
		t.Fatalf("unexpected ErrorResponse: %+v", er)
	}
}

func assertMachineListed(t *testing.T, out any, machineID string) {
	t.Helper()
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("list_machines want object, got %T", out)
	}
	raw, ok := m["machines"].([]any)
	if !ok {
		t.Fatalf("machines array missing: %#v", out)
	}
	for _, item := range raw {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if id, _ := row["machine_id"].(string); id == machineID {
			return
		}
	}
	t.Fatalf("machine %s not in list_machines: %#v", machineID, out)
}
