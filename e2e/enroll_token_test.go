//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTC117_RejectPATAtInstall covers issue #117: dj_pat_ is rejected before
// any service is installed.
func TestTC117_RejectPATAtInstall(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	pat := "dj_pat_" + strings.Repeat("ab", 32)
	out, err := runAdmin(t, bin, "install", "--token", pat, "--backend-url", "http://127.0.0.1:1")
	assertInstallRejected(t, out, err, "dj_agt_")
	assertServiceAbsent(t)
}

// TestTC117_RejectEmptyAndWhitespaceToken covers empty / whitespace --token.
func TestTC117_RejectEmptyAndWhitespaceToken(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	for _, tok := range []string{"", "   ", "\t"} {
		out, err := runAdmin(t, bin, "install", "--token", tok)
		assertInstallRejected(t, out, err, "non-empty")
		assertServiceAbsent(t)
	}
}

// TestTC117_RejectWrongPrefixSameLength covers a non-agent prefix with a
// typical agent-token length.
func TestTC117_RejectWrongPrefixSameLength(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	// Same length as dj_agt_ + 64 hex, but dj_ses_ prefix.
	tok := "dj_ses_" + strings.Repeat("cd", 32)
	out, err := runAdmin(t, bin, "install", "--token", tok)
	assertInstallRejected(t, out, err, "dj_agt_")
	assertServiceAbsent(t)
}

// TestTC117_RejectUnknownAgentTokenAtEnroll covers dj_agt_ garbage rejected by
// the server at enroll (HTTP 401), with no silently running service and no
// leftover ProgramData install state.
func TestTC117_RejectUnknownAgentTokenAtEnroll(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	mock := startEnrollAuthMock(t, nil)
	tok := agentToken("garbage-" + randomSuffix(16))
	out, err := runAdmin(t, bin,
		"install",
		"--token", tok,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "60",
	)
	assertInstallRejected(t, out, err, "rejected by server")
	assertFreshInstallRolledBack(t)
	if mock.Hits() < 1 {
		t.Fatal("expected enroll heartbeat attempt against mock")
	}
}

// TestTC117_HappyPathEnrollStillWorks covers successful install+enroll with a
// valid-prefix token against a accepting AgentAPI mock.
func TestTC117_HappyPathEnrollStillWorks(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	tok := agentToken("e2e-enroll-ok-" + randomSuffix(8))
	mock := startEnrollAuthMock(t, map[string]int{tok: http.StatusOK})
	pinNoSelfUpdate(t)
	out, err := runAdmin(t, bin,
		"install",
		"--token", tok,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
	)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	if !strings.Contains(out, "token=(set from --token)") {
		t.Fatalf("stdout missing supplied-token note:\n%s", out)
	}
	waitServiceState(t, "Running", 60*time.Second)
	cfg := readConfigJSON(t)
	if cfg["token"] != tok {
		t.Fatalf("token = %v, want %s", cfg["token"], tok)
	}
	if mock.Hits() < 1 {
		t.Fatal("expected enroll heartbeat")
	}
	_ = waitForEnrollHits(t, mock, 2, 20*time.Second) // enroll + at least one service beat
}

// TestTC117_BadTokenRotationRestoresRunningInstall covers reinstall with an
// unknown dj_agt_ token: prior config restored, service Running, heartbeats
// continue with the old token.
func TestTC117_BadTokenRotationRestoresRunningInstall(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	good := agentToken("e2e-rotate-good-" + randomSuffix(8))
	bad := agentToken("e2e-rotate-bad-" + randomSuffix(8))
	mock := startEnrollAuthMock(t, map[string]int{
		good: http.StatusOK,
		bad:  http.StatusUnauthorized,
	})
	pinNoSelfUpdate(t)

	out, err := runAdmin(t, bin,
		"install",
		"--token", good,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
	)
	if err != nil {
		t.Fatalf("initial install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)
	prevCfg, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = waitForEnrollHits(t, mock, 1, 20*time.Second)
	hitsBefore := mock.Hits()

	out2, err := runAdmin(t, bin,
		"install",
		"--token", bad,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
	)
	assertInstallRejected(t, out2, err, "rejected by server")

	waitServiceState(t, "Running", 60*time.Second)
	gotCfg, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCfg) != string(prevCfg) {
		t.Fatalf("config not restored byte-for-byte after failed rotation:\ngot  %s\nwant %s", gotCfg, prevCfg)
	}
	cfg := readConfigJSON(t)
	if cfg["token"] != good {
		t.Fatalf("token after rollback = %v, want %s", cfg["token"], good)
	}

	// Heartbeats must continue with the restored good token.
	deadline := time.Now().Add(25 * time.Second)
	for {
		hits := mock.HitsWithAuth("Bearer " + good)
		if hits > hitsBefore {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no post-rollback heartbeats with restored token; total hits=%d authHits=%d", mock.Hits(), hits)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestTC117_EnrollReportsLocalAppliedPolicyVersion seeds policy\state.json
// then reinstalls and asserts the enroll heartbeat carries applied_version.
func TestTC117_EnrollReportsLocalAppliedPolicyVersion(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	tok1 := agentToken("e2e-applied-v1-" + randomSuffix(8))
	tok2 := agentToken("e2e-applied-v2-" + randomSuffix(8))
	mock := startEnrollAuthMock(t, map[string]int{
		tok1: http.StatusOK,
		tok2: http.StatusOK,
	})
	pinNoSelfUpdate(t)

	out, err := runAdmin(t, bin,
		"install",
		"--token", tok1,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "60",
	)
	if err != nil {
		t.Fatalf("initial install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)

	manifestDir := filepath.Join(dataDir, "policy")
	if err := os.MkdirAll(manifestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(manifestDir, "state.json")
	if err := os.WriteFile(manifestPath, []byte(`{"schema":1,"applied_version":9,"machine":[],"users":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	mock.ClearBodies()
	out2, err := runAdmin(t, bin,
		"install",
		"--token", tok2,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "60",
	)
	if err != nil {
		t.Fatalf("reinstall: %v\n%s", err, out2)
	}
	waitServiceState(t, "Running", 60*time.Second)

	bodies := mock.Bodies()
	if len(bodies) < 1 {
		t.Fatal("expected enroll heartbeat body on reinstall")
	}
	// First body after ClearBodies is the enroll probe (before service start).
	var enrollReq struct {
		AppliedPolicyVersion int32 `json:"applied_policy_version"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &enrollReq); err != nil {
		t.Fatalf("parse enroll body: %v\n%s", err, bodies[0])
	}
	if enrollReq.AppliedPolicyVersion != 9 {
		t.Fatalf("enroll applied_policy_version = %d, want 9; body=%s", enrollReq.AppliedPolicyVersion, bodies[0])
	}
}

type enrollHit struct {
	Auth string
	Body string
}

type enrollAuthMock struct {
	mu       sync.Mutex
	hits     []enrollHit
	accept   map[string]int // raw token → status; nil/empty → always 401
	listener net.Listener
	srv      *http.Server
	url      string
}

func startEnrollAuthMock(t *testing.T, accept map[string]int) *enrollAuthMock {
	t.Helper()
	m := &enrollAuthMock{accept: accept}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		auth := r.Header.Get("Authorization")
		m.mu.Lock()
		m.hits = append(m.hits, enrollHit{Auth: auth, Body: string(body)})
		status := http.StatusUnauthorized
		if m.accept != nil {
			tok := strings.TrimPrefix(auth, "Bearer ")
			if s, ok := m.accept[tok]; ok {
				status = s
			}
		}
		m.mu.Unlock()
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":"unauthorized","message":"missing or invalid bearer token","request_id":"e2e"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_time":            time.Now().UTC().Format(time.RFC3339Nano),
			"desired_policy_version": 0,
			"pending_job_ids":        []string{},
		})
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	m.listener = ln
	m.url = "http://" + ln.Addr().String()
	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() { _ = m.srv.Close() })
	return m
}

func (m *enrollAuthMock) URL() string { return m.url }

func (m *enrollAuthMock) Hits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.hits)
}

func (m *enrollAuthMock) HitsWithAuth(auth string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, h := range m.hits {
		if h.Auth == auth {
			n++
		}
	}
	return n
}

func (m *enrollAuthMock) Bodies() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.hits))
	for i, h := range m.hits {
		out[i] = h.Body
	}
	return out
}

func (m *enrollAuthMock) ClearBodies() {
	m.mu.Lock()
	m.hits = nil
	m.mu.Unlock()
}

func waitForEnrollHits(t *testing.T, mock *enrollAuthMock, min int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		n := mock.Hits()
		if n >= min {
			return n
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d heartbeats; got %d", min, n)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func assertInstallRejected(t *testing.T, out string, err error, wantSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected install failure, got success:\n%s", out)
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("want *exec.ExitError, got %T: %v\nout=%s", err, err, out)
	}
	if ee.ExitCode() == 0 {
		t.Fatalf("exit code 0 on rejection")
	}
	combined := out + err.Error()
	if !strings.Contains(combined, wantSubstr) {
		t.Fatalf("output missing %q (exit=%d):\n%s\nerr=%v", wantSubstr, ee.ExitCode(), out, err)
	}
}

func assertServiceAbsent(t *testing.T) {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference = 'SilentlyContinue'
$svc = Get-Service -Name '%s' -ErrorAction SilentlyContinue
if ($svc) { 'PRESENT:' + $svc.Status } else { 'ABSENT' }
`, serviceName))
	if err != nil {
		t.Fatalf("service probe: %v\n%s", err, out)
	}
	if strings.TrimSpace(out) != "ABSENT" {
		t.Fatalf("service still present after rejected install: %s", out)
	}
	if _, err := os.Stat(installExe); err == nil {
		t.Fatalf("install binary still present at %s", installExe)
	}
}

// assertFreshInstallRolledBack checks service/exe gone and ProgramData state
// cleaned after a failed enroll on a fresh machine.
func assertFreshInstallRolledBack(t *testing.T) {
	t.Helper()
	assertServiceAbsent(t)
	if _, err := os.Stat(configPath); err == nil {
		t.Fatalf("config.json still present after enroll rollback: %s", configPath)
	}
	if _, err := os.Stat(dataDir); err == nil {
		t.Fatalf("ProgramData dir still present after enroll rollback: %s", dataDir)
	}
}
