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
// the server at enroll (HTTP 401), with no silently running service.
func TestTC117_RejectUnknownAgentTokenAtEnroll(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })

	mock := startEnrollAuthMock(t, http.StatusUnauthorized)
	tok := agentToken("garbage-" + randomSuffix(16))
	out, err := runAdmin(t, bin,
		"install",
		"--token", tok,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "60",
	)
	assertInstallRejected(t, out, err, "rejected by server")
	assertServiceAbsent(t)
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

	mock := startEnrollAuthMock(t, http.StatusOK)
	tok := agentToken("e2e-enroll-ok-" + randomSuffix(8))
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

type enrollAuthMock struct {
	mu       sync.Mutex
	hits     int
	status   int
	listener net.Listener
	srv      *http.Server
	url      string
}

func startEnrollAuthMock(t *testing.T, status int) *enrollAuthMock {
	t.Helper()
	m := &enrollAuthMock{status: status}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		m.mu.Lock()
		m.hits++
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
	return m.hits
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
