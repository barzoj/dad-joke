//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/gpreg"
)

const (
	e2eMachineKey   = `Software\Policies\DadJokeE2E`
	e2eMachineValue = "Marker"
	e2eForeignKey   = `Software\Policies\DadJokeE2EForeign`
	e2eForeignValue = "KeepMe"
	machinePolPath  = `C:\Windows\System32\GroupPolicy\Machine\Registry.pol`
	machineGPTPath  = `C:\Windows\System32\GroupPolicy\GPT.INI`
	policyStatePath = `C:\ProgramData\DadJoke\policy\state.json`
)

type policyHit struct {
	Applied int32
	Body    string
}

type mockPolicyAPI struct {
	mu       sync.Mutex
	desired  int32
	document json.RawMessage
	beats    []policyHit
	facts    []string
	gets     int
	listener net.Listener
	srv      *http.Server
	url      string
}

func startMockPolicyAPI(t *testing.T) *mockPolicyAPI {
	t.Helper()
	m := &mockPolicyAPI{
		document: mustJSON(map[string]any{"schema": 1, "machine": []any{}, "users": map[string]any{}}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/heartbeat", m.handleHeartbeat)
	mux.HandleFunc("/v1/policy", m.handlePolicy)
	mux.HandleFunc("/v1/facts", m.handleFacts)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.listener = ln
	m.url = "http://" + ln.Addr().String()
	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() { _ = m.srv.Close() })
	return m
}

func (m *mockPolicyAPI) URL() string { return m.url }

func (m *mockPolicyAPI) SetDocument(version int32, doc map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.desired = version
	m.document = mustJSON(doc)
}

func (m *mockPolicyAPI) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	_ = r.Body.Close()
	var req struct {
		AppliedPolicyVersion int32 `json:"applied_policy_version"`
	}
	_ = json.Unmarshal(body, &req)
	m.mu.Lock()
	m.beats = append(m.beats, policyHit{Applied: req.AppliedPolicyVersion, Body: string(body)})
	desired := m.desired
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"server_time":            time.Now().UTC().Format(time.RFC3339),
		"desired_policy_version": desired,
		"pending_job_ids":        []string{},
	})
}

func (m *mockPolicyAPI) handlePolicy(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.gets++
	desired := m.desired
	doc := m.document
	m.mu.Unlock()
	if desired <= 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"policy not found","request_id":"e2e"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version":    desired,
		"document":   json.RawMessage(doc),
		"updated_at": time.Now().UTC().Format(time.RFC3339),
	})
}

func (m *mockPolicyAPI) handleFacts(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	_ = r.Body.Close()
	m.mu.Lock()
	m.facts = append(m.facts, string(body))
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"accepted_seq":1,"duplicate":false}`))
}

func (m *mockPolicyAPI) waitApplied(t *testing.T, want int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		m.mu.Lock()
		beats := append([]policyHit(nil), m.beats...)
		facts := append([]string(nil), m.facts...)
		m.mu.Unlock()
		for i := len(beats) - 1; i >= 0; i-- {
			if beats[i].Applied == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for applied_policy_version=%d; last=%v facts=%v", want, beats, facts)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *mockPolicyAPI) hasFactError() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	joined := strings.Join(m.facts, "\n")
	return strings.Contains(joined, `"ok":false`) || strings.Contains(joined, `"ok": false`)
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func e2eEmptyDoc() map[string]any {
	return map[string]any{"schema": 1, "machine": []any{}, "users": map[string]any{}}
}

func e2eDWORD(key, value string, data int) map[string]any {
	return map[string]any{"key": key, "value": value, "type": "REG_DWORD", "data": data, "op": "set"}
}

type gpoBackup struct {
	gpt        []byte
	machinePol []byte
	hadGPT     bool
	hadMach    bool
}

func backupLocalGPO(t *testing.T) {
	t.Helper()
	b := &gpoBackup{}
	if raw, err := os.ReadFile(machineGPTPath); err == nil {
		b.gpt = raw
		b.hadGPT = true
	}
	if raw, err := os.ReadFile(machinePolPath); err == nil {
		b.machinePol = raw
		b.hadMach = true
	}
	t.Cleanup(func() {
		_ = os.MkdirAll(filepath.Dir(machinePolPath), 0o755)
		if b.hadGPT {
			_ = os.WriteFile(machineGPTPath, b.gpt, 0o644)
		}
		if b.hadMach {
			_ = os.WriteFile(machinePolPath, b.machinePol, 0o644)
		} else {
			_ = os.Remove(machinePolPath)
		}
		_, _ = powershell(t, `
$ErrorActionPreference='SilentlyContinue'
Remove-Item -Path 'HKLM:\Software\Policies\DadJokeE2E' -Recurse -Force
Remove-Item -Path 'HKLM:\Software\Policies\DadJokeE2EForeign' -Recurse -Force
`)
		_, _ = runCmd(t, "gpupdate.exe", "/target:computer", "/force")
	})
}

func runCmd(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	return powershell(t, fmt.Sprintf("& %s %s", quotePS(name), strings.Join(args, " ")))
}

func quotePS(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func seedForeignMachinePol(t *testing.T) {
	t.Helper()
	foreign := gpreg.Entry{
		Key: e2eForeignKey, Value: e2eForeignValue, Type: gpreg.TypeDWORD, Data: gpreg.DWORDData(0xF00D),
	}
	var existing []gpreg.Entry
	if raw, err := os.ReadFile(machinePolPath); err == nil {
		existing, _ = gpreg.Decode(raw)
	}
	if err := os.MkdirAll(filepath.Dir(machinePolPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(machinePolPath, gpreg.Encode(append(existing, foreign)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func polHas(t *testing.T, path, value string) bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	ents, err := gpreg.Decode(raw)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.Value == value {
			return true
		}
	}
	return false
}

func regDWORD(t *testing.T, path, name string) (bool, uint32) {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$p = %s; $n = %s
if (-not (Test-Path -LiteralPath $p)) { Write-Output 'missing'; exit 0 }
$v = Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction SilentlyContinue
if ($null -eq $v) { Write-Output 'missing'; exit 0 }
Write-Output ([string]$v.$n)
`, quotePS(path), quotePS(name)))
	if err != nil {
		return false, 0
	}
	s := strings.TrimSpace(out)
	if s == "missing" || s == "" {
		return false, 0
	}
	var n uint32
	_, _ = fmt.Sscanf(s, "%d", &n)
	return true, n
}

func waitRegDWORD(t *testing.T, path, name string, want uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, v := regDWORD(t, path, name)
		if ok && v == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s %s=%d (present=%v val=%d)", path, name, want, ok, v)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func userSID(t *testing.T, name string) string {
	t.Helper()
	out := mustPowershell(t, fmt.Sprintf(
		`(New-Object System.Security.Principal.NTAccount(%s)).Translate([System.Security.Principal.SecurityIdentifier]).Value`,
		quotePS(name),
	))
	sid := strings.TrimSpace(out)
	if !strings.HasPrefix(strings.ToUpper(sid), "S-1-") {
		t.Fatalf("SID for %s: %q", name, sid)
	}
	return sid
}

func installPolicyAgent(t *testing.T, mock *mockPolicyAPI) {
	t.Helper()
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })
	token := agentToken("e2e-policy-token-" + randomSuffix(8))
	pinNoSelfUpdate(t)
	out, err := runAdmin(t, bin,
		"install",
		"--token", token,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
		"--sample-interval", "300",
	)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)
}

func TestPolicyApply_MachineMarkerAndForeignSurvive(t *testing.T) {
	backupLocalGPO(t)
	seedForeignMachinePol(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 1, 120*time.Second)
	if !polHas(t, machinePolPath, e2eForeignValue) {
		t.Fatal("foreign pol entry missing")
	}
	if !polHas(t, machinePolPath, e2eMachineValue) {
		t.Fatal("ours missing from pol")
	}
	gpt, err := os.ReadFile(machineGPTPath)
	if err != nil {
		t.Fatalf("GPT.INI: %v", err)
	}
	if !strings.Contains(strings.ToUpper(string(gpt)), "35378EAC-683F-11D2-A89A-00C04FBBCFA2") {
		t.Fatalf("GPT.INI missing registry CSE: %s", gpt)
	}
	if gpreg.ParseGPT(gpt).MachineVersion == 0 {
		t.Fatalf("machine GPT.INI computer version word is 0: %s", gpt)
	}
	assertStrictACL(t, policyStatePath)

	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 120*time.Second)
	deadline := time.Now().Add(90 * time.Second)
	for {
		ours, _ := regDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue)
		if !ours && polHas(t, machinePolPath, e2eForeignValue) && !polHas(t, machinePolPath, e2eMachineValue) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rollback did not remove only ours")
		}
		time.Sleep(500 * time.Millisecond)
	}
	ok, v := regDWORD(t, `HKLM:\Software\Policies\DadJokeE2EForeign`, e2eForeignValue)
	if ok && v != 0xF00D {
		t.Fatalf("foreign registry val=%d", v)
	}
}

func TestPolicyApply_UserPolWhileHiveUnloaded(t *testing.T) {
	backupLocalGPO(t)
	user, _ := createStandardUser(t, "djpol_")
	sid := userSID(t, user)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["users"] = map[string]any{
		sid: []any{e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1)},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)

	pol := filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid, "User", "Registry.pol")
	ini := filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid, "GPT.INI")
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(pol); err == nil {
			if _, err := os.Stat(ini); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("per-user pol/gpt.ini not written")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !polHas(t, pol, "DisableTaskMgr") {
		t.Fatal("user pol missing DisableTaskMgr")
	}
	raw, _ := os.ReadFile(ini)
	if !strings.Contains(strings.ToUpper(string(raw)), "35378EAC-683F-11D2-A89A-00C04FBBCFA2") {
		t.Fatalf("gpt.ini missing registry CSE: %s", raw)
	}
	parsed := gpreg.ParseGPT(raw)
	if parsed.UserVersion == 0 {
		t.Fatalf("per-user GPT.INI user version word is 0 (want Version>=65536): %s", raw)
	}
	ok, _ := regDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr")
	if ok {
		t.Fatal("HKU should not contain the value while hive is unloaded")
	}
}

func TestPolicyApply_InvalidDocumentNoWrite(t *testing.T) {
	backupLocalGPO(t)
	seedForeignMachinePol(t)
	before, _ := os.ReadFile(machinePolPath)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(`HKLM\Software\Policies\DadJokeE2E`, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	deadline := time.Now().Add(45 * time.Second)
	for {
		if mock.hasFactError() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expected policy.result error fact")
		}
		time.Sleep(200 * time.Millisecond)
	}
	mock.mu.Lock()
	beats := append([]policyHit(nil), mock.beats...)
	mock.mu.Unlock()
	for _, b := range beats {
		if b.Applied != 0 {
			t.Fatalf("applied advanced to %d on invalid document", b.Applied)
		}
	}
	after, _ := os.ReadFile(machinePolPath)
	if string(before) != string(after) {
		t.Fatal("invalid document rewrote Registry.pol")
	}
}

func TestPolicyApply_ReapplyNoOpAndRestartConverges(t *testing.T) {
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 1, 120*time.Second)

	mock.mu.Lock()
	getsAfterFirst := mock.gets
	factsAfterFirst := len(mock.facts)
	mock.mu.Unlock()
	time.Sleep(6 * time.Second)
	mock.mu.Lock()
	getsLater := mock.gets
	factsLater := len(mock.facts)
	mock.mu.Unlock()
	if getsLater > getsAfterFirst+1 {
		t.Fatalf("re-apply GET storm: %d -> %d", getsAfterFirst, getsLater)
	}
	if factsLater > factsAfterFirst+2 {
		t.Fatalf("re-apply fact spam: %d -> %d", factsAfterFirst, factsLater)
	}

	mustPowershell(t, fmt.Sprintf(`Stop-Service -Name '%s' -Force`, serviceName))
	waitServiceState(t, "Stopped", 60*time.Second)
	doc2 := e2eEmptyDoc()
	doc2["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 2)}
	mock.SetDocument(2, doc2)
	mustPowershell(t, fmt.Sprintf(`Start-Service -Name '%s'`, serviceName))
	waitServiceState(t, "Running", 60*time.Second)
	mock.waitApplied(t, 2, 120*time.Second)
	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 2, 120*time.Second)
}
