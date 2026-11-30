package policyapply

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

const testSID = "S-1-5-21-1-2-3-1001"

func testCfg() config.Config {
	cfg := config.WithTestIdentity(config.Default())
	cfg.BackendURL = "http://127.0.0.1:9"
	cfg.Token = "super-secret-policy-token-value-do-not-leak"
	return cfg
}

func testLoop(t *testing.T, host *fakeHost, api *fakeAPI) (*Loop, *fakeQueue) {
	t.Helper()
	root := t.TempDir()
	q := &fakeQueue{}
	applied := &Applied{}
	cfg := testCfg()
	l := &Loop{
		Config:  &cfg,
		Log:     NopLogger{},
		Queue:   q,
		Applied: applied,
		Host:    host,
		Paths: Paths{
			DataDir:              filepath.Join(root, "DadJoke"),
			GroupPolicyRoot:      filepath.Join(root, "GroupPolicy"),
			GroupPolicyUsersRoot: filepath.Join(root, "GroupPolicyUsers"),
		},
		NewClient: func(string) (API, error) { return api, nil },
		Zone:      func() (string, int32) { return "UTC", 0 },
		Now:       func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
		wake:      make(chan struct{}, 1),
	}
	return l, q
}

func TestReconcile_DesiredEqualsAppliedNoFetch(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, emptyPolicyDoc())}
	l, q := testLoop(t, host, api)
	l.Applied.Set(3)
	l.desired.Store(3)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.gets != 0 {
		t.Fatalf("GET count=%d, want 0", api.gets)
	}
	if _, _, _, n := q.lastOK(); n != 0 {
		t.Fatalf("facts=%d, want 0", n)
	}
}

func TestReconcile_DesiredGreaterAppliesAndAdvances(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{
		dwordEntry(`Software\Policies\DadJoke`, "Marker", 1),
	}
	doc["users"] = map[string]any{
		testSID: []any{
			dwordEntry(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1),
		},
	}
	api := &fakeAPI{body: policyBody(4, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(4)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 4 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	ok, ver, _, n := q.lastOK()
	if !ok || ver != 4 || n != 1 {
		t.Fatalf("fact ok=%v ver=%d n=%d", ok, ver, n)
	}
	pol := l.paths().MachinePol()
	raw, err := host.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := gpreg.Decode(raw)
	if err != nil || len(ents) != 1 || ents[0].Value != "Marker" {
		t.Fatalf("machine pol: %v %+v", err, ents)
	}
	userPol, err := host.ReadFile(l.paths().UserPol(testSID))
	if err != nil {
		t.Fatal(err)
	}
	uents, err := gpreg.Decode(userPol)
	if err != nil || len(uents) != 1 {
		t.Fatalf("user pol: %v %+v", err, uents)
	}
	gpt, err := host.ReadFile(l.paths().MachineGPT())
	if err != nil || len(gpt) == 0 {
		t.Fatalf("machine gpt: %v %s", err, gpt)
	}
	ugpt, err := host.ReadFile(l.paths().UserGPT(testSID))
	if err != nil || len(ugpt) == 0 {
		t.Fatalf("user gpt: %v %s", err, ugpt)
	}
	if !hasACL(host, "state.json") {
		t.Fatal("manifest ACL not applied")
	}
}

func TestReconcile_GET404DoesNotApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{status: http.StatusNotFound}
	l, q := testLoop(t, host, api)
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	ok, _, title, n := q.lastOK()
	if ok || n != 1 || title == "" {
		t.Fatalf("want error fact, got ok=%v n=%d title=%q", ok, n, title)
	}
	if _, err := host.ReadFile(l.paths().MachinePol()); err == nil {
		t.Fatal("machine pol should not be written")
	}
}

func TestReconcile_GETInvalidBodyNoApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{body: []byte(`{"version":2,"document":"not-an-object"}`)}
	l, q := testLoop(t, host, api)
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	ok, _, title, n := q.lastOK()
	if ok || n != 1 || title == "" {
		t.Fatalf("want error fact, got ok=%v n=%d title=%q", ok, n, title)
	}
	if _, err := host.ReadFile(l.paths().MachinePol()); err == nil {
		t.Fatal("machine pol should not be written")
	}
}

func TestReconcile_InvalidDocumentNoApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{
		dwordEntry(`HKLM\Software\Policies\X`, "V", 1),
	}
	api := &fakeAPI{body: policyBody(2, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	ok, _, title, _ := q.lastOK()
	if ok || title == "" {
		t.Fatalf("want validation error fact, got ok=%v title=%q", ok, title)
	}
}

func TestReconcile_PartialElementFailDoesNotAdvance(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.failRefresh = "user"
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	doc["users"] = map[string]any{
		testSID: []any{dwordEntry(`Software\Policies\DadJoke`, "U", 1)},
	}
	api := &fakeAPI{body: policyBody(5, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(5)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d want 0", l.Applied.Get())
	}
	ok, _, title, _ := q.lastOK()
	if ok || !contains(title, "users."+testSID) {
		t.Fatalf("want per-element error, title=%q", title)
	}
}

func TestReconcile_CrashBetweenWriteAndManifest(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	api := &fakeAPI{body: policyBody(6, doc)}
	l, _ := testLoop(t, host, api)
	host.writeErr[l.paths().ManifestPath()] = fmt.Errorf("crash before manifest")
	l.desired.Store(6)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d after crash", l.Applied.Get())
	}
	if _, err := host.ReadFile(l.paths().MachinePol()); err != nil {
		t.Fatal("pol should be written before manifest")
	}
	delete(host.writeErr, l.paths().ManifestPath())
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 6 {
		t.Fatalf("applied=%d after retry", l.Applied.Get())
	}
}

func TestReconcile_CrashBetweenManifestAndAppliedReport(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	api := &fakeAPI{body: policyBody(7, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(7)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Simulate crash after manifest: new loop loads applied from disk, no extra fact.
	l2, q2 := testLoop(t, host, api)
	l2.Paths = l.Paths
	l2.Queue = q2
	l2.loadApplied()
	if l2.Applied.Get() != 7 {
		t.Fatalf("loaded applied=%d", l2.Applied.Get())
	}
	l2.desired.Store(7)
	if err := l2.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.gets != 1 {
		t.Fatalf("GET count=%d, want 1 (second loop must not fetch)", api.gets)
	}
	if _, _, _, n := q2.lastOK(); n != 0 {
		t.Fatalf("restart must not emit extra facts, n=%d", n)
	}
	_ = q
}

func TestReconcile_ReapplyAlreadyCorrectNoFactSpam(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	api := &fakeAPI{body: policyBody(8, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(8)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := host.files[l.paths().MachinePol()]
	l.desired.Store(8)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.gets != 1 {
		t.Fatalf("second reconcile fetched, gets=%d", api.gets)
	}
	if _, _, _, n := q.lastOK(); n != 1 {
		t.Fatalf("facts=%d want 1", n)
	}
	after := host.files[l.paths().MachinePol()]
	if string(before) != string(after) {
		t.Fatal("pol rewritten on no-op re-apply")
	}
}

func TestApplyDocumentRefusesPrivilegedSIDBeforeWrite(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, _ := testLoop(t, host, &fakeAPI{})
	errs := l.applyDocument(context.Background(), 1, policy.Document{
		Machine: []policy.RegistryEntry{
			{Key: `Software\Policies\DadJoke`, Value: "Marker", Type: "REG_DWORD", Op: "set", Data: []byte("1")},
		},
		Users: map[string][]policy.RegistryEntry{
			"S-1-5-18": {{Key: `Software\Policies\DadJoke`, Value: "X", Type: "REG_DWORD", Op: "set", Data: []byte("1")}},
		},
	})
	if len(errs) == 0 {
		t.Fatal("privileged SID must be refused")
	}
	if _, err := host.ReadFile(l.paths().MachinePol()); err == nil {
		t.Fatal("must not write machine pol before SID check")
	}
}

func TestReconcile_PrivilegedSIDRefused(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["users"] = map[string]any{
		"S-1-5-18": []any{dwordEntry(`Software\Policies\DadJoke`, "X", 1)},
	}
	api := &fakeAPI{body: policyBody(2, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(2)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("privileged SID must not apply")
	}
	ok, _, _, _ := q.lastOK()
	if ok {
		t.Fatal("want error fact")
	}
}

func TestReconcile_SerializeConcurrentApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	api := &fakeAPI{body: policyBody(9, doc)}
	l, _ := testLoop(t, host, api)
	l.desired.Store(9)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = l.reconcile(context.Background())
		}()
	}
	wg.Wait()
	raw, err := host.ReadFile(l.paths().MachinePol())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gpreg.Decode(raw); err != nil {
		t.Fatalf("corrupted pol: %v", err)
	}
	if l.Applied.Get() != 9 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
}

func TestManifestUnreadableFailClosed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, emptyPolicyDoc())})
	host.files[l.paths().ManifestPath()] = []byte("{")
	host.unreadable[l.paths().ManifestPath()] = true
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("must not apply with unreadable manifest")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !contains(title, "manifest") {
		t.Fatalf("title=%q", title)
	}
}

func TestManifestMissingProgramDataFailClosed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.mkdirErr = fmt.Errorf("mkdir ProgramData failed")
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, emptyPolicyDoc())})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("must not claim apply when ProgramData cannot be created")
	}
	ok, _, _, n := q.lastOK()
	if ok || n == 0 {
		t.Fatal("want error fact")
	}
}

func TestMergePreservesForeignOnApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, _ := testLoop(t, host, &fakeAPI{})
	foreign := gpreg.Entry{Key: `Software\Policies\Foreign`, Value: "KeepMe", Type: gpreg.TypeDWORD, Data: gpreg.DWORDData(0xF00D)}
	if err := host.WriteFile(l.paths().MachinePol(), gpreg.Encode([]gpreg.Entry{foreign})); err != nil {
		t.Fatal(err)
	}
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(1, doc)}, nil
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ := host.ReadFile(l.paths().MachinePol())
	ents, err := gpreg.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	foundF, foundO := false, false
	for _, e := range ents {
		if e.Value == "KeepMe" {
			foundF = true
		}
		if e.Value == "Marker" {
			foundO = true
		}
	}
	if !foundF || !foundO {
		t.Fatalf("foreign=%v ours=%v entries=%+v", foundF, foundO, ents)
	}

	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(2, emptyPolicyDoc())}, nil
	}
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ = host.ReadFile(l.paths().MachinePol())
	ents, _ = gpreg.Decode(raw)
	foundF, foundO = false, false
	for _, e := range ents {
		if e.Value == "KeepMe" {
			foundF = true
		}
		if e.Value == "Marker" {
			foundO = true
		}
	}
	if !foundF || foundO {
		t.Fatalf("after rollback foreign=%v ours=%v", foundF, foundO)
	}
}

func TestLiveApplyOnlyWhenHiveLoaded(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.hive[testSID] = true
	doc := emptyPolicyDoc()
	doc["users"] = map[string]any{
		testSID: []any{dwordEntry(`Software\Policies\DadJoke`, "U", 1)},
	}
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	host.mu.Lock()
	n := len(host.live)
	host.mu.Unlock()
	if n != 1 {
		t.Fatalf("live applies=%d", n)
	}

	host2 := newFakeHost()
	l2, _ := testLoop(t, host2, &fakeAPI{body: policyBody(1, doc)})
	l2.desired.Store(1)
	_ = l2.reconcile(context.Background())
	host2.mu.Lock()
	n2 := len(host2.live)
	host2.mu.Unlock()
	if n2 != 0 {
		t.Fatalf("live apply without hive: %d", n2)
	}
}

func TestNotifyDesiredDoesNotBlock(t *testing.T) {
	t.Parallel()
	l := New(nil, nil)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			l.NotifyDesired(int32(i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("NotifyDesired blocked")
	}
}

func TestAppliesLogonHoursExtras(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": testSID, "hours": base64.StdEncoding.EncodeToString(policy.AllDeniedHours())},
		},
	}
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	host.mu.Lock()
	got := host.logonHours[testSID]
	host.mu.Unlock()
	if !policy.HoursEqual(got, policy.AllDeniedHours()) {
		t.Fatalf("logon hours not applied: %x", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		jsonContains(s, sub))
}

func jsonContains(s, sub string) bool {
	return len(s) > 0 && len(sub) > 0 && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestLoadAppliedFromManifest(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, _ := testLoop(t, host, &fakeAPI{})
	man := emptyManifest()
	man.AppliedVersion = 11
	raw, _ := json.Marshal(man)
	_ = host.WriteFile(l.paths().ManifestPath(), raw)
	l.loadApplied()
	if l.Applied.Get() != 11 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
}
