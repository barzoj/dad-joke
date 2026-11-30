package policyapply

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

// stepClock fires After channels when Advance is called (unit-test drift ticks).
type stepClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []chan time.Time
}

func newStepClock(t time.Time) *stepClock {
	return &stepClock{now: t}
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) After(time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.waiters = append(c.waiters, ch)
	return ch
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	waiters := append([]chan time.Time(nil), c.waiters...)
	c.waiters = nil
	now := c.now
	c.mu.Unlock()
	for _, ch := range waiters {
		ch <- now
	}
}

func applyMachineMarker(t *testing.T, host *fakeHost, api *fakeAPI) (*Loop, *fakeQueue) {
	t.Helper()
	doc := emptyPolicyDoc()
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	api.body = policyBody(1, doc)
	l, q := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	return l, q
}

func TestDrift_NoDriftNoFactNoApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{}
	l, q := applyMachineMarker(t, host, api)
	getsBefore := api.gets
	liveBefore := len(host.live)
	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.gets != getsBefore {
		t.Fatalf("GET count=%d want %d (no fetch on clean tick)", api.gets, getsBefore)
	}
	if len(host.live) != liveBefore {
		t.Fatalf("live applies changed on clean tick")
	}
	if q.countKind(agentapi.PolicyDrift) != 0 {
		t.Fatalf("drift facts=%d want 0", q.countKind(agentapi.PolicyDrift))
	}
}

func TestDrift_RegistryLiveDeleteRestoresOnce(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{}
	l, q := applyMachineMarker(t, host, api)
	host.deleteLive(LiveMachine, "", `Software\Policies\DadJoke`, "Marker")

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	kind, title, ver, ok := q.lastKind()
	if !ok || kind != agentapi.PolicyDrift || ver != 1 || !strings.Contains(title, "machine.live") {
		t.Fatalf("last fact kind=%s title=%q ver=%d", kind, title, ver)
	}
	_, _, present, err := host.ReadLive(LiveMachine, "", `Software\Policies\DadJoke`, "Marker")
	if err != nil || !present {
		t.Fatalf("live value not restored: present=%v err=%v", present, err)
	}

	// Second tick after restore → no further drift facts.
	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts after clean tick=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
}

func TestDrift_ForeignChangeIgnored(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{}
	l, q := applyMachineMarker(t, host, api)

	// Plant a foreign .pol entry and a foreign live value — not ours.
	pol := l.paths().MachinePol()
	raw, _ := host.ReadFile(pol)
	ents, _ := gpreg.Decode(raw)
	ents = append(ents, gpreg.Entry{
		Key: `Software\Policies\Foreign`, Value: "KeepMe", Type: gpreg.TypeDWORD, Data: gpreg.DWORDData(0xF00D),
	})
	_ = host.WriteFile(pol, gpreg.Encode(ents))
	host.setLive(LiveMachine, "", `Software\Policies\Foreign`, "KeepMe", gpreg.TypeDWORD, gpreg.DWORDData(0xF00D))
	host.setLive(LiveMachine, "", `Software\Policies\Foreign`, "KeepMe", gpreg.TypeDWORD, gpreg.DWORDData(0xBEEF))

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 0 {
		t.Fatalf("foreign change emitted drift")
	}
	_, data, present, _ := host.ReadLive(LiveMachine, "", `Software\Policies\Foreign`, "KeepMe")
	if !present || !bytes.Equal(data, gpreg.DWORDData(0xBEEF)) {
		t.Fatal("foreign live value was overwritten")
	}
}

func TestDrift_DesiredBumpDuringDriftTickSingleApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{}
	l, q := applyMachineMarker(t, host, api)
	host.deleteLive(LiveMachine, "", `Software\Policies\DadJoke`, "Marker")

	doc2 := emptyPolicyDoc()
	doc2["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 2)}
	api.body = policyBody(2, doc2)
	l.desired.Store(2)

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 2 {
		t.Fatalf("applied=%d want 2", l.Applied.Get())
	}
	if q.countKind(agentapi.PolicyDrift) != 0 {
		t.Fatalf("expected policy.result not drift; drift=%d", q.countKind(agentapi.PolicyDrift))
	}
	if q.countKind(agentapi.PolicyResult) != 2 { // initial apply + version bump
		t.Fatalf("policy.result=%d want 2", q.countKind(agentapi.PolicyResult))
	}
	typ, data, present, err := host.ReadLive(LiveMachine, "", `Software\Policies\DadJoke`, "Marker")
	if err != nil || !present || typ != gpreg.TypeDWORD || !bytes.Equal(data, gpreg.DWORDData(2)) {
		t.Fatalf("live not new desired: present=%v typ=%d data=%x", present, typ, data)
	}
}

func TestDrift_UnloadedHiveUsesPolOnly(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	// Hive NOT loaded.
	doc := emptyPolicyDoc()
	doc["users"] = map[string]any{
		testSID: []any{dwordEntry(`Software\Policies\DadJoke`, "U", 1)},
	}
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Corrupt .pol (next-logon path) → drift even though live HKU was never written.
	_ = host.WriteFile(l.paths().UserPol(testSID), gpreg.Encode(nil))
	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	kind, title, _, _ := q.lastKind()
	if kind != agentapi.PolicyDrift || !strings.Contains(title, ".pol") {
		t.Fatalf("want .pol drift title, got %s %q", kind, title)
	}
	// Live map must stay empty (hive unloaded — no NTUSER.DAT load).
	host.mu.Lock()
	nLive := 0
	for k := range host.liveReg {
		if k.scope == LiveUser {
			nLive++
		}
	}
	host.mu.Unlock()
	if nLive != 0 {
		t.Fatalf("live user writes=%d want 0 for unloaded hive", nLive)
	}
}

func TestDrift_AppLockerMissingRuleRestores(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Clear effective AppLocker our-rules without a document change.
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured"></RuleCollection></AppLockerPolicy>`

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	if !strings.Contains(host.appLockerXML, testDenyGUID) {
		t.Fatal("AppLocker deny not restored")
	}
	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("repeat tick drift=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
}

func TestDrift_LogonHoursChangedRestoresNoLogoffWhenAllowed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	allow := policy.AllAllowedHours()
	doc := hoursDoc(testSID, allow)
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Tamper SAM hours; no interactive sessions → restore must not log anyone off.
	_ = host.SetLogonHours(testSID, policy.AllDeniedHours())
	host.mu.Lock()
	host.sessions = nil
	host.mu.Unlock()

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	host.mu.Lock()
	got := host.logonHours[testSID]
	logoffs := len(host.logoffs)
	host.mu.Unlock()
	if !policy.HoursEqual(got, allow) {
		t.Fatalf("hours not restored")
	}
	if logoffs != 0 {
		t.Fatalf("logoffs=%d want 0 (drift of hours must not log off unless hours-vs-now requires it)", logoffs)
	}
}

func TestDrift_SerializeWithDesiredApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	api := &fakeAPI{}
	l, _ := applyMachineMarker(t, host, api)
	doc2 := emptyPolicyDoc()
	doc2["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 9)}
	api.body = policyBody(9, doc2)
	l.desired.Store(9)
	host.deleteLive(LiveMachine, "", `Software\Policies\DadJoke`, "Marker")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = l.reconcile(context.Background())
			_ = l.reconcileDrift(context.Background())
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
		t.Fatalf("applied=%d want 9", l.Applied.Get())
	}
}
