package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testAppxPackagedGUID = "00000000-0000-4000-8000-0000000000b1"

func allowAppxPackagedXML(id string) string {
	return `<FilePublisherRule Id="` + id + `" Name="Allow All signed packaged apps" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule>`
}

func srpMachineDoc(mode int, rules ...policyRule) map[string]any {
	machine := []any{
		map[string]any{
			"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe`, "value": "EnforcementMode",
			"type": "REG_DWORD", "data": mode, "op": "set",
		},
	}
	for _, r := range rules {
		machine = append(machine, map[string]any{
			"key":   `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + r.id,
			"value": "Value", "type": "REG_SZ", "data": r.xml, "op": "set",
		})
	}
	// Pair Exe with SrpV2\Appx (Windows Event 8027).
	machine = append(machine,
		map[string]any{
			"key": `Software\Policies\Microsoft\Windows\SrpV2\Appx`, "value": "EnforcementMode",
			"type": "REG_DWORD", "data": mode, "op": "set",
		},
		map[string]any{
			"key":   `Software\Policies\Microsoft\Windows\SrpV2\Appx\` + testAppxPackagedGUID,
			"value": "Value", "type": "REG_SZ", "data": allowAppxPackagedXML(testAppxPackagedGUID), "op": "set",
		},
	)
	doc := emptyPolicyDoc()
	doc["machine"] = machine
	return doc
}

type policyRule struct {
	id, xml string
}

func TestReconcile_AppLockerApplyAndNoOp(t *testing.T) {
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
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	if host.appIDEnsures != 1 || host.appIDStarts != 1 {
		t.Fatalf("AppID ensures=%d starts=%d want 1/1 (stopped→start)", host.appIDEnsures, host.appIDStarts)
	}
	if len(host.appLockerSets) != 1 {
		t.Fatalf("Set-AppLockerPolicy calls=%d", len(host.appLockerSets))
	}
	if host.flushCount != 0 {
		t.Fatalf("flush=%d want 0 on apply (flush only on teardown)", host.flushCount)
	}
	if !strings.Contains(host.appLockerSets[0], testDenyGUID) {
		t.Fatal("deny missing from effective policy")
	}
	ok, _, _, n := q.lastOK()
	if !ok || n != 1 {
		t.Fatalf("fact ok=%v n=%d", ok, n)
	}

	// Re-apply same version: no fetch, no AppLocker rewrite.
	setsBefore := len(host.appLockerSets)
	ensuresBefore := host.appIDEnsures
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.gets != 1 || len(host.appLockerSets) != setsBefore || host.flushCount != 0 || host.appIDEnsures != ensuresBefore {
		t.Fatalf("no-op broken gets=%d sets=%d flush=%d ensures=%d", api.gets, len(host.appLockerSets), host.flushCount, host.appIDEnsures)
	}
}

func TestReconcile_AppLockerRunningAppIDNotRestartedOnApplyOrFlush(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appIDAlreadyRunning = true
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if host.appIDEnsures != 1 {
		t.Fatalf("ensures=%d want 1", host.appIDEnsures)
	}
	if host.appIDStarts != 0 {
		t.Fatalf("starts=%d want 0 (already Running → no start/restart on apply)", host.appIDStarts)
	}
	if len(host.appLockerSets) != 1 {
		t.Fatalf("sets=%d", len(host.appLockerSets))
	}

	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(2, emptyPolicyDoc())}, nil
	}
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if host.flushCount != 1 {
		t.Fatalf("flush=%d want 1", host.flushCount)
	}
	if host.appIDStarts != 0 {
		t.Fatalf("starts=%d want 0 after teardown+flush (no restart)", host.appIDStarts)
	}
	// Ensure runs once more before teardown Set; still no Start (already Running).
	if host.appIDEnsures != 2 {
		t.Fatalf("ensures=%d want 2 (apply + teardown)", host.appIDEnsures)
	}
}

func TestReconcile_AppLockerStoppedAppIDStartedThenApply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appIDAlreadyRunning = false
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if host.appIDStarts != 1 {
		t.Fatalf("starts=%d want 1 (Stopped → start once)", host.appIDStarts)
	}
	if host.appIDEnsures != 1 {
		t.Fatalf("ensures=%d want 1", host.appIDEnsures)
	}
	if len(host.appLockerSets) != 1 || !strings.Contains(host.appLockerSets[0], testDenyGUID) {
		t.Fatal("apply must Set-AppLockerPolicy after start")
	}
	if !host.appIDAlreadyRunning {
		t.Fatal("Ensure must leave AppIDSvc Running")
	}
}

func TestReconcile_AppLockerTeardownFlushes(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(2, emptyPolicyDoc())}, nil
	}
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 2 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	if host.flushCount != 1 {
		t.Fatalf("flush=%d want 1 (teardown must flush AppIDSvc cache)", host.flushCount)
	}
	last := host.appLockerSets[len(host.appLockerSets)-1]
	if strings.Contains(last, testDenyGUID) {
		t.Fatal("deny still in effective policy after teardown")
	}
	if !strings.Contains(last, `EnforcementMode="NotConfigured"`) {
		t.Fatalf("want NotConfigured after empty ours, got %s", last)
	}
}

func TestReconcile_AppLockerTeardownFlushFailureDoesNotAdvance(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	host.flushErr = fmt.Errorf("gpupdate failed")
	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(2, emptyPolicyDoc())}, nil
	}
	l.desired.Store(2)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d want 1 (flush failure must not advance)", l.Applied.Get())
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(title, "applocker") {
		t.Fatalf("want applocker error fact, ok=%v title=%q", ok, title)
	}
}

func TestReconcile_AppIDStartFailureDoesNotAdvance(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appIDErr = fmt.Errorf("cannot start AppIDSvc")
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("must not advance when AppIDSvc fails")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(title, "applocker") {
		t.Fatalf("ok=%v title=%q", ok, title)
	}
}

func TestReconcile_SetAppLockerFailureDoesNotAdvance(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appLockerErr = fmt.Errorf("Set-AppLockerPolicy failed")
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("must not advance on Set-AppLockerPolicy failure")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(title, "applocker") {
		t.Fatalf("ok=%v title=%q", ok, title)
	}
}

func TestReconcile_WritablePathOnlyRefused(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testPathGUID, pathDenyXML(testPathGUID, testUserSID, `%LOCALAPPDATA%\Games\x.exe`)},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("writable path-only must not apply")
	}
	if len(host.appLockerSets) != 0 {
		t.Fatal("must not Set-AppLockerPolicy for refused document")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(title, "user-writable") {
		t.Fatalf("ok=%v title=%q", ok, title)
	}
}

func TestReconcile_DenyAllWithoutBaselineRefused(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("deny-all-without-allow must not apply")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(strings.ToLower(title), "baseline") {
		t.Fatalf("title=%q", title)
	}
}

func TestReconcile_AuditModeStillSetsPolicy(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := srpMachineDoc(0, // AuditOnly
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	if !strings.Contains(host.appLockerSets[0], `EnforcementMode="AuditOnly"`) {
		t.Fatalf("xml=%s", host.appLockerSets[0])
	}
}

func TestReconcile_PreservesForeignAppLockerOnTeardown(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FilePathRule Id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" Name="Foreign" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions></FilePathRule></RuleCollection></AppLockerPolicy>`
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(2, emptyPolicyDoc())}, nil
	}
	l.desired.Store(2)
	_ = l.reconcile(context.Background())
	last := host.appLockerSets[len(host.appLockerSets)-1]
	if !strings.Contains(last, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatalf("foreign missing after teardown: %s", last)
	}
	if strings.Contains(last, testDenyGUID) {
		t.Fatal("ours still present")
	}
}

func TestReconcile_ExeOnlyDocumentSynthesizesAppx(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	// Older Exe-only document (no SrpV2\Appx). Apply must synthesize Appx
	// so Windows Event 8027 does not fire and offline auto-unblock can lift denies.
	doc := emptyPolicyDoc()
	doc["machine"] = []any{
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe`, "value": "EnforcementMode", "type": "REG_DWORD", "data": 1, "op": "set"},
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testAllowGUID, "value": "Value", "type": "REG_SZ", "data": allowAllXML(testAllowGUID), "op": "set"},
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testDenyGUID, "value": "Value", "type": "REG_SZ", "data": hashDenyXML(testDenyGUID, testUserSID, "0xAA"), "op": "set"},
	}
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d want 1", l.Applied.Get())
	}
	if len(host.appLockerSets) == 0 {
		t.Fatal("expected Set-AppLockerPolicy")
	}
	xml := host.appLockerSets[len(host.appLockerSets)-1]
	if !strings.Contains(xml, `Type="Appx"`) || !strings.Contains(xml, `PublisherName="*"`) {
		t.Fatalf("Exe-only document must synthesize Appx Allow; xml=%s", xml)
	}
}

func TestApplyDocument_AppLockerValidationBeforeWrite(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, _ := testLoop(t, host, &fakeAPI{})
	raw, _ := json.Marshal(`%LOCALAPPDATA%\x.exe`)
	_ = raw
	doc := emptyPolicyDoc()
	doc["machine"] = []any{
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe`, "value": "EnforcementMode", "type": "REG_DWORD", "data": 1, "op": "set"},
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testAllowGUID, "value": "Value", "type": "REG_SZ", "data": allowAllXML(testAllowGUID), "op": "set"},
		map[string]any{"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testPathGUID, "value": "Value", "type": "REG_SZ", "data": pathDenyXML(testPathGUID, testUserSID, `%LOCALAPPDATA%\x.exe`), "op": "set"},
	}
	// Use reconcile path with decoded document via API.
	l.NewClient = func(string) (API, error) {
		return &fakeAPI{body: policyBody(1, doc)}, nil
	}
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if _, err := host.ReadFile(l.paths().MachinePol()); err == nil {
		t.Fatal("must not write Registry.pol when AppLocker validation fails")
	}
}
