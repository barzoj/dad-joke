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

func TestDrift_AppLockerMissingAppContainerAllowRestores(t *testing.T) {
	t.Parallel()
	const (
		appPkgGUID  = "00000000-0000-4000-8000-0000000000a2"
		restPkgGUID = "00000000-0000-4000-8000-0000000000a3"
	)
	host := newFakeHost()
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{appPkgGUID, `<FilePathRule Id="` + appPkgGUID + `" Name="Allow All Application Packages" Description="" UserOrGroupSid="S-1-15-2-1" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`},
		policyRule{restPkgGUID, `<FilePathRule Id="` + restPkgGUID + `" Name="Allow All Restricted Application Packages" Description="" UserOrGroupSid="S-1-15-2-2" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Simulate tamper that leaves Everyone+deny+Appx but strips AppContainer Exe Allows.
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled">` +
		allowAllXML(testAllowGUID) +
		hashDenyXML(testDenyGUID, testUserSID, "0xAA") +
		`</RuleCollection><RuleCollection Type="Appx" EnforcementMode="Enabled">` +
		allowAppxPackagedXML(testAppxPackagedGUID) +
		`</RuleCollection></AppLockerPolicy>`

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	if !strings.Contains(host.appLockerXML, appPkgGUID) || !strings.Contains(host.appLockerXML, restPkgGUID) {
		t.Fatalf("AppContainer allow rules not restored; xml=%s", truncate(host.appLockerXML, 500))
	}
	if !strings.Contains(host.appLockerXML, `S-1-15-2-1`) || !strings.Contains(host.appLockerXML, `S-1-15-2-2`) {
		t.Fatalf("AppContainer SIDs missing after restore; xml=%s", truncate(host.appLockerXML, 500))
	}
}

func TestDrift_AppLockerMissingAppxAllowRestores(t *testing.T) {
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
	// Tamper: Exe intact, Appx collection stripped (Windows Event 8027 failure mode).
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled">` +
		allowAllXML(testAllowGUID) +
		hashDenyXML(testDenyGUID, testUserSID, "0xAA") +
		`</RuleCollection></AppLockerPolicy>`

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	if !strings.Contains(host.appLockerXML, testAppxPackagedGUID) {
		t.Fatalf("Appx allow rule not restored; xml=%s", truncate(host.appLockerXML, 500))
	}
	if !strings.Contains(host.appLockerXML, `Type="Appx"`) || !strings.Contains(host.appLockerXML, `PublisherName="*"`) {
		t.Fatalf("Appx collection missing after restore; xml=%s", truncate(host.appLockerXML, 500))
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

// TestDrift_LogonHours_LaggingRead_SingleAPIOneDrift covers issue #73: when
// Get and Set share one store (hoursSyncOnSet), a write-path tamper is seen
// once, restored once, and a second drift tick stays quiet. When read lags
// behind write (hoursSyncOnSet=false), the same restore leaves Get stale so
// the next tick reports drift again — the dual-path failure mode NetAPI
// unification removes.
func TestDrift_LogonHours_LaggingRead_SingleAPIOneDrift(t *testing.T) {
	t.Parallel()
	allow := policy.AllAllowedHours()
	deny := policy.AllDeniedHours()

	t.Run("single_api_write_path_tamper_one_drift", func(t *testing.T) {
		t.Parallel()
		host := newFakeHost()
		host.hoursReadLag = map[string][]byte{}
		host.hoursSyncOnSet = true // Get returns what Set wrote
		doc := hoursDoc(testSID, deny)
		api := &fakeAPI{body: policyBody(1, doc)}
		l, q := testLoop(t, host, api)
		l.desired.Store(1)
		if err := l.reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		host.mu.Lock()
		host.sessions = nil
		host.mu.Unlock()

		// Tamper through the write path (same as outside net user /times:all).
		_ = host.SetLogonHours(testSID, allow)
		got, err := host.GetLogonHours(testSID)
		if err != nil || !policy.HoursEqual(got, allow) {
			t.Fatalf("single-API Get after Set: %x err=%v want allow", got, err)
		}

		if err := l.reconcileDrift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q.countKind(agentapi.PolicyDrift) != 1 {
			t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
		}
		got, err = host.GetLogonHours(testSID)
		if err != nil || !policy.HoursEqual(got, deny) {
			t.Fatalf("after restore Get=%x err=%v want deny", got, err)
		}
		if err := l.reconcileDrift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q.countKind(agentapi.PolicyDrift) != 1 {
			t.Fatalf("repeat tick drift=%d want 1 (Get must see restore)", q.countKind(agentapi.PolicyDrift))
		}
	})

	t.Run("lagging_read_after_write_repeats_drift", func(t *testing.T) {
		t.Parallel()
		host := newFakeHost()
		host.hoursReadLag = map[string][]byte{testSID: append([]byte(nil), deny...)}
		host.hoursSyncOnSet = false // Get stays on hoursReadLag; Set only updates logonHours
		host.logonHours = map[string][]byte{testSID: append([]byte(nil), deny...)}
		doc := hoursDoc(testSID, deny)
		api := &fakeAPI{body: policyBody(1, doc)}
		l, q := testLoop(t, host, api)
		l.desired.Store(1)
		// Seed ownership without going through Set (avoids needing sync).
		l.Host = host
		if err := l.reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Re-seed lag view to owned deny after apply's Sets (apply may have
		// written while Get still read lag — force a clean owned baseline).
		host.mu.Lock()
		host.hoursReadLag[testSID] = append([]byte(nil), deny...)
		host.logonHours[testSID] = append([]byte(nil), deny...)
		host.sessions = nil
		host.mu.Unlock()
		man := mustLoadMan(t, l)
		if _, ok := man.LogonHours[testSID]; !ok {
			t.Fatal("expected logon_hours ownership after apply")
		}

		// Write-path tamper only: LSA/write shows allow, ADSI/read still deny.
		host.tamperLogonHoursWriteOnly(testSID, allow)
		got, err := host.GetLogonHours(testSID)
		if err != nil || !policy.HoursEqual(got, deny) {
			t.Fatalf("lagging Get after write-only tamper: %x err=%v want still deny", got, err)
		}
		// Drift misses the write-path allow (Get still matches owned deny).
		if err := l.reconcileDrift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q.countKind(agentapi.PolicyDrift) != 0 {
			t.Fatalf("lagging read missed write-path tamper: drift=%d want 0", q.countKind(agentapi.PolicyDrift))
		}

		// Now model post-write ADSI lag the other way: Get still shows allow
		// after we Set deny (restore). Force Get to see allow while owned is deny.
		host.mu.Lock()
		host.hoursReadLag[testSID] = append([]byte(nil), allow...)
		host.logonHours[testSID] = append([]byte(nil), allow...)
		host.mu.Unlock()
		if err := l.reconcileDrift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q.countKind(agentapi.PolicyDrift) != 1 {
			t.Fatalf("drift facts=%d want 1 after visible tamper", q.countKind(agentapi.PolicyDrift))
		}
		// Restore Set updated write store to deny, but lagging Get still allow.
		host.mu.Lock()
		writeGot := append([]byte(nil), host.logonHours[testSID]...)
		host.hoursReadLag[testSID] = append([]byte(nil), allow...) // still lagging
		host.mu.Unlock()
		if !policy.HoursEqual(writeGot, deny) {
			t.Fatalf("write store after restore=%x want deny", writeGot)
		}
		if err := l.reconcileDrift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q.countKind(agentapi.PolicyDrift) != 2 {
			t.Fatalf("lagging read after own write re-fires drift=%d want 2", q.countKind(agentapi.PolicyDrift))
		}
	})
}

// TestDrift_LogonHours_SpringGapNoRepeatDrift: asymmetric spring-Sunday masks
// share one GMT bit; GMT-domain compare must not emit repeated policy.drift.
func TestDrift_LogonHours_SpringGapNoRepeatDrift(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 3, 29, 12, 0, 0, 0, loc) // spring-forward Sunday

	cases := []struct {
		name string
		mask []byte
	}{
		{
			name: "all_allowed_except_sun_03",
			mask: func() []byte {
				m := policy.AllAllowedHours()
				policy.SetHourBit(m, time.Sunday, 3, false)
				return m
			}(),
		},
		{
			name: "sun_02_only",
			mask: func() []byte {
				m := policy.AllDeniedHours()
				policy.SetHourBit(m, time.Sunday, 2, true)
				return m
			}(),
		},
		{
			name: "sun_03_only",
			mask: func() []byte {
				m := policy.AllDeniedHours()
				policy.SetHourBit(m, time.Sunday, 3, true)
				return m
			}(),
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			host := newFakeHost()
			host.hoursConvertLoc = loc
			host.hoursConvertNow = now
			api := &fakeAPI{body: policyBody(1, hoursDoc(testSID, tc.mask))}
			l, q := testLoop(t, host, api)
			l.Location = loc
			l.Now = func() time.Time { return now }
			l.desired.Store(1)
			if err := l.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			gotGMT, err := host.GetLogonHours(testSID)
			if err != nil {
				t.Fatal(err)
			}
			wantGMT, err := policy.LocalHoursToGMT(tc.mask, loc, now)
			if err != nil {
				t.Fatal(err)
			}
			if !policy.HoursEqual(gotGMT, wantGMT) {
				t.Fatalf("GMT-domain unequal after apply; got=%x want=%x", gotGMT, wantGMT)
			}
			setsBefore := len(host.setHoursCalls)
			if err := l.reconcileDrift(context.Background()); err != nil {
				t.Fatal(err)
			}
			if q.countKind(agentapi.PolicyDrift) != 0 {
				t.Fatalf("policy.drift=%d want 0 after spring-gap apply", q.countKind(agentapi.PolicyDrift))
			}
			if err := l.reconcileDrift(context.Background()); err != nil {
				t.Fatal(err)
			}
			if q.countKind(agentapi.PolicyDrift) != 0 {
				t.Fatalf("repeated policy.drift=%d want 0", q.countKind(agentapi.PolicyDrift))
			}
			host.mu.Lock()
			setsAfter := len(host.setHoursCalls)
			host.mu.Unlock()
			if setsAfter != setsBefore {
				t.Fatalf("drift rewrite set calls=%d want 0 extra", setsAfter-setsBefore)
			}
		})
	}
}

// TestDrift_LogonHours_FallBackPartialGMTTamper: want allows local Sun 02 (both
// GMT Sun 00 and 01). Clearing only one GMT bit must unequal and restore once.
func TestDrift_LogonHours_FallBackPartialGMTTamper(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, loc) // fall-back Sunday

	want := policy.AllDeniedHours()
	policy.SetHourBit(want, time.Sunday, 2, true)
	wantGMT, err := policy.LocalHoursToGMT(want, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOnGMT(wantGMT, time.Sunday, 0) || !hourBitOnGMT(wantGMT, time.Sunday, 1) {
		t.Fatalf("fixture wantGMT must set both fold bits; gmt=%x", wantGMT)
	}

	for _, clear := range []struct {
		name string
		day  time.Weekday
		hour int
	}{
		{"clear_gmt_sun_00", time.Sunday, 0},
		{"clear_gmt_sun_01", time.Sunday, 1},
	} {
		clear := clear
		t.Run(clear.name, func(t *testing.T) {
			t.Parallel()
			host := newFakeHost()
			host.hoursConvertLoc = loc
			host.hoursConvertNow = now
			api := &fakeAPI{body: policyBody(1, hoursDoc(testSID, want))}
			l, q := testLoop(t, host, api)
			l.Location = loc
			l.Now = func() time.Time { return now }
			l.desired.Store(1)
			if err := l.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}

			// Outside tamper: clear exactly one fold GMT bit in the SAM store.
			host.mu.Lock()
			tampered := append([]byte(nil), host.logonHours[testSID]...)
			bit := int(clear.day)*24 + clear.hour
			tampered[bit/8] &^= 1 << uint(bit%8)
			host.logonHours[testSID] = tampered
			host.mu.Unlock()

			got, err := host.GetLogonHours(testSID)
			if err != nil {
				t.Fatal(err)
			}
			if policy.HoursEqual(got, wantGMT) {
				t.Fatal("partial GMT tamper must not equal wantGMT")
			}
			// Local OR read-back would still show Sun 02 allowed — GMT compare must not.
			localView, err := policy.GMTHoursToLocal(got, loc, now)
			if err != nil {
				t.Fatal(err)
			}
			if !policy.HoursAllowedAt(localView, time.Date(2026, 10, 25, 2, 30, 0, 0, loc)) {
				t.Fatal("fixture: local OR view should still allow Sun 02 after one-bit clear")
			}

			driftBefore := q.countKind(agentapi.PolicyDrift)
			if err := l.reconcileDrift(context.Background()); err != nil {
				t.Fatal(err)
			}
			if q.countKind(agentapi.PolicyDrift) != driftBefore+1 {
				t.Fatalf("policy.drift=%d want %d", q.countKind(agentapi.PolicyDrift), driftBefore+1)
			}
			restored, err := host.GetLogonHours(testSID)
			if err != nil {
				t.Fatal(err)
			}
			if !policy.HoursEqual(restored, wantGMT) {
				t.Fatalf("restore got=%x wantGMT=%x", restored, wantGMT)
			}
			if err := l.reconcileDrift(context.Background()); err != nil {
				t.Fatal(err)
			}
			if q.countKind(agentapi.PolicyDrift) != driftBefore+1 {
				t.Fatalf("quiet tick drift=%d want %d", q.countKind(agentapi.PolicyDrift), driftBefore+1)
			}
		})
	}
}

func hourBitOnGMT(mask []byte, day time.Weekday, hour int) bool {
	bit := int(day)*24 + hour
	return mask[bit/8]&(1<<uint(bit%8)) != 0
}

func TestDriftInterval_FromConfig(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	l, _ := testLoop(t, host, &fakeAPI{})
	if got := l.driftInterval(); got != defaultDriftInterval {
		t.Fatalf("default interval=%v want %v", got, defaultDriftInterval)
	}
	cfg := *l.Config
	cfg.PolicyDriftIntervalSeconds = 7
	l.Config = &cfg
	if got := l.driftInterval(); got != 7*time.Second {
		t.Fatalf("config interval=%v want 7s", got)
	}
	l.DriftInterval = 3 * time.Second
	if got := l.driftInterval(); got != 3*time.Second {
		t.Fatalf("field override=%v want 3s", got)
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
