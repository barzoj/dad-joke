package policyapply

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

func TestAppIDPolicyConvertPowerShell_FreshCacheContract(t *testing.T) {
	t.Parallel()
	ps := AppIDPolicyConvertPowerShell()
	if !strings.Contains(ps, "function Invoke-DadJokeAppIDPolicyConvert") {
		t.Fatal("must define Invoke-DadJokeAppIDPolicyConvert")
	}
	if !strings.Contains(ps, `Join-Path $env:WINDIR 'System32\AppLocker\Exe.AppLocker'`) {
		t.Fatal("must check Exe.AppLocker path")
	}
	if !strings.Contains(ps, "$mtime -gt $started") {
		t.Fatal("must require Exe.AppLocker mtime strictly newer than -Started")
	}
	if !strings.Contains(ps, "$maxTries = 5") {
		t.Fatal("must bound converter retries")
	}
	if !strings.Contains(ps, "Start-Sleep -Seconds 1") {
		t.Fatal("must wait ~1s between stale retries")
	}
	if strings.Contains(strings.ToLower(ps), "restart-service") {
		t.Fatal("convert-until-fresh must not Restart-Service AppIDSvc")
	}
	if appLockerConvertMaxTries != 5 {
		t.Fatalf("Go max tries=%d must match PowerShell maxTries=5", appLockerConvertMaxTries)
	}
}

func TestAppIDConvertRunner_RetriesUntilCacheFresh(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	stale := start.Add(-time.Minute)
	fresh := start.Add(2 * time.Second)
	var converts int
	var sleeps int
	r := appIDConvertRunner{
		ConvertOnce: func(context.Context) error {
			converts++
			return nil
		},
		CacheModTime: func() (time.Time, bool, error) {
			if converts < 2 {
				return stale, true, nil
			}
			return fresh, true, nil
		},
		Sleep: func(context.Context, time.Duration) error {
			sleeps++
			return nil
		},
		Now:       func() time.Time { return start },
		MaxTries:  5,
		RetryWait: time.Second,
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if converts != 2 {
		t.Fatalf("converts=%d want 2 (stale then fresh)", converts)
	}
	if sleeps != 1 {
		t.Fatalf("sleeps=%d want 1 between tries", sleeps)
	}
}

func TestAppIDConvertRunner_AcceptsCacheWrittenBeforeConvert(t *testing.T) {
	t.Parallel()
	// Callers stamp start before Set-AppLockerPolicy / gpupdate. A rewrite
	// during that pre-work must satisfy freshness even if ConvertOnce itself
	// does not advance mtime again.
	start := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	writtenDuringSet := start.Add(500 * time.Millisecond)
	var converts int
	r := appIDConvertRunner{
		ConvertOnce: func(context.Context) error {
			converts++
			return nil
		},
		CacheModTime: func() (time.Time, bool, error) {
			return writtenDuringSet, true, nil
		},
		Sleep: func(context.Context, time.Duration) error {
			t.Fatal("must not retry when cache is already newer than start")
			return nil
		},
		Now:       func() time.Time { return start },
		MaxTries:  5,
		RetryWait: time.Second,
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if converts != 1 {
		t.Fatalf("converts=%d want 1", converts)
	}
}

func TestAppIDConvertRunner_FailsWhenCacheStaysStale(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	stale := start.Add(-time.Second)
	var converts int
	r := appIDConvertRunner{
		ConvertOnce: func(context.Context) error {
			converts++
			return nil
		},
		CacheModTime: func() (time.Time, bool, error) {
			return stale, true, nil
		},
		Sleep:     func(context.Context, time.Duration) error { return nil },
		Now:       func() time.Time { return start },
		MaxTries:  5,
		RetryWait: time.Second,
	}
	err := r.Run(context.Background())
	if err == nil {
		t.Fatal("expected stale-cache error after max tries")
	}
	if !errors.Is(err, errAppLockerCacheStale) {
		t.Fatalf("err=%v want %v", err, errAppLockerCacheStale)
	}
	if converts != 5 {
		t.Fatalf("converts=%d want 5", converts)
	}
}

func TestAppIDConvertRunner_EqualMtimeCountsAsStale(t *testing.T) {
	t.Parallel()
	// Freshness stamp is taken before Set-AppLockerPolicy / gpupdate.
	// Cache mtime equal to that stamp is not newer — must count as stale.
	start := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	var converts int
	r := appIDConvertRunner{
		ConvertOnce: func(context.Context) error {
			converts++
			return nil
		},
		CacheModTime: func() (time.Time, bool, error) {
			return start, true, nil // equal to pre-Set stamp
		},
		Sleep:     func(context.Context, time.Duration) error { return nil },
		Now:       func() time.Time { return start },
		MaxTries:  3,
		RetryWait: time.Second,
	}
	err := r.Run(context.Background())
	if err == nil {
		t.Fatal("expected stale-cache error when mtime equals pre-Set stamp")
	}
	if !errors.Is(err, errAppLockerCacheStale) {
		t.Fatalf("err=%v want %v", err, errAppLockerCacheStale)
	}
	if converts != 3 {
		t.Fatalf("converts=%d want 3", converts)
	}
}

func TestReconcile_AppLockerStaleCacheErrorSurfacesFact(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.appLockerErr = errAppLockerCacheStale
	doc := srpMachineDoc(1,
		policyRule{testAllowGUID, allowAllXML(testAllowGUID)},
		policyRule{testDenyGUID, hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	_ = l.reconcile(context.Background())
	if l.Applied.Get() != 0 {
		t.Fatal("must not advance when Exe.AppLocker stays stale")
	}
	ok, _, title, _ := q.lastOK()
	if ok || !strings.Contains(title, "applocker") {
		t.Fatalf("ok=%v title=%q want applocker error fact", ok, title)
	}
	if !strings.Contains(strings.ToLower(title), "stale") && !strings.Contains(title, "Exe.AppLocker") {
		// errAppLockerCacheStale text must reach the fact title.
		if !strings.Contains(title, errAppLockerCacheStale.Error()) {
			t.Fatalf("title=%q want stale-cache error text", title)
		}
	}
}

func TestAppLockerPolicyAppliedSince_FalseWhenCacheStaleDespite8001(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	applyAt := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	host.confirmEventAt = applyAt.Add(time.Second)  // fresh 8001
	host.confirmCacheAt = applyAt.Add(-time.Second) // stale Exe.AppLocker

	ok, err := host.AppLockerPolicyAppliedSince(context.Background(), applyAt)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("stale Exe.AppLocker must not confirm even when 8001 is fresh")
	}

	host.confirmCacheAt = applyAt.Add(2 * time.Second)
	ok, err = host.AppLockerPolicyAppliedSince(context.Background(), applyAt)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("fresh 8001 + fresh Exe.AppLocker must confirm")
	}
}

func TestScheduledTerminate_StaleCacheDoesNotConfirm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	applyAt := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)
	host.confirmEventAt = applyAt.Add(time.Second)
	host.confirmCacheAt = applyAt.Add(-time.Millisecond) // 8001 ok, cache stale
	probe := `C:\Program Files\Games\probe.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.appLockerXML = scheduledXMLWithHash(hash)
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:                  host,
		Paths:                 Paths{DataDir: dir},
		Queue:                 q,
		Config:                &cfg,
		Zone:                  func() (string, int32) { return "UTC", 0 },
		Now:                   func() time.Time { return applyAt },
		Log:                   NopLogger{},
		EnforceConfirmTimeout: 25 * time.Millisecond,
		EnforceConfirmPoll:    5 * time.Millisecond,
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash, SourceFileName: "probe.exe"}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	loop.markScheduledRulesApplied(applyAt)
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	rt := loop.ensureSched()
	rt.mu.Lock()
	confirmed := rt.enforceConfirmed
	rt.mu.Unlock()
	if confirmed {
		t.Fatal("stale cache must not mark enforcement confirmed")
	}
	if !q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("stale cache with fresh 8001 must take the unconfirmed timeout path")
	}
	// Current design: confirm timeout still returns nil → terminate runs anyway.
	host.mu.Lock()
	log := append([]string(nil), host.eventLog...)
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 1 || terminated[0] != 4242 {
		t.Fatalf("unconfirmed timeout must still terminate; terminated=%v", terminated)
	}
	if len(log) == 0 || log[0] != "confirm" {
		t.Fatalf("must poll confirm before terminate; log=%v", log)
	}
}
