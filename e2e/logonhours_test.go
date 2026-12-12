//go:build e2e && windows

package e2e_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

const errorInvalidLogonHours syscall.Errno = 1328 // ERROR_INVALID_LOGON_HOURS

func hoursDocForSID(sid string, mask []byte) map[string]any {
	return hoursDocForSIDWarn(sid, mask, -1)
}

// hoursDocForSIDWarn builds extras.logon_hours. warnMinutes < 0 omits the field
// (agent default 10); otherwise the value is written explicitly.
func hoursDocForSIDWarn(sid string, mask []byte, warnMinutes int) map[string]any {
	doc := e2eEmptyDoc()
	entry := map[string]any{
		"sid":   sid,
		"hours": base64.StdEncoding.EncodeToString(mask),
	}
	if warnMinutes >= 0 {
		entry["warn_minutes"] = warnMinutes
	}
	doc["extras"] = map[string]any{
		"logon_hours": []any{entry},
	}
	return doc
}

func restoreUserHoursAll(t *testing.T, user string) {
	t.Helper()
	_, _ = powershell(t, fmt.Sprintf(`net user %s /times:all`, quotePS(user)))
}

func assertLogonUserHours(t *testing.T, user, pass string, wantErrno syscall.Errno, when string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last error
	for {
		tok, err := logonUser(user, ".", pass, logonInteractive)
		if err == nil {
			_ = tok.Close()
			if wantErrno == 0 {
				return
			}
			last = fmt.Errorf("LogonUser succeeded (want errno %d)", wantErrno)
		} else {
			last = err
			var errno syscall.Errno
			if errors.As(err, &errno) && errno == wantErrno {
				t.Logf("%s: LogonUser failed with %d as required (%v)", when, int(errno), err)
				return
			}
			// Also accept windows.Errno wrapping.
			if se, ok := err.(syscall.Errno); ok && se == wantErrno {
				t.Logf("%s: LogonUser failed with %d as required", when, int(se))
				return
			}
			if wantErrno == 0 {
				last = err
			} else if errors.As(err, &errno) {
				last = fmt.Errorf("LogonUser errno=%d (%v), want %d", int(errno), err, int(wantErrno))
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", when, last)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestLogonHours_OutsideWindowLogonUser1328(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlh_")
	sid := userSID(t, user)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	// Baseline: interactive logon works before hours apply.
	assertLogonUserHours(t, user, pass, 0, "baseline before deny mask")

	mock := startMockPolicyAPI(t)
	deny := policy.AllDeniedHours()
	mock.SetDocument(1, hoursDocForSID(sid, deny))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	// Hosted assertion: real LogonUser must fail with 1328 — not a mask read-back.
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "after deny-all mask")

	// Restore via empty extras → /times:all (or captured previous = all).
	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)
	assertLogonUserHours(t, user, pass, 0, "after restore all")
}

func TestLogonHours_InsideWindowLogonSucceeds(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlh2_")
	sid := userSID(t, user)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	mock := startMockPolicyAPI(t)
	allow := policy.AllAllowedHours()
	mock.SetDocument(1, hoursDocForSID(sid, allow))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertLogonUserHours(t, user, pass, 0, "all-allowed mask")
}

func TestLogonHours_PrivilegedSIDRefused(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlh3_")
	t.Cleanup(func() { restoreUserHoursAll(t, user) })
	assertLogonUserHours(t, user, pass, 0, "baseline")

	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{
				"sid":   "S-1-5-18",
				"hours": base64.StdEncoding.EncodeToString(policy.AllDeniedHours()),
			},
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)

	deadline := time.Now().Add(90 * time.Second)
	for {
		if mock.hasFactError() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expected policy.result ok=false for privileged logon_hours SID")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Must not have advanced applied version.
	mock.mu.Lock()
	var lastApplied int32
	for _, b := range mock.beats {
		if b.Applied > lastApplied {
			lastApplied = b.Applied
		}
	}
	mock.mu.Unlock()
	if lastApplied >= 1 {
		t.Fatalf("applied advanced to %d; privileged hours must not apply", lastApplied)
	}
	// Target standard user hours untouched — logon still works.
	assertLogonUserHours(t, user, pass, 0, "standard user after privileged refuse")
}

func TestLogonHours_MidnightWrapStored(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlh4_")
	sid := userSID(t, user)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	now := time.Now()
	// Window that wraps midnight but excludes the current local hour.
	day := now.Weekday()
	cur := now.Hour()
	start := (cur + 2) % 24
	end := (cur + 1) % 24 // end before current when wrapped oddly — build deny-now instead
	_ = start
	_ = end
	_ = day
	mask := policy.AllAllowedHours()
	policy.SetHourBit(mask, day, cur, false) // exclude now only

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, mask))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "mask excludes current hour")

	// Confirm midnight-wrap mask is accepted by SAM via a separate apply of wrap bits.
	wrap := policy.MidnightWrapMask(day, 22, 2)
	mock.SetDocument(2, hoursDocForSID(sid, wrap))
	mock.waitApplied(t, 2, 180*time.Second)
	// Whether LogonUser succeeds depends on whether "now" falls in 22-02; either
	// outcome is fine as long as apply advanced (mask stored). Re-check with deny-all.
	mock.SetDocument(3, hoursDocForSID(sid, policy.AllDeniedHours()))
	mock.waitApplied(t, 3, 180*time.Second)
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "after midnight-wrap then deny-all")
}

func TestLogonHours_CleanupAlways(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlh5_")
	sid := userSID(t, user)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, policy.AllDeniedHours()))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "deny before cleanup path")

	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)
	assertLogonUserHours(t, user, pass, 0, "cleanup restored all")
	out, err := powershell(t, fmt.Sprintf(`net user %s`, quotePS(user)))
	if err != nil {
		t.Fatalf("net user: %v\n%s", err, out)
	}
	// Match only the "Logon hours allowed" line — "Account expires Never" is unrelated.
	hoursLine := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(line), "logon hours") {
			hoursLine = strings.TrimSpace(line)
			break
		}
	}
	if hoursLine == "" {
		t.Fatalf("net user missing Logon hours line:\n%s", out)
	}
	lower := strings.ToLower(hoursLine)
	if strings.Contains(lower, "never") || !strings.Contains(lower, "all") {
		t.Fatalf("logon hours not restored to All (%q):\n%s", hoursLine, out)
	}
}
