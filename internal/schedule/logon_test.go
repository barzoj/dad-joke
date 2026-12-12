package schedule_test

import (
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

func allAllowedMask() []byte {
	m := make([]byte, 21)
	for i := range m {
		m[i] = 0xff
	}
	return m
}

func allDeniedMask() []byte {
	return make([]byte, 21)
}

func setHour(mask []byte, day time.Weekday, hour int, allowed bool) {
	bit := int(day)*24 + hour
	if allowed {
		mask[bit/8] |= 1 << uint(bit%8)
	} else {
		mask[bit/8] &^= 1 << uint(bit%8)
	}
}

func TestEvaluateLogonHours_WeekWrap(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	mask := allAllowedMask()
	// Saturday 23 allowed → Sunday 00 forbidden.
	setHour(mask, time.Sunday, 0, false)

	now := localAt(t, loc, 2026, time.December, 12, 23, 15) // Saturday
	if now.Weekday() != time.Saturday {
		t.Fatalf("fixture weekday=%v want Saturday", now.Weekday())
	}
	ev, err := schedule.EvaluateLogonHours(mask, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Allowed {
		t.Fatal("Saturday 23 must be allowed")
	}
	wantNext := localAt(t, loc, 2026, time.December, 13, 0, 0) // Sunday
	if !ev.NextForbidden.Equal(wantNext) {
		t.Fatalf("NextForbidden=%v want %v", ev.NextForbidden, wantNext)
	}
	wantWarn := wantNext.Add(-10 * time.Minute)
	if !ev.WarnAt.Equal(wantWarn) {
		t.Fatalf("WarnAt=%v want %v", ev.WarnAt, wantWarn)
	}
}

func TestEvaluateLogonHours_FullyAllowed(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := localAt(t, loc, 2026, time.March, 2, 12, 0)
	ev, err := schedule.EvaluateLogonHours(allAllowedMask(), now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Allowed {
		t.Fatal("expected allowed")
	}
	if !ev.NextForbidden.IsZero() || !ev.WarnAt.IsZero() {
		t.Fatalf("fully allowed must have no transition: %+v", ev)
	}
}

func TestEvaluateLogonHours_CurrentlyForbidden(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	mask := allDeniedMask()
	now := localAt(t, loc, 2026, time.March, 2, 12, 30) // Monday
	ev, err := schedule.EvaluateLogonHours(mask, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Allowed {
		t.Fatal("expected forbidden")
	}
	// No allowed→forbidden edge exists in a fully denied mask.
	if !ev.NextForbidden.IsZero() || !ev.WarnAt.IsZero() {
		t.Fatalf("currently forbidden / fully denied must not warn: %+v", ev)
	}
}

func TestEvaluateLogonHours_WarnMinutesZero(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	mask := allAllowedMask()
	setHour(mask, time.Monday, 15, false)
	now := localAt(t, loc, 2026, time.March, 2, 14, 30) // Monday
	ev, err := schedule.EvaluateLogonHours(mask, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantNext := localAt(t, loc, 2026, time.March, 2, 15, 0)
	if !ev.NextForbidden.Equal(wantNext) {
		t.Fatalf("NextForbidden=%v want %v", ev.NextForbidden, wantNext)
	}
	if !ev.WarnAt.IsZero() {
		t.Fatalf("warn_minutes=0 must yield zero WarnAt; got %v", ev.WarnAt)
	}
}

func TestEvaluateLogonHours_BoundaryExactlyNMinutes(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	mask := allAllowedMask()
	setHour(mask, time.Monday, 15, false)
	next := localAt(t, loc, 2026, time.March, 2, 15, 0)
	now := next.Add(-10 * time.Minute) // exactly N minutes before
	ev, err := schedule.EvaluateLogonHours(mask, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Allowed || !ev.NextForbidden.Equal(next) || !ev.WarnAt.Equal(now) {
		t.Fatalf("boundary: %+v want WarnAt=%v Next=%v", ev, now, next)
	}
	// In-window: WarnAt <= now < NextForbidden
	if now.Before(ev.WarnAt) || !now.Before(ev.NextForbidden) {
		t.Fatalf("exact boundary must be inside warn window")
	}
}

func TestEvaluateLogonHours_DSTAgnosticWallClock(t *testing.T) {
	t.Parallel()
	// America/New_York spring-forward 2026-03-08 02:00 → 03:00.
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	mask := allAllowedMask()
	setHour(mask, time.Sunday, 4, false) // Sunday 04:00 forbidden
	// Saturday 23:30 local — next forbidden is Sunday 04:00 civil.
	now := localAt(t, loc, 2026, time.March, 7, 23, 30)
	ev, err := schedule.EvaluateLogonHours(mask, now, 30)
	if err != nil {
		t.Fatal(err)
	}
	wantNext := localAt(t, loc, 2026, time.March, 8, 4, 0)
	if !ev.NextForbidden.Equal(wantNext) {
		t.Fatalf("NextForbidden=%v want %v (wall-clock, not duration math)", ev.NextForbidden, wantNext)
	}
	if ev.NextForbidden.Hour() != 4 {
		t.Fatalf("wall-clock hour=%d want 4", ev.NextForbidden.Hour())
	}
}

func TestEvaluateLogonHours_InvalidMaskAndWarn(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)
	if _, err := schedule.EvaluateLogonHours([]byte{1}, now, 10); err == nil {
		t.Fatal("short mask must fail")
	}
	if _, err := schedule.EvaluateLogonHours(allAllowedMask(), now, -1); err == nil {
		t.Fatal("negative warn_minutes must fail")
	}
}
