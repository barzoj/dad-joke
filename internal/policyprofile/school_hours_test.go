package policyprofile_test

import (
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
)

// TestSchoolHours_EmitsExactWeekdayMask asserts builtin:school_hours emits a
// SAM mask with Saturday and Sunday fully cleared and Mon–Fri hours 08–20 set.
func TestSchoolHours_EmitsExactWeekdayMask(t *testing.T) {
	t.Parallel()
	setting := schoolHoursSetting(t)
	resolved := policyprofile.ResolveParams(setting.Params, policyprofile.FixtureChildSID, policyprofile.FixtureExeSHA256)
	raw, err := policycatalog.Emit(setting.DefinitionID, resolved)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(doc.LogonHours) != 1 {
		t.Fatalf("logon_hours=%d", len(doc.LogonHours))
	}

	want := policy.AllDeniedHours()
	for _, day := range []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday} {
		for h := 8; h < 20; h++ {
			policy.SetHourBit(want, day, h, true)
		}
	}
	got := doc.LogonHours[0].Hours
	if !policy.HoursEqual(got, want) {
		t.Fatalf("school_hours mask mismatch\ngot  %x\nwant %x", got, want)
	}
	// Explicit weekend denial: every Saturday and Sunday bit must be clear.
	for _, day := range []time.Weekday{time.Saturday, time.Sunday} {
		for h := 0; h < 24; h++ {
			if policy.HoursAllowedAt(got, weekendAt(day, h)) {
				t.Fatalf("weekend bit set: %v hour %d", day, h)
			}
		}
	}
}

func weekendAt(day time.Weekday, hour int) time.Time {
	// Fixed local wall-clock anchor: 2026-01-04 is Sunday.
	base := time.Date(2026, 1, 4, 0, 0, 0, 0, time.Local)
	return base.AddDate(0, 0, int(day)).Add(time.Duration(hour) * time.Hour)
}

func schoolHoursSetting(t *testing.T) store.ProfileSetting {
	t.Helper()
	for _, p := range policyprofile.Builtins() {
		if p.ID != policyprofile.IDSchoolHours {
			continue
		}
		if len(p.Settings) != 1 {
			t.Fatalf("school_hours settings=%d", len(p.Settings))
		}
		return p.Settings[0]
	}
	t.Fatal("builtin:school_hours not found")
	return store.ProfileSetting{}
}
