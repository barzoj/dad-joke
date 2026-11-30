package policy

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"
)

func TestHours_EncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()
	raw := make([]byte, LogonHoursBytes)
	raw[0] = 0x01
	raw[18] = 0x20
	enc, err := EncodeHoursMask(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHoursMask(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("round-trip: got %x want %x", got, raw)
	}
}

func TestHours_AllAllowedDenied(t *testing.T) {
	t.Parallel()
	all := AllAllowedHours()
	none := AllDeniedHours()
	if !HoursEqual(all, AllAllowedHours()) {
		t.Fatal("all-allowed not stable")
	}
	if HoursEqual(all, none) {
		t.Fatal("all-allowed equals all-denied")
	}
	now := time.Date(2026, 11, 29, 15, 30, 0, 0, time.Local) // Sunday
	if !HoursAllowedAt(all, now) {
		t.Fatal("all-allowed must permit now")
	}
	if HoursAllowedAt(none, now) {
		t.Fatal("all-denied must forbid now")
	}
	if HoursAllowedAt(nil, now) || HoursAllowedAt(all[:20], now) {
		t.Fatal("invalid mask must deny")
	}
}

func TestHours_BitLayoutSundayMidnight(t *testing.T) {
	t.Parallel()
	mask := AllDeniedHours()
	SetHourBit(mask, time.Sunday, 0, true)
	if mask[0] != 0x01 {
		t.Fatalf("Sunday 00:00 must set bit0 of byte0; got %#02x", mask[0])
	}
	sun0 := time.Date(2026, 11, 29, 0, 15, 0, 0, time.Local) // Sunday
	if !HoursAllowedAt(mask, sun0) {
		t.Fatal("Sunday 00 should be allowed")
	}
	sun1 := time.Date(2026, 11, 29, 1, 0, 0, 0, time.Local)
	if HoursAllowedAt(mask, sun1) {
		t.Fatal("Sunday 01 should be denied")
	}
}

func TestHours_SaturdayHour5MatchesSpike(t *testing.T) {
	t.Parallel()
	// Spike observed LOGINHOURS_HEX=...200000 with Saturday hour 5 set (byte 18 = 0x20).
	mask := AllDeniedHours()
	SetHourBit(mask, time.Saturday, 5, true)
	if mask[18] != 0x20 {
		t.Fatalf("Saturday hour 5: byte18=%#02x want 0x20", mask[18])
	}
	sat5 := time.Date(2026, 11, 28, 5, 0, 0, 0, time.Local) // Saturday
	if !HoursAllowedAt(mask, sat5) {
		t.Fatal("Saturday 05 should be allowed")
	}
}

func TestHours_MidnightWrap(t *testing.T) {
	t.Parallel()
	// Sa,22-2 style: Saturday 22–23 and Sunday 00–01.
	mask := MidnightWrapMask(time.Saturday, 22, 2)
	cases := []struct {
		t    time.Time
		want bool
	}{
		{time.Date(2026, 11, 28, 21, 0, 0, 0, time.Local), false}, // Sat 21
		{time.Date(2026, 11, 28, 22, 0, 0, 0, time.Local), true},  // Sat 22
		{time.Date(2026, 11, 28, 23, 30, 0, 0, time.Local), true}, // Sat 23
		{time.Date(2026, 11, 29, 0, 0, 0, 0, time.Local), true},   // Sun 00
		{time.Date(2026, 11, 29, 1, 0, 0, 0, time.Local), true},   // Sun 01
		{time.Date(2026, 11, 29, 2, 0, 0, 0, time.Local), false},  // Sun 02
	}
	for _, tc := range cases {
		if got := HoursAllowedAt(mask, tc.t); got != tc.want {
			t.Fatalf("%v: allowed=%v want %v", tc.t, got, tc.want)
		}
	}
}

func TestHours_LocalTimeNotUTC(t *testing.T) {
	t.Parallel()
	// Fixed zone +5h: local hour 3 is UTC hour 22 previous calendar day.
	loc := time.FixedZone("test+5", 5*3600)
	mask := AllDeniedHours()
	SetHourBit(mask, time.Monday, 3, true)
	local := time.Date(2026, 3, 9, 3, 0, 0, 0, loc) // Monday local
	if !HoursAllowedAt(mask, local) {
		t.Fatal("mask must use t.Location (local), not force UTC")
	}
	asUTC := local.UTC()
	// Same instant in UTC is Sunday 22:00 — must not match Monday hour 3 bit.
	if HoursAllowedAt(mask, asUTC) {
		t.Fatal("interpreting the same instant in UTC must not spuriously allow Monday-03 bit")
	}
}

func TestHours_DSTTransitionUsesCivilHour(t *testing.T) {
	t.Parallel()
	// Conversion of wall-clock schedules → mask is deferred to ControlAPI.
	// Agent applies stored bits against the civil hour in t.Location. On a DST
	// spring-forward day the skipped civil hour simply never occurs; we still
	// index by local.Hour() for whatever local time is presented.
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	mask := AllDeniedHours()
	SetHourBit(mask, time.Sunday, 2, true) // historically skipped in US spring-forward
	SetHourBit(mask, time.Sunday, 3, true)
	// Construct 2026-03-08 03:30 EDT (after spring forward) — civil hour 3.
	after := time.Date(2026, 3, 8, 3, 30, 0, 0, loc)
	if after.Hour() != 3 {
		t.Fatalf("civil hour=%d want 3", after.Hour())
	}
	if !HoursAllowedAt(mask, after) {
		t.Fatal("civil hour 3 must match bit for Sunday hour 3")
	}
}

func TestHours_CheckHoursAcceptsAllAllowedEncoding(t *testing.T) {
	t.Parallel()
	enc, err := EncodeHoursMask(AllAllowedHours())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckHours(enc, "field"); err != nil {
		t.Fatal(err)
	}
	if _, err := base64.StdEncoding.DecodeString(enc); err != nil {
		t.Fatal(err)
	}
}

func TestHours_NetUserTimesSpec(t *testing.T) {
	t.Parallel()
	all, err := NetUserTimesSpec(AllAllowedHours())
	if err != nil || all != "all" {
		t.Fatalf("all-allowed: got %q err=%v", all, err)
	}
	never, err := NetUserTimesSpec(AllDeniedHours())
	if err != nil || never != "" {
		t.Fatalf("all-denied: got %q err=%v", never, err)
	}
	mask := AllDeniedHours()
	SetHourBit(mask, time.Saturday, 5, true)
	got, err := NetUserTimesSpec(mask)
	if err != nil {
		t.Fatal(err)
	}
	if got != "Sa,5-6" {
		t.Fatalf("Saturday hour 5: got %q want Sa,5-6", got)
	}
	wrap := MidnightWrapMask(time.Saturday, 22, 2)
	got, err = NetUserTimesSpec(wrap)
	if err != nil {
		t.Fatal(err)
	}
	if got != "Su,0-2;Sa,22-24" {
		t.Fatalf("midnight wrap: got %q want Su,0-2;Sa,22-24", got)
	}
	if _, err := NetUserTimesSpec(nil); err == nil {
		t.Fatal("nil mask must error")
	}
}
