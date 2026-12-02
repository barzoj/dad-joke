package policy

import (
	"bytes"
	"encoding/base64"
	"strconv"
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

func hourBitOn(mask []byte, day time.Weekday, hour int) bool {
	bit := int(day)*24 + hour
	return mask[bit/8]&(1<<uint(bit%8)) != 0
}

// TestHours_LocalToGMT_CETOffset proves NetUser wire bits are GMT: denying the
// current local hour on CET (UTC+1) must clear the previous GMT hour, not the
// same civil hour. Writing local bits unconverted (fbe8cae) fails this and
// leaves LogonUser succeeding at the denied local hour on a CET machine.
func TestHours_LocalToGMT_CETOffset(t *testing.T) {
	t.Parallel()
	cet := time.FixedZone("CET", 3600)
	now := time.Date(2026, 12, 2, 15, 30, 0, 0, cet) // Wednesday 15:30 CET = 14:30 UTC

	local := AllAllowedHours()
	SetHourBit(local, time.Wednesday, 15, false) // deny local Wed 15 only

	gmt, err := LocalHoursToGMT(local, cet, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(gmt, time.Wednesday, 15) {
		t.Fatal("GMT Wed 15 must stay allowed (local Wed 15 is CET=UTC+1 → GMT Wed 14)")
	}
	if hourBitOn(gmt, time.Wednesday, 14) {
		t.Fatal("GMT Wed 14 must be denied (maps from local Wed 15)")
	}
	// Identity (no conversion) would wrongly deny GMT Wed 15 — that is the
	// fbe8cae bug on CET Pro (MidnightWrapStored LogonUser succeeded).
	if HoursEqual(gmt, local) {
		t.Fatal("GMT mask must differ from local under non-zero offset")
	}

	back, err := GMTHoursToLocal(gmt, cet, now)
	if err != nil {
		t.Fatal(err)
	}
	if !HoursEqual(back, local) {
		t.Fatalf("round-trip local→GMT→local: got %x want %x", back, local)
	}

	// Sunday 00:00 CET → Saturday 23:00 GMT (crosses weekday).
	sun := AllDeniedHours()
	SetHourBit(sun, time.Sunday, 0, true)
	sunGMT, err := LocalHoursToGMT(sun, cet, now)
	if err != nil {
		t.Fatal(err)
	}
	if hourBitOn(sunGMT, time.Sunday, 0) {
		t.Fatal("local Sunday 00 CET must not set GMT Sunday 00")
	}
	if !hourBitOn(sunGMT, time.Saturday, 23) {
		t.Fatal("local Sunday 00 CET must set GMT Saturday 23")
	}
}

func TestHours_LocalToGMT_UTCIdentity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	local := AllAllowedHours()
	SetHourBit(local, time.Wednesday, 15, false)
	gmt, err := LocalHoursToGMT(local, time.UTC, now)
	if err != nil {
		t.Fatal(err)
	}
	if !HoursEqual(gmt, local) {
		t.Fatalf("UTC local and GMT masks must match; got %x want %x", gmt, local)
	}
}

func TestHours_LocalToGMT_DSTSpringAndFall(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}

	// After spring-forward 2026-03-29: CEST = UTC+2.
	springNow := time.Date(2026, 3, 30, 12, 0, 0, 0, loc) // Monday
	springLocal := AllDeniedHours()
	SetHourBit(springLocal, time.Monday, 10, true) // 10:00 CEST → 08:00 UTC
	springGMT, err := LocalHoursToGMT(springLocal, loc, springNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(springGMT, time.Monday, 8) {
		t.Fatalf("spring CEST Mon 10 → GMT Mon 8; gmt=%x", springGMT)
	}
	if hourBitOn(springGMT, time.Monday, 10) {
		t.Fatal("spring: must not leave unconverted local Mon 10 in GMT mask")
	}
	springBack, err := GMTHoursToLocal(springGMT, loc, springNow)
	if err != nil {
		t.Fatal(err)
	}
	if !HoursEqual(springBack, springLocal) {
		t.Fatalf("spring round-trip: got %x want %x", springBack, springLocal)
	}

	// After fall-back 2026-10-25: CET = UTC+1.
	fallNow := time.Date(2026, 10, 26, 12, 0, 0, 0, loc) // Monday
	fallLocal := AllDeniedHours()
	SetHourBit(fallLocal, time.Monday, 10, true) // 10:00 CET → 09:00 UTC
	fallGMT, err := LocalHoursToGMT(fallLocal, loc, fallNow)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(fallGMT, time.Monday, 9) {
		t.Fatalf("fall CET Mon 10 → GMT Mon 9; gmt=%x", fallGMT)
	}
	if hourBitOn(fallGMT, time.Monday, 8) {
		t.Fatal("fall: must not use the summer (UTC+2) offset")
	}
	fallBack, err := GMTHoursToLocal(fallGMT, loc, fallNow)
	if err != nil {
		t.Fatal(err)
	}
	if !HoursEqual(fallBack, fallLocal) {
		t.Fatalf("fall round-trip: got %x want %x", fallBack, fallLocal)
	}

	// All-allowed / all-denied stay invariant across DST.
	for _, now := range []time.Time{springNow, fallNow} {
		all, err := LocalHoursToGMT(AllAllowedHours(), loc, now)
		if err != nil || !HoursEqual(all, AllAllowedHours()) {
			t.Fatalf("all-allowed invariant: err=%v", err)
		}
		none, err := LocalHoursToGMT(AllDeniedHours(), loc, now)
		if err != nil || !HoursEqual(none, AllDeniedHours()) {
			t.Fatalf("all-denied invariant: err=%v", err)
		}
	}
}

// TestHours_LocalToGMT_FallBackAmbiguousSunday maps the fold hour on the
// transition Sunday itself (not only Monday after). Local Sunday 02 must set
// both GMT Sunday 00 (CEST occurrence) and GMT Sunday 01 (CET occurrence).
func TestHours_LocalToGMT_FallBackAmbiguousSunday(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	// 2026-10-25 is the Europe/Amsterdam fall-back Sunday.
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, loc)

	local := AllDeniedHours()
	SetHourBit(local, time.Sunday, 2, true)
	gmt, err := LocalHoursToGMT(local, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(gmt, time.Sunday, 0) {
		t.Fatalf("fall-back local Sun 02 must set GMT Sun 00 (CEST 02); gmt=%x", gmt)
	}
	if !hourBitOn(gmt, time.Sunday, 1) {
		t.Fatalf("fall-back local Sun 02 must set GMT Sun 01 (CET 02); gmt=%x", gmt)
	}

	back, err := GMTHoursToLocal(gmt, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(back, time.Sunday, 2) {
		t.Fatal("read-back must keep local Sun 02 allowed")
	}
}

// TestHours_LocalToGMT_FallBackNearlyAllAllowed ensures the all-allowed
// early-out does not hide a missing fold bit: deny only Wed 15 so every Sunday
// local hour (including 02) is converted explicitly; GMT Sun 00 must stay set.
func TestHours_LocalToGMT_FallBackNearlyAllAllowed(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 10, 25, 15, 0, 0, 0, loc)
	local := AllAllowedHours()
	SetHourBit(local, time.Wednesday, 15, false)
	if HoursEqual(local, AllAllowedHours()) {
		t.Fatal("fixture must bypass all-allowed short-circuit")
	}
	gmt, err := LocalHoursToGMT(local, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(gmt, time.Sunday, 0) {
		t.Fatalf("nearly-all-allowed must not clear orphan GMT Sun 00 from local Sun 02; gmt=%x", gmt)
	}
	if !hourBitOn(gmt, time.Sunday, 1) {
		t.Fatalf("nearly-all-allowed must keep GMT Sun 01 from local Sun 02; gmt=%x", gmt)
	}
	back, err := GMTHoursToLocal(gmt, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(back, time.Sunday, 2) {
		t.Fatal("read-back must still allow local Sun 02")
	}
	if hourBitOn(back, time.Wednesday, 15) {
		t.Fatal("denied Wed 15 must stay denied after round-trip")
	}
}

// TestHours_LocalToGMT_SpringGapExpansion documents that the missing spring
// civil hour collapses onto the next hour's GMT bit, so read-back can light
// both local labels that share that slot.
func TestHours_LocalToGMT_SpringGapExpansion(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	// Transition Sunday 2026-03-29: local 02 does not exist; time.Date maps it
	// to 03:00 CEST = GMT Sun 01 (same as local 03).
	now := time.Date(2026, 3, 29, 12, 0, 0, 0, loc)
	local := AllDeniedHours()
	SetHourBit(local, time.Sunday, 2, true)
	gmt, err := LocalHoursToGMT(local, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !hourBitOn(gmt, time.Sunday, 1) {
		t.Fatalf("spring-gap local Sun 02 must set GMT Sun 01 (collapsed 03:00 CEST); gmt=%x", gmt)
	}

	back, err := GMTHoursToLocal(gmt, loc, now)
	if err != nil {
		t.Fatal(err)
	}
	// Expansion: both local 02 (collapsed write) and local 03 (same GMT image)
	// may read back as allowed.
	if !hourBitOn(back, time.Sunday, 2) {
		t.Fatal("spring-gap read-back must allow local Sun 02")
	}
	if !hourBitOn(back, time.Sunday, 3) {
		t.Fatal("spring-gap read-back expansion: local Sun 03 shares GMT Sun 01")
	}
}

// TestHours_LocalToGMT_TransitionSundayHourMap checks several civil hours on
// the fall-back and spring-forward Sundays directly (not only the Monday after).
func TestHours_LocalToGMT_TransitionSundayHourMap(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}

	fallNow := time.Date(2026, 10, 25, 12, 0, 0, 0, loc)
	fallCases := []struct {
		localHour int
		wantGMT   [][2]int // day, hour — Sunday=0
	}{
		{0, [][2]int{{int(time.Saturday), 22}}},               // 00 CEST → Sat 22 UTC
		{1, [][2]int{{int(time.Saturday), 23}}},               // 01 CEST → Sat 23 UTC
		{2, [][2]int{{int(time.Sunday), 0}, {int(time.Sunday), 1}}}, // fold
		{3, [][2]int{{int(time.Sunday), 2}}},                  // 03 CET → Sun 02 UTC
		{10, [][2]int{{int(time.Sunday), 9}}},                 // 10 CET → Sun 09 UTC
	}
	for _, tc := range fallCases {
		local := AllDeniedHours()
		SetHourBit(local, time.Sunday, tc.localHour, true)
		gmt, err := LocalHoursToGMT(local, loc, fallNow)
		if err != nil {
			t.Fatalf("fall Sun %02d: %v", tc.localHour, err)
		}
		for _, wh := range tc.wantGMT {
			if !hourBitOn(gmt, time.Weekday(wh[0]), wh[1]) {
				t.Fatalf("fall Sun %02d: missing GMT %v %02d; gmt=%x", tc.localHour, time.Weekday(wh[0]), wh[1], gmt)
			}
		}
	}

	springNow := time.Date(2026, 3, 29, 12, 0, 0, 0, loc)
	springCases := []struct {
		localHour int
		wantGMT   [2]int
	}{
		{0, [2]int{int(time.Saturday), 23}}, // 00 CET → Sat 23 UTC
		{1, [2]int{int(time.Sunday), 0}},    // 01 CET → Sun 00 UTC
		{2, [2]int{int(time.Sunday), 1}},    // gap → collapsed 03 CEST = Sun 01 UTC
		{3, [2]int{int(time.Sunday), 1}},    // 03 CEST → Sun 01 UTC
		{10, [2]int{int(time.Sunday), 8}},   // 10 CEST → Sun 08 UTC
	}
	for _, tc := range springCases {
		local := AllDeniedHours()
		SetHourBit(local, time.Sunday, tc.localHour, true)
		gmt, err := LocalHoursToGMT(local, loc, springNow)
		if err != nil {
			t.Fatalf("spring Sun %02d: %v", tc.localHour, err)
		}
		if !hourBitOn(gmt, time.Weekday(tc.wantGMT[0]), tc.wantGMT[1]) {
			t.Fatalf("spring Sun %02d: missing GMT %v %02d; gmt=%x", tc.localHour, time.Weekday(tc.wantGMT[0]), tc.wantGMT[1], gmt)
		}
	}
}

// TestHours_EqualEffective_TransitionWeeksStable is the property check for
// apply equal-skip / drift: after Set→Get (Local→GMT→Local), Effective equal
// holds for single-bit and all-but-one masks on the transition Sunday, and a
// second LocalHoursToGMT is idempotent.
func TestHours_EqualEffective_TransitionWeeksStable(t *testing.T) {
	t.Parallel()
	amsterdam, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip(err)
	}
	cet := time.FixedZone("CET", 3600)
	type week struct {
		name string
		loc  *time.Location
		now  time.Time
	}
	weeks := []week{
		{"amsterdam_spring", amsterdam, time.Date(2026, 3, 29, 12, 0, 0, 0, amsterdam)},
		{"amsterdam_fall", amsterdam, time.Date(2026, 10, 25, 12, 0, 0, 0, amsterdam)},
		{"fixed_cet_spring_date", cet, time.Date(2026, 3, 29, 12, 0, 0, 0, cet)},
		{"fixed_cet_fall_date", cet, time.Date(2026, 10, 25, 12, 0, 0, 0, cet)},
	}

	masksForSunday := func() []struct {
		name string
		mask []byte
	} {
		var out []struct {
			name string
			mask []byte
		}
		for h := 0; h < 24; h++ {
			m := AllDeniedHours()
			SetHourBit(m, time.Sunday, h, true)
			out = append(out, struct {
				name string
				mask []byte
			}{name: "single_" + strconv.Itoa(h), mask: m})
			m2 := AllAllowedHours()
			SetHourBit(m2, time.Sunday, h, false)
			out = append(out, struct {
				name string
				mask []byte
			}{name: "all_but_" + strconv.Itoa(h), mask: m2})
		}
		// Explicit spring-gap asymmetric cases called out in the review.
		except03 := AllAllowedHours()
		SetHourBit(except03, time.Sunday, 3, false)
		out = append(out, struct {
			name string
			mask []byte
		}{"all_allowed_except_sun_03", except03})
		only02 := AllDeniedHours()
		SetHourBit(only02, time.Sunday, 2, true)
		out = append(out, struct {
			name string
			mask []byte
		}{"sun_02_only", only02})
		only03 := AllDeniedHours()
		SetHourBit(only03, time.Sunday, 3, true)
		out = append(out, struct {
			name string
			mask []byte
		}{"sun_03_only", only03})
		return out
	}

	for _, w := range weeks {
		w := w
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range masksForSunday() {
				tc := tc
				gmt1, err := LocalHoursToGMT(tc.mask, w.loc, w.now)
				if err != nil {
					t.Fatalf("%s: LocalHoursToGMT: %v", tc.name, err)
				}
				got, err := GMTHoursToLocal(gmt1, w.loc, w.now)
				if err != nil {
					t.Fatalf("%s: GMTHoursToLocal: %v", tc.name, err)
				}
				if !HoursEqualEffective(got, tc.mask, w.loc, w.now) {
					t.Fatalf("%s: after write→Get, EqualEffective false (would policy.drift); want=%x got=%x gmt=%x",
						tc.name, tc.mask, got, gmt1)
				}
				gmt2, err := LocalHoursToGMT(tc.mask, w.loc, w.now)
				if err != nil {
					t.Fatalf("%s: second LocalHoursToGMT: %v", tc.name, err)
				}
				if !HoursEqual(gmt1, gmt2) {
					t.Fatalf("%s: second write not idempotent; gmt1=%x gmt2=%x", tc.name, gmt1, gmt2)
				}
			}
		})
	}
}

func TestHours_LocalToGMT_SingleBitRoundTripCET(t *testing.T) {
	t.Parallel()
	// Every local bit must round-trip under UTC+1. Identity (fbe8cae) would
	// leave GMT==local for every single-bit mask and fail the shift check.
	cet := time.FixedZone("CET", 3600)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, cet)
	for day := time.Sunday; day <= time.Saturday; day++ {
		for hour := 0; hour < 24; hour++ {
			local := AllDeniedHours()
			SetHourBit(local, day, hour, true)
			gmt, err := LocalHoursToGMT(local, cet, now)
			if err != nil {
				t.Fatalf("%v %02d: %v", day, hour, err)
			}
			if HoursEqual(gmt, local) {
				t.Fatalf("%v %02d: GMT==local under CET (missing local→GMT shift)", day, hour)
			}
			// local H → GMT H-1 (previous weekday when H==0).
			wantDay := day
			wantHour := hour - 1
			if wantHour < 0 {
				wantHour = 23
				wantDay = time.Weekday((int(day) + 6) % 7)
			}
			if !hourBitOn(gmt, wantDay, wantHour) {
				t.Fatalf("%v %02d: expected GMT %v %02d set; gmt=%x", day, hour, wantDay, wantHour, gmt)
			}
			back, err := GMTHoursToLocal(gmt, cet, now)
			if err != nil {
				t.Fatalf("%v %02d back: %v", day, hour, err)
			}
			if !HoursEqual(back, local) {
				t.Fatalf("%v %02d round-trip failed: gmt=%x back=%x", day, hour, gmt, back)
			}
		}
	}
}
