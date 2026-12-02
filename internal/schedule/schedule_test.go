package schedule_test

import (
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

func mustHHMM(t *testing.T, s string) int {
	t.Helper()
	m, err := schedule.ParseHHMM(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func localAt(t *testing.T, loc *time.Location, year int, month time.Month, day, hour, min int) time.Time {
	t.Helper()
	return time.Date(year, month, day, hour, min, 0, 0, loc)
}

func TestParseHHMM(t *testing.T) {
	cases := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"00:00", 0, false},
		{"20:00", 20 * 60, false},
		{"08:00", 8 * 60, false},
		{"23:59", 23*60 + 59, false},
		{"24:00", 0, true},
		{"20:60", 0, true},
		{"", 0, true},
		{"20", 0, true},
		{"8:00", 0, true},
	}
	for _, tc := range cases {
		got, err := schedule.ParseHHMM(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%q: want error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("%q: got %d %v want %d", tc.in, got, err, tc.want)
		}
	}
}

func TestValidate_EmptyAndInvalid(t *testing.T) {
	if err := schedule.Validate(schedule.Schedule{}); err == nil {
		t.Fatal("empty schedule must be rejected")
	}
	if err := schedule.Validate(schedule.Schedule{Windows: []schedule.Window{{
		Days: nil, Start: 0, End: 60,
	}}}); err == nil {
		t.Fatal("empty days must be rejected")
	}
	if err := schedule.Validate(schedule.Schedule{Windows: []schedule.Window{{
		Days: []time.Weekday{time.Monday}, Start: 100, End: 100,
	}}}); err == nil {
		t.Fatal("start==end must be rejected")
	}
	if err := schedule.Validate(schedule.Schedule{Windows: []schedule.Window{{
		Days: []time.Weekday{time.Monday, time.Monday}, Start: 0, End: 60,
	}}}); err == nil {
		t.Fatal("duplicate day must be rejected")
	}
}

func TestEvaluate_MidnightCrossing(t *testing.T) {
	loc := time.FixedZone("test", 0)
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days: []time.Weekday{
			time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
			time.Thursday, time.Friday, time.Saturday,
		},
		Start: mustHHMM(t, "20:00"),
		End:   mustHHMM(t, "08:00"),
	}}}

	// Monday 19:59 inactive; 20:00 active; Tuesday 07:59 active; 08:00 inactive.
	cases := []struct {
		name   string
		at     time.Time
		active bool
	}{
		{"before", localAt(t, loc, 2026, time.March, 2, 19, 59), false}, // Mon
		{"start", localAt(t, loc, 2026, time.March, 2, 20, 0), true},
		{"midnight", localAt(t, loc, 2026, time.March, 3, 0, 0), true},
		{"before_end", localAt(t, loc, 2026, time.March, 3, 7, 59), true},
		{"end", localAt(t, loc, 2026, time.March, 3, 8, 0), false},
		{"afternoon", localAt(t, loc, 2026, time.March, 3, 15, 0), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := schedule.Evaluate(s, tc.at, 10)
			if err != nil {
				t.Fatal(err)
			}
			if ev.Active != tc.active {
				t.Fatalf("active=%v want %v at %s", ev.Active, tc.active, tc.at)
			}
		})
	}
}

func TestEvaluate_PerDayWindows(t *testing.T) {
	loc := time.FixedZone("test", 0)
	// Only Friday 20:00–Saturday 08:00.
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days:  []time.Weekday{time.Friday},
		Start: mustHHMM(t, "20:00"),
		End:   mustHHMM(t, "08:00"),
	}}}
	// 2026-03-06 = Friday, 2026-03-07 = Saturday, 2026-03-08 = Sunday.
	cases := []struct {
		name   string
		at     time.Time
		active bool
	}{
		{"thu_evening", localAt(t, loc, 2026, time.March, 5, 21, 0), false},
		{"fri_evening", localAt(t, loc, 2026, time.March, 6, 21, 0), true},
		{"sat_morning", localAt(t, loc, 2026, time.March, 7, 7, 0), true},
		{"sat_evening", localAt(t, loc, 2026, time.March, 7, 21, 0), false},
		{"sun_morning", localAt(t, loc, 2026, time.March, 8, 7, 0), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := schedule.ActiveAt(s, tc.at)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.active {
				t.Fatalf("active=%v want %v", got, tc.active)
			}
		})
	}
}

func TestEvaluate_SameDayWindow_BoundaryMinutes(t *testing.T) {
	loc := time.FixedZone("test", 0)
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days:  []time.Weekday{time.Monday},
		Start: mustHHMM(t, "09:00"),
		End:   mustHHMM(t, "17:00"),
	}}}
	cases := []struct {
		at     time.Time
		active bool
	}{
		{localAt(t, loc, 2026, time.March, 2, 8, 59), false},
		{localAt(t, loc, 2026, time.March, 2, 9, 0), true},
		{localAt(t, loc, 2026, time.March, 2, 16, 59), true},
		{localAt(t, loc, 2026, time.March, 2, 17, 0), false},
	}
	for _, tc := range cases {
		got, err := schedule.ActiveAt(s, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.active {
			t.Fatalf("%s active=%v want %v", tc.at, got, tc.active)
		}
	}
}

func TestEvaluate_NextTransitionAndWarn(t *testing.T) {
	loc := time.FixedZone("test", 0)
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days:  []time.Weekday{time.Monday},
		Start: mustHHMM(t, "20:00"),
		End:   mustHHMM(t, "08:00"),
	}}}
	// Monday 19:50 → next start 20:00, warn_at 19:50 when warn=10.
	at := localAt(t, loc, 2026, time.March, 2, 19, 50)
	ev, err := schedule.Evaluate(s, at, 10)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Active {
		t.Fatal("expected inactive")
	}
	wantStart := localAt(t, loc, 2026, time.March, 2, 20, 0)
	if !ev.NextStart.Equal(wantStart) {
		t.Fatalf("NextStart=%s want %s", ev.NextStart, wantStart)
	}
	if !ev.NextTransition.Equal(wantStart) {
		t.Fatalf("NextTransition=%s want %s", ev.NextTransition, wantStart)
	}
	wantWarn := localAt(t, loc, 2026, time.March, 2, 19, 50)
	if !ev.WarnAt.Equal(wantWarn) {
		t.Fatalf("WarnAt=%s want %s", ev.WarnAt, wantWarn)
	}

	// Inside window: next transition is end Tuesday 08:00.
	at2 := localAt(t, loc, 2026, time.March, 2, 21, 0)
	ev2, err := schedule.Evaluate(s, at2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !ev2.Active {
		t.Fatal("expected active")
	}
	wantEnd := localAt(t, loc, 2026, time.March, 3, 8, 0)
	if !ev2.NextTransition.Equal(wantEnd) {
		t.Fatalf("NextTransition=%s want %s", ev2.NextTransition, wantEnd)
	}
}

func TestEvaluate_DST_SpringForward(t *testing.T) {
	// America/New_York: 2026-03-08 02:00 → 03:00 (spring forward).
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days:  []time.Weekday{time.Sunday},
		Start: mustHHMM(t, "01:30"),
		End:   mustHHMM(t, "03:30"),
	}}}
	// 01:30 active; 03:00 (after jump) still before 03:30 → active; 03:30 inactive.
	atStart := time.Date(2026, time.March, 8, 1, 30, 0, 0, loc)
	atAfter := time.Date(2026, time.March, 8, 3, 0, 0, 0, loc)
	atEnd := time.Date(2026, time.March, 8, 3, 30, 0, 0, loc)

	active, err := schedule.ActiveAt(s, atStart)
	if err != nil || !active {
		t.Fatalf("01:30 active got %v %v", active, err)
	}
	active, err = schedule.ActiveAt(s, atAfter)
	if err != nil || !active {
		t.Fatalf("03:00 active got %v %v", active, err)
	}
	active, err = schedule.ActiveAt(s, atEnd)
	if err != nil || active {
		t.Fatalf("03:30 inactive got %v %v", active, err)
	}

	// Next transition from 01:00 should be 01:30 (exists); from 03:00 → 03:30.
	ev, err := schedule.Evaluate(s, time.Date(2026, time.March, 8, 1, 0, 0, 0, loc), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.NextTransition.Equal(atStart) {
		t.Fatalf("next=%s want %s", ev.NextTransition, atStart)
	}
}

func TestEvaluate_DST_FallBack(t *testing.T) {
	// America/New_York: 2026-11-01 02:00 → 01:00 (fall back).
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days:  []time.Weekday{time.Sunday},
		Start: mustHHMM(t, "01:30"),
		End:   mustHHMM(t, "03:00"),
	}}}
	// First 01:45 (EDT) is active; 02:30 EST (after fallback) still before 03:00.
	first := time.Date(2026, time.November, 1, 1, 45, 0, 0, loc)
	active, err := schedule.ActiveAt(s, first)
	if err != nil || !active {
		t.Fatalf("first 01:45 active got %v %v", active, err)
	}
	after := time.Date(2026, time.November, 1, 2, 30, 0, 0, loc)
	active, err = schedule.ActiveAt(s, after)
	if err != nil || !active {
		t.Fatalf("02:30 active got %v %v", active, err)
	}
	end := time.Date(2026, time.November, 1, 3, 0, 0, 0, loc)
	active, err = schedule.ActiveAt(s, end)
	if err != nil || active {
		t.Fatalf("03:00 inactive got %v %v", active, err)
	}
}

func TestEvaluate_MultipleWindows(t *testing.T) {
	loc := time.FixedZone("test", 0)
	s := schedule.Schedule{Windows: []schedule.Window{
		{Days: []time.Weekday{time.Monday}, Start: mustHHMM(t, "09:00"), End: mustHHMM(t, "12:00")},
		{Days: []time.Weekday{time.Monday}, Start: mustHHMM(t, "14:00"), End: mustHHMM(t, "17:00")},
	}}
	cases := []struct {
		hour, min int
		active    bool
	}{
		{8, 59, false},
		{9, 0, true},
		{12, 0, false},
		{14, 0, true},
		{17, 0, false},
	}
	for _, tc := range cases {
		at := localAt(t, loc, 2026, time.March, 2, tc.hour, tc.min)
		got, err := schedule.ActiveAt(s, at)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.active {
			t.Fatalf("%02d:%02d active=%v want %v", tc.hour, tc.min, got, tc.active)
		}
	}
}
