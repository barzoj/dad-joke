package appquota

import (
	"testing"
	"time"
)

func quotaCfg(limit, warn int, days ...time.Weekday) Config {
	return Config{
		SID:          "S-1-5-21-1-2-3-1001",
		LimitMinutes: limit,
		WarnMinutes:  warn,
		Days:         days,
	}
}

func TestEvaluate_HappyPathOK(t *testing.T) {
	t.Parallel()
	res := Evaluate(quotaCfg(10, 2), 60, "2026-12-19", time.Saturday, Stamp{})
	if res.State != StateOK {
		t.Fatalf("state=%s want ok", res.State)
	}
	if res.UsedSeconds != 60 || res.RemainingSeconds != 540 {
		t.Fatalf("used=%d rem=%d", res.UsedSeconds, res.RemainingSeconds)
	}
	if res.StampChanged || res.Stamp.BlockedDate != "" || res.Stamp.WarnDate != "" {
		t.Fatalf("stamps %+v changed=%v", res.Stamp, res.StampChanged)
	}
}

func TestEvaluate_WarnOnce(t *testing.T) {
	t.Parallel()
	cfg := quotaCfg(10, 2) // 600s limit, 120s warn
	first := Evaluate(cfg, 500, "2026-12-19", time.Saturday, Stamp{})
	if first.State != StateWarning {
		t.Fatalf("state=%s want warning", first.State)
	}
	if first.Stamp.WarnDate != "2026-12-19" || !first.StampChanged {
		t.Fatalf("first warn stamp %+v changed=%v", first.Stamp, first.StampChanged)
	}
	second := Evaluate(cfg, 510, "2026-12-19", time.Saturday, first.Stamp)
	if second.State != StateWarning {
		t.Fatalf("second state=%s", second.State)
	}
	if second.StampChanged {
		t.Fatal("warning must stamp once per local day")
	}
	if second.Stamp.WarnDate != "2026-12-19" {
		t.Fatalf("warn_date=%s", second.Stamp.WarnDate)
	}
}

func TestEvaluate_RaiseLimitClearsBlockAndRearmsWarn(t *testing.T) {
	t.Parallel()
	exhausted := Evaluate(quotaCfg(5, 2), 300, "2026-12-19", time.Saturday, Stamp{})
	if exhausted.State != StateExhausted || exhausted.Stamp.BlockedDate != "2026-12-19" {
		t.Fatalf("exhausted %+v", exhausted)
	}
	raised := Evaluate(quotaCfg(10, 2), 300, "2026-12-19", time.Saturday, exhausted.Stamp)
	if raised.State != StateOK {
		t.Fatalf("raised state=%s want ok (remaining 300 > warn 120)", raised.State)
	}
	if raised.Stamp.BlockedDate != "" {
		t.Fatalf("blocked_date should clear: %+v", raised.Stamp)
	}
	if !raised.StampChanged {
		t.Fatal("raise must change stamps")
	}

	warnStamp := Stamp{WarnDate: "2026-12-19"}
	rearmed := Evaluate(quotaCfg(20, 2), 300, "2026-12-19", time.Saturday, warnStamp)
	if rearmed.State != StateOK {
		t.Fatalf("rearmed state=%s", rearmed.State)
	}
	if rearmed.Stamp.WarnDate != "" || !rearmed.StampChanged {
		t.Fatalf("warn should re-arm: %+v changed=%v", rearmed.Stamp, rearmed.StampChanged)
	}
}

func TestEvaluate_LowerLimitStampsBlock(t *testing.T) {
	t.Parallel()
	ok := Evaluate(quotaCfg(10, 2), 300, "2026-12-19", time.Saturday, Stamp{})
	if ok.State != StateOK {
		t.Fatalf("state=%s", ok.State)
	}
	lowered := Evaluate(quotaCfg(5, 2), 300, "2026-12-19", time.Saturday, ok.Stamp)
	if lowered.State != StateExhausted {
		t.Fatalf("state=%s want exhausted", lowered.State)
	}
	if lowered.Stamp.BlockedDate != "2026-12-19" || !lowered.StampChanged {
		t.Fatalf("stamp %+v changed=%v", lowered.Stamp, lowered.StampChanged)
	}
}

func TestEvaluate_InactiveDayClearsStamps(t *testing.T) {
	t.Parallel()
	prev := Stamp{BlockedDate: "2026-12-19", WarnDate: "2026-12-19"}
	res := Evaluate(quotaCfg(10, 2, time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday), 600, "2026-12-19", time.Saturday, prev)
	if res.State != StateInactiveDay {
		t.Fatalf("state=%s want inactive_day", res.State)
	}
	if res.Stamp.BlockedDate != "" || res.Stamp.WarnDate != "" || !res.StampChanged {
		t.Fatalf("inactive day must clear stamps: %+v changed=%v", res.Stamp, res.StampChanged)
	}
}

func TestEvaluate_DateRolloverClearsStaleStamps(t *testing.T) {
	t.Parallel()
	prev := Stamp{BlockedDate: "2026-12-18", WarnDate: "2026-12-18"}
	res := Evaluate(quotaCfg(10, 2), 0, "2026-12-19", time.Saturday, prev)
	if res.State != StateOK {
		t.Fatalf("state=%s", res.State)
	}
	if res.Stamp.BlockedDate != "" || res.Stamp.WarnDate != "" || !res.StampChanged {
		t.Fatalf("rollover must clear yesterday: %+v changed=%v", res.Stamp, res.StampChanged)
	}
}
