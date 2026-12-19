package appquota

import (
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/schedule"
)

// State is the policy-status / MCP state for one daily quota.
const (
	StateOK          = "ok"
	StateWarning     = "warning"
	StateExhausted   = "exhausted"
	StateInactiveDay = "inactive_day"
)

// Config is the assignment-side daily quota parameters (not all emitted to extras).
type Config struct {
	SID          string
	Rules        []policy.AppLockerRule
	LimitMinutes int
	Days         []time.Weekday // nil/empty = every day
	WarnMinutes  int
}

// Stamp is the durable runtime stamp pair for one SID.
type Stamp struct {
	BlockedDate string
	WarnDate    string
}

// Result is one evaluation outcome for status + stamp updates.
type Result struct {
	SID              string
	LimitMinutes     int
	UsedSeconds      int64
	RemainingSeconds int64
	Days             []string
	WarnMinutes      int
	State            string
	BlockedDate      string
	LocalDate        string
	Stamp            Stamp
	StampChanged     bool
}

// Evaluate updates stamps for one quota against today's usage.
// Never mutates assignment version — caller persists Stamp via QuotaStateStore
// and recompiles via writePolicyIfChanged when StampChanged.
func Evaluate(cfg Config, usedSeconds int64, localDate string, weekday time.Weekday, prev Stamp) Result {
	out := Result{
		SID:          cfg.SID,
		LimitMinutes: cfg.LimitMinutes,
		UsedSeconds:  usedSeconds,
		WarnMinutes:  cfg.WarnMinutes,
		LocalDate:    localDate,
		Days:         dayTokens(cfg.Days),
		Stamp:        prev,
	}
	limitSec := int64(cfg.LimitMinutes) * 60
	if usedSeconds < 0 {
		usedSeconds = 0
		out.UsedSeconds = 0
	}

	if !dayActive(cfg.Days, weekday) {
		out.State = StateInactiveDay
		out.RemainingSeconds = remaining(limitSec, usedSeconds)
		// Clear stale stamps on inactive days.
		if prev.BlockedDate != "" || prev.WarnDate != "" {
			out.Stamp = Stamp{}
			out.StampChanged = true
		}
		return out
	}

	// Date rollover: clear stamps from a previous local day.
	cleared := prev
	changed := false
	if cleared.BlockedDate != "" && cleared.BlockedDate < localDate {
		cleared.BlockedDate = ""
		changed = true
	}
	if cleared.WarnDate != "" && cleared.WarnDate < localDate {
		cleared.WarnDate = ""
		changed = true
	}

	rem := remaining(limitSec, usedSeconds)
	out.RemainingSeconds = rem

	if usedSeconds >= limitSec {
		out.State = StateExhausted
		if cleared.BlockedDate != localDate {
			cleared.BlockedDate = localDate
			changed = true
		}
		out.BlockedDate = localDate
		out.Stamp = cleared
		out.StampChanged = changed
		return out
	}

	// Not exhausted: clear blocked_date for today if limit was raised.
	if cleared.BlockedDate == localDate {
		cleared.BlockedDate = ""
		changed = true
	}

	warnSec := int64(cfg.WarnMinutes) * 60
	if cfg.WarnMinutes > 0 && rem > 0 && rem <= warnSec {
		out.State = StateWarning
		if cleared.WarnDate != localDate {
			cleared.WarnDate = localDate
			changed = true
		}
	} else {
		out.State = StateOK
		// Re-arm warning when remaining rises above warn threshold (limit raised).
		if cleared.WarnDate == localDate && (cfg.WarnMinutes <= 0 || rem > warnSec) {
			cleared.WarnDate = ""
			changed = true
		}
	}

	out.BlockedDate = cleared.BlockedDate
	out.Stamp = cleared
	out.StampChanged = changed
	return out
}

func remaining(limitSec, used int64) int64 {
	if used >= limitSec {
		return 0
	}
	return limitSec - used
}

func dayActive(days []time.Weekday, today time.Weekday) bool {
	if len(days) == 0 {
		return true
	}
	for _, d := range days {
		if d == today {
			return true
		}
	}
	return false
}

func dayTokens(days []time.Weekday) []string {
	if len(days) == 0 {
		return nil
	}
	out := make([]string, 0, len(days))
	for _, d := range days {
		out = append(out, schedule.DayToken(d))
	}
	return out
}
