package policyapply

import (
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
)

// quotaEval is one daily_app_quotas entry evaluated at a single tick's now.
type quotaEval struct {
	Quota  policy.DailyAppQuota
	Active bool // BlockedDate == localToday
	Warn   bool // WarnDate == localToday
}

// localToday returns the machine-local calendar day as YYYY-MM-DD.
func localToday(now time.Time) string {
	return now.Format("2006-01-02")
}

// localDayStart returns midnight at the start of now's local calendar day.
func localDayStart(now time.Time) time.Time {
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, now.Location())
}

// evaluateAllQuotas evaluates every daily_app_quotas entry at the same now.
// Active iff BlockedDate is non-empty and equals the local calendar day.
// Warn iff WarnDate is non-empty and equals the local calendar day.
func evaluateAllQuotas(doc policy.Document, now time.Time) []quotaEval {
	today := localToday(now)
	out := make([]quotaEval, 0, len(doc.DailyAppQuotas))
	for _, q := range doc.DailyAppQuotas {
		out = append(out, quotaEval{
			Quota:  q,
			Active: q.BlockedDate != "" && q.BlockedDate == today,
			Warn:   q.WarnDate != "" && q.WarnDate == today,
		})
	}
	return out
}

// anyQuotaActive reports whether any quota is exhausted for localToday.
func anyQuotaActive(evals []quotaEval) bool {
	for _, qe := range evals {
		if qe.Active {
			return true
		}
	}
	return false
}

// expandFromQuotaEvals merges AppLocker rules for quotas that are Active.
func expandFromQuotaEvals(doc policy.Document, evals []quotaEval) (policy.Document, error) {
	if len(evals) == 0 {
		return doc, nil
	}
	var extra []policy.RegistryEntry
	for _, qe := range evals {
		if !qe.Active {
			continue
		}
		entries, err := policycatalog.AppLockerEnforceMachineEntries(qe.Quota.SID, qe.Quota.Rules)
		if err != nil {
			return doc, fmt.Errorf("daily_app_quotas.%s: %w", qe.Quota.SID, err)
		}
		extra = append(extra, entries...)
	}
	if len(extra) == 0 {
		return doc, nil
	}
	out := doc
	out.Machine = mergeMachineEntriesByKey(doc.Machine, extra)
	return out, nil
}

// expandActiveAppLocker merges permanent machine[] with active scheduled blocks
// and active daily quotas (shared T-27 allow baseline via AppLockerEnforceMachineEntries).
// Identical SrpV2 keys (shared allow baseline, same deny GUID) are merged once so
// Set-AppLockerPolicy never sees duplicate UniqueRuleIdConstraint IDs.
func expandActiveAppLocker(doc policy.Document, sched []scheduledBlockEval, quotas []quotaEval) (policy.Document, error) {
	expanded, err := expandFromEvals(doc, sched)
	if err != nil {
		return doc, err
	}
	return expandFromQuotaEvals(expanded, quotas)
}

// mergeMachineEntriesByKey appends add onto base, keeping a single entry per
// (key, value) slot. Later sources replace earlier ones so an active scheduled
// block or daily quota (EnforcementMode=1) is not stuck on a permanent
// block_exe AuditOnly/disabled mode, while shared allow-baseline / deny GUIDs
// still appear once in the AppLocker XML.
func mergeMachineEntriesByKey(base, add []policy.RegistryEntry) []policy.RegistryEntry {
	out := make([]policy.RegistryEntry, 0, len(base)+len(add))
	index := make(map[string]int, len(base)+len(add))
	appendOne := func(e policy.RegistryEntry) {
		k := strings.ToLower(e.Key) + "\x00" + strings.ToLower(e.Value)
		if i, ok := index[k]; ok {
			out[i] = e
			return
		}
		index[k] = len(out)
		out = append(out, e)
	}
	for _, e := range base {
		appendOne(e)
	}
	for _, e := range add {
		appendOne(e)
	}
	return out
}
