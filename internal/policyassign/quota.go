package policyassign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/appquota"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/schedule"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/usage"
)

const quotaEvalMaxAttempts = 5

// EvaluateAndRecompile evaluates today's daily-app quotas for one machine,
// persists stamp changes in QuotaStateStore (never Assignments().Put), and
// recompiles the derived policy via writePolicyIfChanged. Missing assignment
// is a no-op.
func (s *Service) EvaluateAndRecompile(ctx context.Context, tenantID, machineID string, loc *time.Location, now time.Time) error {
	if s == nil || s.Store == nil {
		return fmt.Errorf("policyassign: store is required")
	}
	if loc == nil {
		loc = time.UTC
	}
	if now.IsZero() {
		now = s.now()
	}

	as, err := s.Store.Assignments().Get(ctx, tenantID, machineID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}

	profiles, err := s.loadProfiles(ctx, as.ProfileIDs)
	if err != nil {
		return err
	}
	cfgs, err := extractQuotaConfigs(as.ProfileIDs, as.Overrides, as.Vars, profiles)
	if err != nil {
		return err
	}

	local := now.In(loc)
	localDate := local.Format("2006-01-02")
	weekday := local.Weekday()

	obs, fromFacts, err := s.loadQuotaObservations(ctx, tenantID, machineID, localDate, loc, now)
	if err != nil {
		return err
	}

	var lastConflict error
	for attempt := 0; attempt < quotaEvalMaxAttempts; attempt++ {
		prevRows, err := s.Store.QuotaStates().ListByMachine(ctx, tenantID, machineID)
		if err != nil {
			return err
		}
		prevBySID := make(map[string]store.QuotaState, len(prevRows))
		for _, row := range prevRows {
			prevBySID[row.SID] = row
		}

		conflict := false
		active := make(map[string]struct{}, len(cfgs))
		for _, cfg := range cfgs {
			active[cfg.SID] = struct{}{}
			used := appquota.UsedSeconds(observationsForSID(obs, cfg.SID, fromFacts), cfg.Rules)
			prev := appquota.Stamp{}
			var expected int64
			if row, ok := prevBySID[cfg.SID]; ok {
				prev = appquota.Stamp{BlockedDate: row.BlockedDate, WarnDate: row.WarnDate}
				expected = row.Version
			}
			res := appquota.Evaluate(cfg, used, localDate, weekday, prev)
			if res.StampChanged {
				if err := s.persistStampCAS(ctx, tenantID, machineID, cfg.SID, res.Stamp, now, expected); err != nil {
					if errors.Is(err, store.ErrConflict) {
						conflict = true
						lastConflict = err
						break
					}
					return err
				}
			}
		}
		if conflict {
			continue
		}

		for _, row := range prevRows {
			if _, ok := active[row.SID]; ok {
				continue
			}
			if err := s.Store.QuotaStates().DeleteIfVersion(ctx, tenantID, machineID, row.SID, row.Version); err != nil {
				if errors.Is(err, store.ErrConflict) {
					conflict = true
					lastConflict = err
					break
				}
				return err
			}
		}
		if conflict {
			continue
		}
		lastConflict = nil
		break
	}
	if lastConflict != nil {
		return lastConflict
	}

	// Always recompile after a successful stamp pass. A CAS retry may have
	// persisted stamps on an earlier attempt even when the last attempt saw
	// no further stamp change; writePolicyIfChanged is a semantic no-op.
	rev := &store.PolicySourceRev{AssignmentVersion: as.Version}
	_, _, err = s.writePolicyWithRetry(ctx, tenantID, machineID, as.ProfileIDs, as.Overrides, as.Vars, rev)
	return err
}

func (s *Service) persistStampCAS(ctx context.Context, tenantID, machineID, sid string, st appquota.Stamp, now time.Time, expected int64) error {
	if st.BlockedDate == "" && st.WarnDate == "" {
		return s.Store.QuotaStates().DeleteIfVersion(ctx, tenantID, machineID, sid, expected)
	}
	return s.Store.QuotaStates().CompareAndSwap(ctx, &store.QuotaState{
		TenantID:    tenantID,
		MachineID:   machineID,
		SID:         sid,
		BlockedDate: st.BlockedDate,
		WarnDate:    st.WarnDate,
		UpdatedAt:   now.UTC(),
	}, expected)
}

func (s *Service) loadQuotaStamps(ctx context.Context, tenantID, machineID string) (map[string]policyresolve.QuotaStamp, error) {
	rows, err := s.Store.QuotaStates().ListByMachine(ctx, tenantID, machineID)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	out := make(map[string]policyresolve.QuotaStamp, len(rows))
	for _, row := range rows {
		out[row.SID] = policyresolve.QuotaStamp{
			BlockedDate: row.BlockedDate,
			WarnDate:    row.WarnDate,
		}
	}
	return out, nil
}

func (s *Service) locationForMachine(ctx context.Context, tenantID, machineID string) *time.Location {
	m, err := s.Store.Machines().Get(ctx, tenantID, machineID)
	if err != nil || m == nil || strings.TrimSpace(m.TimeZone) == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(m.TimeZone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func observationsFromUsage(rows []store.UsageDaily) []appquota.Observation {
	tmp := make([]struct {
		Bucket  string
		Seconds int64
	}, 0, len(rows))
	for _, r := range rows {
		tmp = append(tmp, struct {
			Bucket  string
			Seconds int64
		}{Bucket: r.Bucket, Seconds: r.Seconds})
	}
	return appquota.ObservationsFromUsage(tmp)
}

func observationsForSID(obs []appquota.Observation, sid string, fromFacts bool) []appquota.Observation {
	if !fromFacts {
		return obs
	}
	out := make([]appquota.Observation, 0, len(obs))
	for _, o := range obs {
		if o.UserSID == "" || strings.EqualFold(o.UserSID, sid) {
			out = append(out, o)
		}
	}
	return out
}

// loadQuotaObservations prefers today's fg.sample facts (SID-aware) and falls
// back to machine-wide usage_daily when no facts exist (unit tests / usage-only).
func (s *Service) loadQuotaObservations(ctx context.Context, tenantID, machineID, localDate string, loc *time.Location, now time.Time) ([]appquota.Observation, bool, error) {
	if loc == nil {
		loc = time.UTC
	}
	fromFacts, err := s.observationsFromFacts(ctx, tenantID, machineID, localDate, loc, now)
	if err != nil {
		return nil, false, err
	}
	if len(fromFacts) > 0 {
		return fromFacts, true, nil
	}
	usageRows, err := s.Store.Usage().ListByMachine(ctx, tenantID, machineID, localDate)
	if err != nil {
		return nil, false, err
	}
	return observationsFromUsage(usageRows), false, nil
}

type fgFactData struct {
	Exe       string `json:"exe"`
	Path      string `json:"path"`
	Publisher string `json:"publisher"`
	SHA256    string `json:"sha256"`
}

func (s *Service) observationsFromFacts(ctx context.Context, tenantID, machineID, localDate string, loc *time.Location, now time.Time) ([]appquota.Observation, error) {
	if s.Store.Facts() == nil {
		return nil, nil
	}
	start := time.Date(now.In(loc).Year(), now.In(loc).Month(), now.In(loc).Day(), 0, 0, 0, 0, loc).Add(-24 * time.Hour)
	end := start.Add(72 * time.Hour)
	var out []appquota.Observation
	cursor := ""
	for {
		page, err := s.Store.Facts().List(ctx, store.FactQuery{
			TenantID:  tenantID,
			MachineID: machineID,
			Kind:      "fg.sample",
			From:      start.UTC(),
			To:        end.UTC(),
			Limit:     100,
			Cursor:    cursor,
		})
		if err != nil {
			return nil, err
		}
		for _, ft := range page.Facts {
			if ft.DurS <= 0 {
				continue
			}
			ts := ft.TSServer
			if ts.IsZero() {
				ts = ft.TS
			}
			tz := strings.TrimSpace(ft.TimeZone)
			date := ts.In(loc).Format("2006-01-02")
			if tz != "" {
				if d, err := usage.LocalDate(ts, tz); err == nil {
					date = d
				}
			}
			if date != localDate {
				continue
			}
			var data fgFactData
			if len(ft.Data) > 0 {
				_ = json.Unmarshal(ft.Data, &data)
			}
			out = append(out, appquota.Observation{
				Exe:       data.Exe,
				Path:      data.Path,
				Publisher: data.Publisher,
				SHA256:    data.SHA256,
				UserSID:   ft.UserSID,
				FgSeconds: int64(ft.DurS),
			})
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return out, nil
}

// extractQuotaConfigs walks profiles then overrides with the same overlay
// rules as policyresolve.Resolve, and returns enabled daily-app-quota configs
// keyed last-wins per SID.
func extractQuotaConfigs(profileIDs []string, overrides []store.ProfileSetting, vars store.AssignmentVars, profiles map[string]store.Profile) ([]appquota.Config, error) {
	type workItem struct {
		setting  store.ProfileSetting
		override bool
	}
	var items []workItem
	for _, id := range profileIDs {
		p, ok := profiles[id]
		if !ok {
			return nil, fmt.Errorf("unknown profile_id %s", id)
		}
		for _, s := range p.Settings {
			items = append(items, workItem{setting: s})
		}
	}
	for _, s := range overrides {
		items = append(items, workItem{setting: s, override: true})
	}

	overrideDefs := map[string]store.ProfileSetting{}
	for _, it := range items {
		if it.override {
			overrideDefs[it.setting.DefinitionID] = it.setting
		}
	}
	baseParams := map[string]map[string]any{}
	for _, it := range items {
		if it.override {
			continue
		}
		if _, ok := overrideDefs[it.setting.DefinitionID]; ok {
			baseParams[it.setting.DefinitionID] = cloneParams(it.setting.Params)
		}
	}

	emittedOverride := map[string]struct{}{}
	bySID := map[string]appquota.Config{}
	order := make([]string, 0)
	for _, it := range items {
		id := it.setting.DefinitionID
		if !it.override {
			if _, ok := overrideDefs[id]; ok {
				continue
			}
		} else if _, done := emittedOverride[id]; !done {
			emittedOverride[id] = struct{}{}
			setting := it.setting
			setting.Params = overlayQuotaParams(baseParams[id], it.setting.Params)
			it.setting = setting
		}
		if id != policycatalog.IDAppLockerDailyAppQuota {
			continue
		}
		if it.setting.State != store.ProfileSettingEnabled {
			// Disabled override: drop any prior quota for the bound SID if present.
			params := policyprofile.ResolveParams(it.setting.Params, vars.ChildSID, vars.ExeSHA256)
			if sid, _ := params["sid"].(string); strings.TrimSpace(sid) != "" {
				delete(bySID, strings.TrimSpace(sid))
			}
			continue
		}
		params := policyprofile.ResolveParams(it.setting.Params, vars.ChildSID, vars.ExeSHA256)
		cfg, err := parseQuotaConfig(params)
		if err != nil {
			return nil, err
		}
		if _, seen := bySID[cfg.SID]; !seen {
			order = append(order, cfg.SID)
		}
		bySID[cfg.SID] = cfg
	}

	out := make([]appquota.Config, 0, len(bySID))
	for _, sid := range order {
		if cfg, ok := bySID[sid]; ok {
			out = append(out, cfg)
		}
	}
	return out, nil
}

func overlayQuotaParams(base, over map[string]any) map[string]any {
	out := cloneParams(base)
	for k, v := range over {
		out[k] = v
	}
	return out
}

func parseQuotaConfig(params map[string]any) (appquota.Config, error) {
	sid, err := requireStringParam(params, "sid")
	if err != nil {
		return appquota.Config{}, err
	}
	if err := policy.CheckSID(sid, "params.sid"); err != nil {
		return appquota.Config{}, err
	}
	rules, err := parseRulesParam(params["rules"])
	if err != nil {
		return appquota.Config{}, err
	}
	limit, err := asPosIntParam(params["limit_minutes"], "params.limit_minutes")
	if err != nil {
		return appquota.Config{}, err
	}
	days, err := parseOptionalDaysParam(params["days"])
	if err != nil {
		return appquota.Config{}, err
	}
	warn := 10
	if v, ok := params["warn_minutes"]; ok && v != nil {
		n, err := asNonNegIntParam(v, "params.warn_minutes")
		if err != nil {
			return appquota.Config{}, err
		}
		if n > 60 {
			return appquota.Config{}, fmt.Errorf("params.warn_minutes: warn_minutes must be <= 60")
		}
		warn = n
	}
	return appquota.Config{
		SID:          sid,
		Rules:        rules,
		LimitMinutes: limit,
		Days:         days,
		WarnMinutes:  warn,
	}, nil
}

func requireStringParam(params map[string]any, key string) (string, error) {
	if params == nil {
		return "", fmt.Errorf("params.%s: %s is required", key, key)
	}
	v, ok := params[key]
	if !ok || v == nil {
		return "", fmt.Errorf("params.%s: %s is required", key, key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("params.%s: %s must be a string", key, key)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("params.%s: %s is required", key, key)
	}
	return s, nil
}

func parseRulesParam(raw any) ([]policy.AppLockerRule, error) {
	if raw == nil {
		return nil, fmt.Errorf("params.rules: rules is required")
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("params.rules: rules must be an array")
	}
	if len(slice) == 0 {
		return nil, fmt.Errorf("params.rules: rules must contain at least one AppLocker condition set")
	}
	out := make([]policy.AppLockerRule, 0, len(slice))
	for i, item := range slice {
		field := fmt.Sprintf("params.rules[%d]", i)
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: rule must be an object", field)
		}
		r := policy.AppLockerRule{}
		if v, ok := optionalStringParam(m, "sha256"); ok {
			r.SHA256 = v
		}
		if v, ok := optionalStringParam(m, "publisher"); ok {
			r.Publisher = v
		}
		if v, ok := optionalStringParam(m, "binary_name"); ok {
			r.BinaryName = v
		}
		if v, ok := optionalStringParam(m, "path"); ok {
			r.Path = v
		}
		if v, ok := optionalStringParam(m, "source_file_name"); ok {
			r.SourceFileName = v
		}
		if err := policy.CheckAppLockerRule(r, field); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func optionalStringParam(params map[string]any, key string) (string, bool) {
	v, ok := params[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	return s, true
}

func parseOptionalDaysParam(raw any) ([]time.Weekday, error) {
	if raw == nil {
		return nil, nil
	}
	slice, ok := raw.([]any)
	if !ok {
		// JSON round-trip may yield []string.
		if ss, ok := raw.([]string); ok {
			slice = make([]any, len(ss))
			for i, s := range ss {
				slice[i] = s
			}
		} else {
			return nil, fmt.Errorf("params.days: days must be an array")
		}
	}
	if len(slice) == 0 {
		return nil, fmt.Errorf("params.days: days must be a non-empty array when provided")
	}
	out := make([]time.Weekday, 0, len(slice))
	seen := map[time.Weekday]struct{}{}
	for i, d := range slice {
		ds, ok := d.(string)
		if !ok {
			return nil, fmt.Errorf("params.days[%d]: day must be a string", i)
		}
		day, err := schedule.ParseDay(ds)
		if err != nil {
			return nil, fmt.Errorf("params.days[%d]: %v", i, err)
		}
		if _, dup := seen[day]; dup {
			return nil, fmt.Errorf("params.days[%d]: duplicate day", i)
		}
		seen[day] = struct{}{}
		out = append(out, day)
	}
	return out, nil
}

func asPosIntParam(v any, field string) (int, error) {
	n, err := asNonNegIntParam(v, field)
	if err != nil {
		return 0, err
	}
	if n < 1 {
		return 0, fmt.Errorf("%s: must be an integer >= 1", field)
	}
	return n, nil
}

func asNonNegIntParam(v any, field string) (int, error) {
	if v == nil {
		return 0, fmt.Errorf("%s: must be an integer", field)
	}
	switch n := v.(type) {
	case int:
		if n < 0 {
			return 0, fmt.Errorf("%s: must be >= 0", field)
		}
		return n, nil
	case int32:
		if n < 0 {
			return 0, fmt.Errorf("%s: must be >= 0", field)
		}
		return int(n), nil
	case int64:
		if n < 0 {
			return 0, fmt.Errorf("%s: must be >= 0", field)
		}
		return int(n), nil
	case float64:
		if n != float64(int(n)) || n < 0 {
			return 0, fmt.Errorf("%s: must be an integer >= 0", field)
		}
		return int(n), nil
	default:
		return 0, fmt.Errorf("%s: must be an integer", field)
	}
}
