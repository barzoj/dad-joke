//go:build e2e && linux

package linux_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/google/uuid"
)

const (
	quotaChildSID = "S-1-5-21-1-2-3-1001"
	quotaPub      = "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	quotaPath     = `C:\Program Files\Games\game.exe`
)

// TestDailyAppQuota_Issue140 covers server-side daily app quotas end-to-end.
func TestDailyAppQuota_Issue140(t *testing.T) {
	st := openStore(t)

	var mu sync.Mutex
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC) // Friday
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		mu.Lock()
		now = ts
		mu.Unlock()
	}

	base := startLiveServerWithClock(t, st, clock)

	emailA := "quota-a-" + uuid.NewString()[:8] + "@example.com"
	pass := "E2e!pass-" + uuid.NewString()[:8]
	sessionA := registerLogin(t, base, emailA, pass, "tenant-quota-a-"+uuid.NewString()[:8])
	patA := issuePAT(t, base, sessionA)
	codeMe, rawMe := postJSON(t, http.MethodGet, base+"/v1/auth/me", sessionA, nil)
	if codeMe != http.StatusOK {
		t.Fatalf("GET /v1/auth/me: %d %s", codeMe, rawMe)
	}
	var me map[string]any
	if err := json.Unmarshal(rawMe, &me); err != nil {
		t.Fatal(err)
	}
	tenantID, _ := me["tenant_id"].(string)
	if tenantID == "" {
		t.Fatalf("missing tenant_id: %s", rawMe)
	}
	mcpA := mcpConnect(t, base, patA)
	created := decodeToolJSON(t, callTool(t, mcpA, "manage_agent_tokens", map[string]any{
		"action": "create", "name": "agent-quota",
	})).(map[string]any)
	agentTok, _ := created["token"].(string)

	emailB := "quota-b-" + uuid.NewString()[:8] + "@example.com"
	sessionB := registerLogin(t, base, emailB, pass, "tenant-quota-b-"+uuid.NewString()[:8])
	patB := issuePAT(t, base, sessionB)
	mcpB := mcpConnect(t, base, patB)

	machineID := uuid.NewString()
	code, _ := heartbeat(t, base, agentTok, machineID, 0)
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d", code)
	}

	hash1 := "0x" + strings.Repeat("aa", 32)
	hash2 := "0x" + strings.Repeat("bb", 32)
	streamID := uuid.NewString()
	seq := int64(0)
	nextSeq := func() int64 { seq++; return seq }

	postFG := func(t *testing.T, dur int, exe, path, pub, sha string) {
		t.Helper()
		ts := clock().UTC()
		data := map[string]any{"exe": exe, "pid": 1, "title": exe, "idle_s": 0}
		if path != "" {
			data["path"] = path
		}
		if pub != "" {
			data["publisher"] = pub
		}
		if sha != "" {
			data["sha256"] = sha
		}
		body := map[string]any{
			"machine_id": machineID, "stream_id": streamID, "seq": nextSeq(),
			"sent_at": ts.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
			"facts": []any{
				map[string]any{
					"ts": ts.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": dur,
					"user_sid": quotaChildSID,
					"data":     data,
				},
			},
		}
		code, raw := postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, body)
		if code != http.StatusOK {
			t.Fatalf("POST fg facts: %d %s", code, raw)
		}
	}
	postProc := func(t *testing.T, dur int, exe string) {
		t.Helper()
		ts := clock().UTC()
		body := map[string]any{
			"machine_id": machineID, "stream_id": streamID, "seq": nextSeq(),
			"sent_at": ts.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
			"facts": []any{
				map[string]any{
					"ts": ts.Format(time.RFC3339), "kind": "proc.sample", "plugin": "e2e", "dur_s": dur,
					"data": map[string]any{"exes": []any{exe}},
				},
			},
		}
		code, raw := postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, body)
		if code != http.StatusOK {
			t.Fatalf("POST proc facts: %d %s", code, raw)
		}
	}

	quotaOverride := func(params map[string]any) map[string]any {
		return map[string]any{
			"definition_id": policycatalog.IDAppLockerDailyAppQuota,
			"state":         "enabled",
			"params":        params,
		}
	}
	assign := func(t *testing.T, expected int32, preview bool, overrides []any) map[string]any {
		t.Helper()
		res := callTool(t, mcpA, "assign_policy", map[string]any{
			"machine_id": machineID, "expected_version": expected, "profile_ids": []string{},
			"preview": preview, "overrides": overrides,
		})
		if res.IsError {
			t.Fatalf("assign_policy error: %s", toolText(t, res))
		}
		return decodeToolJSON(t, res).(map[string]any)
	}
	assignExpectError := func(t *testing.T, expected int32, params map[string]any) {
		t.Helper()
		res := callTool(t, mcpA, "assign_policy", map[string]any{
			"machine_id": machineID, "expected_version": expected, "profile_ids": []string{},
			"preview":   true,
			"overrides": []any{quotaOverride(params)},
		})
		if !res.IsError {
			t.Fatalf("expected assign error for params=%v", params)
		}
		code, raw := postJSON(t, http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", patA, map[string]any{
			"expected_version": expected, "profile_ids": []string{}, "preview": true,
			"overrides": []any{quotaOverride(params)},
		})
		if code != http.StatusBadRequest {
			t.Fatalf("HTTP assign want 400, got %d %s", code, raw)
		}
	}
	policyStatus := func(t *testing.T) map[string]any {
		t.Helper()
		return decodeToolJSON(t, callTool(t, mcpA, "get_policy_status", map[string]any{
			"machine_id": machineID,
		})).(map[string]any)
	}
	desiredVersion := func(t *testing.T) int {
		t.Helper()
		st := policyStatus(t)
		return jsonInt(t, st["desired_version"])
	}
	assignmentVersion := func(t *testing.T) int {
		t.Helper()
		st := policyStatus(t)
		return jsonInt(t, st["assignment_version"])
	}
	quotaRow := func(t *testing.T) map[string]any {
		t.Helper()
		st := policyStatus(t)
		rows, _ := st["daily_app_quotas"].([]any)
		if len(rows) == 0 {
			t.Fatalf("missing daily_app_quotas in %v", st)
		}
		return rows[0].(map[string]any)
	}
	extrasQuotas := func(t *testing.T, doc any) []any {
		t.Helper()
		m, _ := doc.(map[string]any)
		if m == nil {
			return nil
		}
		extras, _ := m["extras"].(map[string]any)
		if extras == nil {
			return nil
		}
		qs, _ := extras["daily_app_quotas"].([]any)
		return qs
	}
	storedQuotaEntry := func(t *testing.T) map[string]any {
		t.Helper()
		pol, err := st.Policies().Get(context.Background(), tenantID, machineID)
		if err != nil {
			t.Fatalf("Policies().Get: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(pol.Document, &doc); err != nil {
			t.Fatalf("decode stored policy: %v", err)
		}
		qs := extrasQuotas(t, doc)
		if len(qs) != 1 {
			t.Fatalf("stored compiled quotas=%v doc=%s", qs, pol.Document)
		}
		return qs[0].(map[string]any)
	}

	t.Run("catalog_schema", func(t *testing.T) {
		cat := decodeToolJSON(t, callTool(t, mcpA, "search_policy_catalog", map[string]any{
			"q": "daily_app_quota",
		})).(map[string]any)
		defs, _ := cat["definitions"].([]any)
		if len(defs) != 1 {
			t.Fatalf("catalog defs=%v", defs)
		}
		def := defs[0].(map[string]any)
		if def["id"] != policycatalog.IDAppLockerDailyAppQuota {
			t.Fatalf("id=%v", def["id"])
		}
		schema, _ := def["params_schema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		for _, k := range []string{"sid", "rules", "limit_minutes", "days", "warn_minutes"} {
			if _, ok := props[k]; !ok {
				t.Fatalf("params_schema missing %s: %v", k, props)
			}
		}
	})

	baseParams := map[string]any{
		"sid":           quotaChildSID,
		"limit_minutes": 10,
		"warn_minutes":  2,
		"rules": []any{
			map[string]any{"publisher": quotaPub, "binary_name": "game.exe"},
		},
	}

	t.Run("preview_and_assign_compile", func(t *testing.T) {
		prev := assign(t, 0, true, []any{quotaOverride(baseParams)})
		if prev["preview"] != true {
			t.Fatalf("preview flag: %v", prev)
		}
		pol, _ := prev["policy"].(map[string]any)
		doc, _ := pol["document"].(map[string]any)
		qs := extrasQuotas(t, doc)
		if len(qs) != 1 {
			t.Fatalf("preview quotas=%v", qs)
		}
		q0 := qs[0].(map[string]any)
		if q0["sid"] != quotaChildSID {
			t.Fatalf("sid=%v", q0["sid"])
		}
		if _, ok := q0["blocked_date"]; ok {
			t.Fatalf("preview should not stamp blocked_date: %v", q0)
		}

		wrote := assign(t, 0, false, []any{quotaOverride(baseParams)})
		if wrote["preview"] != false {
			t.Fatalf("wrote preview flag: %v", wrote)
		}
		asg, _ := wrote["assignment"].(map[string]any)
		if jsonInt(t, asg["version"]) != 1 {
			t.Fatalf("assignment version=%v", asg["version"])
		}
	})

	t.Run("fg_accumulates_and_proc_ignored", func(t *testing.T) {
		postProc(t, 300, "game.exe") // background seconds must not consume
		row := quotaRow(t)
		if jsonInt(t, row["used_seconds"]) != 0 {
			t.Fatalf("proc must not consume: %v", row)
		}
		postFG(t, 60, "game.exe", quotaPath, quotaPub, hash1)
		// Another SID's matching foreground time must not consume this quota.
		ts := clock().UTC()
		other := map[string]any{
			"machine_id": machineID, "stream_id": streamID, "seq": nextSeq(),
			"sent_at": ts.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
			"facts": []any{
				map[string]any{
					"ts": ts.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 120,
					"user_sid": "S-1-5-21-1-2-3-1002",
					"data": map[string]any{
						"exe": "game.exe", "pid": 1, "title": "game.exe", "idle_s": 0,
						"path": quotaPath, "publisher": quotaPub, "sha256": hash1,
					},
				},
			},
		}
		code, raw := postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, other)
		if code != http.StatusOK {
			t.Fatalf("POST other-SID fg: %d %s", code, raw)
		}
		row = quotaRow(t)
		if jsonInt(t, row["used_seconds"]) != 60 {
			t.Fatalf("fg used=%v", row)
		}
		if row["state"] != "ok" {
			t.Fatalf("state=%v", row["state"])
		}
	})

	t.Run("sha256_and_path_rules", func(t *testing.T) {
		// Re-assign with sha256 + path rules in the shared pool.
		av := assignmentVersion(t)
		params := map[string]any{
			"sid": quotaChildSID, "limit_minutes": 30, "warn_minutes": 5,
			"rules": []any{
				map[string]any{"publisher": quotaPub, "binary_name": "game.exe"},
				map[string]any{"sha256": hash2},
				map[string]any{"path": `C:\Program Files\Other\tool.exe`},
			},
		}
		assign(t, int32(av), false, []any{quotaOverride(params)})
		postFG(t, 30, "other.exe", `C:\x\other.exe`, "CN=Other", hash2)
		postFG(t, 20, "tool.exe", `C:\Program Files\Other\tool.exe`, "", "")
		row := quotaRow(t)
		// previous 60 + 30 + 20
		if jsonInt(t, row["used_seconds"]) < 110 {
			t.Fatalf("pooled used=%v", row)
		}
	})

	t.Run("shared_pool_and_midday_hash", func(t *testing.T) {
		av := assignmentVersion(t)
		params := map[string]any{
			"sid": quotaChildSID, "limit_minutes": 5, "warn_minutes": 1,
			"rules": []any{
				map[string]any{"publisher": quotaPub, "binary_name": "game.exe"},
				map[string]any{"publisher": quotaPub, "binary_name": "launcher.exe"},
			},
		}
		assign(t, int32(av), false, []any{quotaOverride(params)})
		// Reset usage day by using remaining room: already have usage from earlier.
		// Raise then lower is messy; just check midday hash sums via used increase.
		before := jsonInt(t, quotaRow(t)["used_seconds"])
		postFG(t, 15, "game.exe", quotaPath, quotaPub, hash1)
		postFG(t, 15, "game.exe", quotaPath, quotaPub, hash2) // new sha, same pub+binary
		postFG(t, 15, "launcher.exe", `C:\Program Files\Games\launcher.exe`, quotaPub, "0x"+strings.Repeat("cc", 32))
		after := jsonInt(t, quotaRow(t)["used_seconds"])
		if after-before != 45 {
			t.Fatalf("shared/midday delta=%d want 45 (before=%d after=%d)", after-before, before, after)
		}
	})

	t.Run("warn_once_then_exhaust_no_assignment_bump", func(t *testing.T) {
		// Isolate from prior usage: raise well above used, then set a limit
		// whose remaining lands inside the warn band with room for one more
		// in-band fact before exhaustion.
		av := assignmentVersion(t)
		assign(t, int32(av), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": 1000, "warn_minutes": 2,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})
		row := quotaRow(t)
		if row["state"] != "ok" {
			t.Fatalf("raised limit must leave quota ok before warn drive: %v", row)
		}
		used := jsonInt(t, row["used_seconds"])
		warnMin := 2
		warnSec := warnMin * 60
		targetRemain := warnSec - 30 // 90s remaining: inside the 120s warn band
		needLimitSec := used + targetRemain
		limitMin := (needLimitSec + 59) / 60
		if limitMin < 1 {
			limitMin = 1
		}
		av = assignmentVersion(t)
		assign(t, int32(av), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": limitMin, "warn_minutes": warnMin,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})
		row = quotaRow(t)
		if row["state"] == "ok" {
			rem := jsonInt(t, row["remaining_seconds"])
			if rem <= warnSec {
				t.Fatalf("ok with remaining inside warn band: %v", row)
			}
			consume := rem - warnSec
			if consume < 1 || consume > 300 {
				t.Fatalf("cannot consume into warn band with one fact: remaining=%d warn=%d row=%v", rem, warnSec, row)
			}
			postFG(t, consume, "game.exe", quotaPath, quotaPub, hash1)
			row = quotaRow(t)
		}
		if row["state"] != "warning" {
			t.Fatalf("must enter warning before exhaust: %v", row)
		}
		localDate := clock().UTC().Format("2006-01-02")
		avBefore := assignmentVersion(t)
		dvWarn := desiredVersion(t)

		rem := jsonInt(t, row["remaining_seconds"])
		if rem < 10 {
			t.Fatalf("need remaining room for a subsequent warning-band fact: %v", row)
		}
		postFG(t, 5, "game.exe", quotaPath, quotaPub, hash1)
		row = quotaRow(t)
		if row["state"] != "warning" {
			t.Fatalf("subsequent fact should stay in warning: %v", row)
		}
		if desiredVersion(t) != dvWarn {
			t.Fatalf("warn repeat must not bump policies.version: before=%d after=%d", dvWarn, desiredVersion(t))
		}
		if assignmentVersion(t) != avBefore {
			t.Fatalf("warn must not bump assignment_version")
		}

		rem = jsonInt(t, quotaRow(t)["remaining_seconds"])
		if rem < 1 {
			t.Fatalf("still need remaining seconds to exhaust: %v", quotaRow(t))
		}
		exhaustDur := rem + 1
		if exhaustDur > 300 {
			t.Fatalf("exhaust fact dur_s=%d exceeds 300", exhaustDur)
		}
		postFG(t, exhaustDur, "game.exe", quotaPath, quotaPub, hash1)
		row = quotaRow(t)
		if row["state"] != "exhausted" {
			t.Fatalf("want exhausted, got %v", row)
		}
		if row["blocked_date"] != localDate {
			t.Fatalf("blocked_date=%v want %s", row["blocked_date"], localDate)
		}
		dvAfter := desiredVersion(t)
		if dvAfter <= dvWarn {
			t.Fatalf("first exhaustion must strictly increase desired_version: before=%d after=%d", dvWarn, dvAfter)
		}
		if assignmentVersion(t) != avBefore {
			t.Fatalf("exhaust must not bump assignment_version")
		}
		// Parent assign with previous expected_version must succeed (no 409).
		assign(t, int32(avBefore), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": 3, "warn_minutes": 1,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})

		// More facts while exhausted: no version spam
		dv := desiredVersion(t)
		postFG(t, 30, "game.exe", quotaPath, quotaPub, hash1)
		if desiredVersion(t) != dv {
			t.Fatalf("exhausted repeat must not bump policies.version")
		}
	})

	t.Run("raise_and_lower_limit", func(t *testing.T) {
		av := assignmentVersion(t)
		used := jsonInt(t, quotaRow(t)["used_seconds"])
		raiseMin := (used / 60) + 10
		dvBefore := desiredVersion(t)
		assign(t, int32(av), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": raiseMin, "warn_minutes": 1,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})
		row := quotaRow(t)
		if row["state"] == "exhausted" {
			t.Fatalf("raise should clear exhaustion: %v", row)
		}
		if row["blocked_date"] != nil {
			t.Fatalf("blocked_date should clear: %v", row)
		}
		if desiredVersion(t) <= dvBefore {
			t.Fatalf("raising limit must bump desired_version when blocked_date is cleared: before=%d after=%d", dvBefore, desiredVersion(t))
		}
		av = assignmentVersion(t)
		dvBefore = desiredVersion(t)
		assign(t, int32(av), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": 1, "warn_minutes": 0,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})
		row = quotaRow(t)
		if row["state"] != "exhausted" {
			t.Fatalf("lower should exhaust: %v", row)
		}
		if row["blocked_date"] == nil {
			t.Fatalf("lower should stamp blocked_date: %v", row)
		}
		if desiredVersion(t) <= dvBefore {
			t.Fatalf("lowering limit must bump desired_version when stamping blocked_date: before=%d after=%d", dvBefore, desiredVersion(t))
		}
	})

	t.Run("remove_quota", func(t *testing.T) {
		av := assignmentVersion(t)
		assign(t, int32(av), false, []any{}) // clear overrides
		st := policyStatus(t)
		if rows, _ := st["daily_app_quotas"].([]any); len(rows) != 0 {
			t.Fatalf("removed quota still present: %v", rows)
		}
		code, raw := postJSON(t, http.MethodGet, base+"/v1/policy?machine_id="+machineID, agentTok, nil)
		if code != http.StatusOK {
			t.Fatalf("GET policy: %d %s", code, raw)
		}
		var pol map[string]any
		_ = json.Unmarshal(raw, &pol)
		doc, _ := pol["document"].(map[string]any)
		if qs := extrasQuotas(t, doc); len(qs) != 0 {
			t.Fatalf("compiled extras still have quotas: %v", qs)
		}
	})

	t.Run("days_filter_and_weekend", func(t *testing.T) {
		// Friday now: weekday quota active; then jump to Saturday.
		av := assignmentVersion(t)
		assign(t, int32(av), false, []any{
			quotaOverride(map[string]any{
				"sid": quotaChildSID, "limit_minutes": 1, "warn_minutes": 0,
				"days":  []any{"mo", "tu", "we", "th", "fr"},
				"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
			}),
			map[string]any{
				"definition_id": policycatalog.IDAppLockerDailyAppQuota,
				"state":         "enabled",
				"params": map[string]any{
					"sid": "S-1-5-21-1-2-3-1002", "limit_minutes": 1, "warn_minutes": 0,
					"days":  []any{"sa", "su"},
					"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "weekend.exe"}},
				},
			},
		})
		// Two quotas on different SIDs — status should list both.
		st := policyStatus(t)
		rows, _ := st["daily_app_quotas"].([]any)
		if len(rows) != 2 {
			t.Fatalf("want 2 quota rows, got %v", rows)
		}

		setNow(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)) // Saturday
		st = policyStatus(t)
		rows, _ = st["daily_app_quotas"].([]any)
		states := map[string]string{}
		for _, r := range rows {
			m := r.(map[string]any)
			states[m["sid"].(string)] = m["state"].(string)
		}
		if states[quotaChildSID] != "inactive_day" {
			t.Fatalf("weekday quota on Saturday: %v", states)
		}
		if states["S-1-5-21-1-2-3-1002"] == "inactive_day" {
			t.Fatalf("weekend quota should be active day: %v", states)
		}
		setNow(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)) // back to Friday for later tests
	})

	t.Run("date_rollover_clears_without_facts", func(t *testing.T) {
		av := assignmentVersion(t)
		assign(t, int32(av), false, []any{quotaOverride(map[string]any{
			"sid": quotaChildSID, "limit_minutes": 1, "warn_minutes": 0,
			"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
		})})
		// Ensure exhausted for "today"
		postFG(t, 120, "game.exe", quotaPath, quotaPub, hash1)
		row := quotaRow(t)
		if row["state"] != "exhausted" {
			t.Fatalf("pre-rollover: %v", row)
		}
		oldBlocked, _ := row["blocked_date"].(string)
		if oldBlocked == "" {
			t.Fatalf("missing blocked_date: %v", row)
		}

		setNow(time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)) // next local day
		code, raw := postJSON(t, http.MethodGet, base+"/v1/policy?machine_id="+machineID, agentTok, nil)
		if code != http.StatusOK {
			t.Fatalf("GET policy after rollover: %d %s", code, raw)
		}
		var pol map[string]any
		_ = json.Unmarshal(raw, &pol)
		doc, _ := pol["document"].(map[string]any)
		qs := extrasQuotas(t, doc)
		if len(qs) != 1 {
			t.Fatalf("quotas after rollover: %v", qs)
		}
		q0 := qs[0].(map[string]any)
		if _, ok := q0["blocked_date"]; ok {
			t.Fatalf("blocked_date should clear on rollover: %v", q0)
		}
		row = quotaRow(t)
		if row["state"] != "ok" {
			t.Fatalf("status after rollover want state=ok, got %v", row)
		}
		if row["blocked_date"] != nil {
			t.Fatalf("blocked_date must be omitted after rollover: %v", row)
		}
		code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/policy", patA, nil)
		if code != http.StatusOK {
			t.Fatalf("ControlAPI GET policy after rollover: %d %s", code, raw)
		}
		_ = json.Unmarshal(raw, &pol)
		qs = extrasQuotas(t, pol["document"])
		if len(qs) != 1 {
			t.Fatalf("control policy quotas after rollover: %v", qs)
		}
		if _, ok := qs[0].(map[string]any)["blocked_date"]; ok {
			t.Fatalf("ControlAPI GET policy kept stale blocked_date: %v", qs[0])
		}
		code, _ = heartbeat(t, base, agentTok, machineID, 0)
		if code != http.StatusOK {
			t.Fatalf("heartbeat after rollover: %d", code)
		}
		setNow(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))
	})

	t.Run("reconcile_and_fanout_preserve_blocked_date", func(t *testing.T) {
		setNow(time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC))
		av := 0
		if st := policyStatus(t); st["assignment_version"] != nil {
			av = jsonInt(t, st["assignment_version"])
		}
		// Include a profile so FanOut has something to recompile against.
		res := callTool(t, mcpA, "assign_policy", map[string]any{
			"machine_id": machineID, "expected_version": av,
			"profile_ids": []string{"builtin:school_hours"},
			"vars":        map[string]any{"CHILD_SID": quotaChildSID},
			"preview":     false,
			"overrides": []any{quotaOverride(map[string]any{
				"sid": quotaChildSID, "limit_minutes": 1, "warn_minutes": 0,
				"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
			})},
		})
		if res.IsError {
			t.Fatalf("assign with profile: %s", toolText(t, res))
		}
		postFG(t, 120, "game.exe", quotaPath, quotaPub, hash1)
		// Facts ingest stamps blocked_date. Read the compiled document from the
		// store so GET /v1/policy cannot re-evaluate and heal a wipe.
		stored := storedQuotaEntry(t)
		blocked, _ := stored["blocked_date"].(string)
		if blocked == "" {
			t.Fatalf("need stored blocked_date before reconcile: %v", stored)
		}
		svc := &policyassign.Service{Store: st, Now: clock}
		if _, err := svc.ReconcileAll(context.Background()); err != nil {
			t.Fatalf("ReconcileAll: %v", err)
		}
		stored = storedQuotaEntry(t)
		if stored["blocked_date"] != blocked {
			t.Fatalf("ReconcileAll wiped stored blocked_date: %v", stored)
		}
		if _, err := svc.FanOut(context.Background(), "builtin:school_hours"); err != nil {
			t.Fatalf("FanOut: %v", err)
		}
		stored = storedQuotaEntry(t)
		if stored["blocked_date"] != blocked {
			t.Fatalf("FanOut wiped stored blocked_date: %v", stored)
		}
	})

	t.Run("coexistence", func(t *testing.T) {
		av := assignmentVersion(t)
		assign(t, int32(av), false, []any{
			map[string]any{
				"definition_id": policycatalog.IDAppLockerBlockExe,
				"state":         "enabled",
				"params": map[string]any{
					"sid": quotaChildSID, "mode": "enforce", "publisher": quotaPub, "binary_name": "chat.exe",
				},
			},
			map[string]any{
				"definition_id": policycatalog.IDAppLockerBlockAppsScheduled,
				"state":         "enabled",
				"params": map[string]any{
					"sid": quotaChildSID, "warn_minutes": 5,
					"rules":   []any{map[string]any{"publisher": quotaPub, "binary_name": "steam.exe"}},
					"blocked": []any{map[string]any{"days": []any{"mo"}, "start": "20:00", "end": "21:00"}},
				},
			},
			quotaOverride(map[string]any{
				"sid": quotaChildSID, "limit_minutes": 1, "warn_minutes": 0,
				"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": "game.exe"}},
			}),
		})
		code, raw := postJSON(t, http.MethodGet, base+"/v1/policy?machine_id="+machineID, agentTok, nil)
		if code != http.StatusOK {
			t.Fatalf("GET policy: %d %s", code, raw)
		}
		var pol map[string]any
		_ = json.Unmarshal(raw, &pol)
		doc := pol["document"].(map[string]any)
		extras := doc["extras"].(map[string]any)
		if len(extras["scheduled_app_blocks"].([]any)) != 1 {
			t.Fatalf("scheduled missing: %v", extras)
		}
		if len(extras["daily_app_quotas"].([]any)) != 1 {
			t.Fatalf("quotas missing: %v", extras)
		}
		machine, _ := doc["machine"].([]any)
		if len(machine) == 0 {
			t.Fatalf("block_exe machine entries missing")
		}
		postFG(t, 120, "game.exe", quotaPath, quotaPub, hash1)
		code, raw = postJSON(t, http.MethodGet, base+"/v1/policy?machine_id="+machineID, agentTok, nil)
		if code != http.StatusOK {
			t.Fatalf("GET policy after exhaust: %d %s", code, raw)
		}
		_ = json.Unmarshal(raw, &pol)
		doc = pol["document"].(map[string]any)
		extras = doc["extras"].(map[string]any)
		if len(extras["scheduled_app_blocks"].([]any)) != 1 {
			t.Fatalf("exhaust wiped scheduled: %v", extras)
		}
		q0 := extras["daily_app_quotas"].([]any)[0].(map[string]any)
		if q0["blocked_date"] == nil {
			t.Fatalf("quota not blocked: %v", q0)
		}
	})

	t.Run("negatives_and_cross_tenant", func(t *testing.T) {
		av := int32(assignmentVersion(t))
		assignExpectError(t, av, map[string]any{
			"sid": "S-1-5-18", "limit_minutes": 10,
			"rules": []any{map[string]any{"publisher": quotaPub}},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10, "rules": []any{},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10,
			"rules": []any{map[string]any{"path": `%LOCALAPPDATA%\evil.exe`}},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 0,
			"rules": []any{map[string]any{"publisher": quotaPub}},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10, "days": []any{"xx"},
			"rules": []any{map[string]any{"publisher": quotaPub}},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10, "warn_minutes": -1,
			"rules": []any{map[string]any{"publisher": quotaPub}},
		})
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10, "warn_minutes": 61,
			"rules": []any{map[string]any{"publisher": quotaPub}},
		})
		for _, bn := range []string{
			`dir\game.exe`,
			"foo/bar.exe",
			"..exe",
			"bad<.exe",
			"",
			"game exe",
		} {
			assignExpectError(t, av, map[string]any{
				"sid": quotaChildSID, "limit_minutes": 10,
				"rules": []any{map[string]any{"publisher": quotaPub, "binary_name": bn}},
			})
		}
		assignExpectError(t, av, map[string]any{
			"sid": quotaChildSID, "limit_minutes": 10,
			"rules": []any{map[string]any{"sha256": hash1, "binary_name": "game.exe"}},
		})

		code, raw := postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/policy-status", patB, nil)
		if code != http.StatusNotFound {
			t.Fatalf("cross-tenant status want 404, got %d %s", code, raw)
		}
		if res := callTool(t, mcpB, "get_policy_status", map[string]any{"machine_id": machineID}); !res.IsError {
			t.Fatal("cross-tenant MCP get_policy_status should fail")
		}
	})
}
