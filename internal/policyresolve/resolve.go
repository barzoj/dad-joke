package policyresolve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
)

// Error is a fail-closed resolve rejection (maps to HTTP 400).
type Error struct {
	Field string
	Msg   string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Field == "" {
		return e.Msg
	}
	return e.Field + ": " + e.Msg
}

func fail(field, msg string) *Error {
	return &Error{Field: field, Msg: msg}
}

// QuotaStamp is the durable runtime stamp for one SID's daily app quota.
// Fed into Resolve so ReconcileAll / fan-out preserve blocked_date / warn_date.
type QuotaStamp struct {
	BlockedDate string // YYYY-MM-DD or ""
	WarnDate    string // YYYY-MM-DD or ""
}

// Input is everything the pure resolver needs (no store, no clock).
type Input struct {
	ProfileIDs []string
	Overrides  []store.ProfileSetting
	Vars       store.AssignmentVars
	// Profiles is keyed by profile id. Missing ids → error.
	Profiles map[string]store.Profile
	// QuotaStamps is keyed by child SID. Empty/nil means no stamps.
	QuotaStamps map[string]QuotaStamp
}

// Result is a compiled T-25 document plus provenance.
type Result struct {
	Document        json.RawMessage
	ProfileVersions map[string]int32
}

// Resolve compiles assignment + profiles into a PolicyDocument.
// Order: settings from profile_ids (in order), then overrides.
// Later overrides always win. A conflict is the same (side, sid, key, value)
// slot with a different payload; identical payloads (e.g. the shared
// AppLocker allow baseline) merge. Unbound placeholders, unknown
// definitions, privileged SIDs → error.
func Resolve(in Input) (*Result, error) {
	vars, err := validateVars(in.Vars)
	if err != nil {
		return nil, err
	}

	type workItem struct {
		setting  store.ProfileSetting
		override bool
		src      string
	}
	var items []workItem
	profileVersions := map[string]int32{}

	for i, id := range in.ProfileIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, fail(fmt.Sprintf("profile_ids[%d]", i), "profile id is required")
		}
		p, ok := in.Profiles[id]
		if !ok {
			return nil, fail(fmt.Sprintf("profile_ids[%d]", i), "unknown profile_id")
		}
		profileVersions[id] = p.Version
		for j, s := range p.Settings {
			items = append(items, workItem{
				setting:  s,
				override: false,
				src:      fmt.Sprintf("profile_ids[%d].settings[%d]", i, j),
			})
		}
	}
	for j, s := range in.Overrides {
		items = append(items, workItem{
			setting:  s,
			override: true,
			src:      fmt.Sprintf("overrides[%d]", j),
		})
	}

	// When an override targets a definition_id, skip profile settings for that
	// id and emit the override with profile params as a base (overlay). This
	// lets builtin:games_evening omit rules while the parent override supplies
	// them without losing the blueprint schedule.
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

	slots := map[string]slotEntry{}
	emittedOverride := map[string]struct{}{}
	for _, it := range items {
		id := it.setting.DefinitionID
		if !it.override {
			if _, ok := overrideDefs[id]; ok {
				continue // handled when we reach the override
			}
		} else {
			if _, done := emittedOverride[id]; done {
				// Multiple overrides for same definition: emit each in order
				// with normal claimSlot override semantics below.
			} else {
				emittedOverride[id] = struct{}{}
				base := baseParams[id]
				setting := it.setting
				setting.Params = overlayParams(base, it.setting.Params)
				it.setting = setting
			}
		}
		if err := rejectRawKey(it.setting, it.src); err != nil {
			return nil, err
		}
		params, err := bindParams(it.setting.Params, vars, it.src)
		if err != nil {
			return nil, err
		}
		params = overlayQuotaStamps(it.setting.DefinitionID, params, in.QuotaStamps)
		raw, err := emitSetting(it.setting.DefinitionID, it.setting.State, params)
		if err != nil {
			return nil, mapEmit(err, it.src)
		}
		frag, err := parseFragment(raw)
		if err != nil {
			return nil, fail(it.src, err.Error())
		}
		if err := mergeFragment(slots, frag, it.override, it.src); err != nil {
			return nil, err
		}
	}

	doc := buildDocument(slots)
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fail("document", "marshal failed")
	}
	if err := policy.Validate(raw); err != nil {
		return nil, fail("document", err.Error())
	}
	return &Result{Document: raw, ProfileVersions: profileVersions}, nil
}

// DocumentsEqual reports whether two PolicyDocuments are semantically equal
// (used so policies.version bumps only when content changes).
func DocumentsEqual(a, b json.RawMessage) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	ca, err := canonicalize(a)
	if err != nil {
		return false
	}
	cb, err := canonicalize(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ca, cb)
}

func canonicalize(raw json.RawMessage) (json.RawMessage, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	norm := normalizeJSON(v)
	return json.Marshal(norm)
}

func normalizeJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(t))
		for _, k := range keys {
			out[k] = normalizeJSON(t[k])
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = normalizeJSON(e)
		}
		return out
	default:
		return v
	}
}

func validateVars(v store.AssignmentVars) (store.AssignmentVars, error) {
	out := store.AssignmentVars{
		ChildSID:  strings.TrimSpace(v.ChildSID),
		ExeSHA256: strings.TrimSpace(v.ExeSHA256),
	}
	if out.ChildSID != "" {
		if err := policy.CheckSID(out.ChildSID, "vars.CHILD_SID"); err != nil {
			var pe *policy.Error
			if asPolicyErr(err, &pe) {
				return store.AssignmentVars{}, fail("vars.CHILD_SID", pe.Msg)
			}
			return store.AssignmentVars{}, fail("vars.CHILD_SID", err.Error())
		}
	}
	if out.ExeSHA256 != "" {
		if err := policycatalog.ValidateSHA256(out.ExeSHA256); err != nil {
			return store.AssignmentVars{}, fail("vars.EXE_SHA256", err.Error())
		}
	}
	return out, nil
}

func asPolicyErr(err error, target **policy.Error) bool {
	if err == nil {
		return false
	}
	if pe, ok := err.(*policy.Error); ok {
		*target = pe
		return true
	}
	return false
}

// rejectRawKey rejects a registry key smuggled via params.key. The typed
// ProfileSetting has no key field, so only params are checked.
func rejectRawKey(s store.ProfileSetting, src string) error {
	if s.Params == nil {
		return nil
	}
	if _, ok := s.Params["key"]; ok {
		return fail(src+".params.key", "raw registry key is not allowed")
	}
	return nil
}

func bindParams(params map[string]any, vars store.AssignmentVars, src string) (map[string]any, error) {
	// Detect placeholders that need bindings before substitution (empty
	// ResolveParams values would otherwise erase the placeholder token).
	if err := checkUnboundPlaceholders(params, vars, src); err != nil {
		return nil, err
	}
	return policyprofile.ResolveParams(params, vars.ChildSID, vars.ExeSHA256), nil
}

func checkUnboundPlaceholders(v any, vars store.AssignmentVars, src string) error {
	switch t := v.(type) {
	case string:
		switch t {
		case policyprofile.PlaceholderChildSID:
			if vars.ChildSID == "" {
				return fail(src, "unbound placeholder $CHILD_SID (set vars.CHILD_SID)")
			}
		case policyprofile.PlaceholderExeSHA256:
			if vars.ExeSHA256 == "" {
				return fail(src, "unbound placeholder $EXE_SHA256 (set vars.EXE_SHA256)")
			}
		}
	case []any:
		for i, e := range t {
			if err := checkUnboundPlaceholders(e, vars, fmt.Sprintf("%s[%d]", src, i)); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, e := range t {
			if err := checkUnboundPlaceholders(e, vars, src+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitSetting(definitionID, state string, params map[string]any) (json.RawMessage, error) {
	switch state {
	case store.ProfileSettingEnabled:
		return policycatalog.Emit(definitionID, params)
	case store.ProfileSettingDisabled:
		return policycatalog.EmitDisabled(definitionID, params)
	default:
		return nil, fail("state", "state must be enabled or disabled")
	}
}

func mapEmit(err error, src string) error {
	if err == nil {
		return nil
	}
	if ee, ok := err.(*policycatalog.EmitError); ok {
		field := ee.Field
		if field == "" {
			return fail(src, ee.Msg)
		}
		return fail(src+"."+field, ee.Msg)
	}
	return fail(src, err.Error())
}

type slotEntry struct {
	side    string // machine | user | logon_hours | scheduled_app_block | daily_app_quota
	sid     string
	key     string
	value   string
	payload any // registry entry map, hours string, scheduled block, or daily quota map
	from    string
}

type fragment struct {
	machine   []map[string]any
	users     map[string][]map[string]any
	hours     map[string]map[string]any // sid → logon_hours object (hours + warn_minutes)
	scheduled map[string]map[string]any // sid → scheduled_app_block object
	quotas    map[string]map[string]any // sid → daily_app_quota object
}

func parseFragment(raw json.RawMessage) (fragment, error) {
	var doc struct {
		Machine []map[string]any            `json:"machine"`
		Users   map[string][]map[string]any `json:"users"`
		Extras  *struct {
			LogonHours         []map[string]any `json:"logon_hours"`
			ScheduledAppBlocks []map[string]any `json:"scheduled_app_blocks"`
			DailyAppQuotas     []map[string]any `json:"daily_app_quotas"`
		} `json:"extras"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fragment{}, fmt.Errorf("invalid emit fragment")
	}
	out := fragment{
		machine:   doc.Machine,
		users:     doc.Users,
		hours:     map[string]map[string]any{},
		scheduled: map[string]map[string]any{},
		quotas:    map[string]map[string]any{},
	}
	if out.machine == nil {
		out.machine = []map[string]any{}
	}
	if out.users == nil {
		out.users = map[string][]map[string]any{}
	}
	if doc.Extras != nil {
		for _, e := range doc.Extras.LogonHours {
			sid, _ := e["sid"].(string)
			if sid == "" {
				continue
			}
			out.hours[sid] = e
		}
		for _, e := range doc.Extras.ScheduledAppBlocks {
			sid, _ := e["sid"].(string)
			if sid == "" {
				continue
			}
			out.scheduled[sid] = e
		}
		for _, e := range doc.Extras.DailyAppQuotas {
			sid, _ := e["sid"].(string)
			if sid == "" {
				continue
			}
			out.quotas[sid] = e
		}
	}
	return out, nil
}

// overlayQuotaStamps injects durable blocked_date / warn_date into daily
// quota emit params so ReconcileAll preserves active stamps.
func overlayQuotaStamps(definitionID string, params map[string]any, stamps map[string]QuotaStamp) map[string]any {
	if definitionID != policycatalog.IDAppLockerDailyAppQuota {
		return params
	}
	// blocked_date / warn_date are server-owned. Strip any assignment-supplied
	// values, then overlay durable quota_states stamps for this SID.
	out := cloneParams(params)
	delete(out, "blocked_date")
	delete(out, "warn_date")
	sid, _ := params["sid"].(string)
	sid = strings.TrimSpace(sid)
	st, ok := stamps[sid]
	if !ok {
		return out
	}
	if st.BlockedDate != "" {
		out["blocked_date"] = st.BlockedDate
	}
	if st.WarnDate != "" {
		out["warn_date"] = st.WarnDate
	}
	return out
}

func mergeFragment(slots map[string]slotEntry, frag fragment, override bool, src string) error {
	for _, e := range frag.machine {
		if err := claimSlot(slots, slotEntry{
			side: "machine", key: str(e["key"]), value: str(e["value"]),
			payload: e, from: src,
		}, override); err != nil {
			return err
		}
	}
	sids := make([]string, 0, len(frag.users))
	for sid := range frag.users {
		sids = append(sids, sid)
	}
	sort.Strings(sids)
	for _, sid := range sids {
		for _, e := range frag.users[sid] {
			if err := claimSlot(slots, slotEntry{
				side: "user", sid: sid, key: str(e["key"]), value: str(e["value"]),
				payload: e, from: src,
			}, override); err != nil {
				return err
			}
		}
	}
	hs := make([]string, 0, len(frag.hours))
	for sid := range frag.hours {
		hs = append(hs, sid)
	}
	sort.Strings(hs)
	for _, sid := range hs {
		if err := claimSlot(slots, slotEntry{
			side: "logon_hours", sid: sid, payload: frag.hours[sid], from: src,
		}, override); err != nil {
			return err
		}
	}
	ss := make([]string, 0, len(frag.scheduled))
	for sid := range frag.scheduled {
		ss = append(ss, sid)
	}
	sort.Strings(ss)
	for _, sid := range ss {
		if err := claimSlot(slots, slotEntry{
			side: "scheduled_app_block", sid: sid, payload: frag.scheduled[sid], from: src,
		}, override); err != nil {
			return err
		}
	}
	qs := make([]string, 0, len(frag.quotas))
	for sid := range frag.quotas {
		qs = append(qs, sid)
	}
	sort.Strings(qs)
	for _, sid := range qs {
		if err := claimSlot(slots, slotEntry{
			side: "daily_app_quota", sid: sid, payload: frag.quotas[sid], from: src,
		}, override); err != nil {
			return err
		}
	}
	return nil
}

func claimSlot(slots map[string]slotEntry, next slotEntry, override bool) error {
	id := slotID(next)
	cur, ok := slots[id]
	if !ok {
		slots[id] = next
		return nil
	}
	same, err := payloadEqual(cur.payload, next.payload)
	if err != nil {
		return fail(next.from, "compare failed")
	}
	if same {
		return nil
	}
	if override {
		slots[id] = next
		return nil
	}
	return fail(next.from, fmt.Sprintf("conflict with %s on %s", cur.from, id))
}

func slotID(e slotEntry) string {
	switch e.side {
	case "logon_hours":
		return "logon_hours|" + e.sid
	case "scheduled_app_block":
		return "scheduled_app_block|" + e.sid
	case "daily_app_quota":
		return "daily_app_quota|" + e.sid
	case "user":
		return "user|" + e.sid + "|" + strings.ToLower(e.key) + "|" + e.value
	default:
		return "machine|" + strings.ToLower(e.key) + "|" + e.value
	}
}

func payloadEqual(a, b any) (bool, error) {
	ra, err := json.Marshal(normalizeJSON(a))
	if err != nil {
		return false, err
	}
	rb, err := json.Marshal(normalizeJSON(b))
	if err != nil {
		return false, err
	}
	return bytes.Equal(ra, rb), nil
}

func buildDocument(slots map[string]slotEntry) map[string]any {
	doc := map[string]any{
		"schema":  1,
		"machine": []any{},
		"users":   map[string]any{},
	}
	machine := []any{}
	users := map[string][]any{}
	var hours []any
	var scheduled []any
	var quotas []any

	ids := make([]string, 0, len(slots))
	for id := range slots {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := slots[id]
		switch e.side {
		case "machine":
			machine = append(machine, e.payload)
		case "user":
			users[e.sid] = append(users[e.sid], e.payload)
		case "logon_hours":
			hours = append(hours, e.payload)
		case "scheduled_app_block":
			scheduled = append(scheduled, e.payload)
		case "daily_app_quota":
			quotas = append(quotas, e.payload)
		}
	}
	doc["machine"] = machine
	u := map[string]any{}
	for sid, entries := range users {
		u[sid] = entries
	}
	doc["users"] = u
	extras := map[string]any{}
	if len(hours) > 0 {
		extras["logon_hours"] = hours
	}
	if len(scheduled) > 0 {
		extras["scheduled_app_blocks"] = scheduled
	}
	if len(quotas) > 0 {
		extras["daily_app_quotas"] = quotas
	}
	if len(extras) > 0 {
		doc["extras"] = extras
	}
	return doc
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func cloneParams(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func overlayParams(base, over map[string]any) map[string]any {
	out := cloneParams(base)
	for k, v := range over {
		out[k] = v
	}
	return out
}
