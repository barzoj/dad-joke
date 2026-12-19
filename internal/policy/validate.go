package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

const (
	schemaV1 = 1

	opSet        = "set"
	opDelete     = "delete"
	opDeleteVals = "delete_vals"
	opDeleteKeys = "delete_keys"

	typeSZ       = "REG_SZ"
	typeExpandSZ = "REG_EXPAND_SZ"
	typeDWORD    = "REG_DWORD"
	typeQWORD    = "REG_QWORD"
	typeMultiSZ  = "REG_MULTI_SZ"
	typeBinary   = "REG_BINARY"
)

var allowedTypes = map[string]struct{}{
	typeSZ: {}, typeExpandSZ: {}, typeDWORD: {}, typeQWORD: {},
	typeMultiSZ: {}, typeBinary: {},
}

var allowedOps = map[string]struct{}{
	opSet: {}, opDelete: {}, opDeleteVals: {}, opDeleteKeys: {},
}

// Validate checks that raw is a PolicyDocument. On success the caller may
// store raw as-is (unknown fields never pass). Field paths use a `document.`
// prefix so they can be placed in ErrorResponse.message.
func Validate(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return fail("document", "must be a JSON object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fail("document", "invalid JSON")
	}
	for k := range probe {
		switch k {
		case "schema", "machine", "users", "extras":
		default:
			return fail("document", "unknown field")
		}
	}

	schemaRaw, ok := probe["schema"]
	if !ok {
		return fail("document.schema", "schema is required")
	}
	if err := checkSchema(schemaRaw); err != nil {
		return err
	}

	machineRaw, ok := probe["machine"]
	if !ok {
		return fail("document.machine", "machine is required")
	}
	machine, err := decodeEntries(machineRaw, "document.machine")
	if err != nil {
		return err
	}

	usersRaw, ok := probe["users"]
	if !ok {
		return fail("document.users", "users is required")
	}
	users, err := decodeUsers(usersRaw)
	if err != nil {
		return err
	}

	seen := make(map[string]struct{})
	for i, e := range machine {
		prefix := fmt.Sprintf("document.machine[%d]", i)
		if err := checkEntry(e, prefix, "machine", "", seen); err != nil {
			return err
		}
	}
	for sid, entries := range users {
		sidField := "document.users"
		if err := CheckSID(sid, sidField); err != nil {
			return err
		}
		for i, e := range entries {
			prefix := fmt.Sprintf("document.users.%s[%d]", sid, i)
			if err := checkEntry(e, prefix, "user", sid, seen); err != nil {
				return err
			}
		}
	}

	if extrasRaw, ok := probe["extras"]; ok {
		if err := checkExtras(extrasRaw); err != nil {
			return err
		}
	}
	return nil
}

func checkSchema(raw json.RawMessage) error {
	var schema int
	if err := json.Unmarshal(raw, &schema); err != nil {
		return fail("document.schema", "schema must be 1")
	}
	if schema != schemaV1 {
		return fail("document.schema", "schema must be 1")
	}
	return nil
}

type registryEntry struct {
	Key   string          `json:"key"`
	Value string          `json:"value"`
	Type  string          `json:"type"`
	Data  json.RawMessage `json:"data"`
	Op    string          `json:"op"`
}

func decodeEntries(raw json.RawMessage, field string) ([]registryEntry, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return nil, fail(field, "must be an array")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entries []registryEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fail(field, "invalid JSON")
	}
	if entries == nil {
		entries = []registryEntry{}
	}
	return entries, nil
}

func decodeUsers(raw json.RawMessage) (map[string][]registryEntry, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, fail("document.users", "must be an object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fail("document.users", "invalid JSON")
	}
	out := make(map[string][]registryEntry, len(probe))
	for sid, entRaw := range probe {
		if sid == "" {
			return nil, fail("document.users", "SID key is required")
		}
		field := fmt.Sprintf("document.users.%s", sid)
		entries, err := decodeEntries(entRaw, field)
		if err != nil {
			return nil, err
		}
		out[sid] = entries
	}
	return out, nil
}

func checkEntry(e registryEntry, prefix, side, sid string, seen map[string]struct{}) error {
	if err := CheckKey(e.Key, prefix+".key"); err != nil {
		return err
	}
	if _, ok := allowedTypes[e.Type]; !ok {
		if e.Type == "" {
			return fail(prefix+".type", "type is required")
		}
		return failf(prefix+".type", "type %q is not allowed", e.Type)
	}
	if _, ok := allowedOps[e.Op]; !ok {
		if e.Op == "" {
			return fail(prefix+".op", "op is required")
		}
		return failf(prefix+".op", "op %q is not allowed", e.Op)
	}
	if !utf8.ValidString(e.Value) {
		return fail(prefix+".value", "value must be valid UTF-8")
	}
	required := e.Op == opSet
	if err := checkData(e.Type, e.Data, required, prefix+".data"); err != nil {
		return err
	}
	dup := side + "\x00" + sid + "\x00" + e.Key + "\x00" + e.Value
	if _, ok := seen[dup]; ok {
		return fail(prefix, "duplicate entry for (key, value)")
	}
	seen[dup] = struct{}{}
	return nil
}

func checkExtras(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return fail("document.extras", "must be an object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fail("document.extras", "must be an object")
	}
	for k := range probe {
		switch k {
		case "logon_hours", "scheduled_app_blocks", "daily_app_quotas":
		default:
			return fail("document.extras", "unknown field")
		}
	}
	if hoursRaw, ok := probe["logon_hours"]; ok {
		hoursRaw = bytes.TrimSpace(hoursRaw)
		if len(hoursRaw) == 0 || hoursRaw[0] != '[' {
			return fail("document.extras.logon_hours", "must be an array")
		}
		dec := json.NewDecoder(bytes.NewReader(hoursRaw))
		dec.DisallowUnknownFields()
		var entries []logonHoursEntry
		if err := dec.Decode(&entries); err != nil {
			return fail("document.extras.logon_hours", "invalid JSON")
		}
		for i, e := range entries {
			field := fmt.Sprintf("document.extras.logon_hours[%d]", i)
			entry, err := parseLogonHoursEntryJSON(e, field)
			if err != nil {
				return err
			}
			if err := CheckLogonHoursEntry(entry, field); err != nil {
				return err
			}
		}
	}
	if blocksRaw, ok := probe["scheduled_app_blocks"]; ok {
		if err := checkScheduledAppBlocks(blocksRaw); err != nil {
			return err
		}
	}
	if quotasRaw, ok := probe["daily_app_quotas"]; ok {
		if err := checkDailyAppQuotas(quotasRaw); err != nil {
			return err
		}
	}
	return nil
}

func checkDailyAppQuotas(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return fail("document.extras.daily_app_quotas", "must be an array")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entries []dailyAppQuotaJSON
	if err := dec.Decode(&entries); err != nil {
		return fail("document.extras.daily_app_quotas", "invalid JSON")
	}
	for i, e := range entries {
		field := fmt.Sprintf("document.extras.daily_app_quotas[%d]", i)
		q, err := parseDailyAppQuotaJSON(e, field)
		if err != nil {
			return err
		}
		if err := CheckDailyAppQuota(q, field); err != nil {
			return err
		}
	}
	return nil
}

func checkScheduledAppBlocks(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return fail("document.extras.scheduled_app_blocks", "must be an array")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entries []scheduledAppBlockJSON
	if err := dec.Decode(&entries); err != nil {
		return fail("document.extras.scheduled_app_blocks", "invalid JSON")
	}
	for i, e := range entries {
		field := fmt.Sprintf("document.extras.scheduled_app_blocks[%d]", i)
		block, err := parseScheduledAppBlockJSON(e, field)
		if err != nil {
			return err
		}
		if err := CheckScheduledAppBlock(block, field); err != nil {
			return err
		}
	}
	return nil
}

type logonHoursEntry struct {
	SID         string `json:"sid"`
	Hours       string `json:"hours"`
	WarnMinutes *int   `json:"warn_minutes"`
}
