package policy

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Document is a validated PolicyDocument including optional extras.
type Document struct {
	Machine            []RegistryEntry
	Users              map[string][]RegistryEntry
	LogonHours         []LogonHoursEntry
	ScheduledAppBlocks []ScheduledAppBlock
	DailyAppQuotas     []DailyAppQuota
}

// RegistryEntry is one MS-GPREG instruction from the document.
type RegistryEntry struct {
	Key   string
	Value string
	Type  string
	Op    string
	Data  json.RawMessage
}

// LogonHoursEntry is one SAM logon-hours assignment (decoded 21-byte mask).
type LogonHoursEntry struct {
	SID         string
	Hours       []byte // exactly 21 bytes
	WarnMinutes int    // minutes before allowed→forbidden toast; default 10; 0 = no warning
}

// Decode validates raw and returns the typed document. Unknown fields never pass.
func Decode(raw json.RawMessage) (Document, error) {
	if err := Validate(raw); err != nil {
		return Document{}, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Document{}, fail("document", "invalid JSON")
	}
	machine, err := decodeEntries(probe["machine"], "document.machine")
	if err != nil {
		return Document{}, err
	}
	users, err := decodeUsers(probe["users"])
	if err != nil {
		return Document{}, err
	}
	out := Document{
		Machine:            toExported(machine),
		Users:              make(map[string][]RegistryEntry, len(users)),
		LogonHours:         nil,
		ScheduledAppBlocks: nil,
		DailyAppQuotas:     nil,
	}
	for sid, entries := range users {
		out.Users[sid] = toExported(entries)
	}
	if extrasRaw, ok := probe["extras"]; ok {
		hours, blocks, quotas, err := decodeExtras(extrasRaw)
		if err != nil {
			return Document{}, err
		}
		out.LogonHours = hours
		out.ScheduledAppBlocks = blocks
		out.DailyAppQuotas = quotas
	}
	return out, nil
}

func decodeExtras(extrasRaw json.RawMessage) ([]LogonHoursEntry, []ScheduledAppBlock, []DailyAppQuota, error) {
	extrasRaw = bytes.TrimSpace(extrasRaw)
	if len(extrasRaw) == 0 || string(extrasRaw) == "null" {
		return nil, nil, nil, fail("document.extras", "must be an object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(extrasRaw, &probe); err != nil {
		return nil, nil, nil, fail("document.extras", "must be an object")
	}
	var hours []LogonHoursEntry
	if hoursRaw, ok := probe["logon_hours"]; ok {
		hoursRaw = bytes.TrimSpace(hoursRaw)
		if len(hoursRaw) == 0 || hoursRaw[0] != '[' {
			return nil, nil, nil, fail("document.extras.logon_hours", "must be an array")
		}
		dec := json.NewDecoder(bytes.NewReader(hoursRaw))
		dec.DisallowUnknownFields()
		var entries []logonHoursEntry
		if err := dec.Decode(&entries); err != nil {
			return nil, nil, nil, fail("document.extras.logon_hours", "invalid JSON")
		}
		hours = make([]LogonHoursEntry, 0, len(entries))
		for i, e := range entries {
			field := "document.extras.logon_hours[" + strconv.Itoa(i) + "]"
			entry, err := parseLogonHoursEntryJSON(e, field)
			if err != nil {
				return nil, nil, nil, err
			}
			hours = append(hours, entry)
		}
	}
	var blocks []ScheduledAppBlock
	if blocksRaw, ok := probe["scheduled_app_blocks"]; ok {
		blocksRaw = bytes.TrimSpace(blocksRaw)
		if len(blocksRaw) == 0 || blocksRaw[0] != '[' {
			return nil, nil, nil, fail("document.extras.scheduled_app_blocks", "must be an array")
		}
		dec := json.NewDecoder(bytes.NewReader(blocksRaw))
		dec.DisallowUnknownFields()
		var entries []scheduledAppBlockJSON
		if err := dec.Decode(&entries); err != nil {
			return nil, nil, nil, fail("document.extras.scheduled_app_blocks", "invalid JSON")
		}
		blocks = make([]ScheduledAppBlock, 0, len(entries))
		for i, e := range entries {
			field := "document.extras.scheduled_app_blocks[" + strconv.Itoa(i) + "]"
			b, err := parseScheduledAppBlockJSON(e, field)
			if err != nil {
				return nil, nil, nil, err
			}
			blocks = append(blocks, b)
		}
	}
	var quotas []DailyAppQuota
	if quotasRaw, ok := probe["daily_app_quotas"]; ok {
		quotasRaw = bytes.TrimSpace(quotasRaw)
		if len(quotasRaw) == 0 || quotasRaw[0] != '[' {
			return nil, nil, nil, fail("document.extras.daily_app_quotas", "must be an array")
		}
		dec := json.NewDecoder(bytes.NewReader(quotasRaw))
		dec.DisallowUnknownFields()
		var entries []dailyAppQuotaJSON
		if err := dec.Decode(&entries); err != nil {
			return nil, nil, nil, fail("document.extras.daily_app_quotas", "invalid JSON")
		}
		quotas = make([]DailyAppQuota, 0, len(entries))
		for i, e := range entries {
			field := "document.extras.daily_app_quotas[" + strconv.Itoa(i) + "]"
			q, err := parseDailyAppQuotaJSON(e, field)
			if err != nil {
				return nil, nil, nil, err
			}
			quotas = append(quotas, q)
		}
	}
	return hours, blocks, quotas, nil
}

func toExported(in []registryEntry) []RegistryEntry {
	if in == nil {
		return []RegistryEntry{}
	}
	out := make([]RegistryEntry, len(in))
	for i, e := range in {
		out[i] = RegistryEntry{
			Key:   e.Key,
			Value: e.Value,
			Type:  e.Type,
			Op:    e.Op,
			Data:  bytes.Clone(e.Data),
		}
	}
	return out
}
