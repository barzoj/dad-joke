package policy

import (
	"bytes"
	"encoding/json"
)

// Document is a validated PolicyDocument including optional logon-hours extras.
type Document struct {
	Machine     []RegistryEntry
	Users       map[string][]RegistryEntry
	LogonHours  []LogonHoursEntry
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
	SID   string
	Hours []byte // exactly 21 bytes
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
		Machine:    toExported(machine),
		Users:      make(map[string][]RegistryEntry, len(users)),
		LogonHours: nil,
	}
	for sid, entries := range users {
		out.Users[sid] = toExported(entries)
	}
	if extrasRaw, ok := probe["extras"]; ok {
		hours, err := decodeLogonHours(extrasRaw)
		if err != nil {
			return Document{}, err
		}
		out.LogonHours = hours
	}
	return out, nil
}

func decodeLogonHours(extrasRaw json.RawMessage) ([]LogonHoursEntry, error) {
	extrasRaw = bytes.TrimSpace(extrasRaw)
	if len(extrasRaw) == 0 || string(extrasRaw) == "null" {
		return nil, fail("document.extras", "must be an object")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(extrasRaw, &probe); err != nil {
		return nil, fail("document.extras", "must be an object")
	}
	hoursRaw, ok := probe["logon_hours"]
	if !ok {
		return nil, nil
	}
	hoursRaw = bytes.TrimSpace(hoursRaw)
	if len(hoursRaw) == 0 || hoursRaw[0] != '[' {
		return nil, fail("document.extras.logon_hours", "must be an array")
	}
	dec := json.NewDecoder(bytes.NewReader(hoursRaw))
	dec.DisallowUnknownFields()
	var entries []logonHoursEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fail("document.extras.logon_hours", "invalid JSON")
	}
	out := make([]LogonHoursEntry, 0, len(entries))
	for _, e := range entries {
		mask, err := DecodeHoursMask(e.Hours)
		if err != nil {
			return nil, fail("document.extras.logon_hours", err.Error())
		}
		out = append(out, LogonHoursEntry{SID: e.SID, Hours: mask})
	}
	return out, nil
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
