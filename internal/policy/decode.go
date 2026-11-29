package policy

import (
	"bytes"
	"encoding/json"
)

// Document is a validated PolicyDocument. extras.logon_hours is accepted by
// Validate but ignored by the Administrative Templates applier (T-26).
type Document struct {
	Machine []RegistryEntry
	Users   map[string][]RegistryEntry
}

// RegistryEntry is one MS-GPREG instruction from the document.
type RegistryEntry struct {
	Key   string
	Value string
	Type  string
	Op    string
	Data  json.RawMessage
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
		Machine: toExported(machine),
		Users:   make(map[string][]RegistryEntry, len(users)),
	}
	for sid, entries := range users {
		out.Users[sid] = toExported(entries)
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
