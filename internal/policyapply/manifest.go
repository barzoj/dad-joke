package policyapply

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/barzoj/dad-joke/internal/gpreg"
)

// Manifest records which Registry.pol instructions we own and the foreign
// values we replaced, so removal from the document rolls back only ours.
// LogonHours records per-SID SAM masks we own and the previous mask to restore.
type Manifest struct {
	Schema         int                         `json:"schema"`
	AppliedVersion int32                       `json:"applied_version"`
	Machine        []ownedJSON                 `json:"machine"`
	Users          map[string][]ownedJSON      `json:"users"`
	LogonHours     map[string]logonHoursOwned  `json:"logon_hours,omitempty"`
}

// logonHoursOwned is one SID's owned SAM mask plus the captured previous mask.
type logonHoursOwned struct {
	Hours    []byte `json:"hours"`
	Previous []byte `json:"previous,omitempty"`
}

type ownedJSON struct {
	Key      string     `json:"key"`
	Value    string     `json:"value"`
	Type     uint32     `json:"type"`
	Data     []byte     `json:"data"`
	Previous *ownedJSON `json:"previous,omitempty"`
}

func emptyManifest() Manifest {
	return Manifest{
		Schema:     manifestSchema,
		Users:      map[string][]ownedJSON{},
		LogonHours: map[string]logonHoursOwned{},
	}
}

func (m Manifest) machineOwned() []gpreg.Owned {
	return fromOwnedJSON(m.Machine)
}

func (m Manifest) userOwned(sid string) []gpreg.Owned {
	return fromOwnedJSON(m.Users[sid])
}

func (m *Manifest) setMachine(owned []gpreg.Owned) {
	m.Machine = toOwnedJSON(owned)
}

func (m *Manifest) setUser(sid string, owned []gpreg.Owned) {
	if m.Users == nil {
		m.Users = map[string][]ownedJSON{}
	}
	if len(owned) == 0 {
		delete(m.Users, sid)
		return
	}
	m.Users[sid] = toOwnedJSON(owned)
}

func (m *Manifest) setLogonHours(sid string, owned logonHoursOwned) {
	if m.LogonHours == nil {
		m.LogonHours = map[string]logonHoursOwned{}
	}
	m.LogonHours[sid] = logonHoursOwned{
		Hours:    append([]byte(nil), owned.Hours...),
		Previous: append([]byte(nil), owned.Previous...),
	}
}

func (m *Manifest) clearLogonHours(sid string) {
	if m.LogonHours == nil {
		return
	}
	delete(m.LogonHours, sid)
}

func toOwnedJSON(in []gpreg.Owned) []ownedJSON {
	out := make([]ownedJSON, len(in))
	for i, o := range in {
		out[i] = ownedJSON{
			Key:   o.Entry.Key,
			Value: o.Entry.Value,
			Type:  o.Entry.Type,
			Data:  append([]byte(nil), o.Entry.Data...),
		}
		if o.Previous != nil && o.Previous.Present {
			p := ownedJSON{
				Key:   o.Previous.Entry.Key,
				Value: o.Previous.Entry.Value,
				Type:  o.Previous.Entry.Type,
				Data:  append([]byte(nil), o.Previous.Entry.Data...),
			}
			out[i].Previous = &p
		}
	}
	return out
}

func fromOwnedJSON(in []ownedJSON) []gpreg.Owned {
	out := make([]gpreg.Owned, len(in))
	for i, o := range in {
		out[i] = gpreg.Owned{
			Entry: gpreg.Entry{Key: o.Key, Value: o.Value, Type: o.Type, Data: append([]byte(nil), o.Data...)},
		}
		if o.Previous != nil {
			out[i].Previous = &gpreg.Capture{
				Present: true,
				Entry: gpreg.Entry{
					Key:   o.Previous.Key,
					Value: o.Previous.Value,
					Type:  o.Previous.Type,
					Data:  append([]byte(nil), o.Previous.Data...),
				},
			}
		}
	}
	return out
}

func loadManifest(h Host, path string) (Manifest, error) {
	raw, err := h.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyManifest(), nil
		}
		return Manifest{}, fmt.Errorf("policyapply: unreadable manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("policyapply: unreadable manifest: %w", err)
	}
	if m.Schema != 0 && m.Schema != manifestSchema {
		return Manifest{}, fmt.Errorf("policyapply: unreadable manifest: schema %d", m.Schema)
	}
	if m.Users == nil {
		m.Users = map[string][]ownedJSON{}
	}
	if m.LogonHours == nil {
		m.LogonHours = map[string]logonHoursOwned{}
	}
	if m.Schema == 0 {
		m.Schema = manifestSchema
	}
	return m, nil
}

func saveManifest(h Host, path string, m Manifest) error {
	m.Schema = manifestSchema
	if m.Users == nil {
		m.Users = map[string][]ownedJSON{}
	}
	if m.LogonHours == nil {
		m.LogonHours = map[string]logonHoursOwned{}
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	dir := dirOf(path)
	if err := h.MkdirAll(dir); err != nil {
		return err
	}
	if err := h.ApplyACL(dir); err != nil {
		return err
	}
	if err := h.WriteFile(path, raw); err != nil {
		return err
	}
	return h.ApplyACL(path)
}
