package policyapply

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

type elementError struct {
	Element string
	Err     error
}

func (e elementError) Error() string {
	return e.Element + ": " + e.Err.Error()
}

func (l *Loop) applyDocument(ctx context.Context, version int32, doc policy.Document) []elementError {
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		return []elementError{{Element: "manifest", Err: err}}
	}

	sids := make([]string, 0, len(doc.Users)+len(man.Users))
	seen := map[string]struct{}{}
	for sid := range doc.Users {
		sids = append(sids, sid)
		seen[sid] = struct{}{}
	}
	for sid := range man.Users {
		if _, ok := seen[sid]; !ok {
			sids = append(sids, sid)
		}
	}
	sort.Strings(sids)
	for _, sid := range sids {
		if err := policy.CheckSID(sid, "document.users"); err != nil {
			return []elementError{{Element: "document", Err: err}}
		}
	}

	var errs []elementError
	machineEntries, err := instructions(doc.Machine)
	if err != nil {
		return []elementError{{Element: "machine", Err: err}}
	}
	if err := l.applyHive(ctx, liveMachine, "", l.paths().MachinePol(), l.paths().MachineGPT(), true, machineEntries, man.machineOwned(), &man); err != nil {
		errs = append(errs, elementError{Element: "machine", Err: err})
	}

	for _, sid := range sids {
		entries, err := instructions(doc.Users[sid])
		if err != nil {
			errs = append(errs, elementError{Element: "users." + sid, Err: err})
			continue
		}
		if err := l.applyHive(ctx, liveUser, sid, l.paths().UserPol(sid), l.paths().UserGPT(sid), false, entries, man.userOwned(sid), &man); err != nil {
			errs = append(errs, elementError{Element: "users." + sid, Err: err})
		}
	}

	if len(errs) > 0 {
		return errs
	}
	man.AppliedVersion = version
	if err := saveManifest(l.host(), l.paths().ManifestPath(), man); err != nil {
		return []elementError{{Element: "manifest", Err: err}}
	}
	return nil
}

const (
	liveMachine = LiveMachine
	liveUser    = LiveUser
)

func (l *Loop) applyHive(ctx context.Context, scope LiveScope, sid, polPath, gptPath string, machine bool, desired []gpreg.Entry, previous []gpreg.Owned, man *Manifest) error {
	h := l.host()
	existingRaw, err := h.ReadFile(polPath)
	if err != nil {
		existingRaw = nil
	}
	existing, err := gpreg.Decode(existingRaw)
	if err != nil {
		return fmt.Errorf("parse Registry.pol: %w", err)
	}
	merged := gpreg.Merge(existing, desired, previous)
	if merged.Changed {
		if err := h.MkdirAll(dirOf(polPath)); err != nil {
			return err
		}
		if err := h.WriteFile(polPath, gpreg.Encode(merged.Entries)); err != nil {
			return err
		}
		gptRaw, _ := h.ReadFile(gptPath)
		gpt := gpreg.ParseGPT(gptRaw)
		if machine {
			gpt = gpreg.BumpMachine(gpt)
		} else {
			gpt = gpreg.BumpUser(gpt)
		}
		if err := h.MkdirAll(dirOf(gptPath)); err != nil {
			return err
		}
		if err := h.WriteFile(gptPath, gpreg.EncodeGPT(gpt)); err != nil {
			return err
		}
	}
	if sid != "" {
		man.setUser(sid, merged.Owned)
	} else {
		man.setMachine(merged.Owned)
	}

	if scope == LiveUser {
		if h.HiveLoaded(sid) {
			if err := h.ApplyLive(scope, sid, desired, previous); err != nil {
				return err
			}
		}
		if len(desired) == 0 && len(previous) == 0 {
			return nil
		}
		return h.RefreshUser(ctx, sid)
	}
	if len(desired) == 0 && len(previous) == 0 {
		return nil
	}
	if err := h.ApplyLive(scope, sid, desired, previous); err != nil {
		return err
	}
	return h.RefreshMachine(ctx)
}

func instructions(in []policy.RegistryEntry) ([]gpreg.Entry, error) {
	out := make([]gpreg.Entry, 0, len(in))
	for _, e := range in {
		ent, err := gpreg.FromInstruction(gpreg.Instruction{
			Key:   e.Key,
			Value: e.Value,
			Type:  e.Type,
			Op:    e.Op,
			Data:  e.Data,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, ent)
	}
	return out, nil
}

func formatElementErrors(errs []elementError) string {
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, e.Error())
	}
	return strings.Join(parts, "; ")
}
