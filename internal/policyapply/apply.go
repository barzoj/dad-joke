package policyapply

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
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

	sids := make([]string, 0, len(doc.Users)+len(man.Users)+len(doc.LogonHours)+len(man.LogonHours))
	seen := map[string]struct{}{}
	for sid := range doc.Users {
		sids = append(sids, sid)
		seen[sid] = struct{}{}
	}
	for sid := range man.Users {
		if _, ok := seen[sid]; !ok {
			sids = append(sids, sid)
			seen[sid] = struct{}{}
		}
	}
	for _, e := range doc.LogonHours {
		if _, ok := seen[e.SID]; !ok {
			sids = append(sids, e.SID)
			seen[e.SID] = struct{}{}
		}
	}
	for sid := range man.LogonHours {
		if _, ok := seen[sid]; !ok {
			sids = append(sids, sid)
			seen[sid] = struct{}{}
		}
	}
	sort.Strings(sids)
	for _, sid := range sids {
		if err := policy.CheckSID(sid, "document"); err != nil {
			return []elementError{{Element: "document", Err: err}}
		}
	}

	exePol, appxPol, err := ExtractAppLockerPolicies(doc.Machine)
	if err != nil {
		return []elementError{{Element: "applocker", Err: err}}
	}
	if err := ValidateExePolicy(exePol); err != nil {
		return []elementError{{Element: "applocker", Err: err}}
	}
	if err := ValidateAppxPolicy(appxPol); err != nil {
		return []elementError{{Element: "applocker", Err: err}}
	}
	// Older cached block_exe documents may contain Exe rules with no Appx
	// collection. Synthesize the Appx baseline so apply (and offline
	// scheduled/quota auto-unblock) still succeeds and Event 8027 is avoided.
	if paired, perr := pairAppxWithExe(doc, exePol, appxPol); perr != nil {
		return []elementError{{Element: "applocker", Err: perr}}
	} else {
		doc = paired
	}
	exePol, appxPol, err = ExtractAppLockerPolicies(doc.Machine)
	if err != nil {
		return []elementError{{Element: "applocker", Err: err}}
	}
	if err := ValidateAppLockerPair(exePol, appxPol); err != nil {
		return []elementError{{Element: "applocker", Err: err}}
	}
	prevExe := ExtractExePolicyFromOwned(man.machineOwned())
	prevAppx := ExtractAppxPolicyFromOwned(man.machineOwned())
	needAppLocker := !EmptyAppLocker(exePol, appxPol) || OwnedSrpV2(man.machineOwned()) || !EmptyAppLocker(prevExe, prevAppx)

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

	if needAppLocker && len(errs) == 0 {
		if err := l.applyAppLocker(ctx, exePol, appxPol, prevExe, prevAppx); err != nil {
			errs = append(errs, elementError{Element: "applocker", Err: err})
		}
	}

	needHours := len(doc.LogonHours) > 0 || len(man.LogonHours) > 0
	if needHours && len(errs) == 0 {
		if hourErrs := l.applyLogonHours(ctx, doc, &man); len(hourErrs) > 0 {
			errs = append(errs, hourErrs...)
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

func (l *Loop) applyAppLocker(ctx context.Context, desiredExe, desiredAppx, previousExe, previousAppx ExePolicy) error {
	h := l.host()
	if err := h.EnsureAppIDRunning(ctx); err != nil {
		return err
	}
	existing, err := h.GetAppLockerPolicyXML(ctx)
	if err != nil {
		if !EmptyAppLocker(previousExe, previousAppx) {
			return fmt.Errorf("Get-AppLockerPolicy: %w", err)
		}
		// Empty local policy is fine on a clean machine.
		existing = ""
	}
	xmlDoc, err := MergeAppLockerXML(existing, desiredExe, desiredAppx, OurExeRuleIDs(previousExe), OurExeRuleIDs(previousAppx))
	if err != nil {
		return err
	}
	if err := h.SetAppLockerPolicyXML(ctx, xmlDoc); err != nil {
		return err
	}
	if EmptyAppLocker(desiredExe, desiredAppx) {
		// Teardown must flush AppIDSvc effective cache; clearing local store alone
		// leaves denies in force (issue #62 / T-24). Flush is gpupdate /force plus
		// policy conversion — not a Restart-Service of AppIDSvc (forbidden).
		if err := h.FlushAppLockerCache(ctx); err != nil {
			return fmt.Errorf("deny-flush: %w", err)
		}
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

// pairAppxWithExe appends the catalog Appx baseline when Exe is configured
// and the document has no Appx rules. Keeps upgraded agents compatible with
// older Exe-only lastDoc / downloaded policies.
func pairAppxWithExe(doc policy.Document, exe, appx ExePolicy) (policy.Document, error) {
	if EmptyExePolicy(exe) || !EmptyExePolicy(appx) {
		return doc, nil
	}
	mode := exe.Mode
	if mode == "" && len(exe.Rules) > 0 {
		mode = srpModeEnabled
	}
	if mode != srpModeEnabled && mode != srpModeAudit {
		return doc, nil
	}
	enforcement := 1
	if mode == srpModeAudit {
		enforcement = 0
	}
	extra, err := policycatalog.AppxBaselineRegistryEntries(enforcement)
	if err != nil {
		return doc, err
	}
	doc.Machine = append(append([]policy.RegistryEntry(nil), doc.Machine...), extra...)
	return doc, nil
}

func formatElementErrors(errs []elementError) string {
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, e.Error())
	}
	return strings.Join(parts, "; ")
}
