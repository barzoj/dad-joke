package policyassign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/store"
)

// StoreWriter is the subset of store used by Assign (narrow for preview tests).
type StoreWriter interface {
	Assignments() store.AssignmentStore
	Policies() store.PolicyStore
	Profiles() store.ProfileStore
	Machines() store.MachineStore
}

// Service compiles and persists assignments.
type Service struct {
	Store StoreWriter
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// PutInput is one assign / preview call.
type PutInput struct {
	TenantID        string
	MachineID       string
	ExpectedVersion int32
	ProfileIDs      []string
	Overrides       []store.ProfileSetting
	Vars            store.AssignmentVars
	Preview         bool
}

// PutResult is the assign / preview outcome.
type PutResult struct {
	Assignment store.Assignment
	Policy     store.Policy
	Preview    bool
	// PolicyWritten is true only when policies.version advanced.
	PolicyWritten bool
}

// Put validates, resolves, and optionally persists.
func (s *Service) Put(ctx context.Context, in PutInput) (*PutResult, error) {
	if s == nil || s.Store == nil {
		return nil, fmt.Errorf("policyassign: store is required")
	}
	if in.ProfileIDs == nil {
		in.ProfileIDs = []string{}
	}
	if in.Overrides == nil {
		in.Overrides = []store.ProfileSetting{}
	}

	profiles, err := s.loadProfiles(ctx, in.ProfileIDs)
	if err != nil {
		return nil, err
	}

	resolved, err := policyresolve.Resolve(policyresolve.Input{
		ProfileIDs: in.ProfileIDs,
		Overrides:  in.Overrides,
		Vars:       in.Vars,
		Profiles:   profiles,
	})
	if err != nil {
		return nil, err
	}

	nextAssignVer := in.ExpectedVersion + 1
	if in.ExpectedVersion == 0 {
		nextAssignVer = 1
	}
	assign := store.Assignment{
		TenantID:   in.TenantID,
		MachineID:  in.MachineID,
		Version:    nextAssignVer,
		ProfileIDs: append([]string(nil), in.ProfileIDs...),
		Overrides:  cloneSettings(in.Overrides),
		Vars:       in.Vars,
		UpdatedAt:  s.now(),
	}
	sourceRev := &store.PolicySourceRev{
		AssignmentVersion: nextAssignVer,
		ProfileVersions:   resolved.ProfileVersions,
	}

	// Preview: return would-be state; never touch the store.
	if in.Preview {
		polVer := int32(1)
		if cur, err := s.Store.Policies().Get(ctx, in.TenantID, in.MachineID); err == nil {
			if policyresolve.DocumentsEqual(cur.Document, resolved.Document) {
				polVer = cur.Version
			} else {
				polVer = cur.Version + 1
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		return &PutResult{
			Assignment: assign,
			Policy: store.Policy{
				TenantID:  in.TenantID,
				MachineID: in.MachineID,
				Version:   polVer,
				Document:  resolved.Document,
				SourceRev: sourceRev,
				UpdatedAt: s.now(),
			},
			Preview: true,
		}, nil
	}

	if err := s.Store.Assignments().Put(ctx, &assign, in.ExpectedVersion); err != nil {
		return nil, err
	}

	pol, written, err := s.writePolicyIfChanged(ctx, in.TenantID, in.MachineID, resolved.Document, sourceRev)
	if err != nil {
		return nil, err
	}
	return &PutResult{Assignment: assign, Policy: *pol, PolicyWritten: written}, nil
}

func (s *Service) writePolicyIfChanged(ctx context.Context, tenantID, machineID string, doc json.RawMessage, rev *store.PolicySourceRev) (*store.Policy, bool, error) {
	cur, err := s.Store.Policies().Get(ctx, tenantID, machineID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}
	if err == nil && policyresolve.DocumentsEqual(cur.Document, doc) {
		// Content unchanged: refresh source_rev in-place without bumping version
		// by rewriting with expected=current (Put always bumps). So we skip write.
		// Keep existing policy version; still sync desired if needed.
		cp := *cur
		return &cp, false, nil
	}
	expected := int32(0)
	if cur != nil {
		expected = cur.Version
	}
	pol := &store.Policy{
		TenantID:  tenantID,
		MachineID: machineID,
		Document:  doc,
		SourceRev: rev,
		UpdatedAt: s.now(),
	}
	if err := s.Store.Policies().Put(ctx, pol, expected); err != nil {
		return nil, false, err
	}
	if m, err := s.Store.Machines().Get(ctx, tenantID, machineID); err == nil {
		m.DesiredPolicyVersion = pol.Version
		_ = s.Store.Machines().Upsert(ctx, m)
	}
	return pol, true, nil
}

func (s *Service) loadProfiles(ctx context.Context, ids []string) (map[string]store.Profile, error) {
	out := make(map[string]store.Profile, len(ids))
	for i, id := range ids {
		p, err := s.Store.Profiles().Get(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, &policyresolve.Error{Field: fmt.Sprintf("profile_ids[%d]", i), Msg: "unknown profile_id"}
			}
			return nil, err
		}
		out[id] = *p
	}
	return out, nil
}

func cloneSettings(in []store.ProfileSetting) []store.ProfileSetting {
	if in == nil {
		return []store.ProfileSetting{}
	}
	out := make([]store.ProfileSetting, len(in))
	for i, s := range in {
		out[i] = store.ProfileSetting{
			DefinitionID: s.DefinitionID,
			State:        s.State,
			Params:       cloneParams(s.Params),
		}
	}
	return out
}

func cloneParams(params map[string]any) map[string]any {
	if params == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

// FanOut recompiles every assignment that references profileID.
// Pure selection via policyresolve.SelectReferencing; store I/O only here.
func (s *Service) FanOut(ctx context.Context, profileID string) (int, error) {
	if s == nil || s.Store == nil {
		return 0, fmt.Errorf("policyassign: store is required")
	}
	all, err := s.Store.Assignments().ListByProfile(ctx, profileID)
	if err != nil {
		return 0, err
	}
	selected := policyresolve.SelectReferencing(all, profileID)
	n := 0
	for _, a := range selected {
		profiles, err := s.loadProfiles(ctx, a.ProfileIDs)
		if err != nil {
			return n, err
		}
		resolved, err := policyresolve.Resolve(policyresolve.Input{
			ProfileIDs: a.ProfileIDs,
			Overrides:  a.Overrides,
			Vars:       a.Vars,
			Profiles:   profiles,
		})
		if err != nil {
			return n, err
		}
		rev := &store.PolicySourceRev{
			AssignmentVersion: a.Version,
			ProfileVersions:   resolved.ProfileVersions,
		}
		if _, written, err := s.writePolicyIfChanged(ctx, a.TenantID, a.MachineID, resolved.Document, rev); err != nil {
			return n, err
		} else if written {
			n++
		}
	}
	return n, nil
}
