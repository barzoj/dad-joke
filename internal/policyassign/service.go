package policyassign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/store"
)

// ErrPolicyWrite means the assignment was persisted but the derived policy
// document could not be written after bounded retries. Maps to HTTP 5xx;
// startup ReconcileAll repairs drift. Never surfaces as a client 409.
var ErrPolicyWrite = errors.New("policyassign: policy write failed after assignment")

const policyWriteMaxAttempts = 5

// StoreWriter is the subset of store used by Assign (narrow for preview tests).
type StoreWriter interface {
	Assignments() store.AssignmentStore
	Policies() store.PolicyStore
	Profiles() store.ProfileStore
	Machines() store.MachineStore
	QuotaStates() store.QuotaStateStore
	Usage() store.UsageStore
	Facts() store.FactStore
}

// Service compiles and persists assignments. policies is a derived document:
// the assignment is the source of truth; the compiled policy is always
// recomputable and writing it is idempotent (write only on semantic change).
type Service struct {
	Store StoreWriter
	Now   func() time.Time
	// Log receives fan-out / reconcile per-machine failures without secrets.
	// When nil, log.Printf is used.
	Log func(format string, args ...any)
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) logf(format string, args ...any) {
	if s != nil && s.Log != nil {
		s.Log(format, args...)
		return
	}
	log.Printf(format, args...)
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

// Put validates and resolves before any write so every resolve/validation
// failure (client 400) leaves the store untouched. The only client-facing
// 409 is a stale assignment expected_version. The derived policy write uses
// the current policy version with a short bounded retry on internal version
// conflict; persistent policy failure after the assignment is written returns
// ErrPolicyWrite (5xx). Startup ReconcileAll repairs that drift.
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

	stamps, err := s.loadQuotaStamps(ctx, in.TenantID, in.MachineID)
	if err != nil {
		return nil, err
	}

	resolved, err := policyresolve.Resolve(policyresolve.Input{
		ProfileIDs:  in.ProfileIDs,
		Overrides:   in.Overrides,
		Vars:        in.Vars,
		Profiles:    profiles,
		QuotaStamps: stamps,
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

	pol, written, err := s.writePolicyWithRetry(ctx, in.TenantID, in.MachineID, in.ProfileIDs, in.Overrides, in.Vars, sourceRev)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyWrite, err)
	}

	beforeVer := pol.Version
	if err := s.EvaluateAndRecompile(ctx, in.TenantID, in.MachineID, s.locationForMachine(ctx, in.TenantID, in.MachineID), s.now()); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyWrite, err)
	}
	if cur, err := s.Store.Policies().Get(ctx, in.TenantID, in.MachineID); err == nil {
		pol = cur
		if cur.Version != beforeVer {
			written = true
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: %v", ErrPolicyWrite, err)
	}
	return &PutResult{Assignment: assign, Policy: *pol, PolicyWritten: written}, nil
}

func (s *Service) writePolicyWithRetry(ctx context.Context, tenantID, machineID string, profileIDs []string, overrides []store.ProfileSetting, vars store.AssignmentVars, rev *store.PolicySourceRev) (*store.Policy, bool, error) {
	var last error
	for attempt := 0; attempt < policyWriteMaxAttempts; attempt++ {
		profiles, err := s.loadProfiles(ctx, profileIDs)
		if err != nil {
			return nil, false, err
		}
		stamps, err := s.loadQuotaStamps(ctx, tenantID, machineID)
		if err != nil {
			return nil, false, err
		}
		resolved, err := policyresolve.Resolve(policyresolve.Input{
			ProfileIDs:  profileIDs,
			Overrides:   overrides,
			Vars:        vars,
			Profiles:    profiles,
			QuotaStamps: stamps,
		})
		if err != nil {
			return nil, false, err
		}
		if rev != nil {
			rev = &store.PolicySourceRev{
				AssignmentVersion: rev.AssignmentVersion,
				ProfileVersions:   resolved.ProfileVersions,
			}
		}
		pol, written, err := s.writePolicyIfChanged(ctx, tenantID, machineID, resolved.Document, rev)
		if err == nil {
			return pol, written, nil
		}
		last = err
		if !errors.Is(err, store.ErrConflict) {
			return nil, false, err
		}
		// Internal policy version conflict: re-read, re-resolve, retry.
	}
	return nil, false, last
}

func (s *Service) writePolicyIfChanged(ctx context.Context, tenantID, machineID string, doc json.RawMessage, rev *store.PolicySourceRev) (*store.Policy, bool, error) {
	cur, err := s.Store.Policies().Get(ctx, tenantID, machineID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}
	if err == nil && policyresolve.DocumentsEqual(cur.Document, doc) {
		// Semantic no-op: refresh source_rev without bumping policies.version.
		if err := s.Store.Policies().UpdateSourceRev(ctx, tenantID, machineID, rev, s.now()); err != nil {
			return nil, false, err
		}
		cp := *cur
		cp.SourceRev = cloneSourceRev(rev)
		cp.UpdatedAt = s.now()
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

func cloneSourceRev(rev *store.PolicySourceRev) *store.PolicySourceRev {
	if rev == nil {
		return nil
	}
	out := &store.PolicySourceRev{AssignmentVersion: rev.AssignmentVersion}
	if rev.ProfileVersions != nil {
		out.ProfileVersions = make(map[string]int32, len(rev.ProfileVersions))
		for k, v := range rev.ProfileVersions {
			out.ProfileVersions[k] = v
		}
	}
	return out
}

// FanOut recompiles every assignment that references profileID.
// Continues on per-machine errors; returns an aggregated error.
func (s *Service) FanOut(ctx context.Context, profileID string) (int, error) {
	if s == nil || s.Store == nil {
		return 0, fmt.Errorf("policyassign: store is required")
	}
	all, err := s.Store.Assignments().ListByProfile(ctx, profileID)
	if err != nil {
		return 0, err
	}
	selected := policyresolve.SelectReferencing(all, profileID)
	return s.recompileMany(ctx, selected)
}

// ReconcileAll recompiles every stored assignment (startup durability).
// Idempotent: writes the derived policy only when the compiled document
// changed (or refreshes source_rev on a semantic no-op). Continues on
// per-machine errors, logs them without secrets, and returns an aggregated error.
func (s *Service) ReconcileAll(ctx context.Context) (int, error) {
	if s == nil || s.Store == nil {
		return 0, fmt.Errorf("policyassign: store is required")
	}
	all, err := s.Store.Assignments().ListAll(ctx)
	if err != nil {
		return 0, err
	}
	return s.recompileMany(ctx, all)
}

func (s *Service) recompileMany(ctx context.Context, assignments []store.Assignment) (int, error) {
	n := 0
	var errs []string
	for _, a := range assignments {
		written, err := s.recompileOne(ctx, a)
		if err != nil {
			s.logf("policyassign: recompile tenant=%s machine=%s: %v", a.TenantID, a.MachineID, sanitizeErr(err))
			errs = append(errs, fmt.Sprintf("%s/%s: %v", a.TenantID, a.MachineID, sanitizeErr(err)))
			continue
		}
		if written {
			n++
		}
	}
	if len(errs) > 0 {
		return n, fmt.Errorf("policyassign: recompile failed for %d machine(s): %s", len(errs), strings.Join(errs, "; "))
	}
	return n, nil
}

func (s *Service) recompileOne(ctx context.Context, a store.Assignment) (bool, error) {
	// Same bounded policy-version retry as Put (re-read, re-resolve, write).
	rev := &store.PolicySourceRev{AssignmentVersion: a.Version}
	_, written, err := s.writePolicyWithRetry(ctx, a.TenantID, a.MachineID, a.ProfileIDs, a.Overrides, a.Vars, rev)
	return written, err
}

// sanitizeErr strips hex-like blobs that could be EXE_SHA256 / secrets from logs.
func sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	// Drop long hex runs (hashes) and SID-looking material is OK to keep for ops.
	const hexRun = "0123456789abcdefABCDEF"
	var b strings.Builder
	run := 0
	for _, r := range msg {
		if strings.ContainsRune(hexRun, r) {
			run++
			if run <= 8 {
				b.WriteRune(r)
			} else if run == 9 {
				b.WriteString("…")
			}
			continue
		}
		run = 0
		b.WriteRune(r)
	}
	return errors.New(b.String())
}
