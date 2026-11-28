//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/ipc"
	"golang.org/x/sys/windows"
)

// verifySessionPipeSDDL checks a captured pipe SDDL against the session user SID
// using binary SID equality (so SDDL aliases like LA match S-1-5-21-…-500).
// Fail-closed: parse errors, empty SID, missing SYSTEM/user, or forbidden allow ACEs.
func verifySessionPipeSDDL(sddl, userSID string) error {
	if sddl == "" {
		return fmt.Errorf("empty pipe SDDL")
	}
	if userSID == "" {
		return fmt.Errorf("empty session user SID")
	}
	user, err := windows.StringToSid(userSID)
	if err != nil {
		return fmt.Errorf("parse session user SID %q: %w", userSID, err)
	}

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse pipe SDDL: %w", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("SD control: %w", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("DACL is not protected; sddl=%s", sddl)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("nil DACL; sddl=%s", sddl)
	}

	forbidden := []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,                 // Everyone (WD)
		windows.WinAuthenticatedUserSid,     // AU
		windows.WinBuiltinUsersSid,          // BU
		windows.WinBuiltinAdministratorsSid, // BA
	}

	var haveSystem, haveUser bool
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return fmt.Errorf("GetAce(%d): %w", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		// SidStart is the first DWORD of the SID; same pattern as x/sys tests.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinLocalSystemSid) {
			haveSystem = true
		}
		if windows.EqualSid(sid, user) {
			haveUser = true
		}
		for _, kind := range forbidden {
			if sid.IsWellKnown(kind) {
				return fmt.Errorf("forbidden allow ACE for well-known SID type %d; sddl=%s", kind, sddl)
			}
		}
	}
	if !haveSystem {
		return fmt.Errorf("missing SYSTEM allow ACE; sddl=%s", sddl)
	}
	if !haveUser {
		return fmt.Errorf("missing session user allow ACE for %s; sddl=%s", userSID, sddl)
	}

	// Optional exact trustee check: expected PipeSDDL must grant the same allow SIDs.
	if err := pipeSDDLTrusteesMatch(sddl, ipc.PipeSDDL(userSID)); err != nil {
		return err
	}
	return nil
}

func pipeSDDLTrusteesMatch(gotSDDL, wantSDDL string) error {
	got, err := allowTrustees(gotSDDL)
	if err != nil {
		return fmt.Errorf("got trustees: %w", err)
	}
	want, err := allowTrustees(wantSDDL)
	if err != nil {
		return fmt.Errorf("want trustees: %w", err)
	}
	if len(got) != len(want) {
		return fmt.Errorf("allow ACE count %d != expected %d (got=%s want=%s)", len(got), len(want), gotSDDL, wantSDDL)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if windows.EqualSid(g, w) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("missing expected trustee %s; got=%s want=%s", w, gotSDDL, wantSDDL)
		}
	}
	return nil
}

func allowTrustees(sddl string) ([]*windows.SID, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	if dacl == nil {
		return nil, fmt.Errorf("nil DACL")
	}
	out := make([]*windows.SID, 0, dacl.AceCount)
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// Copy so later ACL frees / reuse cannot invalidate the pointer.
		cp, err := sid.Copy()
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, nil
}
