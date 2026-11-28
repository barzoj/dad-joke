//go:build windows

package ipc_test

import (
	"testing"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/ipc"
	"golang.org/x/sys/windows"
)

// TestSDDLAliasLAEqualsAdministratorSID documents that SDDL alias LA (built-in
// Administrator, RID 500) EqualSid-matches the account SID string form
// S-1-5-21-…-500 used by process token queries.
func TestSDDLAliasLAEqualsAdministratorSID(t *testing.T) {
	sdLA, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;LA)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(LA): %v", err)
	}
	control, _, err := sdLA.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL; control=0x%x", control)
	}
	dacl, _, err := sdLA.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v", err)
	}
	if dacl.AceCount < 2 {
		t.Fatalf("AceCount=%d", dacl.AceCount)
	}

	var sysACE, userACE *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &sysACE); err != nil {
		t.Fatal(err)
	}
	if err := windows.GetAce(dacl, 1, &userACE); err != nil {
		t.Fatal(err)
	}
	sysSID := (*windows.SID)(unsafe.Pointer(&sysACE.SidStart))
	laSID := (*windows.SID)(unsafe.Pointer(&userACE.SidStart))
	if !sysSID.IsWellKnown(windows.WinLocalSystemSid) {
		t.Fatalf("first ACE not SYSTEM: %s", sysSID)
	}
	full := laSID.String()
	if full == "" || full == "LA" {
		t.Fatalf("expected numeric Administrator SID from LA ACE, got %q", full)
	}
	admin, err := windows.StringToSid(full)
	if err != nil {
		t.Fatalf("StringToSid(%s): %v", full, err)
	}
	if !windows.EqualSid(laSID, admin) {
		t.Fatalf("LA ACE SID %s != StringToSid(%s)", laSID, full)
	}

	// Full-SID SDDL form from PipeSDDL must resolve to the same trustee.
	want := ipc.PipeSDDL(full)
	sd2, err := windows.SecurityDescriptorFromString(want)
	if err != nil {
		t.Fatal(err)
	}
	dacl2, _, err := sd2.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var userACE2 *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl2, 1, &userACE2); err != nil {
		t.Fatal(err)
	}
	userSID2 := (*windows.SID)(unsafe.Pointer(&userACE2.SidStart))
	if !windows.EqualSid(laSID, userSID2) {
		t.Fatalf("LA trustee %s != PipeSDDL(%s) trustee %s", laSID, full, userSID2)
	}
}
