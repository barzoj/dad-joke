//go:build e2e && windows

package e2e_test

import (
	"testing"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/ipc"
	"golang.org/x/sys/windows"
)

func TestVerifySessionPipeSDDL_AliasLAAndFullSID(t *testing.T) {
	fullSID := localAdministratorSIDString(t)

	cases := []struct {
		name string
		sddl string
	}{
		{
			name: "alias_LA_as_on_runner",
			// Matches ConvertSecurityDescriptorToStringSecurityDescriptor form seen in CI
			// when the session user is the built-in Administrator (RID 500 → LA).
			sddl: "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;LA)",
		},
		{
			name: "full_sid_in_sddl",
			sddl: "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;" + fullSID + ")",
		},
		{
			name: "pipeSDDL_helper",
			sddl: ipc.PipeSDDL(fullSID),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifySessionPipeSDDL(tc.sddl, fullSID); err != nil {
				t.Fatalf("verifySessionPipeSDDL(%q, %s): %v", tc.sddl, fullSID, err)
			}
		})
	}
}

func TestVerifySessionPipeSDDL_RejectsForbiddenAndUnprotected(t *testing.T) {
	fullSID := localAdministratorSIDString(t)

	bad := []struct {
		name string
		sddl string
	}{
		{"empty", ""},
		{"unprotected", "D:(A;;FA;;;SY)(A;;FA;;;LA)"},
		{"everyone", "D:P(A;;FA;;;SY)(A;;FA;;;WD)"},
		{"admins_group", "D:P(A;;FA;;;SY)(A;;FA;;;BA)"},
		{"auth_users", "D:P(A;;FA;;;SY)(A;;FA;;;AU)"},
		{"builtin_users", "D:P(A;;FA;;;SY)(A;;FA;;;BU)"},
		{"missing_user", "D:P(A;;FA;;;SY)"},
		{"missing_system", "D:P(A;;FA;;;LA)"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifySessionPipeSDDL(tc.sddl, fullSID); err == nil {
				t.Fatalf("expected error for %q", tc.sddl)
			}
		})
	}
	if err := verifySessionPipeSDDL("D:P(A;;FA;;;SY)(A;;FA;;;LA)", ""); err == nil {
		t.Fatal("expected error for empty user SID")
	}
}

// localAdministratorSIDString resolves SDDL alias LA to the numeric S-1-5-21-…-500
// form via ConvertSidToStringSid (SID.String), matching process-token SID strings.
func localAdministratorSIDString(t *testing.T) string {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;LA)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(LA): %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v", err)
	}
	if dacl.AceCount < 1 {
		t.Fatal("empty DACL")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	s := sid.String()
	if s == "" || s == "LA" {
		t.Fatalf("expected numeric Administrator SID, got %q", s)
	}
	return s
}
