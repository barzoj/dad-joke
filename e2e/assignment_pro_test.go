//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/store"
)

// Assignment Pro interactive cases. Compilation uses policyresolve (same pure
// resolver as ControlAPI PutMachineAssignment); the mock AgentAPI serves the
// compiled document the way the real agent GETs /v1/policy. Applied==desired
// is asserted via mock.waitApplied (heartbeat applied_policy_version).
//
// Off by default (t.Skip) unless DAD_JOKE_E2E_WIN11_PRO=1 and DAD_JOKE_BIN is set.
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -tags=e2e -timeout 30m ./e2e -run 'TestAssignmentPro_'
func resolveAssignmentDoc(t *testing.T, profileIDs []string, vars store.AssignmentVars) map[string]any {
	t.Helper()
	profiles := map[string]store.Profile{}
	for _, p := range policyprofile.Builtins() {
		profiles[p.ID] = p
	}
	res, err := policyresolve.Resolve(policyresolve.Input{
		ProfileIDs: profileIDs,
		Vars:       vars,
		Profiles:   profiles,
	})
	if err != nil {
		t.Fatalf("policyresolve: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(res.Document, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestAssignmentPro_RestrictiveBuiltinApplies(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	sid := consoleUserSID(t)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})

	// Assignment scenario: builtin:lockdown_ui with CHILD_SID → compiled via policyresolve.
	doc := resolveAssignmentDoc(t, []string{policyprofile.IDLockdownUI}, store.AssignmentVars{
		ChildSID: sid,
	})
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)

	waitRegDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1, 120*time.Second)
	waitRegDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoControlPanel", 1, 120*time.Second)
}

func TestAssignmentPro_OpenRemovesRestriction(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	sid := consoleUserSID(t)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})

	restrictive := resolveAssignmentDoc(t, []string{policyprofile.IDLockdownUI}, store.AssignmentVars{
		ChildSID: sid,
	})
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, restrictive)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1, 120*time.Second)

	// Empty profile_ids assignment → open / no restriction (same as server resolve).
	open := resolveAssignmentDoc(t, []string{}, store.AssignmentVars{})
	mock.SetDocument(2, open)
	mock.waitApplied(t, 2, 120*time.Second)

	deadline := time.Now().Add(90 * time.Second)
	for {
		ok, _ := regDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr")
		if !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("DisableTaskMgr still present after empty assignment (open)")
		}
		time.Sleep(500 * time.Millisecond)
	}
}
