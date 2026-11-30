package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/bootstrap"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/google/uuid"
)

// Mongo-backed coverage for assignment → compiled policy acceptance criteria.
func TestIntegration_Assignment_AllAcceptanceCriteria(t *testing.T) {
	st := openMongoStore(t)
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	a, err := bootstrap.Run(context.Background(), st, "mongo-asg-a-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	b, err := bootstrap.Run(context.Background(), st, "mongo-asg-b-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 27, 16, 0, 0, 0, time.UTC)
	base := startTestServer(t, st, server.Config{Clock: func() time.Time { return now }})
	agentA := createAgentToken(t, base, a.RawKey)
	agentB := createAgentToken(t, base, b.RawKey)
	machineID := uuid.NewString()
	otherMachine := uuid.NewString()

	// GET unknown → 404
	code, body := getControlPolicy(t, base, a.RawKey, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("control get missing: %d %s", code, body)
	}

	// first write → version 1
	code, body = putAssignment(t, base, a.RawKey, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("first put: %d %s", code, body)
	}
	aVer, pVer, _, _ := decodeAssignBody(t, body)
	if aVer != 1 || pVer != 1 {
		t.Fatalf("versions assign=%d policy=%d, want 1/1", aVer, pVer)
	}

	// content change increments policy version
	code, body = putAssignment(t, base, a.RawKey, machineID, lockdownAssign(1))
	if code != http.StatusOK {
		t.Fatalf("second put: %d %s", code, body)
	}
	aVer, pVer, _, _ = decodeAssignBody(t, body)
	if aVer != 2 || pVer != 2 {
		t.Fatalf("versions assign=%d policy=%d, want 2/2", aVer, pVer)
	}

	// stale → 409, no overwrite
	code, body = putAssignment(t, base, a.RawKey, machineID, blockExeAssign(1))
	if code != http.StatusConflict {
		t.Fatalf("stale: %d %s", code, body)
	}
	got, err := st.Policies().Get(context.Background(), a.TenantID, machineID)
	if err != nil || got.Version != 2 {
		t.Fatalf("overwritten: %v %+v", err, got)
	}

	// preview writes nothing
	previewBody := lockdownAssign(2)
	previewBody["preview"] = true
	code, body = putAssignment(t, base, a.RawKey, machineID, previewBody)
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, body)
	}
	_, _, _, preview := decodeAssignBody(t, body)
	if !preview {
		t.Fatal("preview flag")
	}
	got, err = st.Policies().Get(context.Background(), a.TenantID, machineID)
	if err != nil || got.Version != 2 {
		t.Fatalf("preview wrote policy: %v %+v", err, got)
	}

	// heartbeat reflects desired_policy_version immediately
	code, body = postHeartbeat(t, base, agentA, map[string]any{
		"machine_id": machineID, "agent_version": "0.0.1", "hostname": "kid",
		"os_version": "Win", "applied_policy_version": 2,
		"time_zone":          "UTC",
		"utc_offset_minutes": 0,
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", code, body)
	}
	var hb struct {
		DesiredPolicyVersion int32 `json:"desired_policy_version"`
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatal(err)
	}
	if hb.DesiredPolicyVersion != 2 {
		t.Fatalf("desired_policy_version = %d, want 2", hb.DesiredPolicyVersion)
	}

	// status desired/applied
	code, body = getPolicyStatus(t, base, a.RawKey, machineID)
	if code != http.StatusOK {
		t.Fatalf("status: %d %s", code, body)
	}
	var status struct {
		DesiredVersion int32 `json:"desired_version"`
		AppliedVersion int32 `json:"applied_version"`
	}
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatal(err)
	}
	if status.DesiredVersion != 2 || status.AppliedVersion != 2 {
		t.Fatalf("status desired=%d applied=%d, want 2/2", status.DesiredVersion, status.AppliedVersion)
	}

	// agent own policy OK; cross-tenant / other machine 404; PAT 401
	code, body = getAgentPolicy(t, base, agentA, machineID)
	if code != http.StatusOK {
		t.Fatalf("agent get: %d %s", code, body)
	}
	code, body = getAgentPolicy(t, base, agentB, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant: %d %s", code, body)
	}
	code, body = getAgentPolicy(t, base, agentA, otherMachine)
	if code != http.StatusNotFound {
		t.Fatalf("other machine: %d %s", code, body)
	}
	code, body = getAgentPolicy(t, base, a.RawKey, machineID)
	if code != http.StatusUnauthorized {
		t.Fatalf("PAT: %d %s", code, body)
	}
	code, body = getPolicyStatus(t, base, b.RawKey, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant status: %d %s", code, body)
	}

	// invalid JSON 400; oversized 413
	req, err := http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment",
		strings.NewReader(`{"expected_version":2,"profile_ids":`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.RawKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid json: %d %s", res.StatusCode, raw)
	}
	huge := `{"expected_version":2,"profile_ids":[],"pad":"` + strings.Repeat("y", 2<<20) + `"}`
	req, err = http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", strings.NewReader(huge))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.RawKey)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d %s", res.StatusCode, raw)
	}
}

func TestIntegration_AssignmentConcurrentPutRace(t *testing.T) {
	st := openMongoStore(t)
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	boot, err := bootstrap.Run(context.Background(), st, "mongo-asg-race-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, boot.RawKey, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("seed: %d %s", code, body)
	}

	const n = 2
	var (
		wg       sync.WaitGroup
		okCount  atomic.Int32
		conflict atomic.Int32
		start    = make(chan struct{})
		errs     = make(chan string, n)
	)
	bodies := []map[string]any{lockdownAssign(1), blockExeAssign(1)}
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			raw, err := json.Marshal(bodies[i])
			if err != nil {
				errs <- err.Error()
				return
			}
			req, err := http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", strings.NewReader(string(raw)))
			if err != nil {
				errs <- err.Error()
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+boot.RawKey)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			switch res.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflict.Add(1)
			default:
				errs <- "unexpected status"
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if okCount.Load() != 1 || conflict.Load() != 1 {
		t.Fatalf("ok=%d conflict=%d, want 1/1", okCount.Load(), conflict.Load())
	}
}

func TestIntegration_AssignmentRoundTripAnd400(t *testing.T) {
	st := openMongoStore(t)
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	boot, err := bootstrap.Run(context.Background(), st, "mongo-asg-doc-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	base := startTestServer(t, st, server.Config{Clock: func() time.Time { return now }})
	agent := createAgentToken(t, base, boot.RawKey)
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, boot.RawKey, machineID, lockdownAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}
	_, pVer, got, _ := decodeAssignBody(t, body)
	if pVer != 1 {
		t.Fatalf("version = %d", pVer)
	}

	code, body = getControlPolicy(t, base, boot.RawKey, machineID)
	if code != http.StatusOK {
		t.Fatalf("control get: %d %s", code, body)
	}
	cver, gotCtrl := decodePolicyBody(t, body)
	if cver != 1 {
		t.Fatalf("control version = %d", cver)
	}

	code, body = getAgentPolicy(t, base, agent, machineID)
	if code != http.StatusOK {
		t.Fatalf("agent get: %d %s", code, body)
	}
	aver, gotAgent := decodePolicyBody(t, body)
	if aver != 1 {
		t.Fatalf("agent version = %d", aver)
	}
	ctrlJSON, _ := json.Marshal(gotCtrl)
	agentJSON, _ := json.Marshal(gotAgent)
	putJSON, _ := json.Marshal(got)
	if string(ctrlJSON) != string(agentJSON) || string(ctrlJSON) != string(putJSON) {
		t.Fatalf("mismatch put=%s control=%s agent=%s", putJSON, ctrlJSON, agentJSON)
	}

	code, body = postHeartbeat(t, base, agent, map[string]any{
		"machine_id": machineID, "agent_version": "0.0.1", "hostname": "kid",
		"os_version": "Win", "applied_policy_version": 0,
		"time_zone": "UTC", "utc_offset_minutes": 0,
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", code, body)
	}
	var hb struct {
		DesiredPolicyVersion int32 `json:"desired_policy_version"`
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatal(err)
	}
	if hb.DesiredPolicyVersion != 1 {
		t.Fatalf("desired_policy_version = %d", hb.DesiredPolicyVersion)
	}

	bad := []map[string]any{
		{"expected_version": 1, "profile_ids": []string{"builtin:nope"}},
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDLockdownUI}},
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDBlockExe}, "vars": map[string]any{"CHILD_SID": testChildSID}},
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDLockdownUI}, "vars": map[string]any{"CHILD_SID": "S-1-5-18"}},
	}
	for i, d := range bad {
		code, body = putAssignment(t, base, boot.RawKey, machineID, d)
		if code != http.StatusBadRequest {
			t.Fatalf("case %d: %d %s", i, code, body)
		}
		gotPol, err := st.Policies().Get(context.Background(), boot.TenantID, machineID)
		if err != nil || gotPol.Version != 1 {
			t.Fatalf("case %d version changed: %v %+v", i, err, gotPol)
		}
	}
}
