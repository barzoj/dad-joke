package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

const (
	testChildSID = "S-1-5-21-1-2-3-1001"
	testExeSHA   = "abababababababababababababababababababababababababababababababab"
)

func seedCatalogAndProfiles(t *testing.T, st store.Store) {
	t.Helper()
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

func putAssignment(t *testing.T, base, bearer, machineID string, body any) (int, []byte) {
	t.Helper()
	code, _, raw := doJSON(t, http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", bearer, body)
	return code, raw
}

func getControlPolicy(t *testing.T, base, bearer, machineID string) (int, []byte) {
	t.Helper()
	code, _, raw := doJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/policy", bearer, nil)
	return code, raw
}

func getPolicyStatus(t *testing.T, base, bearer, machineID string) (int, []byte) {
	t.Helper()
	code, _, raw := doJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/policy-status", bearer, nil)
	return code, raw
}

func getAgentPolicy(t *testing.T, base, agentToken, machineID string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/v1/policy?machine_id="+machineID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, out
}

func decodePolicyBody(t *testing.T, raw []byte) (version int32, doc map[string]any) {
	t.Helper()
	var out struct {
		Version  int32          `json:"version"`
		Document map[string]any `json:"document"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode policy: %v body=%s", err, raw)
	}
	return out.Version, out.Document
}

func decodeAssignBody(t *testing.T, raw []byte) (assignVer, policyVer int32, doc map[string]any, preview bool) {
	t.Helper()
	var out struct {
		Assignment struct {
			Version int32 `json:"version"`
		} `json:"assignment"`
		Policy struct {
			Version  int32          `json:"version"`
			Document map[string]any `json:"document"`
		} `json:"policy"`
		Preview bool `json:"preview"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode assign: %v body=%s", err, raw)
	}
	return out.Assignment.Version, out.Policy.Version, out.Policy.Document, out.Preview
}

func emptyAssign(expected int32) map[string]any {
	return map[string]any{
		"expected_version": expected,
		"profile_ids":      []string{},
	}
}

func lockdownAssign(expected int32) map[string]any {
	return map[string]any{
		"expected_version": expected,
		"profile_ids":      []string{policyprofile.IDLockdownUI},
		"vars":             map[string]any{"CHILD_SID": testChildSID},
	}
}

func blockExeAssign(expected int32) map[string]any {
	return map[string]any{
		"expected_version": expected,
		"profile_ids":      []string{policyprofile.IDBlockExe},
		"vars": map[string]any{
			"CHILD_SID":  testChildSID,
			"EXE_SHA256": testExeSHA,
		},
	}
}

// First write → assignment+policy version 1; content change bumps both.
func TestAssignment_VersionIncrement(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-ver-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("first put: %d %s", code, body)
	}
	aVer, pVer, doc, preview := decodeAssignBody(t, body)
	if preview {
		t.Fatal("preview must be false")
	}
	if aVer != 1 || pVer != 1 {
		t.Fatalf("versions assign=%d policy=%d, want 1/1", aVer, pVer)
	}
	if len(asSlice(doc["machine"])) != 0 || len(asMap(doc["users"])) != 0 {
		t.Fatalf("empty assign document = %#v", doc)
	}

	code, body = putAssignment(t, base, pat, machineID, lockdownAssign(1))
	if code != http.StatusOK {
		t.Fatalf("second put: %d %s", code, body)
	}
	aVer, pVer, doc, _ = decodeAssignBody(t, body)
	if aVer != 2 || pVer != 2 {
		t.Fatalf("versions assign=%d policy=%d, want 2/2", aVer, pVer)
	}
	users := asMap(doc["users"])
	if _, ok := users[testChildSID]; !ok {
		t.Fatalf("lockdown users missing child SID: %#v", doc)
	}

	code, body = getControlPolicy(t, base, pat, machineID)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, body)
	}
	pVer, _ = decodePolicyBody(t, body)
	if pVer != 2 {
		t.Fatalf("get policy version = %d, want 2", pVer)
	}
}

// Stale expected_version → 409 and no overwrite.
func TestAssignment_StaleExpectedVersion(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	tenantID, pat := seedTenantPAT(t, st, "asg-stale-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("create: %d %s", code, body)
	}

	code, body = putAssignment(t, base, pat, machineID, lockdownAssign(99))
	if code != http.StatusConflict {
		t.Fatalf("stale put: %d %s", code, body)
	}

	got, err := st.Assignments().Get(context.Background(), tenantID, machineID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 {
		t.Fatalf("assignment version overwritten to %d", got.Version)
	}
	pol, err := st.Policies().Get(context.Background(), tenantID, machineID)
	if err != nil {
		t.Fatal(err)
	}
	if pol.Version != 1 {
		t.Fatalf("policy version overwritten to %d", pol.Version)
	}
	var doc map[string]any
	if err := json.Unmarshal(pol.Document, &doc); err != nil {
		t.Fatal(err)
	}
	if len(asSlice(doc["machine"])) != 0 || len(asMap(doc["users"])) != 0 {
		t.Fatalf("document overwritten: %#v", doc)
	}
}

// Heartbeat immediately reflects desired_policy_version after assignment.
func TestAssignment_HeartbeatReflectsVersion(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-hb-"+uuid.NewString()[:8])
	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)
	base := startTestServer(t, st, server.Config{Clock: func() time.Time { return now }})
	agentTok := createAgentToken(t, base, pat)
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}

	code, body = postHeartbeat(t, base, agentTok, map[string]any{
		"machine_id":             machineID,
		"agent_version":          "0.0.1",
		"hostname":               "kid-pc",
		"os_version":             "Windows 11 Home",
		"applied_policy_version": 0,
		"time_zone":              "UTC",
		"utc_offset_minutes":     0,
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
		t.Fatalf("desired_policy_version = %d, want 1", hb.DesiredPolicyVersion)
	}

	code, _ = putAssignment(t, base, pat, machineID, lockdownAssign(1))
	if code != http.StatusOK {
		t.Fatalf("update: %d", code)
	}
	code, body = postHeartbeat(t, base, agentTok, map[string]any{
		"machine_id":             machineID,
		"agent_version":          "0.0.1",
		"hostname":               "kid-pc",
		"os_version":             "Windows 11 Home",
		"applied_policy_version": 0,
		"time_zone":              "UTC",
		"utc_offset_minutes":     0,
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat2: %d %s", code, body)
	}
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatal(err)
	}
	if hb.DesiredPolicyVersion != 2 {
		t.Fatalf("desired_policy_version = %d, want 2", hb.DesiredPolicyVersion)
	}
}

// Agent gets only own tenant policy; PAT/session → 401; missing/other → 404.
func TestAssignment_AgentTenantIsolationAndAuth(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, patA := seedTenantPAT(t, st, "asgA-"+uuid.NewString()[:8])
	_, patB := seedTenantPAT(t, st, "asgB-"+uuid.NewString()[:8])
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	agentA := createAgentToken(t, base, patA)
	agentB := createAgentToken(t, base, patB)
	machineID := uuid.NewString()
	otherMachine := uuid.NewString()

	code, body := putAssignment(t, base, patA, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put A: %d %s", code, body)
	}

	code, body = getAgentPolicy(t, base, agentA, machineID)
	if code != http.StatusOK {
		t.Fatalf("agent A get: %d %s", code, body)
	}
	_, doc := decodePolicyBody(t, body)
	if doc["schema"].(float64) != 1 {
		t.Fatalf("document = %#v", doc)
	}

	code, body = getAgentPolicy(t, base, agentB, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant agent get: %d %s", code, body)
	}

	code, body = getAgentPolicy(t, base, agentA, otherMachine)
	if code != http.StatusNotFound {
		t.Fatalf("missing machine: %d %s", code, body)
	}

	code, body = getAgentPolicy(t, base, patA, machineID)
	if code != http.StatusUnauthorized {
		t.Fatalf("pat on agent: %d %s", code, body)
	}

	code, _, regBody := doJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email":    "asg-" + uuid.NewString()[:8] + "@example.com",
		"password": "password123",
	})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, regBody)
	}
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(regBody, &sess); err != nil {
		t.Fatal(err)
	}
	code, body = getAgentPolicy(t, base, sess.AccessToken, machineID)
	if code != http.StatusUnauthorized {
		t.Fatalf("session on agent: %d %s", code, body)
	}
}

// GET unknown machine_id → 404 (never empty policy).
func TestAssignment_GetUnknown404(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-404-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := getControlPolicy(t, base, pat, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("control get missing: %d %s", code, body)
	}
	var errBody struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody.Code != "not_found" {
		t.Fatalf("code = %q", errBody.Code)
	}
	if bytes.Contains(body, []byte(`"document"`)) {
		t.Fatalf("404 must not return a policy document: %s", body)
	}
}

// Concurrent PUT with same expected_version → exactly one 200, one 409.
func TestAssignment_ConcurrentPutRace(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-race-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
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
			req, err := http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", bytes.NewReader(raw))
			if err != nil {
				errs <- err.Error()
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+pat)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			out, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			switch res.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflict.Add(1)
			default:
				errs <- "unexpected status: " + string(out)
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
	code, body = getControlPolicy(t, base, pat, machineID)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, body)
	}
	ver, _ := decodePolicyBody(t, body)
	if ver != 2 {
		t.Fatalf("final policy version = %d, want 2", ver)
	}
}

// preview=true returns compiled document and writes nothing.
func TestAssignment_PreviewNoWrite(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	tenantID, pat := seedTenantPAT(t, st, "asg-prev-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	body := lockdownAssign(0)
	body["preview"] = true
	code, raw := putAssignment(t, base, pat, machineID, body)
	if code != http.StatusOK {
		t.Fatalf("preview: %d %s", code, raw)
	}
	aVer, pVer, doc, preview := decodeAssignBody(t, raw)
	if !preview {
		t.Fatal("preview flag")
	}
	if aVer != 1 || pVer != 1 {
		t.Fatalf("preview versions assign=%d policy=%d", aVer, pVer)
	}
	if _, ok := asMap(doc["users"])[testChildSID]; !ok {
		t.Fatalf("preview document missing lockdown: %#v", doc)
	}
	if _, err := st.Assignments().Get(context.Background(), tenantID, machineID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("assignment stored on preview: %v", err)
	}
	if _, err := st.Policies().Get(context.Background(), tenantID, machineID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("policy stored on preview: %v", err)
	}
}

// Invalid JSON → 400; oversized body → 413.
func TestAssignment_InvalidAndOversized(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-bad-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	req, err := http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment",
		strings.NewReader(`{"expected_version":0,"profile_ids":`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pat)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid json: %d %s", res.StatusCode, raw)
	}

	huge := `{"expected_version":0,"profile_ids":[],"pad":"` + strings.Repeat("x", 2<<20) + `"}`
	req, err = http.NewRequest(http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", strings.NewReader(huge))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pat)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d %s", res.StatusCode, raw)
	}
	var errBody struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(raw, &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody.Code != "payload_too_large" {
		t.Fatalf("code = %q, want payload_too_large", errBody.Code)
	}
}

func TestAssignment_ControlRequiresAuth(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-auth-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, "", machineID, emptyAssign(0))
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth put: %d %s", code, body)
	}
	code, body = getControlPolicy(t, base, "", machineID)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth get: %d %s", code, body)
	}

	code, body = putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("auth put: %d %s", code, body)
	}
}

func TestAssignment_ControlCrossTenant404(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, patA := seedTenantPAT(t, st, "asgCtlA-"+uuid.NewString()[:8])
	_, patB := seedTenantPAT(t, st, "asgCtlB-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, patA, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}
	code, body = getControlPolicy(t, base, patB, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant get: %d %s", code, body)
	}
	code, body = getPolicyStatus(t, base, patB, machineID)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant status: %d %s", code, body)
	}
}

func TestAssignment_SessionCanPut(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email":    "sess-asg-" + uuid.NewString()[:8] + "@example.com",
		"password": "password123",
	})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, body)
	}
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &sess); err != nil {
		t.Fatal(err)
	}
	machineID := uuid.NewString()
	code, body = putAssignment(t, base, sess.AccessToken, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("session put: %d %s", code, body)
	}
}

// Ensure store.Policy remains tenant-scoped at the DAL for memory.
func TestPolicyStore_CrossTenantIsolation(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	machineID := uuid.NewString()
	pol := &store.Policy{TenantID: "ten-a", MachineID: machineID, Document: json.RawMessage(`{"a":1}`)}
	if err := st.Policies().Put(ctx, pol, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Policies().Get(ctx, "ten-b", machineID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant get: %v, want ErrNotFound", err)
	}
}

type putCountStore struct {
	store.Store
	assignPuts atomic.Int32
	policyPuts atomic.Int32
}

func (s *putCountStore) Assignments() store.AssignmentStore {
	return putCountAssignments{inner: s.Store.Assignments(), puts: &s.assignPuts}
}

func (s *putCountStore) Policies() store.PolicyStore {
	return putCountPolicies{inner: s.Store.Policies(), puts: &s.policyPuts}
}

type putCountAssignments struct {
	inner store.AssignmentStore
	puts  *atomic.Int32
}

func (p putCountAssignments) Get(ctx context.Context, tenantID, machineID string) (*store.Assignment, error) {
	return p.inner.Get(ctx, tenantID, machineID)
}

func (p putCountAssignments) Put(ctx context.Context, as *store.Assignment, expectedVersion int32) error {
	p.puts.Add(1)
	return p.inner.Put(ctx, as, expectedVersion)
}

func (p putCountAssignments) ListByProfile(ctx context.Context, profileID string) ([]store.Assignment, error) {
	return p.inner.ListByProfile(ctx, profileID)
}

func (p putCountAssignments) ListAll(ctx context.Context) ([]store.Assignment, error) {
	return p.inner.ListAll(ctx)
}

type putCountPolicies struct {
	inner store.PolicyStore
	puts  *atomic.Int32
}

func (p putCountPolicies) Get(ctx context.Context, tenantID, machineID string) (*store.Policy, error) {
	return p.inner.Get(ctx, tenantID, machineID)
}

func (p putCountPolicies) Put(ctx context.Context, pol *store.Policy, expectedVersion int32) error {
	p.puts.Add(1)
	return p.inner.Put(ctx, pol, expectedVersion)
}

func (p putCountPolicies) UpdateSourceRev(ctx context.Context, tenantID, machineID string, rev *store.PolicySourceRev, at time.Time) error {
	return p.inner.UpdateSourceRev(ctx, tenantID, machineID, rev, at)
}

func TestAssignment_ZeroCreatesVersion1(t *testing.T) {
	t.Parallel()
	inner := memory.New()
	seedCatalogAndProfiles(t, inner)
	st := &putCountStore{Store: inner}
	_, pat := seedTenantPAT(t, inner, "asg-zero-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}
	aVer, pVer, doc, _ := decodeAssignBody(t, body)
	if aVer != 1 || pVer != 1 {
		t.Fatalf("versions assign=%d policy=%d, want 1/1", aVer, pVer)
	}
	if doc["schema"].(float64) != 1 {
		t.Fatalf("schema = %#v", doc["schema"])
	}
	if st.assignPuts.Load() != 1 || st.policyPuts.Load() != 1 {
		t.Fatalf("puts assign=%d policy=%d, want 1/1", st.assignPuts.Load(), st.policyPuts.Load())
	}
}

func TestAssignment_400DoesNotCallStoreWrite(t *testing.T) {
	t.Parallel()
	inner := memory.New()
	seedCatalogAndProfiles(t, inner)
	st := &putCountStore{Store: inner}
	_, pat := seedTenantPAT(t, inner, "asg-nowrite-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, map[string]any{
		"expected_version": 0,
		"profile_ids":      []string{"builtin:does_not_exist"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid put: %d %s", code, body)
	}
	if st.assignPuts.Load() != 0 || st.policyPuts.Load() != 0 {
		t.Fatalf("puts assign=%d policy=%d, want 0/0", st.assignPuts.Load(), st.policyPuts.Load())
	}
}

func TestAssignment_409PathUnchanged(t *testing.T) {
	t.Parallel()
	inner := memory.New()
	seedCatalogAndProfiles(t, inner)
	st := &putCountStore{Store: inner}
	_, pat := seedTenantPAT(t, inner, "asg-409-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("create: %d %s", code, body)
	}
	code, body = putAssignment(t, base, pat, machineID, emptyAssign(99))
	if code != http.StatusConflict {
		t.Fatalf("stale: %d %s", code, body)
	}
	if st.assignPuts.Load() != 2 {
		t.Fatalf("assign puts = %d, want 2 (create + conflict attempt)", st.assignPuts.Load())
	}
	if st.policyPuts.Load() != 1 {
		t.Fatalf("policy puts = %d, want 1 (conflict must not rewrite policy)", st.policyPuts.Load())
	}
}

func TestAssignment_BadInputsLeaveVersionUnchanged(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	tenantID, pat := seedTenantPAT(t, st, "asg-400v-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("seed: %d %s", code, body)
	}

	bad := []map[string]any{
		{"expected_version": 1, "profile_ids": []string{"builtin:nope"}},
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDLockdownUI}},                                                  // missing CHILD_SID
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDBlockExe}, "vars": map[string]any{"CHILD_SID": testChildSID}}, // missing EXE_SHA256
		{"expected_version": 1, "profile_ids": []string{policyprofile.IDLockdownUI}, "vars": map[string]any{"CHILD_SID": "S-1-5-18"}},
	}
	for i, req := range bad {
		code, body = putAssignment(t, base, pat, machineID, req)
		if code != http.StatusBadRequest {
			t.Fatalf("case %d: %d %s", i, code, body)
		}
		gotA, err := st.Assignments().Get(context.Background(), tenantID, machineID)
		if err != nil || gotA.Version != 1 {
			t.Fatalf("case %d assignment version changed: %v %+v", i, err, gotA)
		}
		gotP, err := st.Policies().Get(context.Background(), tenantID, machineID)
		if err != nil || gotP.Version != 1 {
			t.Fatalf("case %d policy version changed: %v %+v", i, err, gotP)
		}
	}
}

func TestAssignment_RoundTripLockdownAgentGet(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-rt-"+uuid.NewString()[:8])
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	base := startTestServer(t, st, server.Config{Clock: func() time.Time { return now }})
	agentTok := createAgentToken(t, base, pat)
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, lockdownAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}
	_, pVer, got, _ := decodeAssignBody(t, body)
	if pVer != 1 {
		t.Fatalf("version = %d", pVer)
	}
	if got["schema"].(float64) != 1 {
		t.Fatalf("schema = %#v", got["schema"])
	}

	code, body = getControlPolicy(t, base, pat, machineID)
	if code != http.StatusOK {
		t.Fatalf("control get: %d %s", code, body)
	}
	_, gotCtrl := decodePolicyBody(t, body)

	code, body = getAgentPolicy(t, base, agentTok, machineID)
	if code != http.StatusOK {
		t.Fatalf("agent get: %d %s", code, body)
	}
	_, gotAgent := decodePolicyBody(t, body)
	ctrlJSON, _ := json.Marshal(gotCtrl)
	agentJSON, _ := json.Marshal(gotAgent)
	if string(ctrlJSON) != string(agentJSON) {
		t.Fatalf("control vs agent document:\n%s\n%s", ctrlJSON, agentJSON)
	}

	code, body = postHeartbeat(t, base, agentTok, map[string]any{
		"machine_id": machineID, "agent_version": "0.0.1", "hostname": "kid-pc",
		"os_version": "Windows 11 Home", "applied_policy_version": 0,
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
}

// Policy-status reports desired from compiled policy and applied from heartbeat.
func TestAssignment_PolicyStatusDesiredApplied(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-st-"+uuid.NewString()[:8])
	now := time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)
	base := startTestServer(t, st, server.Config{Clock: func() time.Time { return now }})
	agentTok := createAgentToken(t, base, pat)
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, lockdownAssign(0))
	if code != http.StatusOK {
		t.Fatalf("put: %d %s", code, body)
	}

	code, body = postHeartbeat(t, base, agentTok, map[string]any{
		"machine_id": machineID, "agent_version": "0.0.1", "hostname": "kid-pc",
		"os_version": "Windows 11 Home", "applied_policy_version": 1,
		"time_zone": "UTC", "utc_offset_minutes": 0,
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", code, body)
	}

	code, body = getPolicyStatus(t, base, pat, machineID)
	if code != http.StatusOK {
		t.Fatalf("status: %d %s", code, body)
	}
	var status struct {
		DesiredVersion    int32  `json:"desired_version"`
		AppliedVersion    int32  `json:"applied_version"`
		AssignmentVersion *int32 `json:"assignment_version"`
	}
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatal(err)
	}
	if status.DesiredVersion != 1 || status.AppliedVersion != 1 {
		t.Fatalf("desired=%d applied=%d, want 1/1", status.DesiredVersion, status.AppliedVersion)
	}
	if status.AssignmentVersion == nil || *status.AssignmentVersion != 1 {
		t.Fatalf("assignment_version=%v, want 1", status.AssignmentVersion)
	}
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func TestAssignment_BlockExeExactAppLockerRoundTrip(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	_, pat := seedTenantPAT(t, st, "asg-al-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	agentTok := createAgentToken(t, base, pat)
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, map[string]any{
		"expected_version": 0,
		"profile_ids":      []string{policyprofile.IDBlockExe},
		"vars": map[string]any{
			"CHILD_SID":  testChildSID,
			"EXE_SHA256": testExeSHA,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("assign: %d %s", code, body)
	}
	_, _, assignDoc, _ := decodeAssignBody(t, body)
	assertExactBlockExeDoc(t, assignDoc, testChildSID, testExeSHA)

	code, body = getAgentPolicy(t, base, agentTok, machineID)
	if code != http.StatusOK {
		t.Fatalf("agent get: %d %s", code, body)
	}
	_, agentDoc := decodePolicyBody(t, body)
	assertExactBlockExeDoc(t, agentDoc, testChildSID, testExeSHA)
}

func TestAssignment_ConflictLeavesVersionsUnchanged(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedCatalogAndProfiles(t, st)
	tenantID, pat := seedTenantPAT(t, st, "asg-cf-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	machineID := uuid.NewString()

	code, body := putAssignment(t, base, pat, machineID, emptyAssign(0))
	if code != http.StatusOK {
		t.Fatalf("seed: %d %s", code, body)
	}

	seedConflictingProfiles(t, st)
	code, body = putAssignment(t, base, pat, machineID, map[string]any{
		"expected_version": 1,
		"profile_ids":      []string{"test:conflict_a", "test:conflict_b"},
		"vars":             map[string]any{"CHILD_SID": testChildSID},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("conflict: %d %s", code, body)
	}
	if !strings.Contains(strings.ToLower(string(body)), "conflict") {
		t.Fatalf("body should mention conflict: %s", body)
	}
	as, err := st.Assignments().Get(context.Background(), tenantID, machineID)
	if err != nil || as.Version != 1 {
		t.Fatalf("assignment version changed: %v %+v", err, as)
	}
	pol, err := st.Policies().Get(context.Background(), tenantID, machineID)
	if err != nil || pol.Version != 1 {
		t.Fatalf("policy version changed: %v %+v", err, pol)
	}
}

func seedConflictingProfiles(t *testing.T, st store.Store) {
	t.Helper()
	for _, p := range []store.Profile{
		{
			ID: "test:conflict_a", Source: store.ProfileSourceBuiltin, Name: "A", Version: 1, ImportRev: 1,
			Settings: []store.ProfileSetting{{
				DefinitionID: policycatalog.IDDisableTaskMgr,
				State:        store.ProfileSettingEnabled,
				Params:       map[string]any{"sid": "$CHILD_SID"},
			}},
		},
		{
			ID: "test:conflict_b", Source: store.ProfileSourceBuiltin, Name: "B", Version: 1, ImportRev: 1,
			Settings: []store.ProfileSetting{{
				DefinitionID: policycatalog.IDDisableTaskMgr,
				State:        store.ProfileSettingDisabled,
				Params:       map[string]any{"sid": "$CHILD_SID"},
			}},
		},
	} {
		cp := p
		if err := st.Profiles().Upsert(context.Background(), &cp); err != nil {
			t.Fatal(err)
		}
	}
}

func assertExactBlockExeDoc(t *testing.T, doc map[string]any, sid, hash string) {
	t.Helper()
	wantRaw, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": sid, "mode": "enforce", "sha256": hash,
	})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	var wantDoc map[string]any
	if err := json.Unmarshal(wantRaw, &wantDoc); err != nil {
		t.Fatal(err)
	}
	wantByKey := map[string]map[string]any{}
	for _, e := range asSlice(wantDoc["machine"]) {
		m := asMap(e)
		wantByKey[m["key"].(string)] = m
	}
	gotByKey := map[string]map[string]any{}
	for _, e := range asSlice(doc["machine"]) {
		m := asMap(e)
		gotByKey[m["key"].(string)] = m
	}
	if len(wantByKey) != len(gotByKey) {
		t.Fatalf("machine entries got=%d want=%d", len(gotByKey), len(wantByKey))
	}
	for k, want := range wantByKey {
		got, ok := gotByKey[k]
		if !ok {
			t.Fatalf("missing key %q", k)
		}
		for _, field := range []string{"key", "value", "type", "data", "op"} {
			wb, _ := json.Marshal(want[field])
			gb, _ := json.Marshal(got[field])
			if string(wb) != string(gb) {
				t.Fatalf("key %q field %s:\n got=%s\nwant=%s", k, field, gb, wb)
			}
		}
	}
	if users := asMap(doc["users"]); len(users) != 0 {
		t.Fatalf("users must be empty, got %#v", users)
	}
}
