package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

func TestBootstrapRequiresTenant(t *testing.T) {
	t.Parallel()
	if code := run([]string{"bootstrap"}); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if code := run([]string{"bootstrap", "--tenant", ""}); code != 2 {
		t.Fatalf("empty tenant code = %d, want 2", code)
	}
}

func TestCreateUserRequiresEmailAndPassword(t *testing.T) {
	t.Parallel()
	if code := run([]string{"create-user"}); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if code := run([]string{"create-user", "--email", "a@b.c"}); code != 2 {
		t.Fatalf("missing password code = %d, want 2", code)
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("DAD_JOKE_TEST_ENV_OR", "set")
	if got := envOr("DAD_JOKE_TEST_ENV_OR", "fallback"); got != "set" {
		t.Fatalf("got %q", got)
	}
	if got := envOr("DAD_JOKE_TEST_ENV_OR_MISSING", "fallback"); got != "fallback" {
		t.Fatalf("got %q", got)
	}
}

func TestEnvBool(t *testing.T) {
	t.Setenv("DAD_JOKE_TEST_BOOL", "false")
	if envBool("DAD_JOKE_TEST_BOOL", true) {
		t.Fatal("expected false")
	}
	t.Setenv("DAD_JOKE_TEST_BOOL", "true")
	if !envBool("DAD_JOKE_TEST_BOOL", false) {
		t.Fatal("expected true")
	}
	if !envBool("DAD_JOKE_TEST_BOOL_MISSING", true) {
		t.Fatal("expected default true")
	}
}

func TestCIMDConfigFromEnv(t *testing.T) {
	t.Setenv("DAD_JOKE_OAUTH_CIMD_ALLOW_LOOPBACK", "")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT", "")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_MAX_BYTES", "")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_CACHE_TTL", "")
	cfg, err := cimdConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowLoopback {
		t.Fatal("AllowLoopback must default false")
	}
	t.Setenv("DAD_JOKE_OAUTH_CIMD_ALLOW_LOOPBACK", "true")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT", "3s")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_MAX_BYTES", "4096")
	t.Setenv("DAD_JOKE_OAUTH_CIMD_CACHE_TTL", "2m")
	cfg, err = cimdConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowLoopback || cfg.FetchTimeout != 3*time.Second || cfg.MaxBytes != 4096 || cfg.CacheTTL != 2*time.Minute {
		t.Fatalf("cfg=%+v", cfg)
	}
	t.Setenv("DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT", "2h")
	if _, err := cimdConfigFromEnv(); err == nil {
		t.Fatal("expected invalid timeout")
	}
}

func TestFactsRetentionDaysFromEnv(t *testing.T) {
	t.Setenv("DAD_JOKE_FACTS_RETENTION_DAYS", "")
	n, err := factsRetentionDaysFromEnv()
	if err != nil || n != 30 {
		t.Fatalf("default n=%d err=%v", n, err)
	}
	t.Setenv("DAD_JOKE_FACTS_RETENTION_DAYS", "7")
	n, err = factsRetentionDaysFromEnv()
	if err != nil || n != 7 {
		t.Fatalf("7 n=%d err=%v", n, err)
	}
	for _, bad := range []string{"0", "366", "abc", "-1"} {
		t.Setenv("DAD_JOKE_FACTS_RETENTION_DAYS", bad)
		if _, err := factsRetentionDaysFromEnv(); err == nil {
			t.Fatalf("want error for %q", bad)
		}
	}
}

func TestRunAssignmentReconcile_AggregatedErrorStillServes(t *testing.T) {
	t.Parallel()
	st := memory.New()
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	as := &store.Assignment{
		TenantID: "t", MachineID: "11111111-1111-4111-8111-111111111111", Version: 1,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: "S-1-5-21-1-2-3-1001"},
		UpdatedAt:  time.Now().UTC(),
	}
	if err := st.Assignments().Put(context.Background(), as, 0); err != nil {
		t.Fatal(err)
	}
	failing := &failAllPolicyStore{Store: st}
	svc := &policyassign.Service{Store: failing}

	secure := false
	srv, err := server.New(server.Config{
		Addr: "127.0.0.1:0", Store: st, CookieSecure: &secure,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	var logged atomic.Bool
	done := make(chan struct{})
	go func() {
		runAssignmentReconcile(ctx, svc, func(string, ...any) { logged.Store(true) })
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		res, err := http.Get("http://" + ln.Addr().String() + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthz not ready while reconcile fails: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile did not finish")
	}
	if !logged.Load() {
		t.Fatal("expected aggregated reconcile error to be logged")
	}
}

func TestRunAssignmentReconcile_OwnDeadlineNotOpenCtx(t *testing.T) {
	t.Parallel()
	base := memory.New()
	if err := policycatalog.Seed(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), base); err != nil {
		t.Fatal(err)
	}

	openCtx, openCancel := context.WithCancel(context.Background())
	openCancel() // cancelled open/seed ctx — reconcile must not inherit it
	if openCtx.Err() == nil {
		t.Fatal("openCtx should already be cancelled")
	}

	cap := &captureListAllStore{Store: base}
	svc := &policyassign.Service{Store: cap}
	shutdownCtx := context.Background()
	before := time.Now()
	runAssignmentReconcile(shutdownCtx, svc, func(string, ...any) {})

	cap.mu.Lock()
	defer cap.mu.Unlock()
	if !cap.called {
		t.Fatal("ReconcileAll did not call ListAll")
	}
	if cap.errAtCall != nil {
		t.Fatalf("reconcile ctx should be live at ListAll (not openCtx): %v", cap.errAtCall)
	}
	if !cap.hasDeadline {
		t.Fatal("reconcile ctx must have its own deadline")
	}
	remain := cap.deadline.Sub(before)
	if remain < time.Minute || remain > startupReconcileTimeout+time.Second {
		t.Fatalf("reconcile deadline span=%v want ~%v", remain, startupReconcileTimeout)
	}
}

type failAllPolicyStore struct {
	store.Store
}

func (f *failAllPolicyStore) Policies() store.PolicyStore {
	return failAllPolicies{inner: f.Store.Policies()}
}

type failAllPolicies struct {
	inner store.PolicyStore
}

func (p failAllPolicies) Get(ctx context.Context, tenantID, machineID string) (*store.Policy, error) {
	return p.inner.Get(ctx, tenantID, machineID)
}
func (p failAllPolicies) Put(context.Context, *store.Policy, int32) error {
	return errors.New("simulated policy write failure")
}
func (p failAllPolicies) UpdateSourceRev(context.Context, string, string, *store.PolicySourceRev, time.Time) error {
	return errors.New("simulated policy write failure")
}

type captureListAllStore struct {
	store.Store
	mu          sync.Mutex
	called      bool
	errAtCall   error
	deadline    time.Time
	hasDeadline bool
}

func (c *captureListAllStore) Assignments() store.AssignmentStore {
	return captureListAllAssignments{parent: c, inner: c.Store.Assignments()}
}

type captureListAllAssignments struct {
	parent *captureListAllStore
	inner  store.AssignmentStore
}

func (a captureListAllAssignments) Get(ctx context.Context, tenantID, machineID string) (*store.Assignment, error) {
	return a.inner.Get(ctx, tenantID, machineID)
}
func (a captureListAllAssignments) Put(ctx context.Context, as *store.Assignment, expectedVersion int32) error {
	return a.inner.Put(ctx, as, expectedVersion)
}
func (a captureListAllAssignments) ListByProfile(ctx context.Context, profileID string) ([]store.Assignment, error) {
	return a.inner.ListByProfile(ctx, profileID)
}
func (a captureListAllAssignments) ListAll(ctx context.Context) ([]store.Assignment, error) {
	a.parent.mu.Lock()
	a.parent.called = true
	a.parent.errAtCall = ctx.Err()
	a.parent.deadline, a.parent.hasDeadline = ctx.Deadline()
	a.parent.mu.Unlock()
	return a.inner.ListAll(ctx)
}
