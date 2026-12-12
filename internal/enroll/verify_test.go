package enroll

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/config"
)

func TestVerifyEmptyBackendNoop(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.MachineID = "550e8400-e29b-41d4-a716-446655440000"
	cfg.Token = "dj_agt_" + strings.Repeat("ab", 32)
	if err := Verify(context.Background(), cfg, 0); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsUnauthorized(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/heartbeat" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthorized","message":"missing or invalid bearer token","request_id":"t"}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.MachineID = "550e8400-e29b-41d4-a716-446655440000"
	cfg.Token = "dj_agt_" + strings.Repeat("cd", 32)
	cfg.BackendURL = srv.URL
	err := Verify(context.Background(), cfg, 0)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "agent token rejected by server") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v", err)
	}
}

func TestVerifyAcceptsOK(t *testing.T) {
	t.Parallel()
	var sawAuth string
	var sawApplied float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/heartbeat" {
			http.NotFound(w, r)
			return
		}
		sawAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if req["machine_id"] == nil {
			t.Errorf("missing machine_id in body: %s", body)
		}
		if v, ok := req["applied_policy_version"].(float64); ok {
			sawApplied = v
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server_time":"2026-12-12T00:00:00Z","desired_policy_version":0,"pending_job_ids":[]}`))
	}))
	t.Cleanup(srv.Close)

	token := "dj_agt_" + strings.Repeat("ef", 32)
	cfg := config.Default()
	cfg.MachineID = "550e8400-e29b-41d4-a716-446655440000"
	cfg.Token = token
	cfg.BackendURL = srv.URL
	if err := Verify(context.Background(), cfg, 7); err != nil {
		t.Fatal(err)
	}
	if sawAuth != "Bearer "+token {
		t.Fatalf("Authorization = %q", sawAuth)
	}
	if sawApplied != 7 {
		t.Fatalf("applied_policy_version = %v, want 7", sawApplied)
	}
}

func TestVerifyNonOKFailsClosed(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.MachineID = "550e8400-e29b-41d4-a716-446655440000"
	cfg.Token = "dj_agt_" + strings.Repeat("11", 32)
	cfg.BackendURL = srv.URL
	err := Verify(context.Background(), cfg, 0)
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("error = %v", err)
	}
}
