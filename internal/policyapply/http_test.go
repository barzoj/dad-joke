package policyapply

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestCheckRedirectStripsAuthorizationOnHostChange(t *testing.T) {
	t.Parallel()
	orig, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/v1/policy", nil)
	if err != nil {
		t.Fatal(err)
	}
	orig.Header.Set("Authorization", "Bearer secret-token")
	next, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:2/v1/policy", nil)
	if err != nil {
		t.Fatal(err)
	}
	next.Header.Set("Authorization", "Bearer secret-token")
	if err := checkRedirect(next, []*http.Request{orig}); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("Authorization") != "" {
		t.Fatalf("Authorization not stripped on host change: %q", next.Header.Get("Authorization"))
	}
}

func TestCheckRedirectKeepsAuthorizationSameHost(t *testing.T) {
	t.Parallel()
	orig, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/a", nil)
	orig.Header.Set("Authorization", "Bearer secret-token")
	next, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/b", nil)
	next.Header.Set("Authorization", "Bearer secret-token")
	if err := checkRedirect(next, []*http.Request{orig}); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("Authorization") != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", next.Header.Get("Authorization"))
	}
}

func TestCheckRedirectRejectsNonLoopbackHTTP(t *testing.T) {
	t.Parallel()
	next, _ := http.NewRequest(http.MethodGet, "http://example.com/x", nil)
	if err := checkRedirect(next, nil); err == nil {
		t.Fatal("expected error")
	}
}

func TestNewHTTPClientTLSMinVersion(t *testing.T) {
	t.Parallel()
	c := newHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("missing TLS config")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion=%d", tr.TLSClientConfig.MinVersion)
	}
}
