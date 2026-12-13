package agenthttp

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestCheckRedirectStripsAuthorizationOnHostChange(t *testing.T) {
	t.Parallel()
	orig, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/v1/heartbeat", nil)
	if err != nil {
		t.Fatal(err)
	}
	orig.Header.Set("Authorization", "Bearer secret-token")

	next, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:2/v1/heartbeat", nil)
	if err != nil {
		t.Fatal(err)
	}
	next.Header.Set("Authorization", "Bearer secret-token")

	if err := CheckRedirect(next, []*http.Request{orig}); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("Authorization") != "" {
		t.Fatalf("Authorization not stripped on host change: %q", next.Header.Get("Authorization"))
	}
}

func TestCheckRedirectKeepsAuthorizationSameHost(t *testing.T) {
	t.Parallel()
	orig, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/a", nil)
	orig.Header.Set("Authorization", "Bearer secret-token")
	next, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/b", nil)
	next.Header.Set("Authorization", "Bearer secret-token")
	if err := CheckRedirect(next, []*http.Request{orig}); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("Authorization") != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", next.Header.Get("Authorization"))
	}
}

func TestCheckRedirectStripsAuthorizationOnSchemeChange(t *testing.T) {
	t.Parallel()
	orig, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/v1/heartbeat", nil)
	if err != nil {
		t.Fatal(err)
	}
	orig.Header.Set("Authorization", "Bearer secret-token")

	next, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:1/v1/heartbeat", nil)
	if err != nil {
		t.Fatal(err)
	}
	next.Header.Set("Authorization", "Bearer secret-token")

	if err := CheckRedirect(next, []*http.Request{orig}); err != nil {
		t.Fatal(err)
	}
	if next.Header.Get("Authorization") != "" {
		t.Fatalf("Authorization not stripped on scheme change: %q", next.Header.Get("Authorization"))
	}
}

func TestCheckRedirectRejectsNonLoopbackHTTP(t *testing.T) {
	t.Parallel()
	next, _ := http.NewRequest(http.MethodGet, "http://example.com/x", nil)
	if err := CheckRedirect(next, nil); err == nil {
		t.Fatal("expected error")
	}
}

func TestNewClientTLSMinVersion(t *testing.T) {
	t.Parallel()
	c := NewClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("missing TLS config")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d", tr.TLSClientConfig.MinVersion)
	}
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must be false")
	}
}

func TestCheckRedirectMaxAndMissingURL(t *testing.T) {
	t.Parallel()
	via := make([]*http.Request, maxHTTPRedirects)
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err := CheckRedirect(req, via); err == nil {
		t.Fatal("expected max redirects error")
	}
	bad := &http.Request{}
	if err := CheckRedirect(bad, nil); err == nil {
		t.Fatal("expected missing url error")
	}
}
