package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store/memory"
)

func TestValidateClientIDURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in      string
		wantErr string
	}{
		{"https://example.com/client.json", ""},
		{"https://example.com:8443/a/b", ""},
		{"http://example.com/client.json", "https"},
		{"https://user:pass@example.com/c", "userinfo"},
		{"https://example.com/", "path"},
		{"https://example.com", "path"},
		{"https://example.com/./x", "dot"},
		{"https://example.com/a/../b", "dot"},
		{"https://example.com/c?x=1", "query"},
		{"https://example.com/c#frag", "fragment"},
		{"not-a-url", "https"}, // treated as URL shape miss or https
	}
	for _, tc := range cases {
		err := validateClientIDURL(tc.in)
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("%q: unexpected err %v", tc.in, err)
			}
			if !isValidRedirectURL(tc.in) {
				t.Fatalf("%q: isValidRedirectURL false", tc.in)
			}
			continue
		}
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
			t.Fatalf("%q: err=%v want substring %q", tc.in, err, tc.wantErr)
		}
		if isValidRedirectURL(tc.in) {
			t.Fatalf("%q: isValidRedirectURL true", tc.in)
		}
	}
}

func TestForbiddenCIMDIP(t *testing.T) {
	t.Parallel()
	must := func(s string) netip.Addr {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if !forbiddenCIMDIP(must("127.0.0.1"), false) {
		t.Fatal("loopback should be forbidden without allow")
	}
	if forbiddenCIMDIP(must("127.0.0.1"), true) {
		t.Fatal("loopback allowed when AllowLoopback")
	}
	if !forbiddenCIMDIP(must("10.0.0.1"), true) {
		t.Fatal("private must stay forbidden even with AllowLoopback")
	}
	if !forbiddenCIMDIP(must("192.168.1.1"), false) {
		t.Fatal("RFC1918 forbidden")
	}
	if !forbiddenCIMDIP(must("169.254.1.1"), false) {
		t.Fatal("link-local forbidden")
	}
	if !forbiddenCIMDIP(must("100.64.0.1"), false) {
		t.Fatal("CGNAT forbidden")
	}
	if !forbiddenCIMDIP(must("198.18.0.1"), false) {
		t.Fatal("benchmarking 198.18/15 forbidden")
	}
	if !forbiddenCIMDIP(must("::1"), false) {
		t.Fatal("IPv6 loopback forbidden")
	}
	if !forbiddenCIMDIP(must("2002::1"), false) {
		t.Fatal("6to4 forbidden")
	}
	if !forbiddenCIMDIP(must("64:ff9b::1"), false) {
		t.Fatal("NAT64 prefix forbidden")
	}
	if !forbiddenCIMDIP(must("2001::1"), false) {
		t.Fatal("Teredo forbidden")
	}
	if forbiddenCIMDIP(must("8.8.8.8"), false) {
		t.Fatal("public IPv4 should be allowed")
	}
}

func TestParseCIMDDocument(t *testing.T) {
	t.Parallel()
	id := "https://example.com/oauth/client-metadata.json"
	raw, _ := json.Marshal(map[string]any{
		"client_id": id, "client_name": "N",
		"redirect_uris": []string{"https://app.example/cb"},
	})
	c, err := parseCIMDDocument(id, raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != id || c.Name != "N" || len(c.RedirectURIs) != 1 {
		t.Fatalf("parsed=%+v", c)
	}

	bad, _ := json.Marshal(map[string]any{
		"client_id": "https://other.example/x", "client_name": "N",
		"redirect_uris": []string{"https://app.example/cb"},
	})
	if _, err := parseCIMDDocument(id, bad); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("mismatch err=%v", err)
	}
	if _, err := parseCIMDDocument(id, []byte(`{`)); err == nil {
		t.Fatal("expected invalid JSON")
	}
}

func TestCIMDFetch_LoopbackFixtureAndCache(t *testing.T) {
	hits := &atomic.Int64{}
	redir := "http://127.0.0.1:39990/cb"
	var clientID string
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/client-metadata.json", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": clientID, "client_name": "unit",
			"redirect_uris": []string{redir},
		})
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	clientID = ts.URL + "/oauth/client-metadata.json"

	st := memory.New()
	s, err := New(Config{
		Store:         st,
		PublicBaseURL: "http://127.0.0.1:9",
		CIMD: CIMDConfig{
			AllowLoopback: true,
			CacheTTL:      time.Hour,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, err := s.resolveCIMD(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Name != "unit" {
		t.Fatalf("name=%q", c1.Name)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d", hits.Load())
	}
	c2, err := s.resolveCIMD(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Name != "unit" || hits.Load() != 1 {
		t.Fatalf("cache miss: hits=%d client=%+v", hits.Load(), c2)
	}
}

func TestCIMDFetch_RejectsRedirect(t *testing.T) {
	redir := "http://127.0.0.1:39991/cb"
	final := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": "ignored", "client_name": "x",
			"redirect_uris": []string{redir},
		})
	}))
	t.Cleanup(final.Close)

	var clientID string
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/client-metadata.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/oauth/client-metadata.json", http.StatusFound)
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	clientID = ts.URL + "/oauth/client-metadata.json"

	s, err := New(Config{
		Store: memory.New(), PublicBaseURL: "http://127.0.0.1:9",
		CIMD: CIMDConfig{AllowLoopback: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.resolveCIMD(context.Background(), clientID)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
		t.Fatalf("err=%v", err)
	}
}

func TestLooksLikeClientIDURL(t *testing.T) {
	t.Parallel()
	if !looksLikeClientIDURL("https://example.com/c") {
		t.Fatal("https")
	}
	if !looksLikeClientIDURL("http://example.com/c") {
		t.Fatal("http still looks like URL")
	}
	if looksLikeClientIDURL("550e8400-e29b-41d4-a716-446655440000") {
		t.Fatal("uuid must not look like URL")
	}
}

func TestOrderSafeAddrs(t *testing.T) {
	t.Parallel()
	a4, _ := netip.ParseAddr("1.2.3.4")
	a6, _ := netip.ParseAddr("2001:4860:4860::8888")
	got := orderSafeAddrs([]netip.Addr{a6, a4})
	if len(got) != 2 || !got[0].Is4() || !got[1].Is6() {
		t.Fatalf("got=%v", got)
	}
}

func TestCIMDFetch_PrivateIPLiteral(t *testing.T) {
	s, err := New(Config{
		Store: memory.New(), PublicBaseURL: "http://127.0.0.1:9",
		CIMD: CIMDConfig{AllowLoopback: false, FetchTimeout: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.cimdFetch(context.Background(), "https://10.1.2.3/oauth/client-metadata.json")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "disallowed") {
		t.Fatalf("err=%v", err)
	}
}
