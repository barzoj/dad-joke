package oauth

import (
	"context"
	"encoding/json"
	"net"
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
		{"https://169.254.169.254/x", ""}, // shape OK; dial-time SSRF refuses
		{"https://10.0.0.1/oauth/client-metadata.json", ""},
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
			continue
		}
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
			t.Fatalf("%q: err=%v want substring %q", tc.in, err, tc.wantErr)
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
	// IPv4-mapped forms must Unmap into the same denylist.
	for _, s := range []string{
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"::ffff:192.168.0.1",
	} {
		if !forbiddenCIMDIP(must(s), false) {
			t.Fatalf("IPv4-mapped %s must be forbidden", s)
		}
	}
	if forbiddenCIMDIP(must("::ffff:8.8.8.8"), false) {
		t.Fatal("IPv4-mapped public should be allowed after Unmap")
	}
	if forbiddenCIMDIP(must("8.8.8.8"), false) {
		t.Fatal("public IPv4 should be allowed")
	}
}

func TestFilterCIMDDialAddrs_DropsForbiddenKeepsPublic(t *testing.T) {
	t.Parallel()
	must := func(s string) netip.Addr {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	in := []netip.Addr{
		must("127.0.0.1"),
		must("10.0.0.1"),
		must("169.254.169.254"),
		must("100.64.1.2"),
		must("8.8.8.8"),
		must("::ffff:192.168.1.1"),
	}
	got := filterCIMDDialAddrs(in, false)
	if len(got) != 1 || got[0].String() != "8.8.8.8" {
		t.Fatalf("got=%v", got)
	}
	if len(filterCIMDDialAddrs(in[:4], false)) != 0 {
		t.Fatal("all-forbidden must yield empty")
	}
	loop := filterCIMDDialAddrs([]netip.Addr{must("127.0.0.1"), must("10.0.0.1")}, true)
	if len(loop) != 1 || !loop[0].IsLoopback() {
		t.Fatalf("AllowLoopback must keep only loopback, got=%v", loop)
	}
}

func TestCIMDPinnedFetchURL(t *testing.T) {
	t.Parallel()
	must := func(s string) netip.Addr {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if _, ok := cimdPinnedFetchURL([]netip.Addr{must("10.0.0.1"), must("169.254.1.1")}, "443", "/x", "", false); ok {
		t.Fatal("forbidden-only must not pin a URL")
	}
	urlStr, ok := cimdPinnedFetchURL([]netip.Addr{must("10.0.0.1"), must("8.8.8.8")}, "443", "/oauth/client-metadata.json", "", false)
	if !ok {
		t.Fatal("expected pin")
	}
	if !strings.HasPrefix(urlStr, "https://8.8.8.8:443/") {
		t.Fatalf("pinned URL must use allowlisted IP host, got %q", urlStr)
	}
	if strings.Contains(urlStr, "10.0.0.1") {
		t.Fatalf("must not embed forbidden IP: %q", urlStr)
	}
	if !isValidRedirectURL(urlStr, false) {
		t.Fatal("pinned public IP URL must pass isValidRedirectURL")
	}
	if isValidRedirectURL("https://10.0.0.1:443/x", false) {
		t.Fatal("private IP URL must fail isValidRedirectURL")
	}
	if isValidRedirectURL("https://evil.example/x", false) {
		t.Fatal("hostname URL must fail isValidRedirectURL (pin required)")
	}
	if isValidRedirectURL("https://169.254.169.254/latest", false) {
		t.Fatal("link-local must fail isValidRedirectURL")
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
	for _, id := range []string{
		"https://10.1.2.3/oauth/client-metadata.json",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/oauth/client-metadata.json",
		"https://127.0.0.1/oauth/client-metadata.json",
	} {
		_, err = s.cimdFetch(context.Background(), id)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "disallowed") {
			t.Fatalf("%s: err=%v", id, err)
		}
	}
}

func TestCIMDFetch_DNSRebindingDropsPrivateAnswers(t *testing.T) {
	old := cimdLookupIPAddr
	t.Cleanup(func() { cimdLookupIPAddr = old })

	s, err := New(Config{
		Store: memory.New(), PublicBaseURL: "http://127.0.0.1:9",
		CIMD: CIMDConfig{AllowLoopback: false, FetchTimeout: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hostname shape is fine; resolver returns only special-use / private IPs.
	cimdLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host != "evil.example" {
			t.Fatalf("unexpected host %q", host)
		}
		return []net.IPAddr{
			{IP: net.ParseIP("169.254.169.254")},
			{IP: net.ParseIP("10.0.0.1")},
			{IP: net.ParseIP("100.64.0.5")},
			{IP: net.ParseIP("127.0.0.1")},
			{IP: net.ParseIP("::ffff:192.168.0.9")},
		}, nil
	}
	_, err = s.cimdFetch(context.Background(), "https://evil.example/oauth/client-metadata.json")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "disallowed") {
		t.Fatalf("private-only DNS must fail closed: err=%v", err)
	}

	// Mixed public + private: private must be filtered before dial / pin.
	cimdLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("10.0.0.1")},
			{IP: net.ParseIP("127.0.0.1")},
			{IP: net.ParseIP("203.0.113.10")}, // TEST-NET-3 still forbidden by prefix list
			{IP: net.ParseIP("1.1.1.1")},
		}, nil
	}
	ips, err := resolveHostIPs(context.Background(), "mixed.example")
	if err != nil {
		t.Fatal(err)
	}
	safe := filterCIMDDialAddrs(ips, false)
	if len(safe) != 1 || safe[0].String() != "1.1.1.1" {
		t.Fatalf("rebinding filter got %v", safe)
	}
	pinned, ok := cimdPinnedFetchURL(safe, "443", "/oauth/client-metadata.json", "", false)
	if !ok || !strings.HasPrefix(pinned, "https://1.1.1.1:443/") {
		t.Fatalf("pinned=%q ok=%v", pinned, ok)
	}
}
