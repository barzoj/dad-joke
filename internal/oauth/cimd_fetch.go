package oauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Precomputed special-use prefixes beyond what netip.Addr.IsPrivate covers
// (RFC 6890 / SSRF-relevant). Checked after IsLoopback/IsPrivate/link-local.
var cimdForbiddenPrefixes = mustParsePrefixes(
	// IPv4
	"0.0.0.0/8",       // "this" network
	"100.64.0.0/10",   // CGNAT / shared address space (RFC 6598)
	"169.254.0.0/16",  // link-local (also IsLinkLocalUnicast)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"198.18.0.0/15",   // benchmarking (RFC 2544)
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved
	"255.255.255.255/32",
	// IPv6
	"::/128",         // unspecified
	"::1/128",        // loopback
	"::ffff:0:0/96",  // IPv4-mapped (Unmap handles most; keep belt)
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use
	"100::/64",       // discard-only
	"2001::/32",      // Teredo
	"2001:2::/48",    // benchmarking
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"fc00::/7",       // ULA (also IsPrivate)
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			panic("oauth: bad CIMD prefix " + c + ": " + err.Error())
		}
		out = append(out, p)
	}
	return out
}

// cimdLookupIPAddr resolves a hostname for CIMD fetches. Overridable in tests
// to simulate DNS answers (including rebinding / private-only replies).
var cimdLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// filterCIMDDialAddrs keeps only addresses allowed for outbound CIMD HTTP
// (post-DNS SSRF allowlist). Empty means fail closed.
func filterCIMDDialAddrs(addrs []netip.Addr, allowLoopback bool) []netip.Addr {
	var safe []netip.Addr
	for _, ip := range addrs {
		if forbiddenCIMDIP(ip, allowLoopback) {
			continue
		}
		safe = append(safe, ip)
	}
	return safe
}

// cimdPinnedFetchURL builds an https URL whose host is a dial-allowed IP from
// addrs (already intended to be filterCIMDDialAddrs output; forbidden addresses
// are skipped again). ok=false when no allowed address remains. The returned
// host is never a user-supplied hostname and never a forbidden IP.
func cimdPinnedFetchURL(addrs []netip.Addr, port, path, rawPath string, allowLoopback bool) (string, bool) {
	for _, ip := range orderSafeAddrs(addrs) {
		if forbiddenCIMDIP(ip, allowLoopback) {
			continue
		}
		host := net.JoinHostPort(ip.String(), port)
		return (&url.URL{Scheme: "https", Host: host, Path: path, RawPath: rawPath}).String(), true
	}
	return "", false
}

// isValidRedirectURL reports whether raw is an https URL whose host is an IP
// allowed by forbiddenCIMDIP. Named for CodeQL's RedirectCheckBarrierGuard
// (isValidRedirectURL): a true result is the go/request-forgery barrier after
// dial-time allowlisting — not Client Identifier URL shape validation.
func isValidRedirectURL(raw string, allowLoopback bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false // hostnames are refused; only pinned IPs qualify
	}
	return !forbiddenCIMDIP(ip, allowLoopback)
}

// cimdFetch downloads the Client ID Metadata Document at clientID (the URL).
// It refuses non-https (already validated), follows no redirects, bounds size
// and time (including DNS), and refuses connections whose resolved IP is
// special-use unless AllowLoopback is set (test fixtures only — then only
// loopback is allowed, not other private/special ranges).
//
// The outbound request URL host is a pinned allowlisted IP (not the Client
// Identifier hostname). TLS ServerName and the HTTP Host header keep the
// original hostname so name-based virtual hosts and cert verify still work.
// DialContext dials only the same filtered IP list (no hostname re-resolve).
func (s *Server) cimdFetch(ctx context.Context, clientID string) ([]byte, error) {
	if err := validateClientIDURL(clientID); err != nil {
		return nil, err
	}
	u, err := url.Parse(clientID)
	if err != nil {
		return nil, cimdErrorf("client_id is not a valid URL")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	timeout := s.cimd.FetchTimeout
	if timeout <= 0 {
		timeout = defaultCIMDFetchTimeout
	}
	maxBytes := s.cimd.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultCIMDMaxBytes
	}

	// Bound the whole fetch (DNS + connect + TLS + body) to FetchTimeout.
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := resolveHostIPs(fetchCtx, host)
	if err != nil {
		if fetchCtx.Err() != nil || isTimeoutErr(err) {
			return nil, cimdErrorf("client metadata document fetch timed out")
		}
		return nil, cimdErrorf("client metadata document unreachable")
	}
	safe := filterCIMDDialAddrs(ips, s.cimd.AllowLoopback)
	if len(safe) == 0 {
		return nil, cimdErrorf("client metadata document resolves to a disallowed network")
	}
	fetchURL, ok := cimdPinnedFetchURL(safe, port, u.Path, u.RawPath, s.cimd.AllowLoopback)
	if !ok {
		return nil, cimdErrorf("client metadata document resolves to a disallowed network")
	}
	// CodeQL RedirectCheckBarrierGuard: only proceed when the pinned URL host
	// is an allowlisted IP (forbiddenCIMDIP). Shape-only checks are not barriers.
	if !isValidRedirectURL(fetchURL, s.cimd.AllowLoopback) {
		return nil, cimdErrorf("client metadata document resolves to a disallowed network")
	}

	dialer := &net.Dialer{Timeout: timeout}
	// Prefer IPv4 when both families are present so a blackholed AAAA does not
	// fail the whole fetch when a working A exists (Happy Eyeballs-lite).
	ordered := orderSafeAddrs(safe)
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          1,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		TLSHandshakeTimeout:   timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Ignore addr from the request URL / resolver: dial only pre-filtered IPs.
			var last error
			for _, ip := range ordered {
				c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
				last = err
				if ctx.Err() != nil {
					break
				}
			}
			if last == nil {
				last = fmt.Errorf("no addresses")
			}
			return nil, last
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			// Test-only: skip verify when every safe candidate is loopback.
			InsecureSkipVerify: s.cimd.AllowLoopback && allLoopback(ordered), // #nosec G402
		},
	}
	client := &http.Client{
		Transport: transport,
		// Client.Timeout is wall-clock from Do(); context already has deadline.
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return cimdErrorf("client metadata document redirects are not followed")
		},
	}

	// Request URL host is a pinned allowlisted IP from cimdPinnedFetchURL.
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, fetchURL, nil) // #nosec G704 -- dial-pinned allowlisted IP host
	if err != nil {
		return nil, cimdErrorf("client metadata document unreachable")
	}
	req.Host = u.Host // original Client Identifier host[:port] for virtual hosts
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req) // #nosec G704 -- DialContext pins vetted IPs only
	if err != nil {
		var cre *clientResolveError
		if errors.As(err, &cre) {
			return nil, cre
		}
		if fetchCtx.Err() != nil || isTimeoutErr(err) {
			return nil, cimdErrorf("client metadata document fetch timed out")
		}
		return nil, cimdErrorf("client metadata document unreachable")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, cimdErrorf("client metadata document unreachable")
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, cimdErrorf("client metadata document unreachable")
	}
	if int64(len(body)) > maxBytes {
		return nil, cimdErrorf("client metadata document too large")
	}
	return body, nil
}

func resolveHostIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	addrs, err := cimdLookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("lookup: %w", err)
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		addr, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		out = append(out, addr.Unmap())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses")
	}
	return out, nil
}

// orderSafeAddrs puts IPv4 before IPv6 so dual-stack hosts with a broken AAAA
// still succeed via A within the same fetch budget.
func orderSafeAddrs(in []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range in {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)
}

func allLoopback(addrs []netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !a.IsLoopback() {
			return false
		}
	}
	return true
}

// forbiddenCIMDIP reports whether connecting to ip is disallowed for CIMD SSRF
// protection (RFC 6890 special-use style). When allowLoopback is true, only
// loopback is permitted among otherwise-forbidden ranges — private, link-local,
// CGNAT, documentation, transition, and other special-use addresses remain blocked.
func forbiddenCIMDIP(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	if allowLoopback && ip.IsLoopback() {
		return false
	}
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range cimdForbiddenPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout") ||
		strings.Contains(strings.ToLower(err.Error()), "deadline exceeded")
}
