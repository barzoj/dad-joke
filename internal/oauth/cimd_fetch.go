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

// cimdFetch downloads the Client ID Metadata Document at clientID (the URL).
// It refuses non-https (already validated), follows no redirects, bounds size
// and time, and refuses connections whose resolved IP is special-use
// (loopback / private / link-local / etc.) unless AllowLoopback is set (test
// fixtures only — then only loopback is allowed, not other private ranges).
func (s *Server) cimdFetch(ctx context.Context, clientID string) ([]byte, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return nil, cimdErrorf("client_id is not a valid URL")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	ips, err := resolveHostIPs(ctx, host)
	if err != nil {
		return nil, cimdErrorf("client metadata document unreachable")
	}
	var safe []netip.Addr
	for _, ip := range ips {
		if forbiddenCIMDIP(ip, s.cimd.AllowLoopback) {
			continue
		}
		safe = append(safe, ip)
	}
	if len(safe) == 0 {
		return nil, cimdErrorf("client metadata document resolves to a disallowed network")
	}
	pinned := safe[0]

	timeout := s.cimd.FetchTimeout
	if timeout <= 0 {
		timeout = defaultCIMDFetchTimeout
	}
	maxBytes := s.cimd.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultCIMDMaxBytes
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          1,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		TLSHandshakeTimeout:   timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Pin to the vetted address so a second DNS lookup cannot rebind.
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(pinned.String(), port))
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: s.cimd.AllowLoopback && pinned.IsLoopback(), // #nosec G402 -- test-only loopback fixtures
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return cimdErrorf("client metadata document redirects are not followed")
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, cimdErrorf("client metadata document unreachable")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		var cre *clientResolveError
		if errors.As(err, &cre) {
			return nil, cre
		}
		// Timeout / network errors share a generic unreachable description.
		if ctx.Err() != nil || isTimeoutErr(err) {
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
	// Strip IPv6 brackets if present (Hostname() already does).
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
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

// forbiddenCIMDIP reports whether connecting to ip is disallowed for CIMD SSRF
// protection (RFC 6890 special-use style). When allowLoopback is true, only
// loopback is permitted among otherwise-forbidden ranges — private, link-local,
// and other special-use addresses remain blocked.
func forbiddenCIMDIP(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	if allowLoopback && ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		!ip.IsValid() {
		return true
	}
	// IPv4 broadcast / documentation / benchmarking ranges not covered by IsPrivate.
	if ip.Is4() {
		a4 := ip.As4()
		// 0.0.0.0/8 already IsUnspecified for 0.0.0.0; treat rest of 0/8 as special.
		if a4[0] == 0 {
			return true
		}
		// 192.0.0.0/24 (IETF protocol assignments), 192.0.2.0/24 (TEST-NET-1),
		// 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4 multicast already caught,
		// 240.0.0.0/4 reserved.
		if a4[0] == 192 && a4[1] == 0 && (a4[2] == 0 || a4[2] == 2) {
			return true
		}
		if a4[0] == 198 && a4[1] == 51 && a4[2] == 100 {
			return true
		}
		if a4[0] == 203 && a4[1] == 0 && a4[2] == 113 {
			return true
		}
		if a4[0] >= 240 {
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
	return strings.Contains(strings.ToLower(err.Error()), "timeout") ||
		strings.Contains(strings.ToLower(err.Error()), "deadline exceeded")
}
