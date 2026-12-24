package httpx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dervgen/graft-common/envelope"
)

const defaultSafeClientTimeout = 15 * time.Second

// SafeDialContext returns a net.Dialer DialContext wrapper that resolves hostnames and
// rejects any address matching envelope.IsDisallowedDialIP (loopback, private, link-local,
// cloud metadata, CGNAT/mesh, broadcast, NAT64, and deprecated IPv6 transition ranges)
// before opening a TCP/UDP connection, preventing DNS-rebinding SSRF.
func SafeDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip != nil {
			if envelope.IsDisallowedDialIP(ip) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ip.String())
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if envelope.IsDisallowedDialIP(ipAddr.IP) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ipAddr.IP.String())
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewSafeTransport builds an *http.Transport with SSRF-hardened SafeDialContext.
// When proxyURL is nil, inherited environment proxies are disabled so HTTP_PROXY/HTTPS_PROXY
// cannot bypass IP filtering.
func NewSafeTransport(proxyURL *url.URL) *http.Transport {
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext:           SafeDialContext(nil),
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return tr
}

// NewSafeHTTPClient builds an SSRF-hardened *http.Client with redirects disabled and
// inherited environment proxies disabled.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultSafeClientTimeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewSafeTransport(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateSafeHTTPSURL validates an untrusted external HTTPS endpoint URL (such as a custom
// package registry, mirror, or release upload target). It enforces https scheme, rejects
// embedded userinfo, control/whitespace characters, localhost/local domains, and any literal
// IP address blocked by envelope.IsDisallowedDialIP.
func ValidateSafeHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("URL must not be empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, fmt.Errorf("URL must not contain whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("URL scheme must be https (got %q)", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL must not contain embedded credentials")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("URL must specify a host")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return nil, fmt.Errorf("refusing local or internal host %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if envelope.IsDisallowedDialIP(ip) {
			return nil, fmt.Errorf("refusing restricted IP address %s", ip.String())
		}
	}
	return u, nil
}
