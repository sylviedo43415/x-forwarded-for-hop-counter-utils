// Package x_forwarded_for_hop_counter_utils parses X-Forwarded-For headers and
// resolves the originating client IP by counting trusted proxy hops from the
// right-hand side of the header.
//
// The package is intentionally small: it exposes one parsing function and one
// hop-counting function so callers can compose them or use them independently.
package x_forwarded_for_hop_counter_utils

import (
	"errors"
	"net"
	"strings"
)

// ErrEmptyHeader is returned when the header is empty or contains no usable IP
// addresses after trimming whitespace.
var ErrEmptyHeader = errors.New("x-forwarded-for header is empty")

// ParseXForwardedFor splits a raw X-Forwarded-For header value into the list of
// IP addresses it contains, left to right.
//
// The header format is a comma-separated list of addresses, e.g.
// "client, proxy1, proxy2". Each element is trimmed of surrounding whitespace.
// Empty elements are skipped rather than treated as errors, because some
// proxies emit trailing commas. Non-IP elements are also skipped: the header
// is unauthenticated data from the network, so a malformed element should not
// make the whole request unparseable. Callers that need strict validation can
// inspect the returned slice length.
//
// The returned slice is always non-nil when err is nil, so callers can range
// over it without a nil check.
func ParseXForwardedFor(header string) ([]string, error) {
	if strings.TrimSpace(header) == "" {
		return nil, ErrEmptyHeader
	}

	parts := strings.Split(header, ",")
	ips := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		// net.ParseIP accepts IPv4 and IPv6. We keep the original textual form
		// rather than re-serialising, so callers see exactly what the proxy sent.
		if net.ParseIP(trimmed) == nil {
			continue
		}
		ips = append(ips, trimmed)
	}

	if len(ips) == 0 {
		return nil, ErrEmptyHeader
	}
	return ips, nil
}

// ClientIPFromHops returns the originating client IP given a parsed list of
// X-Forwarded-For addresses and the number of trusted proxy hops.
//
// The list is interpreted left-to-right as the path the request travelled:
// the leftmost address is the client and each subsequent address is a proxy.
// trustedHops is the number of rightmost addresses that belong to proxies you
// control. The client IP is therefore at index len(ips)-1-trustedHops.
//
// If trustedHops is 0, the rightmost address is returned, which is the correct
// answer when there is exactly one proxy and that proxy appended the client
// address. If trustedHops is greater than or equal to len(ips), the leftmost
// address is returned: trusting more hops than the header contains cannot
// reach further left than the client, and returning the leftmost value is the
// safest non-error interpretation.
//
// A negative trustedHops is treated as zero. An empty slice returns
// ErrEmptyHeader.
func ClientIPFromHops(ips []string, trustedHops int) (string, error) {
	if len(ips) == 0 {
		return "", ErrEmptyHeader
	}
	if trustedHops < 0 {
		trustedHops = 0
	}

	idx := len(ips) - 1 - trustedHops
	if idx < 0 {
		idx = 0
	}
	return ips[idx], nil
}
