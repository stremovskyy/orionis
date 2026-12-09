package authapp

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

func parseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	proxies := make([]netip.Prefix, 0, len(entries))

	for i, entry := range entries {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))

		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("trusted_proxy_cidrs[%d]: use a specific IPv4 or IPv6 CIDR", i)
		}

		proxies = append(proxies, prefix.Masked())
	}

	return proxies, nil
}

func (s *runtimeSecurity) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}

	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}

	peer = peer.WithZone("").Unmap()

	if !s.isTrustedProxy(peer) {
		return peer.String()
	}

	// Walk toward the client starting with the hop appended by the trusted
	// peer. A value supplied by an untrusted hop ends the chain.
	for _, header := range slices.Backward(r.Header.Values("X-Forwarded-For")) {
		for {
			at := strings.LastIndexByte(header, ',')
			hop, err := netip.ParseAddr(strings.TrimSpace(header[at+1:]))

			if err != nil || hop.Zone() != "" {
				return peer.String()
			}

			hop = hop.Unmap()

			if !s.isTrustedProxy(hop) {
				return hop.String()
			}

			if at < 0 {
				break
			}

			header = header[:at]
		}
	}

	return peer.String()
}

func (s *runtimeSecurity) isTrustedProxy(ip netip.Addr) bool {
	for _, proxy := range s.trustedProxies {
		if proxy.Contains(ip) {
			return true
		}
	}

	return false
}
