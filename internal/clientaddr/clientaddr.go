// Package clientaddr is the one place of the laboratory that says which address a client comes from.
//
// The laboratory sits behind no proxy of its own: the L7 proxy and the WireGuard demux are reached through a NodePort with
// externalTrafficPolicy Local, so the peer of the connection is the client. No forwarding header (X-Forwarded-For, Forwarded,
// X-Real-IP, CF-Connecting-IP) and no PROXY protocol header is ever read here, so a client cannot choose the address that is recorded.
package clientaddr

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// cgnat is the shared address space of carrier-grade NAT (RFC 6598); netip does not count it as private.
var cgnat = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)

// FromRequest is the peer of the connection a request arrived on, as a bare canonical address (IPv4-mapped IPv6 unmapped), or ""
// when it is not an IP address. It may be an internal address (a load balancer, a pod); use Public for what is recorded.
func FromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	return FromAddr(r.RemoteAddr)
}

// FromAddr reads "host:port" (or a bare host) the way net.Conn.RemoteAddr().String() writes it.
func FromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

// Public is the address when it is a public unicast one, else "". A private (10/8, 172.16/12, 192.168/16, fc00::/7), CGNAT
// (100.64/10), loopback, link-local, unspecified or multicast address is the ingress, a pod, a node or a NAT, not the client: it is
// never recorded. Anything that does not parse as a bare address is dropped too. The same rule as the platform's session address.
func Public(addr string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return ""
	}
	return ip.String()
}

// PublicFromRequest is the public address of the client of a request, or "" when the peer is not a public address.
func PublicFromRequest(r *http.Request) string { return Public(FromRequest(r)) }

// PublicFromAddr is the public address in "host:port" (or a bare host), or "".
func PublicFromAddr(addr string) string { return Public(FromAddr(addr)) }
