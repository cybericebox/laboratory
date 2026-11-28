// Package clientaddr is the one place of the laboratory that says which address a client comes from. The policy (CLIENT_IP_TRUST: syntax,
// parser and rules) is the same as the backend's, so one setting means the same on both sides.
//
// The address is the peer of the connection, with one exception: a Policy (CLIENT_IP_TRUST) lists rules "who ->
// which header". A request whose peer matches the "who" of a rule takes its address from the header of that
// rule; every other request, and every header that is missing or malformed, keeps the peer. No header is ever
// read for a peer that matches no rule, and no PROXY protocol header is read at all, so a client can not choose
// its address.
package clientaddr

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// The headers a rule may name.
const (
	CloudflareHeader = "CF-Connecting-IP"
	RealIPHeader     = "X-Real-IP"
	ForwardedFor     = "X-Forwarded-For"
)

// DefaultTrust is the setting when nothing is set: a connection with a verified client certificate (authenticated
// origin pull, the peer is Cloudflare) carries the visitor in CF-Connecting-IP.
const DefaultTrust = "cert -> " + CloudflareHeader

type (
	// rule is one "who -> header". Exactly one kind of "who" is set: cidrs (the peer is inside one of them), or
	// cert (the connection carries a verified client certificate, optionally of one named CA).
	rule struct {
		cidrs []netip.Prefix

		cert       bool
		caSHA256   *[sha256.Size]byte // the CA certificate that anchors the verified chain, by fingerprint
		caSubject  string             // or by its subject (x509 Subject.String())
		header     string
		descriptor string
	}

	// Policy is the parsed CLIENT_IP_TRUST. The zero value (and a nil Policy) trusts nothing: the peer.
	Policy struct {
		rules []rule
		// trusted are the CIDRs of every address rule: X-Forwarded-For entries inside them are the own proxies and
		// load balancers, and are skipped when the list is read from the right.
		trusted []netip.Prefix
	}
)

type policyKey struct{}

// NewContext returns ctx carrying p, so FromRequest uses it for the requests of that context.
func NewContext(ctx context.Context, p *Policy) context.Context {
	return context.WithValue(ctx, policyKey{}, p)
}

// Parse reads the CLIENT_IP_TRUST setting: rules separated by ";", each "who -> header".
//
//	who:    cert                      a verified client certificate (any CA of the client CA bundle)
//	        cert:sha256:<hex>         ... whose chain ends at the CA certificate with this SHA-256 fingerprint
//	        cert:subject:<subject>    ... whose chain ends at the CA certificate with this subject (as Go writes it)
//	        cidr:<c1>,<c2>,...        the peer of the connection is inside one of the CIDRs (a bare address is a /32 or /128)
//	header: CF-Connecting-IP | X-Real-IP | X-Forwarded-For
//
// The first rule whose "who" matches decides: its header gives the address, or, when the header is missing or
// malformed, the peer is kept. An empty value is DefaultTrust; "none" trusts no header. X-Forwarded-For is read
// from the right, skipping the addresses inside the CIDRs of all cidr rules; a malformed entry stops the walk.
func Parse(setting string) (*Policy, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		setting = DefaultTrust
	}
	return parseRules(setting)
}

func parseRules(setting string) (*Policy, error) {
	if setting == "none" {
		return &Policy{}, nil
	}
	p := &Policy{}
	for i, raw := range strings.Split(setting, ";") {
		r, err := parseRule(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i+1, strings.TrimSpace(raw), err)
		}
		p.rules = append(p.rules, r)
		p.trusted = append(p.trusted, r.cidrs...)
	}
	return p, nil
}

func parseRule(s string) (rule, error) {
	if s == "" {
		return rule{}, errors.New("empty rule")
	}
	who, header, ok := strings.Cut(s, "->")
	if !ok {
		return rule{}, errors.New(`want "who -> header"`)
	}
	who, header = strings.TrimSpace(who), strings.TrimSpace(header)
	r := rule{descriptor: s}
	switch http.CanonicalHeaderKey(header) {
	case http.CanonicalHeaderKey(CloudflareHeader):
		r.header = CloudflareHeader
	case http.CanonicalHeaderKey(RealIPHeader):
		r.header = RealIPHeader
	case http.CanonicalHeaderKey(ForwardedFor):
		r.header = ForwardedFor
	default:
		return rule{}, fmt.Errorf("header %q is not one of %s, %s, %s", header, CloudflareHeader, RealIPHeader, ForwardedFor)
	}
	switch {
	case who == "cert":
		r.cert = true
	case strings.HasPrefix(who, "cert:sha256:"):
		sum, err := parseFingerprint(strings.TrimPrefix(who, "cert:sha256:"))
		if err != nil {
			return rule{}, err
		}
		r.cert, r.caSHA256 = true, &sum
	case strings.HasPrefix(who, "cert:subject:"):
		r.cert, r.caSubject = true, strings.TrimSpace(strings.TrimPrefix(who, "cert:subject:"))
		if r.caSubject == "" {
			return rule{}, errors.New("cert:subject: needs a subject")
		}
	case strings.HasPrefix(who, "cidr:"):
		for _, c := range strings.Split(strings.TrimPrefix(who, "cidr:"), ",") {
			prefix, err := parsePrefix(strings.TrimSpace(c))
			if err != nil {
				return rule{}, err
			}
			if prefix.Bits() == 0 && r.header != ForwardedFor {
				return rule{}, fmt.Errorf("cidr %q matches every peer, so any client could choose its address with %s: allowed only with %s", prefix, r.header, ForwardedFor)
			}
			r.cidrs = append(r.cidrs, prefix)
		}
	default:
		return rule{}, fmt.Errorf("who %q is not cert, cert:sha256:<hex>, cert:subject:<subject> or cidr:<list>", who)
	}
	return r, nil
}

func parseFingerprint(s string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	raw, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	if err != nil || len(raw) != sha256.Size {
		return sum, errors.New("cert:sha256: needs 64 hex digits (colons allowed)")
	}
	copy(sum[:], raw)
	return sum, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("cidr %q: %w", s, err)
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("cidr %q: a zone is not allowed", s)
		}
		return normalizePrefix(p), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("cidr %q is not a CIDR or an address", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// normalizePrefix turns an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n, n >= 96) into the IPv4 prefix, so it
// matches the unmapped peers.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

func inAny(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// matches reports whether the request's connection is trusted by the rule's "who".
func (ru rule) matches(r *http.Request, peer netip.Addr) bool {
	if !ru.cert {
		return peer.IsValid() && inAny(ru.cidrs, peer)
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	if ru.caSHA256 == nil && ru.caSubject == "" {
		return true
	}
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		if ru.anchoredBy(chain[len(chain)-1]) {
			return true
		}
	}
	return false
}

// anchoredBy reports whether the root of a verified chain (the certificate of the client CA bundle that the
// chain ends at) is the CA the rule names.
func (ru rule) anchoredBy(root *x509.Certificate) bool {
	if root == nil {
		return false
	}
	if ru.caSHA256 != nil {
		return sha256.Sum256(root.Raw) == *ru.caSHA256
	}
	return root.Subject.String() == ru.caSubject
}

// address reads the rule's header: the bare canonical address, or false when it is missing or malformed.
func (ru rule) address(r *http.Request, trusted []netip.Prefix) (string, bool) {
	if ru.header == ForwardedFor {
		return forwardedFor(r.Header.Values(ForwardedFor), trusted)
	}
	values := r.Header.Values(ru.header)
	if len(values) != 1 {
		return "", false
	}
	return parseBare(values[0])
}

func parseBare(s string) (string, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	return ip.Unmap().String(), true
}

// forwardedFor walks the entries of all X-Forwarded-For lines from the right, skips the trusted ones (our own
// proxies) and returns the first other one. A malformed entry, an empty list or a list of trusted entries only
// gives false: the caller keeps the peer. Entries to the left of the first untrusted one are never read, so
// whatever a client prepends changes nothing.
func forwardedFor(lines []string, trusted []netip.Prefix) (string, bool) {
	if len(lines) == 0 {
		return "", false
	}
	entries := strings.Split(strings.Join(lines, ","), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil || ip.Zone() != "" {
			return "", false
		}
		ip = ip.Unmap()
		if inAny(trusted, ip) {
			continue
		}
		return ip.String(), true
	}
	return "", false
}

// FromRequest is the address a request comes from, as a bare canonical address (IPv4-mapped IPv6 unmapped), or
// "" when it is not an IP address. It applies the policy carried by the request's context (NewContext); with
// none it trusts no header and gives the peer (the default lives only in Parse("")).
func FromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	p, _ := r.Context().Value(policyKey{}).(*Policy)
	return p.FromRequest(r) // no policy in the context: fail closed, the peer only
}

// FromRequest applies p; a nil p trusts nothing. The certificate state is the request's own TLS session, so it
// holds for the in-process hand-off of the entry proxy and for HTTP/3 alike.
func (p *Policy) FromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	peer := FromAddr(r.RemoteAddr)
	if p == nil {
		return peer
	}
	peerAddr, _ := netip.ParseAddr(peer)
	for _, ru := range p.rules {
		if !ru.matches(r, peerAddr) {
			continue
		}
		// The first rule that matches decides; a missing or malformed header keeps the peer.
		if ip, ok := ru.address(r, p.trusted); ok {
			return ip
		}
		return peer
	}
	return peer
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

// cgnat is the shared address space of carrier-grade NAT (RFC 6598); netip does not count it as private.
var cgnat = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)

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

// PublicFromRequest is the public address of the client of a request under the policy of its context, or "".
func PublicFromRequest(r *http.Request) string { return Public(FromRequest(r)) }

// PublicFromRequest is the public address of the client of a request under p, or "" (a nil p trusts nothing: the peer).
func (p *Policy) PublicFromRequest(r *http.Request) string { return Public(p.FromRequest(r)) }

// PublicFromAddr is the public address in "host:port" (or a bare host), or "".
func PublicFromAddr(addr string) string { return Public(FromAddr(addr)) }
