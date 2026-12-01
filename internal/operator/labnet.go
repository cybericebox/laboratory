package operator

import (
	"fmt"
	"net/netip"
)

// DefaultLabBaseNetwork is the one address space of the lab networks: its first block of the client prefix length (a /23 by default) is the
// VPN clients, every /24 after it goes to a gateway of a lab, VPN or Internet, first free number.
const DefaultLabBaseNetwork = "10.128.0.0/9"

// ResolveLabBaseNetwork gives the lab base network: LAB_BASE_NETWORK, or the default when it is unset. It must be an IPv4 network from /8
// to /18 (at most 65535 gateway networks after the clients', at least 63).
func ResolveLabBaseNetwork(labBase string) (string, error) {
	if labBase == "" {
		return DefaultLabBaseNetwork, nil
	}
	p, err := netip.ParsePrefix(labBase)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 18 {
		return "", fmt.Errorf("LAB_BASE_NETWORK %q is not an IPv4 network between /8 and /18", labBase)
	}
	return labBase, nil
}

// The prefix length of the VPN client subnet: the first block of the lab base network. A /23 holds 509 clients (the gateway is its first host).
const (
	DefaultVPNClientPrefixLength = 23
	MinVPNClientPrefixLength     = 22
	MaxVPNClientPrefixLength     = 24
)

// CheckVPNClientPrefix checks the client prefix length (VPN_CLIENT_PREFIX_LENGTH) against the lab base network: 22 to 24, and the base starts
// on a block of that size (the client subnet is the block at the start of the base).
func CheckVPNClientPrefix(base string, prefix int) error {
	if prefix < MinVPNClientPrefixLength || prefix > MaxVPNClientPrefixLength {
		return fmt.Errorf("VPN_CLIENT_PREFIX_LENGTH %d is not between %d and %d", prefix, MinVPNClientPrefixLength, MaxVPNClientPrefixLength)
	}
	p, err := netip.ParsePrefix(base)
	if err != nil {
		return err
	}
	a := p.Addr().As4()
	host := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	if host&(uint32(1)<<(32-prefix)-1) != 0 {
		return fmt.Errorf("LAB_BASE_NETWORK %q does not start on a /%d boundary (VPN_CLIENT_PREFIX_LENGTH)", base, prefix)
	}
	return nil
}
