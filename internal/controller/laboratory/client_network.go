package laboratory

import (
	"context"
	"fmt"
	"net/netip"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	allocationv1alpha1 "github.com/cybericebox/laboratory/api/allocation/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/netutil"
)

// The VPN client subnet of a group is the first block of LabBaseNetwork, of the prefix length the operator is configured with (a /23 by
// default, 22 to 24). A group keeps the one it was made with: it is read back from the size of the group's vpn-clients pool, so a group made
// as a /24 before the setting existed stays a /24 (its lab-subnets pool starts at 1) and one made as a /23 stays a /23 (it starts at 2).
const (
	defaultClientPrefixLen = 23
	minClientPrefixLen     = 22
	maxClientPrefixLen     = 24
)

// clientPrefixOrDefault is the configured client prefix length, or the default when it is not set (0).
func clientPrefixOrDefault(configured int) int {
	if configured == 0 {
		return defaultClientPrefixLen
	}
	return configured
}

// clientPoolSize is the size of the vpn-clients pool of a client subnet: its hosts but the gateway (.1) are clients, and bit 0 of the pool
// (offset 0) is never handed out, so the pool is the hosts of the subnet (2^(32-prefix) - 2) and holds one client fewer (a /24: 253, a /23: 509).
func clientPoolSize(prefix int) uint { return uint(1)<<(32-prefix) - 2 }

// clientPrefixFromPoolSize is the inverse of clientPoolSize.
func clientPrefixFromPoolSize(size uint) (int, bool) {
	for p := minClientPrefixLen; p <= maxClientPrefixLen; p++ {
		if clientPoolSize(p) == size {
			return p, true
		}
	}
	return 0, false
}

// labSubnetOffset is the number of /24s the client subnet takes at the start of the base network: the lab-subnets pool starts after them.
func labSubnetOffset(prefix int) uint { return uint(1) << (24 - prefix) }

// groupClientPrefix is the client prefix length of the group in namespace ns: the one its vpn-clients pool was made for, or the configured
// one when the group has no pool yet (a group being made).
func groupClientPrefix(ctx context.Context, c client.Reader, ns string, configured int) (int, error) {
	var p allocationv1alpha1.Pool
	err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: names.PoolVPNClients + "-0"}, &p)
	// A client without the pool type in its scheme has no group pools at all: the configured prefix, as for a group not made yet.
	if errors.IsNotFound(err) || runtime.IsNotRegisteredError(err) {
		return clientPrefixOrDefault(configured), nil
	}
	if err != nil {
		return 0, err
	}
	prefix, ok := clientPrefixFromPoolSize(p.Spec.Size)
	if !ok {
		return 0, fmt.Errorf("the vpn-clients pool of %s has size %d, which is no client subnet of /%d to /%d", ns, p.Spec.Size, minClientPrefixLen, maxClientPrefixLen)
	}
	return prefix, nil
}

// clientSubnetCIDR is the VPN client subnet of a base network for a prefix length.
func clientSubnetCIDR(base string, prefix int) (string, error) {
	return netutil.SubnetForIndex(base, prefix, 0)
}

// groupClientSubnet is the VPN client subnet of the group in namespace ns, the one its return routes point at.
func (r *LabReconciler) groupClientSubnet(ctx context.Context, ns string) (netip.Prefix, error) {
	prefix, err := groupClientPrefix(ctx, r.Client, ns, r.ClientPrefixLength)
	if err != nil {
		return netip.Prefix{}, err
	}
	return vpnClientSubnet(r.LabBaseNetwork, prefix)
}

// vpnClientSubnet is the subnet of the participants' WireGuard clients: the first block of the lab base network. Empty base: none
// (the lab then gets no return route).
func vpnClientSubnet(base string, prefix int) (netip.Prefix, error) {
	if base == "" {
		return netip.Prefix{}, nil
	}
	cidr, err := clientSubnetCIDR(base, prefix)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.ParsePrefix(cidr)
}
