package guestagent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// The configuration commands. They are not in the QEMU guest agent: they are ours (the prefix ice-), added so the host can give a guest
// that has no cloud-init or other first-boot machinery its name and its addresses. Both are idempotent: the host may send them at every
// boot. A guest with cloud-init gets the same from its seed disk and does not need them.
const (
	// CommandSetHostname is {"execute":"ice-set-hostname","arguments":{"name":"web1"}}; the answer is {"reboot-required":false}.
	CommandSetHostname = "ice-set-hostname"
	// CommandSetNetwork is {"execute":"ice-set-network","arguments":{"interfaces":[...]}} (see NetworkConfig); the answer is
	// {"applied":N}, the number of interfaces configured.
	CommandSetNetwork = "ice-set-network"
)

// HostnameRequest is the argument of ice-set-hostname.
type HostnameRequest struct {
	Name string `json:"name"`
}

// HostnameResult is the answer of ice-set-hostname. RebootRequired is true when the system takes the new name only at its next boot
// (Windows).
type HostnameResult struct {
	RebootRequired bool `json:"reboot-required"`
}

// NetworkConfig is the argument of ice-set-network: the static configuration of the interfaces that are named. An interface is found by
// its MAC address (the MAC of the guest NIC is the one of the pod interface, so the host knows it); an interface that is not named is
// left as it is. For a named interface the addresses and the routes the agent sets replace the ones the interface has: DHCP is
// turned off on it, and the addresses it got before (except the IPv6 link-local one) are removed.
type NetworkConfig struct {
	Interfaces []InterfaceConfig `json:"interfaces"`
}

// InterfaceConfig is the configuration of one interface.
type InterfaceConfig struct {
	// MAC is the hardware address, "52:54:00:12:34:56" (a "-" between the octets is accepted too).
	MAC string `json:"mac"`
	// Addresses are the addresses of the interface with their prefix length, "10.0.0.5/24", "fd00::5/64".
	Addresses []string `json:"addresses"`
	// Gateway is the next hop of the default route of its family, an address that is reachable from one of the addresses (or is set on-link
	// when it is not inside any of their prefixes).
	Gateway string `json:"gateway,omitempty"`
	// Routes are the further routes through this interface.
	Routes []RouteConfig `json:"routes,omitempty"`
	// DNS are the name servers of the interface. On Linux the file /etc/resolv.conf is rewritten when the system has no resolvectl; the
	// name servers of all the interfaces of one call go together into it.
	DNS []string `json:"dns,omitempty"`
}

// RouteConfig is one route: To is a prefix ("10.1.0.0/16") or "default" (with Via, which gives the family); Via is the next hop, empty
// for a route of a directly connected network.
type RouteConfig struct {
	To  string `json:"to"`
	Via string `json:"via,omitempty"`
}

const (
	maxInterfaces = 16
	maxAddresses  = 16
	maxRoutes     = 64
	maxDNS        = 8
)

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validHostname checks a name against what every system takes: letters, digits and hyphens, one label.
func validHostname(name string) error {
	if !hostnameRE.MatchString(name) {
		return fmt.Errorf("the host name must be one label of letters, digits and hyphens, 1 to 63 characters, not starting or ending with a hyphen")
	}
	return nil
}

// route is a validated route.
type route struct {
	dest netip.Prefix // 0.0.0.0/0 or ::/0 for a default route
	def  bool
	via  netip.Addr // invalid: directly connected
}

// iface is a validated InterfaceConfig.
type iface struct {
	mac    string // lower case, colons
	addrs  []netip.Prefix
	routes []route
	dns    []netip.Addr
}

func (r route) onlink(addrs []netip.Prefix) bool {
	if !r.via.IsValid() {
		return true
	}
	for _, p := range addrs {
		if p.Masked().Contains(r.via) {
			return false
		}
	}
	return true
}

// validate checks a NetworkConfig and returns it in parsed form.
func (c NetworkConfig) validate() ([]iface, error) {
	if len(c.Interfaces) == 0 || len(c.Interfaces) > maxInterfaces {
		return nil, fmt.Errorf("interfaces: between 1 and %d are required", maxInterfaces)
	}
	seen := map[string]bool{}
	out := make([]iface, 0, len(c.Interfaces))
	for i, ic := range c.Interfaces {
		v, err := ic.validate()
		if err != nil {
			return nil, fmt.Errorf("interfaces[%d]: %w", i, err)
		}
		if seen[v.mac] {
			return nil, fmt.Errorf("interfaces[%d]: the MAC %s is named twice", i, v.mac)
		}
		seen[v.mac] = true
		out = append(out, v)
	}
	return out, nil
}

func (ic InterfaceConfig) validate() (iface, error) {
	var v iface
	hw, err := net.ParseMAC(strings.ReplaceAll(ic.MAC, "-", ":"))
	if err != nil || len(hw) != 6 {
		return v, fmt.Errorf("mac %q is not an Ethernet address", ic.MAC)
	}
	v.mac = hw.String()
	if len(ic.Addresses) > maxAddresses || len(ic.Routes) > maxRoutes || len(ic.DNS) > maxDNS {
		return v, fmt.Errorf("at most %d addresses, %d routes and %d name servers", maxAddresses, maxRoutes, maxDNS)
	}
	for _, a := range ic.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Addr().Zone() != "" {
			return v, fmt.Errorf("address %q is not an address with a prefix length (10.0.0.5/24)", a)
		}
		if ad := p.Addr(); ad.IsUnspecified() || ad.IsMulticast() || ad.IsLoopback() || ad.IsLinkLocalUnicast() {
			return v, fmt.Errorf("address %q is not a usable unicast address", a)
		}
		v.addrs = append(v.addrs, p)
	}
	if ic.Gateway != "" {
		gw, err := parseHop(ic.Gateway)
		if err != nil {
			return v, fmt.Errorf("gateway: %w", err)
		}
		v.routes = append(v.routes, defaultRoute(gw))
	}
	for _, r := range ic.Routes {
		rt, err := r.validate()
		if err != nil {
			return v, fmt.Errorf("route %q: %w", r.To, err)
		}
		v.routes = append(v.routes, rt)
	}
	for _, d := range ic.DNS {
		a, err := netip.ParseAddr(d)
		if err != nil || a.Zone() != "" || a.IsUnspecified() {
			return v, fmt.Errorf("name server %q is not an address", d)
		}
		v.dns = append(v.dns, a)
	}
	return v, nil
}

func parseHop(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q is not a unicast address", s)
	}
	return a, nil
}

func defaultRoute(via netip.Addr) route {
	dest := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	if via.Is6() {
		dest = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return route{dest: dest, def: true, via: via}
}

func (r RouteConfig) validate() (route, error) {
	var via netip.Addr
	if r.Via != "" {
		var err error
		if via, err = parseHop(r.Via); err != nil {
			return route{}, fmt.Errorf("via: %w", err)
		}
	}
	if r.To == "default" {
		if !via.IsValid() {
			return route{}, fmt.Errorf("a default route needs via")
		}
		return defaultRoute(via), nil
	}
	p, err := netip.ParsePrefix(r.To)
	if err != nil || p.Addr().Zone() != "" {
		return route{}, fmt.Errorf("to is not a prefix (10.1.0.0/16) or \"default\"")
	}
	if via.IsValid() && via.Is4() != p.Addr().Is4() {
		return route{}, fmt.Errorf("to and via are of different families")
	}
	return route{dest: p.Masked(), via: via}, nil
}

func (a *Agent) setHostname(args json.RawMessage) (any, error) {
	var in HostnameRequest
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if err := validHostname(in.Name); err != nil {
		return nil, failf("name: %v", err)
	}
	reboot, err := a.config.SetHostname(in.Name)
	if err != nil {
		return nil, failf("set the host name: %v", err)
	}
	return HostnameResult{RebootRequired: reboot}, nil
}

func (a *Agent) setNetwork(args json.RawMessage) (any, error) {
	var in NetworkConfig
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	ifaces, err := in.validate()
	if err != nil {
		return nil, failf("%v", err)
	}
	if err := a.config.SetNetwork(ifaces); err != nil {
		return nil, failf("set the network: %v", err)
	}
	return map[string]int{"applied": len(ifaces)}, nil
}

// Configurator applies the configuration to the system the agent runs in. The default one is the operating system's (Linux with the ip
// command, Windows with PowerShell); tests give another.
type Configurator interface {
	// SetHostname sets the host name and reports whether a reboot is needed for it to take effect.
	SetHostname(name string) (rebootRequired bool, err error)
	// SetNetwork configures the interfaces; the values are validated.
	SetNetwork(ifaces []iface) error
}
