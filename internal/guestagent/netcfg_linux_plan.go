package guestagent

import (
	"fmt"
	"net/netip"
	"strings"
)

// The Linux side. The planning and the use of the system are written against the small osOps, so they are tested on every platform;
// netcfg_linux.go holds the real one.

// osOps is what the Linux configuration needs of the system.
type osOps interface {
	run(name string, args ...string) error
	have(program string) bool
	readFile(path string) ([]byte, error)
	writeFile(path string, data []byte) error
	// links returns the network interfaces: name and MAC (lower case, colons).
	links() (map[string]string, error)
}

const (
	pathHostname   = "/etc/hostname"
	pathResolvConf = "/etc/resolv.conf"
)

// linuxSetHostname sets the host name now and for the next boots.
func linuxSetHostname(ops osOps, name string) error {
	if ops.have("hostnamectl") {
		return ops.run("hostnamectl", "set-hostname", name)
	}
	if err := ops.run("hostname", name); err != nil {
		return err
	}
	return ops.writeFile(pathHostname, []byte(name+"\n"))
}

// linuxSetNetwork configures the interfaces with ip(8). The name servers of every interface are set with resolvectl where the system
// has it, else written together into /etc/resolv.conf.
func linuxSetNetwork(ops osOps, ifaces []iface) error {
	links, err := ops.links()
	if err != nil {
		return fmt.Errorf("list the interfaces: %w", err)
	}
	byMAC := map[string]string{}
	for name, mac := range links {
		byMAC[mac] = name
	}
	var resolv []netip.Addr
	for _, ic := range ifaces {
		name, ok := byMAC[ic.mac]
		if !ok {
			return fmt.Errorf("no interface has the MAC %s", ic.mac)
		}
		for _, c := range linuxInterfaceCommands(name, ic) {
			if err := ops.run(c[0], c[1:]...); err != nil {
				return err
			}
		}
		if ic.dhcp {
			if err := linuxStartDHCP(ops, name); err != nil {
				return err
			}
		}
		if len(ic.dns) > 0 && ops.have("resolvectl") {
			args := []string{"dns", name}
			for _, d := range ic.dns {
				args = append(args, d.String())
			}
			if err := ops.run("resolvectl", args...); err != nil {
				return err
			}
		} else {
			resolv = append(resolv, ic.dns...)
		}
	}
	if len(resolv) > 0 {
		return ops.writeFile(pathResolvConf, resolvConf(resolv))
	}
	return nil
}

// linuxStartDHCP asks for an address with the first DHCP client the system has, in the background.
func linuxStartDHCP(ops osOps, name string) error {
	clients := [][]string{{"dhcpcd", "-4", "-b", name}, {"dhclient", "-4", "-nw", name}, {"udhcpc", "-b", "-i", name}}
	for _, c := range clients {
		if ops.have(c[0]) {
			return ops.run(c[0], c[1:]...)
		}
	}
	return fmt.Errorf("the system has no DHCP client (dhcpcd, dhclient or udhcpc)")
}

func resolvConf(servers []netip.Addr) []byte {
	var b strings.Builder
	b.WriteString("# written by the guest agent\n")
	for _, s := range servers {
		b.WriteString("nameserver " + s.String() + "\n")
	}
	return []byte(b.String())
}

// linuxInterfaceCommands is the list of ip commands that give an interface its configuration: up, the global addresses replaced, the
// routes replaced.
func linuxInterfaceCommands(name string, ic iface) [][]string {
	cmds := make([][]string, 0, 2+len(ic.addrs)+len(ic.routes))
	cmds = append(cmds,
		[]string{"ip", "link", "set", "dev", name, "up"},
		// The link-local address is not ours to remove: IPv6 neighbour discovery stands on it.
		[]string{"ip", "addr", "flush", "dev", name, "scope", "global"})
	for _, a := range ic.addrs {
		cmds = append(cmds, []string{"ip", "addr", "add", a.String(), "dev", name})
	}
	for _, r := range ic.routes {
		fam := "-4"
		if r.dest.Addr().Is6() {
			fam = "-6"
		}
		dest := r.dest.String()
		if r.def {
			dest = "default"
		}
		c := []string{"ip", fam, "route", "replace", dest}
		if r.via.IsValid() {
			c = append(c, "via", r.via.String())
		}
		c = append(c, "dev", name)
		if r.via.IsValid() && r.onlink(ic.addrs) {
			c = append(c, "onlink")
		}
		cmds = append(cmds, c)
	}
	return cmds
}
