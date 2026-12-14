package vm

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// NIC is one pod interface that becomes a guest NIC through a tap.
type NIC struct {
	Iface string // the pod interface
	Tap   string // vmtapN
	MAC   string // the pod interface MAC, also the guest NIC MAC
	MTU   int
}

// Step is one command of the network setup.
type Step struct {
	Args []string
	// BestEffort steps may fail (they clean up what a previous start of the container left).
	BestEffort bool
}

// TapName is the tap of the Nth interface.
func TapName(i int) string { return fmt.Sprintf("%s%d", tapPrefix, i) }

// PlanTaps returns the commands that connect each pod interface to its tap: the tap is created, the pod interface loses its
// addresses (the guest owns them) and the two are cross-connected with tc mirred redirects (the Kata tcfilter model). Every step
// starts by removing what a previous start left, because the pod network namespace outlives the container.
func PlanTaps(nics []NIC) []Step {
	var steps []Step
	add := func(best bool, args ...string) {
		steps = append(steps, Step{Args: append([]string{"ip"}, args...), BestEffort: best})
	}
	tc := func(best bool, args ...string) {
		steps = append(steps, Step{Args: append([]string{"tc"}, args...), BestEffort: best})
	}
	for _, n := range nics {
		add(true, "link", "del", n.Tap)
		tc(true, "qdisc", "del", "dev", n.Iface, "ingress")
		add(false, "tuntap", "add", "dev", n.Tap, "mode", "tap")
		if n.MTU > 0 {
			add(false, "link", "set", "dev", n.Tap, "mtu", fmt.Sprint(n.MTU))
		}
		add(false, "link", "set", "dev", n.Tap, "up")
		add(false, "-4", "addr", "flush", "dev", n.Iface)
		add(false, "-6", "addr", "flush", "dev", n.Iface)
		tc(false, "qdisc", "add", "dev", n.Iface, "ingress")
		tc(false, "qdisc", "add", "dev", n.Tap, "ingress")
		tc(false, "filter", "add", "dev", n.Iface, "parent", "ffff:", "protocol", "all", "u32", "match", "u8", "0", "0",
			"action", "mirred", "egress", "redirect", "dev", n.Tap)
		tc(false, "filter", "add", "dev", n.Tap, "parent", "ffff:", "protocol", "all", "u32", "match", "u8", "0", "0",
			"action", "mirred", "egress", "redirect", "dev", n.Iface)
	}
	return steps
}

// SysNet reads interface attributes.
type SysNet struct{ Root string }

// DefaultSysNet reads /sys/class/net.
var DefaultSysNet = SysNet{Root: "/sys/class/net"}

func (s SysNet) read(iface, attr string) (string, error) {
	b, err := os.ReadFile(s.Root + "/" + iface + "/" + attr)
	if err != nil {
		return "", fmt.Errorf("pod interface %s: %w", iface, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// NICs reads the MAC and MTU of each named pod interface.
func (s SysNet) NICs(ifaces []string) ([]NIC, error) {
	nics := make([]NIC, 0, len(ifaces))
	for i, name := range ifaces {
		mac, err := s.read(name, "address")
		if err != nil {
			return nil, err
		}
		nic := NIC{Iface: name, Tap: TapName(i), MAC: mac}
		if mtu, err := s.read(name, "mtu"); err == nil {
			_, _ = fmt.Sscan(mtu, &nic.MTU)
		}
		nics = append(nics, nic)
	}
	return nics, nil
}

// ApplySteps runs the steps in order; a failing step that is not best effort stops the setup.
func ApplySteps(ctx context.Context, r Runner, steps []Step) error {
	for _, st := range steps {
		if _, err := r.Output(ctx, st.Args[0], st.Args[1:]...); err != nil && !st.BestEffort {
			return fmt.Errorf("network setup: %w", err)
		}
	}
	return nil
}
