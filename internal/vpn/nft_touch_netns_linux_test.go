//go:build linux

package vpn

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cybericebox/laboratory/internal/nstest"
	"github.com/cybericebox/laboratory/internal/vpn/flowacct"
)

// The per-address facts of the nft forwarding with the real nftables, in network namespaces: a permitted pair is counted per (lab address,
// protocol) in both directions, a read zeroes what it returned (so a restart of the process cannot count twice), and a revoked pair is read
// once more and its elements are deleted.
func TestNetnsNFTTouchesAreCountedReadOnceAndRetired(t *testing.T) {
	nstest.Require(t)
	for _, ns := range []string{"pa", "a"} {
		nstest.NS(t, ns)
	}
	nstest.Veth(t, "", "wg0", "10.8.0.1/24", "pa", "p0", "10.8.0.2/24")
	nstest.Veth(t, "", "lab1", "10.8.1.1/24", "a", "a0", "10.8.1.2/24")
	t.Cleanup(func() {
		for _, dev := range []string{"wg0", "lab1"} {
			_, _ = nstest.Try("", "ip", "link", "del", dev)
		}
	})
	for _, e := range [][2]string{{"pa", "10.8.0.1"}, {"a", "10.8.1.1"}} {
		nstest.Run(t, e[0], "ip", "route", "add", "default", "via", e[1])
	}
	nstest.Run(t, "", "sysctl", "-w", "net.ipv4.ip_forward=1")
	targetA := nstest.Listen(t, "a", "udp", "0.0.0.0:7920")
	targetP := nstest.Listen(t, "pa", "udp", "0.0.0.0:7921")

	newManager := func() *IPTablesManager {
		m, err := NewIPTablesManager("wg0")
		if err != nil {
			t.Fatal(err)
		}
		m.UseNFT(nativeNFT{})
		m.UseNFTTouches(time.Nanosecond) // every read reads the touch sets too
		if err := m.SetupForwardPolicy(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := newManager()
	t.Cleanup(func() { m.Cleanup() })
	plan, err := CompileForwardPlan([]ClientAccessSnapshot{{Name: "p1", AssignedIP: "10.8.0.2/32"}}, map[string]LabAccessSnapshot{"a": {LabName: "a", Gateway: "vpn", VPNCIDR: "10.8.1.0/24", Ready: true, Interface: "lab1", LabInitiated: true}}, allowLabs("a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ApplyForwardPlan(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	read := func(m *IPTablesManager) []flowacct.TouchSample {
		t.Helper()
		var touches []flowacct.TouchSample
		if err := m.WithPairCounters(context.Background(), func(s flowacct.CounterSnapshot) error {
			touches = s.Touches
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return touches
	}
	if got := read(m); len(got) != 0 {
		t.Fatalf("nothing was sent yet: %+v", got)
	}
	// a pair of a lab that may start connections is not tracked: what the lab starts towards the client is counted all the same (as
	// "from the lab", BytesIn) and nothing is in conntrack
	if !nstest.Reach(t, "a", "udp", "10.8.0.2:7921", targetP) {
		t.Fatal("the lab could not start a connection towards the client")
	}
	if out, _ := nstest.Try("", "conntrack", "-L", "-s", "10.8.1.2"); strings.Contains(out, "10.8.0.2") {
		t.Fatalf("the traffic of the pair was tracked:\n%s", out)
	}
	labFirst := read(m)
	if len(labFirst) != 1 || labFirst[0].BytesOut != 0 || labFirst[0].BytesIn == 0 || labFirst[0].Dst.String() != "10.8.1.2" || labFirst[0].Client.String() != "10.8.0.2" {
		t.Fatalf("lab-initiated traffic must be counted as BytesIn of the lab address: %+v", labFirst)
	}
	if !nstest.Reach(t, "pa", "udp", "10.8.1.2:7920", targetA) || !nstest.Reach(t, "a", "udp", "10.8.0.2:7921", targetP) {
		t.Fatal("the permitted pair did not work")
	}
	first := read(m)
	if len(first) != 1 {
		t.Fatalf("one (client, address, protocol): %+v", first)
	}
	s := first[0]
	if s.Subject != "p1" || s.Lab != "a" || s.Client.String() != "10.8.0.2" || s.Dst.String() != "10.8.1.2" || s.Proto != "udp" || s.BytesOut == 0 || s.BytesIn == 0 {
		t.Fatalf("sample: %+v", s)
	}
	if again := read(m); len(again) != 0 {
		t.Fatalf("a read zeroes what it returned: %+v", again)
	}
	// who started a TCP connection is counted per device: one connection by the client, one by the lab (the pair is not tracked)
	tcpA := nstest.Listen(t, "a", "tcp", "0.0.0.0:7922")
	tcpP := nstest.Listen(t, "pa", "tcp", "0.0.0.0:7923")
	if !nstest.Reach(t, "pa", "tcp", "10.8.1.2:7922", tcpA) || !nstest.Reach(t, "a", "tcp", "10.8.0.2:7923", tcpP) {
		t.Fatal("TCP did not establish in both directions")
	}
	time.Sleep(100 * time.Millisecond)
	var tcp *flowacct.TouchSample
	for _, s := range read(m) {
		if s.Proto == "tcp" {
			s := s
			tcp = &s
		}
	}
	if tcp == nil || tcp.ConnectionsOut != 1 || tcp.ConnectionsIn != 1 || tcp.BytesOut == 0 || tcp.BytesIn == 0 || tcp.Dst.String() != "10.8.1.2" {
		t.Fatalf("one connection started by each side: %+v", tcp)
	}
	// a restart of the process keeps the kernel's sets: nothing that was handed over is handed over again
	rows, err := m.ReadPairCounters(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	restarted := newManager()
	restarted.RestoreCounterBindings(rows.Rows)
	if _, err := restarted.ApplyForwardPlan(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	m = restarted
	t.Cleanup(m.Cleanup)
	if got := read(m); len(got) != 0 {
		t.Fatalf("a restart counted old traffic again: %+v", got)
	}
	if !nstest.Reach(t, "pa", "udp", "10.8.1.2:7920", targetA) {
		t.Fatal("the pair stopped after the restart")
	}
	// the last traffic of the pair is handed over when it is revoked, and its elements are deleted
	var retired []flowacct.TouchSample
	m.BeforeRetire = func(s flowacct.CounterSnapshot) error {
		retired = append(retired, s.Touches...)
		return nil
	}
	if _, err := m.ApplyForwardPlan(context.Background(), ForwardPlan{}); err != nil {
		t.Fatal(err)
	}
	if len(retired) != 1 || retired[0].Subject != "" && retired[0].Subject != "p1" || retired[0].BytesOut == 0 {
		t.Fatalf("the retirement must carry the last traffic: %+v", retired)
	}
	for _, set := range nftTouchSets {
		raw, err := (nativeNFT{}).Reset(context.Background(), set)
		if err != nil {
			t.Fatal(err)
		}
		if elems, err := parseNFTTouchSet(raw); err != nil || len(elems) != 0 {
			t.Fatalf("%s kept elements of a retired pair: %+v %v", set, elems, err)
		}
	}
}
