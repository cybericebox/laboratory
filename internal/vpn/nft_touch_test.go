package vpn

import (
	"strings"
	"testing"
)

func TestParseNFTTouchSetReadsNamedAndNumericProtocols(t *testing.T) {
	doc := `{"nftables":[{"metainfo":{"version":"1.1.3"}},{"set":{"family":"ip","name":"touch_fwd","table":"cicevpn","elem":[` +
		`{"elem":{"val":{"concat":["lab1","10.8.0.5","10.9.3.7","udp"]},"counter":{"packets":3,"bytes":3000}}},` +
		`{"elem":{"val":{"concat":["lab1","10.8.0.5","10.9.3.7",89]},"counter":{"packets":1,"bytes":60}}}]}}]}`
	elems, err := parseNFTTouchSet([]byte(doc))
	if err != nil || len(elems) != 2 {
		t.Fatalf("%+v %v", elems, err)
	}
	if elems[0].text != `"lab1" . 10.8.0.5 . 10.9.3.7 . udp` || elems[0].size != 3000 || elems[1].key.proto != "89" || elems[1].text != `"lab1" . 10.8.0.5 . 10.9.3.7 . 89` {
		t.Fatalf("%+v", elems)
	}
	if got, err := parseNFTTouchSet(nil); err != nil || got != nil {
		t.Fatalf("no table: %v %v", got, err)
	}
	for _, bad := range []string{
		`{"nftables":[{"set":{"elem":[{"elem":{"val":"x"}}]}}]}`,
		`{"nftables":[{"set":{"elem":[{"elem":{"val":{"concat":["lab1","not-an-address","10.9.3.7","udp"]}}}]}}]}`,
		`{"nftables":[{"set":{"elem":[{"elem":{"val":{"concat":["lab1","10.8.0.5","10.9.3.7"]}}}]}}]}`,
	} {
		if _, err := parseNFTTouchSet([]byte(bad)); err == nil {
			t.Errorf("must refuse %s", bad)
		}
	}
}

// Both directions of a key come out as one sample, in a stable order, the idle elements carry nothing, and the protocol is named as the
// conntrack collector names it.
func TestTouchPendingMergesDirections(t *testing.T) {
	fwd := []nftTouchElem{
		{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.7", "6"}, packets: 2, size: 200},
		{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.4", "udp"}, packets: 1, size: 70},
		{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.9", "udp"}},
	}
	rev := []nftTouchElem{{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.7", "6"}, packets: 1, size: 40}}
	p := touchPending{}
	p.add(0, fwd)
	p.add(1, rev)
	p.add(1, rev) // a second read adds to what was not handed over yet
	// connections started: 3 by the client, 1 by the lab, for the tcp key; counted by packets, not bytes
	p.add(2, []nftTouchElem{{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.7", "6"}, packets: 3, size: 180}})
	p.add(3, []nftTouchElem{{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.7", "6"}, packets: 1, size: 60}})
	s := p.samples(func(iface, client string) (string, string) { return "p1", "a" })
	if len(s) != 2 || s[0].Dst.String() != "10.9.3.4" || s[0].Proto != "udp" || s[1].Proto != "tcp" || s[1].BytesOut != 200 || s[1].BytesIn != 80 || s[1].Subject != "p1" || s[1].ConnectionsOut != 3 || s[1].ConnectionsIn != 1 || s[0].ConnectionsOut != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestNFTTouchCleanupDeletesOnlyPairsThatLeft(t *testing.T) {
	rules := []ForwardRule{{LabInterface: "lab1", ClientCIDR: "10.8.0.5/32", LabCIDR: "10.9.3.0/24"}}
	elems := [4][]nftTouchElem{
		{
			{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.3.7", "udp"}, text: "keep"},
			{key: nftTouchKey{"lab1", "10.8.0.5", "10.9.4.7", "udp"}, text: "other-prefix"},
			{key: nftTouchKey{"lab2", "10.8.0.5", "10.9.3.7", "udp"}, text: "other-iface"},
		},
		{{key: nftTouchKey{"lab1", "10.8.0.6", "10.9.3.7", "tcp"}, text: "other-client"}},
	}
	got := nftTouchCleanup(elems, newTouchWanted(rules))
	for _, want := range []string{"touch_fwd { other-prefix }", "touch_fwd { other-iface }", "touch_rev { other-client }"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "keep") || strings.Count(got, "delete element") != 3 {
		t.Errorf("a pair still in the plan must keep its elements:\n%s", got)
	}
}

// The touch counting does not depend on conntrack: the count chains hold no ct match, and the rules that jump into them for a lab that
// may start connections (allow_rev, notrack in the prerouting hook) have none either, so untracked traffic is counted in both directions,
// including what the lab starts towards the client (it lands in touch_rev, keyed by the client and the lab address).
func TestNFTTouchCountingIsIndependentOfConntrack(t *testing.T) {
	base := nftBaseScriptTouch("wg0", true)
	for _, line := range strings.Split(base, "\n") {
		if strings.Contains(line, "count_fwd") || strings.Contains(line, "count_rev") {
			if strings.Contains(line, "ct ") && !strings.Contains(line, "@reply_rev") {
				t.Errorf("a counting rule depends on conntrack: %s", line)
			}
		}
	}
	for _, want := range []string{
		`prerouting iifname . ip daddr @open_clients notrack`,
		`prerouting iifname "wg0" ip daddr @labnets notrack`,
		`oifname "wg0" iifname . ip saddr . ip daddr @allow_rev jump count_rev`,
		"count_rev update @touch_rev",
		"count_fwd update @touch_fwd",
	} {
		if !strings.Contains(base, want) {
			t.Errorf("missing %q", want)
		}
	}
	// the open lab is both untracked and in allow_rev, so the update rule of count_rev sees its packets
	s := scriptFor(t, nftRule(t, "5", "a", "lab1", true))
	if !strings.Contains(s, "open_clients") || !strings.Contains(s, "allow_rev {") {
		t.Errorf("an open lab is notrack and goes through count_rev:\n%s", s)
	}
}

func TestNFTBaseScriptTouchSets(t *testing.T) {
	on, off := nftBaseScriptTouch("wg0", true), nftBaseScriptTouch("wg0", false)
	for _, want := range []string{
		"add set ip cicevpn touch_fwd { type ifname . ipv4_addr . ipv4_addr . inet_proto; size 262144; flags dynamic; counter; }",
		"add set ip cicevpn touch_rev { type ifname . ipv4_addr . ipv4_addr . inet_proto; size 262144; flags dynamic; counter; }",
		"add rule ip cicevpn count_fwd update @touch_fwd { oifname . ip saddr . ip daddr . meta l4proto counter }",
		"add rule ip cicevpn count_rev update @touch_rev { iifname . ip daddr . ip saddr . meta l4proto counter }",
		// who started the TCP connection, per device: SYN without ACK, per direction, same keys, same lifecycle
		"add set ip cicevpn touch_syn_fwd { type ifname . ipv4_addr . ipv4_addr . inet_proto; size 262144; flags dynamic; counter; }",
		"add set ip cicevpn touch_syn_rev { type ifname . ipv4_addr . ipv4_addr . inet_proto; size 262144; flags dynamic; counter; }",
		"add rule ip cicevpn count_fwd tcp flags & (syn | ack) == syn update @touch_syn_fwd { oifname . ip saddr . ip daddr . meta l4proto counter }",
		"add rule ip cicevpn count_rev tcp flags & (syn | ack) == syn update @touch_syn_rev { iifname . ip daddr . ip saddr . meta l4proto counter }",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("touches on lack %q", want)
		}
	}
	// never a timeout: an element must not vanish before it was read; and the update comes before the accept, inside the permission gate
	if strings.Contains(on, "timeout") || strings.Contains(on, "flush set ip cicevpn touch_") {
		t.Errorf("touch sets must have no timeout and must survive the base script:\n%s", on)
	}
	if strings.Index(on, "update @touch_fwd") > strings.Index(on, "@acct_fwd meta mark set") {
		t.Error("the touch update must come before the accepting rule of the chain")
	}
	if strings.Contains(off, "update @") || !strings.Contains(off, "flush set ip cicevpn touch_fwd") || !strings.Contains(off, "flush set ip cicevpn touch_syn_rev") {
		t.Errorf("touches off: no rules, stale elements emptied:\n%s", off)
	}
}
