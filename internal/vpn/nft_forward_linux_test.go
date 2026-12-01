//go:build linux

package vpn

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cybericebox/laboratory/internal/vpn/flowacct"
)

func nftSetJSON(name string, elems ...string) string {
	return fmt.Sprintf(`{"set":{"family":"ip","name":%q,"table":"cicevpn","elem":[%s]}}`, name, strings.Join(elems, ","))
}

func testElem(lab, client, prefix, comment string, packets, bytes uint64) string {
	return fmt.Sprintf(`{"elem":{"val":{"concat":[%q,%q,{"prefix":{"addr":%q,"len":24}}]},"comment":%q,"counter":{"packets":%d,"bytes":%d}}}`, lab, client, prefix, comment, packets, bytes)
}

// The accounting sets of nft are read into the same rows the iptables relation chains gave: totals per direction from the T sets, the
// attempts from the N sets, the epoch from the element comment.
func TestParseNFTCountersFoldsTheFourSets(t *testing.T) {
	id, epoch := "0123456789abcdef", "fedcba9876543210"
	comment := "cibacct:" + id + ":" + epoch
	doc := `{"nftables":[{"metainfo":{"version":"1.1.3"}},` + strings.Join([]string{
		nftSetJSON("acct_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 10, 1000)),
		nftSetJSON("acct_rev", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 7, 700)),
		nftSetJSON("new_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 2, 120)),
		nftSetJSON("new_rev", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 1, 60)),
		nftSetJSON("allow_fwd"),
	}, ",") + `]}`
	bindings := map[string]ForwardRule{id: {ClientName: "p1", LabName: "a", BindingID: id, ClientCIDR: "10.8.0.5/32"}}
	st, err := parseNFTCounters([]byte(doc), bindings)
	if err != nil || len(st.snapshot.Rows) != 1 || st.snapshot.Partial {
		t.Fatalf("%+v %v", st, err)
	}
	r := st.snapshot.Rows[0]
	if r.PacketsOut != 10 || r.BytesOut != 1000 || r.PacketsIn != 7 || r.BytesIn != 700 || r.Attempts != 2 || r.LabInitiatedAttempts != 1 || r.Epoch != epoch || r.Subject != "p1" || r.Lab != "a" {
		t.Fatalf("row: %+v", r)
	}
	if got := st.keys[id]["acct_fwd"]; len(got) != 1 || got[0] != `"lab1" . 10.8.0.5 . 10.9.3.0/24` {
		t.Fatalf("element keys to delete: %v", st.keys[id])
	}
	// a binding without its four elements is an error, or partial when tolerated
	if _, err := parseNFTCounters([]byte(`{"nftables":[]}`), bindings); err == nil {
		t.Fatal("a missing binding is an error")
	}
	if st, err := parseNFTCounters([]byte(`{"nftables":[]}`), bindings, true); err != nil || !st.snapshot.Partial {
		t.Fatalf("tolerated: %+v %v", st, err)
	}
	// a table that does not exist yet
	if st, err := parseNFTCounters(nil, nil); err != nil || len(st.snapshot.Rows) != 0 {
		t.Fatalf("no table: %+v %v", st, err)
	}
	// a foreign comment is refused
	bad := `{"nftables":[` + nftSetJSON("acct_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", "something", 1, 1)) + `]}`
	if _, err := parseNFTCounters([]byte(bad), nil); err == nil {
		t.Fatal("an element that is not ours must not be read as ours")
	}
}

type fakeNFT struct {
	scripts []string
	// lists are the answers of List in order; the last one repeats
	lists []string
	// resets are the answers of Reset per touch set in order (an unknown set answers nothing); resetCalls counts the calls per set
	resets     map[string][]string
	resetCalls map[string]int
}

func (f *fakeNFT) Reset(_ context.Context, set string) ([]byte, error) {
	if f.resetCalls == nil {
		f.resetCalls = map[string]int{}
	}
	f.resetCalls[set]++
	answers := f.resets[set]
	if len(answers) == 0 {
		return nil, nil
	}
	if len(answers) > 1 {
		f.resets[set] = answers[1:]
	}
	return []byte(answers[0]), nil
}

func (f *fakeNFT) Apply(_ context.Context, script []byte) error {
	f.scripts = append(f.scripts, string(script))
	return nil
}
func (f *fakeNFT) List(context.Context) ([]byte, error) {
	answer := f.lists[0]
	if len(f.lists) > 1 {
		f.lists = f.lists[1:]
	}
	return []byte(answer), nil
}

// A plan is one transaction that empties the permission sets and fills them again, and creates the accounting elements of a new pair
// with the identity comment; nothing is conntrack-based.
func TestNFTPlanIsOneTransactionWithoutConntrack(t *testing.T) {
	f := &fakeNFT{}
	m := &IPTablesManager{wgIface: "wg0", nft: f}
	rule, err := forwardBinding(AccessRule{ClientName: "p1", LabName: "a", SourceCIDR: "10.8.0.5/32", DestinationCIDR: "10.9.3.0/24", LabInterface: "lab1", Action: AccessAllow})
	if err != nil {
		t.Fatal(err)
	}
	// the list after the first apply is not the fake's concern: ReadPairCounters is exercised by the netns test; here the retirement read
	// must find the four elements the apply created
	full := `{"nftables":[` + strings.Join([]string{
		nftSetJSON("acct_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", "cibacct:"+rule.BindingID+":0011223344556677", 0, 0)),
		nftSetJSON("acct_rev", testElem("lab1", "10.9.3.0", "10.8.0.5", "cibacct:"+rule.BindingID+":0011223344556677", 0, 0)),
		nftSetJSON("new_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", "cibacct:"+rule.BindingID+":0011223344556677", 0, 0)),
		nftSetJSON("new_rev", testElem("lab1", "10.9.3.0", "10.8.0.5", "cibacct:"+rule.BindingID+":0011223344556677", 0, 0)),
	}, ",") + `]}`
	// before the first plan the table is empty; afterwards it holds the pair
	f.lists = []string{`{"nftables":[]}`, full}
	if _, err := m.ApplyForwardPlan(context.Background(), ForwardPlan{Allows: []ForwardRule{rule}}); err != nil {
		t.Fatal(err)
	}
	if len(f.scripts) != 1 {
		t.Fatalf("one transaction expected, got %d", len(f.scripts))
	}
	s := f.scripts[0]
	for _, want := range []string{"flush set ip cicevpn allow_fwd", "add element ip cicevpn allow_fwd { \"lab1\" . 10.8.0.5 . 10.9.3.0/24 }", "add element ip cicevpn reply_rev { \"lab1\" . 10.9.3.0/24 . 10.8.0.5 }"} {
		if !strings.Contains(s, want) {
			t.Errorf("the transaction lacks %q:\n%s", want, s)
		}
	}
	if strings.Count(s, "counter comment \"cibacct:"+rule.BindingID+":") != 4 {
		t.Errorf("a new pair gets its four accounting elements:\n%s", s)
	}
	// the default lab may not start connections: its traffic is tracked (no notrack element) and only replies pass
	if strings.Contains(s, "allow_rev {") || strings.Contains(s, "labnets {") || strings.Contains(s, "open_clients {") {
		t.Errorf("a lab that may not start connections must not be in the stateless sets:\n%s", s)
	}
	// the base script marks the traffic of the open labs notrack and closes the gate by policy
	base := nftBaseScriptTouch("wg0", false)
	for _, want := range []string{"notrack", "policy drop", "ct state established,related ct direction reply", "iifname \"wg0\" oifname \"wg0\" drop", "jump count_fwd", "jump count_rev"} {
		if !strings.Contains(base, want) {
			t.Errorf("the base ruleset lacks %q", want)
		}
	}
	// retiring the pair reads its counters and deletes its four elements
	f.scripts = nil
	retired := false
	m.BeforeRetire = func(s flowacct.CounterSnapshot) error { retired = len(s.Rows) == 1; return nil }
	if _, err := m.ApplyForwardPlan(context.Background(), ForwardPlan{}); err != nil {
		t.Fatal(err)
	}
	if !retired {
		t.Error("the retired pair's counters must be handed over before its elements are deleted")
	}
	last := f.scripts[len(f.scripts)-1]
	if strings.Count(last, "delete element ip cicevpn") != 4 {
		t.Errorf("the four elements of the retired pair are deleted:\n%s", last)
	}
}

func TestParseNFTDropsReadsTheElementCounters(t *testing.T) {
	elem := func(iface string, packets uint64) string {
		return fmt.Sprintf(`{"elem":{"val":%q,"counter":{"packets":%d,"bytes":1}}}`, iface, packets)
	}
	doc := `{"nftables":[` + nftSetJSON("blocked_labs", elem("lab1", 4), elem("lab2", 9)) + `,` + nftSetJSON("allow_fwd") + `]}`
	got, err := parseNFTDrops([]byte(doc))
	if err != nil || len(got) != 2 || got["lab1"] != 4 || got["lab2"] != 9 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := parseNFTDrops(nil); err != nil || len(got) != 0 {
		t.Fatalf("no table: %v %v", got, err)
	}
}

// The counters start again when the rules are rewritten; the total keeps what was dropped before.
func TestDropCountsSurviveARewriteOfTheRules(t *testing.T) {
	commands := &recordingRuleCommand{saved: []byte("*filter\n[10:600] -A GATE -i lab1 -o wg0 -m comment --comment cibblk:lab1 -j DROP\nCOMMIT\n")}
	m := &IPTablesManager{wgIface: "wg0", commands: commands}
	plan, err := CompileForwardPlan([]ClientAccessSnapshot{{Name: "p1", AssignedIP: "10.8.0.2/32"}},
		map[string]LabAccessSnapshot{"a": {LabName: "a", Gateway: "vpn", VPNCIDR: "10.8.1.0/24", Ready: true, Interface: "lab1"}}, allowLabs("a", "b", "l1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ApplyForwardPlan(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(commands.restores[0]), "cibblk:lab1 -j DROP") {
		t.Fatalf("no counting rule:\n%s", commands.restores[0])
	}
	commands.saved = []byte("*filter\n[4:240] -A GATE -i lab1 -o wg0 -m comment --comment cibblk:lab1 -j DROP\nCOMMIT\n")
	got, err := m.LabDropCounts(context.Background())
	if err != nil || got["lab1"] != 14 {
		t.Fatalf("total %v %v, want 10 before the rewrite plus 4 after", got, err)
	}
}

func touchElem(iface, client, dst, proto string, packets, bytes uint64) string {
	return fmt.Sprintf(`{"elem":{"val":{"concat":[%q,%q,%q,%s]},"counter":{"packets":%d,"bytes":%d}}}`, iface, client, dst, proto, packets, bytes)
}

func touchSetJSON(name string, elems ...string) string {
	return `{"nftables":[` + nftSetJSON(name, elems...) + `]}`
}

// The touch sets are read at their own cadence, once per interval: the deltas go to the observer in the snapshot, named by the pairs the
// manager knows, and nothing is handed over twice.
func TestNFTObserveHandsTouchesOverOncePerInterval(t *testing.T) {
	rule, err := forwardBinding(AccessRule{ClientName: "p1", LabName: "a", SourceCIDR: "10.8.0.5/32", DestinationCIDR: "10.9.3.0/24", LabInterface: "lab1", Action: AccessAllow})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNFT{
		lists: []string{`{"nftables":[]}`},
		resets: map[string][]string{
			"touch_fwd": {touchSetJSON("touch_fwd", touchElem("lab1", "10.8.0.5", "10.9.3.7", `"udp"`, 3, 3000), touchElem("lab1", "10.8.0.5", "10.9.3.8", "6", 0, 0))},
			"touch_rev": {touchSetJSON("touch_rev", touchElem("lab1", "10.8.0.5", "10.9.3.7", `"udp"`, 1, 500))},
			// connections the client started (2) and the lab started (1): counted by packets
			"touch_syn_fwd": {touchSetJSON("touch_syn_fwd", touchElem("lab1", "10.8.0.5", "10.9.3.7", `"udp"`, 2, 120))},
			"touch_syn_rev": {touchSetJSON("touch_syn_rev", touchElem("lab1", "10.8.0.5", "10.9.3.7", `"udp"`, 1, 60))},
		},
	}
	m := &IPTablesManager{wgIface: "wg0", nft: f, bindings: map[string]ForwardRule{rule.BindingID: rule}}
	m.UseNFTTouches(time.Hour)
	var got [][]flowacct.TouchSample
	observe := func(s flowacct.CounterSnapshot) error {
		got = append(got, s.Touches)
		return nil
	}
	// no pair in the answer of List, so none is expected from it
	m.bindings = map[string]ForwardRule{}
	if err := m.WithPairCounters(context.Background(), observe); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("one sample (the idle element carries nothing): %+v", got)
	}
	s := got[0][0]
	if s.Iface != "lab1" || s.Client.String() != "10.8.0.5" || s.Dst.String() != "10.9.3.7" || s.Proto != "udp" || s.BytesOut != 3000 || s.BytesIn != 500 || s.ConnectionsOut != 2 || s.ConnectionsIn != 1 {
		t.Fatalf("sample: %+v", s)
	}
	if err := m.WithPairCounters(context.Background(), observe); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[1]) != 0 || f.resetCalls["touch_fwd"] != 1 {
		t.Fatalf("the sets are read once per interval and a delta is never handed over twice: %+v %v", got, f.resetCalls)
	}
	// the pod is shutting down: the next read ignores the interval
	m.quiesced = true
	if err := m.WithPairCounters(context.Background(), observe); err != nil || f.resetCalls["touch_fwd"] != 2 {
		t.Fatalf("final read: %v %v", err, f.resetCalls)
	}
}

// When a plan retires pairs, the touch sets are read after the gate closed, the facts go to BeforeRetire, and only then the elements of the
// pairs that are no longer in the plan are deleted (and nothing else).
func TestNFTRetireHandsTouchesOverAndDeletesOnlyOrphans(t *testing.T) {
	f := &fakeNFT{}
	m := &IPTablesManager{wgIface: "wg0", nft: f}
	m.UseNFTTouches(0)
	rule, err := forwardBinding(AccessRule{ClientName: "p1", LabName: "a", SourceCIDR: "10.8.0.5/32", DestinationCIDR: "10.9.3.0/24", LabInterface: "lab1", Action: AccessAllow})
	if err != nil {
		t.Fatal(err)
	}
	comment := "cibacct:" + rule.BindingID + ":0011223344556677"
	full := `{"nftables":[` + strings.Join([]string{
		nftSetJSON("acct_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 0, 0)),
		nftSetJSON("acct_rev", testElem("lab1", "10.9.3.0", "10.8.0.5", comment, 0, 0)),
		nftSetJSON("new_fwd", testElem("lab1", "10.8.0.5", "10.9.3.0", comment, 0, 0)),
		nftSetJSON("new_rev", testElem("lab1", "10.9.3.0", "10.8.0.5", comment, 0, 0)),
	}, ",") + `]}`
	f.lists = []string{`{"nftables":[]}`, full}
	f.resets = map[string][]string{
		"touch_fwd": {touchSetJSON("touch_fwd",
			touchElem("lab1", "10.8.0.5", "10.9.3.7", `"udp"`, 3, 3000),
			touchElem("lab1", "10.8.0.9", "10.9.3.7", `"tcp"`, 2, 200))},
		"touch_rev": {touchSetJSON("touch_rev", touchElem("lab1", "10.8.0.9", "10.9.3.7", `"tcp"`, 1, 90))},
	}
	var retired flowacct.CounterSnapshot
	m.BeforeRetire = func(s flowacct.CounterSnapshot) error {
		retired = s
		return nil
	}
	if _, err := m.ApplyForwardPlan(context.Background(), ForwardPlan{Allows: []ForwardRule{rule}}); err != nil {
		t.Fatal(err)
	}
	if len(retired.Touches) != 2 {
		t.Fatalf("both keys are handed over: %+v", retired.Touches)
	}
	var kept, orphan flowacct.TouchSample
	for _, s := range retired.Touches {
		if s.Client.String() == "10.8.0.5" {
			kept = s
		} else {
			orphan = s
		}
	}
	if kept.Subject != "p1" || kept.Lab != "a" || kept.BytesOut != 3000 || orphan.Subject != "" || orphan.BytesOut != 200 || orphan.BytesIn != 90 {
		t.Fatalf("naming and deltas: kept %+v orphan %+v", kept, orphan)
	}
	if len(f.scripts) != 2 {
		t.Fatalf("the plan and one cleanup: %d scripts", len(f.scripts))
	}
	cleanup := f.scripts[1]
	if !strings.Contains(cleanup, `delete element ip cicevpn touch_fwd { "lab1" . 10.8.0.9 . 10.9.3.7 . tcp }`) ||
		!strings.Contains(cleanup, `delete element ip cicevpn touch_rev { "lab1" . 10.8.0.9 . 10.9.3.7 . tcp }`) ||
		strings.Contains(cleanup, "10.8.0.5") {
		t.Errorf("only the elements of the pair that left are deleted, from the set that holds each:\n%s", cleanup)
	}
	if strings.Contains(cleanup, `touch_rev { "lab1" . 10.8.0.5`) || strings.Count(cleanup, "delete element") != 2 {
		t.Errorf("cleanup:\n%s", cleanup)
	}
}
