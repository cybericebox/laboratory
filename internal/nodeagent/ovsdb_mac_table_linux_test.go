//go:build linux

package nodeagent

import (
	"testing"
	"time"

	"github.com/cybericebox/laboratory/internal/nstest"
)

// The table of learned MACs is bounded: a flow limit, the evict policy and the VNI as the eviction group.
func TestNetnsOVSBoundsTheMACTable(t *testing.T) {
	nstest.Require(t)
	m := testOVSDB(t)
	// ensureMACTable ran when the manager was made; running it again must change nothing (idempotent)
	if err := m.ensureMACTable(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		br, err := m.findBridge()
		if err != nil {
			t.Fatal(err)
		}
		if id, ok := br.FlowTables[tableMACs]; ok {
			ft := &OVSFlowTable{UUID: id}
			if err := m.client.Get(m.ctx, ft); err == nil && ft.FlowLimit != nil && *ft.FlowLimit == macTableFlowLimit &&
				ft.OverflowPolicy != nil && *ft.OverflowPolicy == macTableOverflow && len(ft.Groups) == 1 && ft.Groups[0] == macTableEvictionGroup {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("table %d has no limit: %+v", tableMACs, br.FlowTables)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
