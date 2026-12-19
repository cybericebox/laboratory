//go:build linux

package nodeagent

import (
	"errors"
	"testing"

	"github.com/ovn-org/libovsdb/ovsdb"
)

// The Connection finalizer asks for the exact row its status recorded. After a restart of the node-agent (an upgrade) the memory of the
// rows this process retired is empty; the port is gone (its Pod was deleted before the restart, the row and the kernel link with it),
// and the finalizer must still be able to finish: it was stuck on "missing owner row cannot authorize cleanup" for ever, with the Devices and the
// Lab behind it.
func TestRecordedRowOfAGonePortIsAcknowledgedAfterARestart(t *testing.T) {
	const key = "p5bce1e9ab420"
	const row = "2441ac2b-a473-40b4-a5ea-7278efe9c3af"
	newProcess := func(ports map[string]ovsdb.Row) (*NetworkAttachReconciler, *residualFabricDB) {
		db := &residualFabricDB{ports: ports, interfaces: map[string]ovsdb.Row{}}
		flows := &FlowManager{client: scopeFlowAdapterWith(t, func() map[string]uint32 { return nil }, nil), floods: map[uint]t6Flood{}}
		return &NetworkAttachReconciler{OVS: &OVSManager{client: db, ctx: t.Context(), bridge: "br-ovs"}, Flows: flows}, db
	}

	// the node-agent that wired the port is gone; this one has retired nothing
	r, db := newProcess(map[string]ovsdb.Row{})
	if err := r.DelVethWithFlowsRecorded(key, "pod", row); err != nil {
		t.Fatalf("the row the Connection recorded, with no row and no link left, must be acknowledged: %v", err)
	}
	if db.deletes != 0 {
		t.Errorf("nothing is deleted from OVS for a port that is not there: %d", db.deletes)
	}
	if err := r.DelVethWithFlowsRecorded(key, "pod", row); err != nil {
		t.Fatalf("a repeated finalizer pass is acknowledged again: %v", err)
	}
	// and a restart again
	r2, _ := newProcess(map[string]ovsdb.Row{})
	if err := r2.DelVethWithFlowsRecorded(key, "pod", row); err != nil {
		t.Fatalf("after another restart: %v", err)
	}

	// what is not recorded is not acknowledged: the same call as before the fix, and the callers that have no record. A process that
	// has not been asked through the record (r2 has: it remembers the row now) is the one to ask.
	r2, _ = newProcess(map[string]ovsdb.Row{})
	if err := r2.DelVethWithFlowsExpected(key, "pod", row); !errors.Is(err, ErrPortOwnerUnknown) {
		t.Fatalf("a row that nothing recorded and this process did not retire must not be acknowledged: %v", err)
	}
	if err := r2.DelVethWithFlowsOwned(key, "pod"); !errors.Is(err, ErrPortOwnerUnknown) {
		t.Fatalf("a cleanup that names no row cannot be acknowledged from a missing row: %v", err)
	}
	for name, call := range map[string]func() error{
		"no row": func() error { return r2.DelVethWithFlowsRecorded(key, "pod", "") },
		"no pod": func() error { return r2.DelVethWithFlowsRecorded(key, "", row) },
	} {
		if err := call(); !errors.Is(err, ErrPortOwnerUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A port that exists is never taken for gone: another row with the key (a replacement Pod wired it again) is another owner's.
func TestRecordedRowDoesNotTakeAReplacementsPort(t *testing.T) {
	const key = "p5bce1e9ab420"
	// (the fake selects by equality of the column, so the row carries the key alone; the row UUID is what differs)
	ids, _ := ovsdb.NewOvsMap(map[string]string{portKeyExternalID: key})
	db := &residualFabricDB{ports: map[string]ovsdb.Row{key: {"_uuid": ovsdb.UUID{GoUUID: "replacement-row"}, "name": key, "external_ids": ids}}, interfaces: map[string]ovsdb.Row{}}
	flows := &FlowManager{client: scopeFlowAdapterWith(t, func() map[string]uint32 { return map[string]uint32{key: 7} }, nil), floods: map[uint]t6Flood{}}
	r := &NetworkAttachReconciler{OVS: &OVSManager{client: db, ctx: t.Context(), bridge: "br-ovs"}, Flows: flows}
	if err := r.DelVethWithFlowsRecorded(key, "pod", "2441ac2b-a473-40b4-a5ea-7278efe9c3af"); !errors.Is(err, ErrPortOwnerChanged) {
		t.Fatalf("the replacement's row is not the recorded one: %v", err)
	}
	if db.deletes != 0 {
		t.Fatalf("the replacement's port was deleted: %d", db.deletes)
	}
}
