package nodeagent

import (
	"sync"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/nodeagent/ofclient"
)

// The MAC learning part of the pipeline (node-agent spec §7, REQ-NA-030..038). A frame of a switch VNI goes
//
//	t0  normalise: metadata=VNI, reg0=origin (0 local, 1 from Geneve), resubmit(,1)
//	t1  per VNI: switch → resubmit(,2), resubmit(,4); anything else (a hub, a VNI nobody marked) → resubmit(,6), no learning
//	t2  learn the source: local (reg0=0) or tunnel (reg0=1), only for a unicast source address; writes t3
//	t3  learned MACs, key (metadata, eth_dst), idle_timeout=300; a hit outputs to the port (local) or loads reg1=tun_src (tunnel)
//	t4  reset reg1/reg2, resubmit(,3), resubmit(,5)
//	t5  dispatch on reg2: 0 (unknown) → t6 flood, 1 (local, already output in t3) → nothing,
//	    2 (tunnel) → tun_id=metadata, tun_dst=reg1, output GENEVE (local origin only: a frame that came from Geneve is never sent back)
//	t6  flood per VNI (flood_plan.go)
//
// The result of a lookup is in reg2 (reg0 keeps the origin that t6 needs), the tunnel peer in reg1. A local hit outputs straight from the
// learned flow: the entry then names its port in an output action, so deleting the flows that output to a port (what retiring a port does
// in every table) also deletes every MAC learned on it, and a recycled port number cannot inherit another lab's entries.
const (
	tableDispatch = 1
	tableLearn    = 2
	tableMACs     = 3
	tableLookup   = 4
	tableEgress   = 5

	macIdleTimeoutSec = 300
	learnedPriority   = 100

	lookupUnknown = 0
	lookupLocal   = 1
	lookupTunnel  = 2

	originLocal  = 0
	originRemote = 1
)

// learnsMACs says whether a device of this type is a learning switch (a hub floods and never learns).
func learnsMACs(t laboratoryv1alpha1.DeviceType) bool {
	return t == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch
}

func learnAction(remote bool) []byte {
	specs := []ofclient.LearnSpec{
		ofclient.LearnMatch(64, ofclient.OxmIDMetadata(), 0, ofclient.OxmIDMetadata(), 0),
		ofclient.LearnMatch(48, ofclient.OxmIDEthSrc(), 0, ofclient.OxmIDEthDst(), 0),
	}
	if remote {
		specs = append(specs,
			ofclient.LearnLoadImm(32, lookupTunnel, ofclient.OxmIDReg(2), 0),
			ofclient.LearnLoadField(32, ofclient.OxmIDTunIPv4Src(), 0, ofclient.OxmIDReg(1), 0),
		)
	} else {
		specs = append(specs,
			ofclient.LearnLoadImm(32, lookupLocal, ofclient.OxmIDReg(2), 0),
			ofclient.LearnOutput(16, ofclient.NxmIDInPort16(), 0),
		)
	}
	return ofclient.BuildActionsLearn(ofclient.Learn{IdleTimeout: macIdleTimeoutSec, Priority: learnedPriority, Table: tableMACs, Specs: specs})
}

func tunnelUnicastActions(geneveNo uint32) []byte {
	var a []byte
	a = append(a, ofclient.BuildActionsRegMove(64, 0, 0, ofclient.OxmIDMetadata(), ofclient.OxmIDTunnelID())...)
	a = append(a, ofclient.BuildActionsRegMove(32, 0, 0, ofclient.OxmIDReg(1), ofclient.OxmIDTunIPv4Dst())...)
	return append(a, ofclient.BuildActionsOutput(geneveNo)...)
}

// planStaticPipeline lists the flows of tables 1 to 5 that never change: the default of t1 (flood, no learning), the two learning
// entries of t2, the lookup of t4 and the dispatcher of t5. The tunnel entry of t5 needs the Geneve port: see planGeneveEgress.
func planStaticPipeline() []t6Flow {
	var zero [6]byte
	unicastSrc := ofclient.OxmEthSrcMasked(zero, [6]byte{1}) // the group bit of the source is 0
	resubmit := ofclient.BuildActionsResubmitTable
	lookup := make([]byte, 0, 96)
	lookup = append(lookup, ofclient.BuildActionsRegLoad(0, 32, ofclient.OxmIDReg(1), 0)...)
	lookup = append(lookup, ofclient.BuildActionsRegLoad(0, 32, ofclient.OxmIDReg(2), lookupUnknown)...)
	lookup = append(lookup, resubmit(tableMACs)...)
	lookup = append(lookup, resubmit(tableEgress)...)
	empty := ofclient.BuildMatchFields()
	return []t6Flow{
		{what: "t1 default (flood, no learning)", table: tableDispatch, priority: 0, match: empty, ins: ofclient.Instructions{Actions: resubmit(6)}},
		{what: "t2 learn local", table: tableLearn, priority: 100, match: ofclient.BuildMatchFields(ofclient.OxmReg(0, originLocal), unicastSrc), ins: ofclient.Instructions{Actions: learnAction(false)}},
		{what: "t2 learn tunnel", table: tableLearn, priority: 100, match: ofclient.BuildMatchFields(ofclient.OxmReg(0, originRemote), unicastSrc), ins: ofclient.Instructions{Actions: learnAction(true)}},
		{what: "t2 default", table: tableLearn, priority: 0, match: empty},
		{what: "t3 default", table: tableMACs, priority: 0, match: empty},
		{what: "t4 lookup", table: tableLookup, priority: 0, match: empty, ins: ofclient.Instructions{Actions: lookup}},
		{what: "t5 unknown → flood", table: tableEgress, priority: 100, match: ofclient.BuildMatchFields(ofclient.OxmReg(2, lookupUnknown)), ins: ofclient.Instructions{Actions: resubmit(6)}},
		{what: "t5 local (already output)", table: tableEgress, priority: 100, match: ofclient.BuildMatchFields(ofclient.OxmReg(2, lookupLocal))},
		{what: "t5 default", table: tableEgress, priority: 0, match: empty},
	}
}

// planVNILearning is the t1 entry that makes a VNI a learning switch.
func planVNILearning(vni uint) t6Flow {
	a := make([]byte, 0, 32)
	a = append(a, ofclient.BuildActionsResubmitTable(tableLearn)...)
	a = append(a, ofclient.BuildActionsResubmitTable(tableLookup)...)
	return t6Flow{what: "t1 learning switch", table: tableDispatch, priority: 100,
		match: ofclient.BuildMatchFields(ofclient.OxmMetadata(uint64(vni))), ins: ofclient.Instructions{Actions: a}}
}

// planTunnelUnicast sends a learned unicast to its tunnel peer, and only to a peer that is in the VTEP set of the VNI: the t5 entry is made
// per allowed VTEP (match reg1 = the peer the entry was learned from) and local origin only (a frame that came from Geneve is never sent
// back into it). An entry that names any other node, one that was learned before the set changed or from a node that is no member, matches
// nothing and is dropped; so it can neither reach a node outside the lab nor bypass the meters. With no VTEP there is no flow at all.
//
// limited: the unicast goes through the lab meter (t7) and the node meter (t8), like the flood. The t8 entry comes first: t5 points at t7,
// which already exists.
func planTunnelUnicast(vni uint, vteps []uint32, geneveNo uint32, limited bool) []t6Flow {
	var plan []t6Flow
	if limited && len(vteps) > 0 {
		plan = append(plan, t6Flow{what: "t8 node meter, tunnel unicast", table: geneveTable2, priority: 110,
			match: ofclient.BuildMatchFields(ofclient.OxmMetadata(uint64(vni)), ofclient.OxmReg(2, lookupTunnel)),
			ins:   ofclient.Instructions{Meter: nodeMeterID, Actions: tunnelUnicastActions(geneveNo)}, checked: true})
	}
	for _, v := range vteps {
		match := ofclient.BuildMatchFields(ofclient.OxmMetadata(uint64(vni)), ofclient.OxmReg(0, originLocal), ofclient.OxmReg(1, v), ofclient.OxmReg(2, lookupTunnel))
		if limited {
			plan = append(plan, t6Flow{what: "t5 tunnel unicast to the meters", table: tableEgress, priority: 100, match: match,
				ins: ofclient.Instructions{GotoTable: geneveTable1}, checked: true})
		} else {
			plan = append(plan, t6Flow{what: "t5 tunnel unicast", table: tableEgress, priority: 100, match: match,
				ins: ofclient.Instructions{Actions: tunnelUnicastActions(geneveNo)}})
		}
	}
	return plan
}

// vtepSetChanged says whether two lists of remote VTEPs are not the same set. The learned MACs of a VNI are flushed when its set changes.
func vtepSetChanged(old, next []string) bool {
	seen := map[string]int{}
	for _, v := range old {
		seen[v] |= 1
	}
	for _, v := range next {
		seen[v] |= 2
	}
	for _, m := range seen {
		if m != 3 {
			return true
		}
	}
	return false
}

// The learned MACs are bounded: table 3 gets an OVSDB Flow_Table with a flow limit and the evict policy, grouped by metadata (the VNI), so
// that when the table is full OVS evicts from the VNI that has the most entries and a lab spoofing source MACs can only evict itself.
const (
	macTableFlowLimit     = 50000
	macTableOverflow      = "evict"
	macTableEvictionGroup = "metadata"
)

// portBindings remembers the VNI each OpenFlow port number is bound to in t0. The MACs learned on a port are keyed by the VNI they were
// learned in; when the number is bound to another VNI, or is a new port that reuses a number, they must go, or the new owner would
// receive the old lab's unicast.
type portBindings struct {
	mu  sync.Mutex
	vni map[uint32]uint
}

// changed says whether binding the port to vni is a new binding (a port not seen, or bound to another VNI before): the learned MACs of
// the port are to be flushed. It does not record the binding: call set once the flows are in.
func (b *portBindings) changed(no uint32, vni uint) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	old, ok := b.vni[no]
	return !ok || old != vni
}

func (b *portBindings) set(no uint32, vni uint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.vni == nil {
		b.vni = map[uint32]uint{}
	}
	b.vni[no] = vni
}

// forget drops the binding of a port number that is unbound, retired or no longer the same port.
func (b *portBindings) forget(no uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.vni, no)
}
