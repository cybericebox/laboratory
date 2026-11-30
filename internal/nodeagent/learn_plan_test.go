package nodeagent

import (
	"bytes"
	"testing"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/nodeagent/ofclient"
)

func staticFlow(t *testing.T, what string) t6Flow {
	t.Helper()
	for _, f := range planStaticPipeline() {
		if f.what == what {
			return f
		}
	}
	t.Fatalf("no static flow %q", what)
	return t6Flow{}
}

func TestOnlyAnUnmanagedSwitchLearns(t *testing.T) {
	if !learnsMACs(laboratoryv1alpha1.DeviceTypeUnmanagedSwitch) || learnsMACs(laboratoryv1alpha1.DeviceTypeHub) {
		t.Fatal("a switch learns, a hub only floods")
	}
}

func TestStaticPipelineT1DefaultFloodsWithoutLearning(t *testing.T) {
	f := staticFlow(t, "t1 default (flood, no learning)")
	if f.priority != 0 || !bytes.Equal(f.ins.Actions, ofclient.BuildActionsResubmitTable(6)) {
		t.Fatalf("a VNI nobody marked (a hub) goes straight to t6: %+v", f)
	}
}

func TestStaticPipelineLearnsLocalAndTunnelSourcesOfUnicastOnly(t *testing.T) {
	local, tunnel := staticFlow(t, "t2 learn local"), staticFlow(t, "t2 learn tunnel")
	var zero [6]byte
	src := ofclient.OxmEthSrcMasked(zero, [6]byte{1})
	if local.table != tableLearn || !bytes.Contains(local.match, ofclient.OxmReg(0, originLocal)) || !bytes.Contains(local.match, src) {
		t.Fatalf("local learning matches reg0=0 and a unicast source: %x", local.match)
	}
	if tunnel.table != tableLearn || !bytes.Contains(tunnel.match, ofclient.OxmReg(0, originRemote)) || !bytes.Contains(tunnel.match, src) {
		t.Fatalf("tunnel learning matches reg0=1 and a unicast source: %x", tunnel.match)
	}
	if !bytes.Equal(local.ins.Actions, learnAction(false)) || !bytes.Equal(tunnel.ins.Actions, learnAction(true)) {
		t.Fatal("each entry carries its own learn action")
	}
	// the learned entry lives in t3 for 300 seconds and is keyed by the VNI and the destination MAC
	for _, a := range [][]byte{local.ins.Actions, tunnel.ins.Actions} {
		if a[26] != tableMACs || a[10] != 0x01 || a[11] != 0x2c {
			t.Fatalf("learn must write t3 with idle_timeout 300: table %d idle %x", a[26], a[10:12])
		}
		if !bytes.Contains(a, []byte{0x80, 0x00, 0x04, 0x08}) || !bytes.Contains(a, []byte{0x80, 0x00, 0x06, 0x06}) {
			t.Fatal("the key is metadata + eth_dst")
		}
	}
}

func TestStaticPipelineLookupAndDispatch(t *testing.T) {
	lookup := staticFlow(t, "t4 lookup")
	want := append(append(append(ofclient.BuildActionsRegLoad(0, 32, ofclient.OxmIDReg(1), 0), ofclient.BuildActionsRegLoad(0, 32, ofclient.OxmIDReg(2), 0)...),
		ofclient.BuildActionsResubmitTable(tableMACs)...), ofclient.BuildActionsResubmitTable(tableEgress)...)
	if !bytes.Equal(lookup.ins.Actions, want) {
		t.Fatalf("t4 resets reg1/reg2, looks up t3, then dispatches in t5: %x", lookup.ins.Actions)
	}
	if f := staticFlow(t, "t5 unknown → flood"); f.table != tableEgress || !bytes.Equal(f.ins.Actions, ofclient.BuildActionsResubmitTable(6)) {
		t.Fatalf("an unknown destination floods through t6: %+v", f)
	}
	if f := staticFlow(t, "t5 local (already output)"); len(f.ins.Actions) != 0 {
		t.Fatalf("a local hit was output by the learned flow, nothing more: %+v", f)
	}
	for _, f := range planStaticPipeline() {
		if f.table == 3 && f.priority != 0 {
			t.Fatalf("t3 holds nothing static but its default: %+v", f)
		}
	}
}

func TestLearnedLocalEntryOutputsToThePortSoRetiringThePortDeletesIt(t *testing.T) {
	a := learnAction(false)
	// the last spec is an output spec reading NXM_OF_IN_PORT[]
	if tail := a[len(a)-8:]; !bytes.Equal(tail, []byte{0x10, 0x10, 0, 0, 0, 2, 0, 0}) {
		t.Fatalf("local learn must end in output:NXM_OF_IN_PORT[]: %x", tail)
	}
	if bytes.Contains(learnAction(true), []byte{0x10, 0x10, 0, 0, 0, 2, 0, 0}) {
		t.Fatal("a tunnel entry names no local port")
	}
}

func TestGeneveEgressOnlyForLocalOriginAndSetsTunnelFromMetadataAndReg1(t *testing.T) {
	f := planGeneveEgress(9)
	if f.table != tableEgress || !bytes.Contains(f.match, ofclient.OxmReg(0, originLocal)) || !bytes.Contains(f.match, ofclient.OxmReg(2, lookupTunnel)) {
		t.Fatalf("local origin and a tunnel result only (a remote-origin frame is never sent back to Geneve): %x", f.match)
	}
	if outputs(f.ins.Actions, 9) != 1 {
		t.Fatal("one Geneve output")
	}
	if !bytes.Contains(f.ins.Actions, ofclient.BuildActionsRegMove(64, 0, 0, ofclient.OxmIDMetadata(), ofclient.OxmIDTunnelID())) ||
		!bytes.Contains(f.ins.Actions, ofclient.BuildActionsRegMove(32, 0, 0, ofclient.OxmIDReg(1), ofclient.OxmIDTunIPv4Dst())) {
		t.Fatal("tun_id from metadata, tun_dst from reg1")
	}
}

func TestVNILearningDispatchLearnsThenLooksUp(t *testing.T) {
	f := planVNILearning(100)
	want := append(ofclient.BuildActionsResubmitTable(tableLearn), ofclient.BuildActionsResubmitTable(tableLookup)...)
	if f.table != tableDispatch || f.priority != 100 || !bytes.Equal(f.ins.Actions, want) || !bytes.Contains(f.match, ofclient.OxmMetadata(100)) {
		t.Fatalf("%+v", f)
	}
}

func TestLimitedUnicastGoesThroughBothMeters(t *testing.T) {
	plan := planLimitedUnicast(100, 9)
	node, t5 := plan[0], plan[1]
	if node.table != geneveTable2 || node.priority <= 100 || node.ins.Meter != nodeMeterID || outputs(node.ins.Actions, 9) != 1 || !node.checked {
		t.Fatalf("t8 node meter: %+v", node)
	}
	if !bytes.Contains(node.match, ofclient.OxmMetadata(100)) || !bytes.Contains(node.match, ofclient.OxmReg(2, lookupTunnel)) {
		t.Fatal("t8 must tell unicast from flood by reg2, so the flood entry (priority 100) is not shadowed for floods")
	}
	if t5.table != tableEgress || t5.priority <= planGeneveEgress(9).priority || t5.ins.GotoTable != geneveTable1 || len(t5.ins.Actions) != 0 {
		t.Fatalf("t5 hands the unicast to the lab meter: %+v", t5)
	}
	if !bytes.Contains(t5.match, ofclient.OxmMetadata(100)) || !bytes.Contains(t5.match, ofclient.OxmReg(0, originLocal)) {
		t.Fatal("per VNI, local origin only")
	}
}
