package ofclient

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The expected bytes below are written out by hand from struct nx_action_learn / nx_action_reg_load / nx_action_resubmit in
// nicira-ext.h, not produced by the builders.

func TestBuildActionsLearnLocalIsByteExact(t *testing.T) {
	// learn(table=3,idle_timeout=300,priority=100,OXM_OF_METADATA[],NXM_OF_ETH_DST[]=NXM_OF_ETH_SRC[],load:1->NXM_NX_REG2[],output:NXM_OF_IN_PORT[])
	want := unhex(t, `
		ffff 0050 00002320 0010 012c 0000 0064
		0000000000000000 0000 03 00 0000 0000
		0040 80000408 0000 80000408 0000
		0030 80000806 0000 80000606 0000
		2820 00000001 00010404 0000
		1010 00000002 0000`)
	got := BuildActionsLearn(Learn{IdleTimeout: 300, Priority: 100, Table: 3, Specs: []LearnSpec{
		LearnMatch(64, OxmIDMetadata(), 0, OxmIDMetadata(), 0),
		LearnMatch(48, OxmIDEthSrc(), 0, OxmIDEthDst(), 0),
		LearnLoadImm(32, 1, OxmIDReg(2), 0),
		LearnOutput(16, NxmIDInPort16(), 0),
	}})
	if !bytes.Equal(got, want) {
		t.Fatalf("learn:\n got %x\nwant %x", got, want)
	}
}

func TestBuildActionsLearnTunnelIsByteExact(t *testing.T) {
	// ... load:2->NXM_NX_REG2[],load:NXM_NX_TUN_IPV4_SRC[]->NXM_NX_REG1[]
	want := unhex(t, `
		ffff 0058 00002320 0010 012c 0000 0064
		0000000000000000 0000 03 00 0000 0000
		0040 80000408 0000 80000408 0000
		0030 80000806 0000 80000606 0000
		2820 00000002 00010404 0000
		0820 00013e04 0000 00010204 0000
		0000`) // 86 bytes of action, padded to 88
	got := BuildActionsLearn(Learn{IdleTimeout: 300, Priority: 100, Table: 3, Specs: []LearnSpec{
		LearnMatch(64, OxmIDMetadata(), 0, OxmIDMetadata(), 0),
		LearnMatch(48, OxmIDEthSrc(), 0, OxmIDEthDst(), 0),
		LearnLoadImm(32, 2, OxmIDReg(2), 0),
		LearnLoadField(32, OxmIDTunIPv4Src(), 0, OxmIDReg(1), 0),
	}})
	if !bytes.Equal(got, want) {
		t.Fatalf("learn:\n got %x\nwant %x", got, want)
	}
}

func TestBuildActionsLearnPadsToEightBytes(t *testing.T) {
	got := BuildActionsLearn(Learn{Table: 3, Specs: []LearnSpec{LearnOutput(16, NxmIDInPort16(), 0)}})
	if len(got)%8 != 0 || int(got[2])<<8|int(got[3]) != len(got) {
		t.Fatalf("length %d, field %x", len(got), got[2:4])
	}
}

func TestBuildActionsRegLoadIsByteExact(t *testing.T) {
	// load:0->NXM_NX_REG1[]  (ofs 0, 32 bits: ofs_nbits = 31)
	want := unhex(t, "ffff 0018 00002320 0007 001f 00010204 0000000000000000")
	if got := BuildActionsRegLoad(0, 32, OxmIDReg(1), 0); !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
	// load:0x12345678->NXM_NX_REG0[8..23]  (ofs 8, 16 bits: 8<<6|15 = 0x020f)
	want = unhex(t, "ffff 0018 00002320 0007 020f 00010004 0000000012345678")
	if got := BuildActionsRegLoad(8, 16, OxmIDReg(0), 0x12345678); !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestBuildActionsRegMoveAndResubmitAreByteExact(t *testing.T) {
	// move:OXM_OF_METADATA[]->NXM_NX_TUN_ID[]  (tun_id is OXM field 38)
	want := unhex(t, "ffff 0018 00002320 0006 0040 0000 0000 80000408 80004c08")
	if got := BuildActionsRegMove(64, 0, 0, OxmIDMetadata(), OxmIDTunnelID()); !bytes.Equal(got, want) {
		t.Fatalf("move: got %x want %x", got, want)
	}
	// resubmit(,5)
	want = unhex(t, "ffff 0010 00002320 000e fff8 05 000000")
	if got := BuildActionsResubmitTable(5); !bytes.Equal(got, want) {
		t.Fatalf("resubmit: got %x want %x", got, want)
	}
}

func TestOxmEthSrcMaskedAndMatchFields(t *testing.T) {
	// eth_src=00:00:00:00:00:00/01:00:00:00:00:00: header 0x8000090c (field 4, hasmask, length 12)
	want := unhex(t, "8000090c 000000000000 010000000000")
	if got := OxmEthSrcMasked([6]byte{}, [6]byte{1}); !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
	m := BuildMatchFields(OxmReg(2, 1))
	// type OXM, length 4+8, padded to 16
	if want := unhex(t, "0001 000c 00010404 00000001 00000000"); !bytes.Equal(m, want) {
		t.Fatalf("match: got %x want %x", m, want)
	}
	if got := BuildMatchFields(); !bytes.Equal(got, unhex(t, "0001 0004 00000000")) {
		t.Fatalf("empty match: %x", got)
	}
}
