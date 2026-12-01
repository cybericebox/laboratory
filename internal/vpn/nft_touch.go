package vpn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/cybericebox/laboratory/internal/vpn/flowacct"
)

// Per-address activity of the nft forwarding (the DeviceTouch facts). Two dynamic sets with a counter per element, filled from the packet
// path by the same chains that count the pairs, so only packets that a permission set let pass are counted:
//
//	touch_fwd   (lab interface . client . lab address . protocol), counted for what the client sends to the lab
//	touch_rev   the same key, counted for what the lab sends back to the client
//
// The key has no timeout: an element never disappears before it was read. The collector reads a set with "nft reset set", which returns
// the counters and zeroes them in one step, so the kernel only ever holds what was not yet reported: a restart of the VPN process cannot
// count anything twice, and the packets that arrive while the read runs are not lost. An element is deleted only after its pair left the
// plan and a final read was handed over.
//
// The bound: nftTouchSetSize elements per set. A pod has at most one /23 of clients (509) and a client reaches the devices of the labs it
// has a pair with, a few TCP/UDP/ICMP keys each: 2^18 = 262144 elements are 509 clients x about 170 (address, protocol) keys, at roughly
// 100 bytes an element about 26 MB per set at the very worst, far above a real group. When a set is full the kernel refuses the new key (the
// update statement breaks, the next rule of the chain still runs): the packet is forwarded and counted in the pair counters as before, only
// the new (client, address, protocol) is not counted; the reader logs it. Permission never depends on these sets.
const nftTouchSetSize = 1 << 18

// The sets, by index: 0 and 1 count bytes (client to lab, lab to client); 2 and 3 count the first packets of TCP connections (SYN without ACK)
// in the same two directions with the same keys: the connections the client started and the connections the lab started, per device.
var nftTouchSets = [4]string{"touch_fwd", "touch_rev", "touch_syn_fwd", "touch_syn_rev"}

type nftElem struct {
	Val     json.RawMessage `json:"val"`
	Comment string          `json:"comment"`
	Counter struct {
		Packets uint64 `json:"packets"`
		Bytes   uint64 `json:"bytes"`
	} `json:"counter"`
}

// nftTouchKey identifies one counted (client, lab address, protocol) of a lab interface; proto is as nft wrote it.
type nftTouchKey struct{ iface, client, dst, proto string }

type nftTouchElem struct {
	key           nftTouchKey
	text          string // the key as nft takes it back in "delete element"
	packets, size uint64
}

// parseNFTTouchSet reads the answer of "nft -j reset set" (or list set) of one touch set.
func parseNFTTouchSet(list []byte) ([]nftTouchElem, error) {
	if len(bytes.TrimSpace(list)) == 0 {
		return nil, nil
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(list, &doc); err != nil {
		return nil, fmt.Errorf("parse nft touch set: %w", err)
	}
	var out []nftTouchElem
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, raw := range item.Set.Elem {
			var w struct {
				Elem nftElem `json:"elem"`
			}
			if err := json.Unmarshal(raw, &w); err != nil {
				return nil, fmt.Errorf("unexpected nft touch element")
			}
			var v struct {
				Concat []json.RawMessage `json:"concat"`
			}
			if err := json.Unmarshal(w.Elem.Val, &v); err != nil || len(v.Concat) != 4 {
				return nil, fmt.Errorf("unexpected nft touch key")
			}
			var iface, client, dst, proto string
			for i, dstp := range []*string{&iface, &client, &dst} {
				if json.Unmarshal(v.Concat[i], dstp) != nil {
					return nil, fmt.Errorf("unexpected nft touch key")
				}
			}
			if json.Unmarshal(v.Concat[3], &proto) != nil {
				var n uint64
				if json.Unmarshal(v.Concat[3], &n) != nil {
					return nil, fmt.Errorf("unexpected nft touch protocol")
				}
				proto = strconv.FormatUint(n, 10)
			}
			if _, err := netip.ParseAddr(client); err != nil {
				return nil, fmt.Errorf("unexpected nft touch client")
			}
			if _, err := netip.ParseAddr(dst); err != nil {
				return nil, fmt.Errorf("unexpected nft touch address")
			}
			out = append(out, nftTouchElem{
				key:  nftTouchKey{iface, client, dst, proto},
				text: fmt.Sprintf("%q . %s . %s . %s", iface, client, dst, proto), packets: w.Elem.Counter.Packets, size: w.Elem.Counter.Bytes,
			})
		}
	}
	return out, nil
}

// touchPending is what was taken out of the kernel (by reset) and not yet handed to the collector: both directions of a key together.
// It is kept across a failed hand-over, so a reset read is never lost to a failure after it.
type touchPending map[nftTouchKey]*[4]uint64

// add folds the elements of one touch set (index of nftTouchSets) into the pending counts: bytes for 0 and 1, connections (packets) for 2 and 3.
func (p touchPending) add(dir int, elems []nftTouchElem) {
	for _, e := range elems {
		if e.size == 0 && e.packets == 0 {
			continue
		}
		acc := p[e.key]
		if acc == nil {
			acc = &[4]uint64{}
			p[e.key] = acc
		}
		if dir < 2 {
			acc[dir] += e.size
		} else {
			acc[dir] += e.packets
		}
	}
}

// samples turns the pending bytes into facts in a stable order; name resolves a (lab interface, client address) to the client and lab
// names when the reader knows them.
func (p touchPending) samples(name func(iface, client string) (subject, lab string)) []flowacct.TouchSample {
	out := make([]flowacct.TouchSample, 0, len(p))
	for k, acc := range p {
		client, _ := netip.ParseAddr(k.client)
		dst, _ := netip.ParseAddr(k.dst)
		s := flowacct.TouchSample{Iface: k.iface, Client: client, Dst: dst, Proto: nftProtoName(k.proto), BytesOut: acc[0], BytesIn: acc[1], ConnectionsOut: acc[2], ConnectionsIn: acc[3]}
		if name != nil {
			s.Subject, s.Lab = name(k.iface, k.client)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Iface != b.Iface {
			return a.Iface < b.Iface
		}
		if a.Client != b.Client {
			return a.Client.Less(b.Client)
		}
		if a.Dst != b.Dst {
			return a.Dst.Less(b.Dst)
		}
		return a.Proto < b.Proto
	})
	return out
}

// nftProtoName names a protocol the way the conntrack collector does.
func nftProtoName(p string) string {
	switch p {
	case "1":
		return "icmp"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "58":
		return "icmpv6"
	case "132":
		return "sctp"
	}
	return p
}

// touchWanted answers whether a key still belongs to a pair of the plan: same lab interface, same client, address inside the lab prefix.
type touchWanted map[string][]netip.Prefix

func newTouchWanted(rules []ForwardRule) touchWanted {
	w := touchWanted{}
	for _, r := range rules {
		prefix, err := netip.ParsePrefix(r.LabCIDR)
		if err != nil {
			continue
		}
		k := r.LabInterface + "|" + strings.TrimSuffix(r.ClientCIDR, "/32")
		w[k] = append(w[k], prefix)
	}
	return w
}

func (w touchWanted) has(k nftTouchKey) bool {
	dst, err := netip.ParseAddr(k.dst)
	if err != nil {
		return false
	}
	for _, p := range w[k.iface+"|"+k.client] {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

// nftTouchCleanup deletes the elements of the pairs that left the plan. Call it only after their last read was handed over.
func nftTouchCleanup(elems [4][]nftTouchElem, wanted touchWanted) string {
	var b strings.Builder
	for dir, list := range elems {
		for _, e := range list {
			if !wanted.has(e.key) {
				fmt.Fprintf(&b, "delete element ip %s %s { %s }\n", nftTable, nftTouchSets[dir], e.text)
			}
		}
	}
	return b.String()
}

// nftTouchDeclarations are the sets, created with the table and never flushed by a plan; a base script without touches empties them.
func nftTouchDeclarations(enabled bool) string {
	var b strings.Builder
	for _, set := range nftTouchSets {
		fmt.Fprintf(&b, "add set ip %s %s { type ifname . ipv4_addr . ipv4_addr . inet_proto; size %d; flags dynamic; counter; }\n", nftTable, set, nftTouchSize())
		if !enabled {
			fmt.Fprintf(&b, "flush set ip %s %s\n", nftTable, set)
		}
	}
	return b.String()
}

func nftTouchSize() int { return nftTouchSetSize }
