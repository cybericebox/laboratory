package flowacct

import (
	"context"
	"fmt"
	"net/netip"
	"time"
)

type PairCounters struct {
	Key
	ClientCIDR                               string // ephemeral trusted endpoint; never persisted or relayed
	BindingID, Epoch                         string
	PacketsOut, PacketsIn, BytesOut, BytesIn uint64
	Attempts, LabInitiatedAttempts           uint64
}

type CounterSnapshot struct {
	Rows    []PairCounters
	At      time.Time
	Partial bool
	// Touches are the bytes exchanged with single lab addresses since the previous snapshot that carried any (the nft forwarding, which has
	// no conntrack to read them from). They are deltas, not totals, already zeroed in the kernel: the collector folds them before it looks at anything else, so the sender hands
	// them over once, whatever the callback returns.
	Touches []TouchSample
}

// DefaultTouchEvery is how often the nft forwarding reads the per-address sets (they are bigger than the pair counters).
const DefaultTouchEvery = 30 * time.Second

// TouchSample is what one client exchanged with one lab address (and protocol) since the last sample. Subject and Lab are filled by the
// reader when it knows the pair; otherwise the collector resolves them from its topology as it does for conntrack flows.
type TouchSample struct {
	Iface        string
	Client, Dst  netip.Addr
	Proto        string
	Subject, Lab string
	BytesOut     uint64 // from the client
	BytesIn      uint64 // from the lab
	// ConnectionsOut and ConnectionsIn are the TCP connections (SYN without ACK) the client and the lab started towards each other.
	ConnectionsOut, ConnectionsIn uint64
}

type CounterReader interface {
	ReadPairCounters(context.Context) (CounterSnapshot, error)
}

// PairCounterDelta never moves traffic to another identity. A raw counter
// reset yields the new value and marks a discontinuity instead of wrapping.
func PairCounterDelta(current, previous PairCounters) (PairCounters, bool, error) {
	if current.Subject == "" || current.Lab == "" || current.BindingID == "" || current.Epoch == "" {
		return PairCounters{}, true, fmt.Errorf("incomplete kernel counter identity")
	}
	if previous.Subject == "" && previous.Epoch == "" {
		return current, false, nil
	}
	if previous.Key != current.Key {
		return PairCounters{}, true, fmt.Errorf("kernel counter owner changed")
	}
	if previous.BindingID != current.BindingID || previous.Epoch != current.Epoch {
		return current, true, nil
	}
	partial := false
	difference := func(next, old uint64) uint64 {
		if next < old {
			partial = true
			return next
		}
		return next - old
	}
	d := current
	d.PacketsOut = difference(current.PacketsOut, previous.PacketsOut)
	d.PacketsIn = difference(current.PacketsIn, previous.PacketsIn)
	d.BytesOut = difference(current.BytesOut, previous.BytesOut)
	d.BytesIn = difference(current.BytesIn, previous.BytesIn)
	d.Attempts = difference(current.Attempts, previous.Attempts)
	d.LabInitiatedAttempts = difference(current.LabInitiatedAttempts, previous.LabInitiatedAttempts)
	return d, partial, nil
}
