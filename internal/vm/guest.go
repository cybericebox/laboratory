package vm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// What the launcher knows of the agents in the guest, for the node and then for the platform. Two things are watched:
//
//   - the clipboard agent (spice-vdagent on Linux, the SPICE agent of virtio-win-guest-tools on Windows): the guest has opened the virtio serial
//     port com.redhat.spice.0 that QEMU's vdagent channel is on. QEMU says it in query-chardev: the chardev "vdagent" has frontend-open true
//     while a guest driver has the port open (the same fact as the event VSERPORT_CHANGE, but asked, so the state is known at any time and no
//     second QMP connection has to stay open: the monitor accepts one client at a time and the readiness probe uses it);
//   - our own guest agent (guest-ping on its serial socket).
//
// The launcher writes the answer to GuestStateFile when it changes. The node-state process of the node reads it from the writable layer of the
// container (like the capture state) and publishes it as Device.status.guest. The guest can fake it (it owns both ends of the port), so it is
// information for the participant's page and the platform's lab list, never a decision of the laboratory.
const (
	// GuestStateFile is the JSON of a GuestState, in the control directory of the container's own writable layer (nothing of it is in the
	// guest's reach, and the state engine does not count it as a change of the device).
	GuestStateFile = CaptureCtlDir + "/guest"

	// VDAgentChardev is the id of the vdagent chardev in QEMUArgs.
	VDAgentChardev = "vdagent"

	guestObserveInterval = 5 * time.Second
	guestPingEvery       = 3 // a guest agent ping every third round: an absent agent holds the socket for the timeout
	guestPingTimeout     = 3 * time.Second
)

// GuestState is the content of GuestStateFile.
type GuestState struct {
	// ClipboardAgent: the guest has the clipboard channel open (an agent runs in it).
	ClipboardAgent bool `json:"clipboardAgent"`
	// GuestAgent: our guest agent answers on its serial port.
	GuestAgent bool `json:"guestAgent"`
	// ObservedAt is when the launcher last saw this answer change.
	ObservedAt time.Time `json:"observedAt"`
}

// ClipboardAgentOpen asks QEMU whether the guest has the port of the clipboard agent open.
func ClipboardAgentOpen(q *QMP) (bool, error) {
	raw, err := q.Execute("query-chardev")
	if err != nil {
		return false, err
	}
	var chardevs []struct {
		Label        string `json:"label"`
		FrontendOpen bool   `json:"frontend-open"`
	}
	if err := json.Unmarshal(raw, &chardevs); err != nil {
		return false, err
	}
	for _, c := range chardevs {
		if c.Label == VDAgentChardev {
			return c.FrontendOpen, nil
		}
	}
	return false, errors.New("QEMU has no vdagent chardev")
}

// WriteGuestState replaces the file atomically.
func WriteGuestState(file string, st GuestState) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// observeGuest looks at the agents of the guest until ctx ends and writes GuestStateFile when what it sees changes (and once at the start, with
// both absent: a file that says "absent" is information, no file is "not known yet").
func (l Launcher) observeGuest(ctx context.Context) {
	file := l.GuestStateFile
	if file == "" {
		file = GuestStateFile
	}
	interval := l.GuestObserve
	if interval <= 0 {
		interval = guestObserveInterval
	}
	g := l.Guest.withDefaults()
	var cur GuestState
	written := false
	t := time.NewTicker(interval)
	defer t.Stop()
	for round := 0; ; round++ {
		next := cur
		if q, err := l.Dial(ctx); err == nil {
			if open, err := ClipboardAgentOpen(q); err == nil {
				next.ClipboardAgent = open
			}
			_ = q.Close()
		}
		if round%guestPingEvery == 0 {
			pctx, cancel := context.WithTimeout(ctx, guestPingTimeout)
			_, err := g.Send(pctx, []byte(`{"execute":"guest-ping"}`))
			cancel()
			next.GuestAgent = err == nil
		}
		if !written || next.ClipboardAgent != cur.ClipboardAgent || next.GuestAgent != cur.GuestAgent {
			next.ObservedAt = time.Now().UTC().Truncate(time.Second)
			if err := WriteGuestState(file, next); err != nil {
				l.Log("guest state: %v", err)
			} else {
				cur, written = next, true
				l.Log("guest agents: clipboard %t, guest agent %t", cur.ClipboardAgent, cur.GuestAgent)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
