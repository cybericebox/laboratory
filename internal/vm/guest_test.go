package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// fakeVDAgentQEMU answers query-chardev like QEMU: the chardev "vdagent" is open while open is true.
func fakeVDAgentQEMU(t *testing.T, open *atomic.Bool) func(context.Context) (*QMP, error) {
	t.Helper()
	return func(ctx context.Context) (*QMP, error) {
		c, s := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		go func() {
			enc := json.NewEncoder(s)
			_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
			sc := bufio.NewScanner(s)
			for sc.Scan() {
				var m map[string]string
				_ = json.Unmarshal(sc.Bytes(), &m)
				if m["execute"] == "query-chardev" {
					_ = enc.Encode(map[string]any{"return": []map[string]any{
						{"label": "compat_monitor0", "filename": "x", "frontend-open": true},
						{"label": "vdagent", "filename": "qemu-vdagent", "frontend-open": open.Load()},
					}})
					continue
				}
				_ = enc.Encode(map[string]any{"return": map[string]any{}})
			}
		}()
		return NewQMP(ctx, c)
	}
}

func readGuestState(t *testing.T, file string) (GuestState, bool) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		return GuestState{}, false
	}
	var st GuestState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("the state file is not JSON: %v", err)
	}
	return st, true
}

func waitGuestState(t *testing.T, file string, ok func(GuestState) bool) GuestState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, found := readGuestState(t, file); found && ok(st) {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, _ := readGuestState(t, file)
	t.Fatalf("the state file never said it: %+v", st)
	return st
}

func TestObserveGuestWritesWhatTheGuestHasOpen(t *testing.T) {
	var open, ga atomic.Bool
	file := filepath.Join(t.TempDir(), "sub", "state.json")
	l := Launcher{
		Dial: fakeVDAgentQEMU(t, &open), GuestStateFile: file, GuestObserve: 10 * time.Millisecond, Log: func(string, ...any) {},
		Guest: GuestSetup{Send: func(_ context.Context, command []byte) ([]byte, error) {
			if string(command) != `{"execute":"guest-ping"}` {
				t.Errorf("command %s", command)
			}
			if ga.Load() {
				return []byte(`{"return":{}}`), nil
			}
			return nil, errors.New("no answer")
		}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.observeGuest(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	// at once: both absent is written, no file would mean "not known"
	first := waitGuestState(t, file, func(GuestState) bool { return true })
	if first.ClipboardAgent || first.GuestAgent || first.ObservedAt.IsZero() {
		t.Fatalf("first: %+v", first)
	}
	open.Store(true)
	st := waitGuestState(t, file, func(s GuestState) bool { return s.ClipboardAgent })
	if st.GuestAgent {
		t.Errorf("only the clipboard agent is there: %+v", st)
	}
	ga.Store(true)
	st = waitGuestState(t, file, func(s GuestState) bool { return s.GuestAgent })
	if !st.ClipboardAgent {
		t.Errorf("both are there: %+v", st)
	}
	open.Store(false) // the agent was stopped: the port is closed again
	waitGuestState(t, file, func(s GuestState) bool { return !s.ClipboardAgent && s.GuestAgent })
}

func TestObserveGuestWritesOnlyChanges(t *testing.T) {
	var open atomic.Bool
	file := filepath.Join(t.TempDir(), "state.json")
	l := Launcher{Dial: fakeVDAgentQEMU(t, &open), GuestStateFile: file, GuestObserve: 5 * time.Millisecond, Log: func(string, ...any) {},
		Guest: GuestSetup{Send: func(context.Context, []byte) ([]byte, error) { return nil, errors.New("none") }}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.observeGuest(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	first := waitGuestState(t, file, func(GuestState) bool { return true })
	time.Sleep(200 * time.Millisecond) // many rounds, nothing changed
	again, _ := readGuestState(t, file)
	if !again.ObservedAt.Equal(first.ObservedAt) {
		t.Errorf("rewritten without a change: %v then %v", first.ObservedAt, again.ObservedAt)
	}
}

func TestClipboardAgentOpenNeedsTheChardev(t *testing.T) {
	c, s := net.Pipe()
	defer func() { _ = c.Close(); _ = s.Close() }()
	go func() {
		enc := json.NewEncoder(s)
		_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
		sc := bufio.NewScanner(s)
		for sc.Scan() {
			_ = enc.Encode(map[string]any{"return": []map[string]any{{"label": "serial0", "frontend-open": true}}})
		}
	}()
	q, err := NewQMP(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ClipboardAgentOpen(q); err == nil {
		t.Fatal("a QEMU without the vdagent chardev must be an error, not \"absent\"")
	}
}
