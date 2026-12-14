package guestagent

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"sync"
)

const (
	// maxCapture is the most output of one stream that guest-exec keeps; the rest is dropped and out-truncated is set.
	maxCapture = 16 << 20
	// maxTracked is the most commands the table holds (running, or finished and not yet read by guest-exec-status).
	maxTracked = 256
)

// capBuffer keeps at most limit bytes and swallows the rest, so a chatty command is never blocked on a full pipe.
type capBuffer struct {
	mu        sync.Mutex
	limit     int
	data      []byte
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if room := b.limit - len(b.data); n > room {
		p, b.truncated = p[:max(room, 0)], true
	}
	b.data = append(b.data, p...)
	return n, nil
}

type execEntry struct {
	done     bool
	code     *int
	signal   *int
	out, err *capBuffer // nil when the output is not captured
}

type execTable struct {
	mu      sync.Mutex
	entries map[int]*execEntry
}

func newExecTable() *execTable { return &execTable{entries: map[int]*execEntry{}} }

func (t *execTable) start(args json.RawMessage) (any, error) {
	var in struct {
		Path          string   `json:"path"`
		Arg           []string `json:"arg"`
		Env           []string `json:"env"`
		InputData     string   `json:"input-data"`
		CaptureOutput bool     `json:"capture-output"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Path == "" {
		return nil, failf("missing argument: path")
	}
	cmd := exec.Command(in.Path, in.Arg...)
	// The variables of the command are added to the ones the agent has (PATH among them).
	if len(in.Env) > 0 {
		cmd.Env = append(os.Environ(), in.Env...)
	}
	if in.InputData != "" {
		input, err := base64.StdEncoding.DecodeString(in.InputData)
		if err != nil {
			return nil, failf("input-data is not base64: %v", err)
		}
		cmd.Stdin = bytesReader(input)
	}
	e := &execEntry{}
	if in.CaptureOutput {
		e.out, e.err = &capBuffer{limit: maxCapture}, &capBuffer{limit: maxCapture}
		cmd.Stdout, cmd.Stderr = e.out, e.err
	}
	t.mu.Lock()
	if len(t.entries) >= maxTracked {
		t.mu.Unlock()
		return nil, failf("too many commands (%d) not collected with guest-exec-status", maxTracked)
	}
	if err := cmd.Start(); err != nil {
		t.mu.Unlock()
		return nil, failf("cannot run %s: %v", in.Path, err)
	}
	pid := cmd.Process.Pid
	t.entries[pid] = e
	t.mu.Unlock()
	go func() {
		_ = cmd.Wait()
		code, sig := exitInfo(cmd.ProcessState)
		t.mu.Lock()
		e.code, e.signal, e.done = code, sig, true
		t.mu.Unlock()
	}()
	return map[string]int{"pid": pid}, nil
}

func (t *execTable) status(args json.RawMessage) (any, error) {
	var in struct {
		Pid *int `json:"pid"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Pid == nil {
		return nil, failf("missing argument: pid")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[*in.Pid]
	if !ok {
		return nil, failf("PID %d does not exist", *in.Pid)
	}
	if !e.done {
		return map[string]any{"exited": false}, nil
	}
	delete(t.entries, *in.Pid)
	res := map[string]any{"exited": true}
	if e.code != nil {
		res["exitcode"] = *e.code
	}
	if e.signal != nil {
		res["signal"] = *e.signal
	}
	if e.out != nil {
		res["out-data"] = base64.StdEncoding.EncodeToString(e.out.data)
		res["err-data"] = base64.StdEncoding.EncodeToString(e.err.data)
		res["out-truncated"] = e.out.truncated
		res["err-truncated"] = e.err.truncated
	}
	return res, nil
}
