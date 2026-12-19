// Package guestagent is the small program that runs inside a full-VM device (profile vm). It listens on the second serial
// port of the guest (COM2 on Windows, /dev/ttyS1 on Linux), which the VM launcher (cmd/vm) connects to a Unix socket in the
// pod, and speaks the subset of the QEMU guest agent protocol that bootstrap and checks need: it is alive, reads and writes
// a file, and runs a command (exit code and output). The same subset is what the stock qemu-ga speaks, so the launcher's
// "/vm ga" command works with either program.
//
// The agent opens no network listener, holds no secret and runs nothing on its own: every action is a command of the host.
package guestagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

const (
	// Version is reported by guest-info.
	Version = "cybericebox-guestagent/1"

	// DefaultMaxLine is the longest command line (one JSON object) the agent accepts.
	DefaultMaxLine = 64 << 20

	// delimiter is the byte that guest-sync-delimited puts in front of its reply, and that a client sends to flush a
	// half-read line (the qemu-ga convention).
	delimiter = 0xFF

	commandSyncDelimited = "guest-sync-delimited"
	classGeneric         = "GenericError"
	classNotFound        = "CommandNotFound"
)

// Options of an Agent. The zero value is the production setting.
type Options struct {
	// Power performs guest-shutdown after the reply is sent; nil is the operating system's shutdown command.
	Power func(mode string) error
	// MaxLine is the longest accepted command line; zero is DefaultMaxLine.
	MaxLine int
	// Config applies ice-set-hostname and ice-set-network; nil is the operating system's.
	Config Configurator
}

// Agent answers the commands of one host. It keeps its running commands and open files between serial connections, so a
// host that reconnects finds the same state.
type Agent struct {
	power    func(mode string) error
	config   Configurator
	maxLine  int
	handlers map[string]handler
	execs    *execTable
	files    *fileTable
}

type handler func(args json.RawMessage) (any, error)

// Error is a failure reported to the host in the qemu-ga form {"error":{"class":...,"desc":...}}.
type Error struct {
	Class string
	Desc  string
}

func (e *Error) Error() string { return e.Class + ": " + e.Desc }

func failf(format string, a ...any) error {
	return &Error{Class: classGeneric, Desc: fmt.Sprintf(format, a...)}
}

// New returns an Agent.
func New(o Options) *Agent {
	a := &Agent{power: o.Power, config: o.Config, maxLine: o.MaxLine, execs: newExecTable(), files: newFileTable()}
	if a.config == nil {
		a.config = osConfigurator{}
	}
	if a.power == nil {
		a.power = osPower
	}
	if a.maxLine <= 0 {
		a.maxLine = DefaultMaxLine
	}
	a.handlers = map[string]handler{
		"guest-sync":         a.sync,
		commandSyncDelimited: a.sync,
		"guest-ping":         func(json.RawMessage) (any, error) { return struct{}{}, nil },
		"guest-info":         a.info,
		"guest-get-osinfo":   func(json.RawMessage) (any, error) { return readOSInfo(), nil },
		"guest-exec":         a.execs.start,
		"guest-exec-status":  a.execs.status,
		"guest-file-open":    a.files.open,
		"guest-file-read":    a.files.read,
		"guest-file-write":   a.files.write,
		"guest-file-close":   a.files.close,
		"guest-shutdown":     a.shutdown,
		CommandSetHostname:   a.setHostname,
		CommandSetNetwork:    a.setNetwork,
	}
	return a
}

type request struct {
	Execute   string          `json:"execute"`
	Arguments json.RawMessage `json:"arguments"`
	ID        json.RawMessage `json:"id,omitempty"`
}

type errorBody struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

type response struct {
	Return json.RawMessage `json:"return,omitempty"`
	Error  *errorBody      `json:"error,omitempty"`
	ID     json.RawMessage `json:"id,omitempty"`
}

// afterReply wraps a result whose side effect must happen only once the reply is on the wire (shutdown).
type afterReply struct {
	value any
	run   func()
}

var errLineTooLong = errors.New("command line too long")

// Serve reads commands from rw, one JSON object per line, and writes one reply line for each, until rw fails or ctx ends.
// A clean end of input returns nil. Closing rw is the caller's way to stop a Serve that waits for input.
func (a *Agent) Serve(ctx context.Context, rw io.ReadWriter) error {
	br := bufio.NewReaderSize(rw, 64<<10)
	for {
		line, err := readLine(br, a.maxLine)
		var out []byte
		var after func()
		switch {
		case errors.Is(err, errLineTooLong):
			out = encode(response{Error: &errorBody{Class: classGeneric, Desc: err.Error()}})
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			if ctx.Err() != nil {
				return nil
			}
			return err
		default:
			line = bytes.Trim(line, "\xff \t\r\n")
			if len(line) == 0 {
				continue
			}
			out, after = a.handle(line)
		}
		if _, werr := rw.Write(out); werr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return werr
		}
		if after != nil {
			after()
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func readLine(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > limit {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		switch {
		case err == nil:
			if tooLong {
				return nil, errLineTooLong
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

func encode(r response) []byte {
	b, err := json.Marshal(r)
	if err != nil {
		b, _ = json.Marshal(response{Error: &errorBody{Class: classGeneric, Desc: err.Error()}, ID: r.ID})
	}
	return append(b, '\n')
}

// handle runs one command line and returns the reply bytes (with the delimiter byte for guest-sync-delimited) and the
// action to run after the reply is written.
func (a *Agent) handle(line []byte) ([]byte, func()) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return encode(response{Error: &errorBody{Class: classGeneric, Desc: "invalid JSON: " + err.Error()}}), nil
	}
	resp := response{ID: req.ID}
	h, ok := a.handlers[req.Execute]
	switch {
	case req.Execute == "":
		resp.Error = &errorBody{Class: classGeneric, Desc: "invalid JSON: no \"execute\" member"}
	case !ok:
		resp.Error = &errorBody{Class: classNotFound, Desc: "The command " + req.Execute + " has not been found"}
	}
	var after func()
	if resp.Error == nil {
		v, err := h(req.Arguments)
		if ar, ok := v.(afterReply); ok {
			v, after = ar.value, ar.run
		}
		if err == nil {
			if v == nil {
				v = struct{}{}
			}
			resp.Return, err = json.Marshal(v)
		}
		if err != nil {
			resp.Return, after = nil, nil
			var ae *Error
			if errors.As(err, &ae) {
				resp.Error = &errorBody{Class: ae.Class, Desc: ae.Desc}
			} else {
				resp.Error = &errorBody{Class: classGeneric, Desc: err.Error()}
			}
		}
	}
	out := encode(resp)
	if req.Execute == commandSyncDelimited && resp.Error == nil {
		out = append([]byte{delimiter}, out...)
	}
	return out, after
}

func decodeArgs(raw json.RawMessage, into any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return failf("invalid arguments: %v", err)
	}
	return nil
}

func (a *Agent) sync(args json.RawMessage) (any, error) {
	var in struct {
		ID *int64 `json:"id"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.ID == nil {
		return nil, failf("missing argument: id")
	}
	return *in.ID, nil
}

func (a *Agent) info(json.RawMessage) (any, error) {
	type command struct {
		Name            string `json:"name"`
		Enabled         bool   `json:"enabled"`
		SuccessResponse bool   `json:"success-response"`
	}
	names := make([]string, 0, len(a.handlers))
	for n := range a.handlers {
		names = append(names, n)
	}
	sort.Strings(names)
	cmds := make([]command, 0, len(names))
	for _, n := range names {
		cmds = append(cmds, command{Name: n, Enabled: true, SuccessResponse: true})
	}
	return map[string]any{"version": Version, "supported_commands": cmds}, nil
}

func (a *Agent) shutdown(args json.RawMessage) (any, error) {
	var in struct {
		Mode string `json:"mode"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	switch in.Mode {
	case "":
		in.Mode = ModePowerdown
	case ModePowerdown, ModeHalt, ModeReboot:
	default:
		return nil, failf("invalid shutdown mode %q", in.Mode)
	}
	mode := in.Mode
	// The reply goes out first: the machine may be gone a moment after the command runs.
	return afterReply{value: struct{}{}, run: func() { _ = a.power(mode) }}, nil
}

// The modes of guest-shutdown.
const (
	ModePowerdown = "powerdown"
	ModeHalt      = "halt"
	ModeReboot    = "reboot"
)
