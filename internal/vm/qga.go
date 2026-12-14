package vm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// delimiter is the byte the guest agent writes before the answer of guest-sync-delimited; it is not valid UTF-8, so it can never be
// part of an answer and lets the reader drop whatever an earlier, abandoned exchange left on the line.
const delimiter = 0xFF

// GuestCommand sends one guest agent command over the serial socket and returns the raw answer. It first synchronizes with
// guest-sync-delimited, so a stale answer of an earlier command is not taken for this one. An answer with an "error" member is
// returned together with ErrGuest.
func GuestCommand(ctx context.Context, socket string, command []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return GuestExchange(ctx, conn, command)
}

// ErrGuest is returned with an answer that carries an "error" member.
var ErrGuest = errors.New("the guest agent answered with an error")

// GuestExchange runs the handshake and the command on an open connection.
func GuestExchange(ctx context.Context, conn net.Conn, command []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(command, &obj); err != nil || obj["execute"] == nil {
		return nil, errors.New("the command must be a JSON object with an \"execute\" member")
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	r := bufio.NewReader(conn)

	id := time.Now().UnixNano() & 0x7fffffff
	sync := fmt.Sprintf("{\"execute\":\"guest-sync-delimited\",\"arguments\":{\"id\":%d}}\n", id)
	// a leading delimiter byte makes the agent drop a half-read request of an earlier exchange
	if _, err := conn.Write(append([]byte{delimiter}, sync...)); err != nil {
		return nil, ctxErr(ctx, err)
	}
	for {
		line, err := readAnswer(r)
		if err != nil {
			return nil, ctxErr(ctx, fmt.Errorf("waiting for the guest agent to synchronize: %w", err))
		}
		var m struct {
			Return json.Number `json:"return"`
		}
		if json.Unmarshal(line, &m) == nil && m.Return.String() == fmt.Sprint(id) {
			break
		}
	}
	if _, err := conn.Write(append(bytes.TrimSpace(command), '\n')); err != nil {
		return nil, ctxErr(ctx, err)
	}
	line, err := readAnswer(r)
	if err != nil {
		return nil, ctxErr(ctx, fmt.Errorf("waiting for the answer of the guest agent: %w", err))
	}
	var m struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(line, &m) == nil && m.Error != nil {
		return line, ErrGuest
	}
	return line, nil
}

// readAnswer reads the next non-empty line and removes the delimiter bytes in front of it.
func readAnswer(r *bufio.Reader) ([]byte, error) {
	for {
		line, err := r.ReadBytes('\n')
		for len(line) > 0 && line[0] == delimiter {
			line = line[1:]
		}
		line = bytes.TrimSpace(line)
		if len(line) > 0 && (err == nil || errors.Is(err, io.EOF)) {
			return line, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("timeout: %w", ctx.Err())
	}
	return err
}
