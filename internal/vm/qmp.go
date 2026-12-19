package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// QMP is a connection to the QEMU monitor.
type QMP struct {
	conn net.Conn
	dec  *json.Decoder
	enc  *json.Encoder
}

type qmpMessage struct {
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Class string `json:"class"`
		Desc  string `json:"desc"`
	} `json:"error"`
	Event string `json:"event"`
}

// DialQMP connects to the socket and negotiates capabilities.
func DialQMP(ctx context.Context, socket string) (*QMP, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	return NewQMP(ctx, conn)
}

// NewQMP runs the QMP handshake on an open connection.
func NewQMP(ctx context.Context, conn net.Conn) (*QMP, error) {
	q := &QMP{conn: conn, dec: json.NewDecoder(bufio.NewReader(conn)), enc: json.NewEncoder(conn)}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	var greeting json.RawMessage
	if err := q.dec.Decode(&greeting); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("qmp greeting: %w", err)
	}
	if _, err := q.Execute("qmp_capabilities"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return q, nil
}

// Execute sends one command and returns its "return" value; events in between are skipped.
func (q *QMP) Execute(cmd string) (json.RawMessage, error) { return q.ExecuteArgs(cmd, nil) }

// ExecuteArgs is Execute with the arguments of the command.
func (q *QMP) ExecuteArgs(cmd string, args map[string]any) (json.RawMessage, error) {
	msg := map[string]any{"execute": cmd}
	if args != nil {
		msg["arguments"] = args
	}
	if err := q.enc.Encode(msg); err != nil {
		return nil, err
	}
	for {
		var m qmpMessage
		if err := q.dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("qmp %s: %w", cmd, err)
		}
		if m.Event != "" {
			continue
		}
		if m.Error != nil {
			return nil, fmt.Errorf("qmp %s: %s: %s", cmd, m.Error.Class, m.Error.Desc)
		}
		return m.Return, nil
	}
}

// Status is the run state of the guest (query-status).
func (q *QMP) Status() (string, error) {
	raw, err := q.Execute("query-status")
	if err != nil {
		return "", err
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", err
	}
	return st.Status, nil
}

// Close closes the connection.
func (q *QMP) Close() error { return q.conn.Close() }

// Ready is "/vm ready": nil iff the guest is running.
func Ready(ctx context.Context, socket string) error {
	q, err := DialQMP(ctx, socket)
	if err != nil {
		return err
	}
	defer func() { _ = q.Close() }()
	st, err := q.Status()
	if err != nil {
		return err
	}
	if st != "running" {
		return errors.New("the guest is " + st)
	}
	return nil
}
