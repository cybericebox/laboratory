package vm

import (
	"context"
	"io"
	"net"
	"time"
)

// vncDialTimeout bounds the wait for the VNC socket of QEMU: the socket exists as soon as QEMU runs, so a longer wait means no guest.
const vncDialTimeout = 5 * time.Second

// VNCBridge copies bytes between a stream and the VNC socket of QEMU until either side ends or ctx is done. It is what `vm vnc-bridge` runs:
// the device access service starts it with an exec in the VM container (no port is opened, nothing on the pod network reaches the socket), and
// the two ends of the stream are the standard input and output of that exec. The socket has no password: the grant the service verified is
// the access control, and the socket is reachable by nobody else.
func VNCBridge(ctx context.Context, socket string, in io.Reader, out io.Writer) error {
	d := net.Dialer{Timeout: vncDialTimeout}
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); _ = conn.Close() }()
	up, down := make(chan error, 1), make(chan error, 1)
	go func() { _, err := io.Copy(conn, in); up <- err }()
	go func() { _, err := io.Copy(out, conn); down <- err }()
	// The first side to end ends the bridge: a browser that left closes the standard input, QEMU that went away closes the socket. The writer to out
	// is waited for (it ends with the socket), so nothing writes to out after the bridge returned; the reader of in may be blocked in a read of a
	// standard input nobody closes, and the process ends anyway.
	select {
	case err = <-up:
		_ = conn.Close()
		select {
		case <-down:
		case <-time.After(5 * time.Second):
		}
	case err = <-down:
		_ = conn.Close()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
