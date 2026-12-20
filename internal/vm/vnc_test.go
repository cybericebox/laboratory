package vm

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func listen(t *testing.T) (string, net.Listener) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "vnc") // a short path: the limit of a unix socket path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "v.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return sock, l
}

func TestVNCBridgeCarriesBytesBothWaysAndEndsWithTheClient(t *testing.T) {
	sock, l := listen(t)
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("RFB 003.008\n")) // the server speaks first
		b, _ := io.ReadAll(c)
		got <- b
	}()
	inR, inW := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- VNCBridge(context.Background(), sock, inR, &out) }()
	_, _ = inW.Write([]byte("RFB 003.008\n"))
	time.Sleep(50 * time.Millisecond)
	_ = inW.Close() // the participant left: the bridge ends and QEMU's end sees the close
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the bridge did not end when its input did")
	}
	if g := <-got; string(g) != "RFB 003.008\n" {
		t.Fatalf("QEMU got %q", g)
	}
	if out.String() != "RFB 003.008\n" {
		t.Fatalf("the participant got %q", out.String())
	}
}

func TestVNCBridgeEndsWhenQEMUCloses(t *testing.T) {
	sock, l := listen(t)
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	done := make(chan error, 1)
	go func() { done <- VNCBridge(context.Background(), sock, inR, io.Discard) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the bridge did not end when the socket closed")
	}
}

func TestVNCBridgeEndsWithItsContextAndFailsWithoutASocket(t *testing.T) {
	sock, l := listen(t)
	go func() {
		if c, err := l.Accept(); err == nil {
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	done := make(chan error, 1)
	go func() { done <- VNCBridge(ctx, sock, inR, io.Discard) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled bridge returned no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the bridge did not end with its context")
	}
	if err := VNCBridge(context.Background(), filepath.Join(t.TempDir(), "none.sock"), inR, io.Discard); err == nil {
		t.Fatal("no socket, no bridge")
	}
}
