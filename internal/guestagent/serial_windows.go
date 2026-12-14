package guestagent

import (
	"io"
	"math"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultDevice is the second serial port of the guest (COM1 is the console).
const DefaultDevice = "COM2"

const serialBaud = 115200

// readPoll is how long a read waits for a byte before it looks at the closed flag (the port is read with a timeout, since a
// blocking read cannot be interrupted).
const readPoll = 500

type comPort struct {
	h      windows.Handle
	rmu    sync.Mutex // held while a read is in progress
	mu     sync.Mutex
	closed bool
}

// OpenSerial opens a COM port ("COM2" or a full device path) as 115200 8N1 with no flow control.
func OpenSerial(name string) (io.ReadWriteCloser, error) {
	if !strings.HasPrefix(name, `\\.\`) {
		name = `\\.\` + name
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	var dcb windows.DCB
	if err = windows.GetCommState(h, &dcb); err == nil {
		dcb.DCBlength = uint32(unsafe.Sizeof(dcb))
		dcb.BaudRate = serialBaud
		dcb.ByteSize = 8
		dcb.Parity = windows.NOPARITY
		dcb.StopBits = windows.ONESTOPBIT
		dcb.Flags = 1 // fBinary only: no parity check, no flow control, DTR and RTS off
		err = windows.SetCommState(h, &dcb)
	}
	if err == nil {
		// Return at once with the bytes there are; with none, wait readPoll ms for the first one.
		err = windows.SetCommTimeouts(h, &windows.CommTimeouts{
			ReadIntervalTimeout:        math.MaxUint32,
			ReadTotalTimeoutMultiplier: math.MaxUint32,
			ReadTotalTimeoutConstant:   readPoll,
			WriteTotalTimeoutConstant:  5000,
		})
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &comPort{h: h}, nil
}

func (c *comPort) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *comPort) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		if c.isClosed() {
			return 0, io.EOF
		}
		n, err := windows.Read(c.h, b)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (c *comPort) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if c.isClosed() {
			return total, io.ErrClosedPipe
		}
		var n uint32
		if err := windows.WriteFile(c.h, b, &n, nil); err != nil {
			return total, err
		}
		total += int(n)
		b = b[n:]
	}
	return total, nil
}

// Close stops the reader (within readPoll ms) and then closes the handle.
func (c *comPort) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return windows.CloseHandle(c.h)
}
