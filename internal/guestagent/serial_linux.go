package guestagent

import (
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// DefaultDevice is the second serial port of the guest (the first one is the console).
const DefaultDevice = "/dev/ttyS1"

// OpenSerial opens the serial device and puts it in raw mode: no echo, no line editing, no translation of bytes (the
// protocol carries the byte 0xFF). A device that is not a terminal (a pipe or a socket in a test) is used as it is.
func OpenSerial(path string) (io.ReadWriteCloser, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	sc, err := f.SyscallConn()
	if err == nil {
		var rawErr error
		err = sc.Control(func(fd uintptr) { rawErr = makeRaw(int(fd)) })
		if err == nil {
			err = rawErr
		}
	}
	if err != nil && !errors.Is(err, syscall.ENOTTY) {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func makeRaw(fd int) error {
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return err
	}
	t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON | unix.IXOFF
	t.Oflag &^= unix.OPOST
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	t.Cflag &^= unix.CSIZE | unix.PARENB | unix.CSTOPB | unix.CRTSCTS
	t.Cflag |= unix.CS8 | unix.CREAD | unix.CLOCAL
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	return unix.IoctlSetTermios(fd, unix.TCSETS, t)
}
