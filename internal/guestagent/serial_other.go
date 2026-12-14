//go:build !linux && !windows

package guestagent

import (
	"io"
	"os"
)

// DefaultDevice is the second serial port of a Linux guest; other systems only build the package for tests.
const DefaultDevice = "/dev/ttyS1"

// OpenSerial opens the device as a plain file.
func OpenSerial(path string) (io.ReadWriteCloser, error) {
	return os.OpenFile(path, os.O_RDWR, 0)
}
