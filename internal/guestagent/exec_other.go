//go:build !unix

package guestagent

import "os"

// exitInfo returns the exit code of a command; there are no signals.
func exitInfo(ps *os.ProcessState) (code, signal *int) {
	c := ps.ExitCode()
	return &c, nil
}
