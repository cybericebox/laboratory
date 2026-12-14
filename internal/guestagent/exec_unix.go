//go:build unix

package guestagent

import (
	"os"
	"syscall"
)

// exitInfo returns the exit code of a command that exited, or the signal that ended it.
func exitInfo(ps *os.ProcessState) (code, signal *int) {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		s := int(ws.Signal())
		return nil, &s
	}
	c := ps.ExitCode()
	return &c, nil
}
