//go:build !linux && !windows

package guestagent

import "runtime"

func readOSInfo() map[string]string {
	return map[string]string{"id": runtime.GOOS, "name": runtime.GOOS, "machine": machine()}
}
