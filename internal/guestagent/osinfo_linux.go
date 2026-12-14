package guestagent

import (
	"os"

	"golang.org/x/sys/unix"
)

func readOSInfo() map[string]string {
	info := map[string]string{"machine": machine()}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for k, v := range osReleaseInfo(parseOSRelease(string(b))) {
			info[k] = v
		}
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		info["kernel-release"] = unix.ByteSliceToString(u.Release[:])
		info["kernel-version"] = unix.ByteSliceToString(u.Version[:])
	}
	if info["id"] == "" {
		info["id"], info["name"] = "linux", "Linux"
	}
	return info
}
