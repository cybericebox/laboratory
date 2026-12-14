package guestagent

import (
	"strconv"

	"golang.org/x/sys/windows"
)

func readOSInfo() map[string]string {
	info := map[string]string{
		"id": "mswindows", "name": "Microsoft Windows", "pretty-name": "Microsoft Windows", "machine": machine(),
	}
	if v := windows.RtlGetVersion(); v != nil {
		major, minor, build := strconv.Itoa(int(v.MajorVersion)), strconv.Itoa(int(v.MinorVersion)), strconv.Itoa(int(v.BuildNumber))
		info["version"] = major + "." + minor + "." + build
		info["version-id"] = major + "." + minor
		info["kernel-release"] = build
		info["kernel-version"] = major + "." + minor
	}
	return info
}
