package guestagent

import (
	"runtime"
	"strings"
)

// parseOSRelease reads the KEY=value lines of /etc/os-release (values may be quoted).
func parseOSRelease(text string) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// machine is the architecture in the form uname prints.
func machine() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "386":
		return "i686"
	case "arm64":
		return "aarch64"
	}
	return runtime.GOARCH
}

// osReleaseInfo is the guest-get-osinfo answer for the keys of an os-release file.
func osReleaseInfo(rel map[string]string) map[string]string {
	info := map[string]string{}
	for key, from := range map[string]string{
		"id": "ID", "name": "NAME", "pretty-name": "PRETTY_NAME", "version": "VERSION", "version-id": "VERSION_ID",
		"variant": "VARIANT", "variant-id": "VARIANT_ID",
	} {
		if v := rel[from]; v != "" {
			info[key] = v
		}
	}
	return info
}
