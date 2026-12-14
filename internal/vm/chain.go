package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

// The formats of the disk images the launcher accepts.
const (
	FormatQcow2 = "qcow2"
	FormatRaw   = "raw"
)

// ChainEntry is one image of a backing chain, as "qemu-img info --backing-chain --output=json" prints it (top image first).
type ChainEntry struct {
	Filename        string `json:"filename"`
	Format          string `json:"format"`
	VirtualSize     int64  `json:"virtual-size"`
	BackingFilename string `json:"backing-filename"`
	FullBackingName string `json:"full-backing-filename"`
}

// ParseChain decodes the output of qemu-img info --backing-chain.
func ParseChain(out []byte) ([]ChainEntry, error) {
	var chain []ChainEntry
	if err := json.Unmarshal(out, &chain); err != nil {
		// a single image is printed as one object by older qemu-img
		var one ChainEntry
		if err2 := json.Unmarshal(out, &one); err2 != nil || one.Filename == "" {
			return nil, fmt.Errorf("cannot read the output of qemu-img info: %w", err)
		}
		chain = []ChainEntry{one}
	}
	if len(chain) == 0 {
		return nil, errors.New("qemu-img info returned no image")
	}
	return chain, nil
}

// TopName cleans the content of /disk/top: a plain relative file name inside the disk directory.
func TopName(content string) (string, error) {
	name := strings.TrimSpace(content)
	if name == "" {
		return "", errors.New("the image has no disk: /disk/top is empty")
	}
	if path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
		return "", fmt.Errorf("/disk/top must name a file inside /disk, got %q", name)
	}
	return name, nil
}

// ValidateChain checks that every image of the chain lies inside dir, that the format is qcow2 (raw only at the bottom) and that
// every backing file exists (exists reports it). It returns the top image's format and virtual size.
func ValidateChain(chain []ChainEntry, dir string, exists func(string) bool) (format string, size int64, err error) {
	if len(chain) == 0 {
		return "", 0, errors.New("the disk chain is empty")
	}
	root := path.Clean(dir) + "/"
	for i, e := range chain {
		if !strings.HasPrefix(path.Clean(e.Filename), root) {
			return "", 0, fmt.Errorf("disk image %q lies outside %s", e.Filename, dir)
		}
		last := i == len(chain)-1
		switch {
		case e.Format == FormatQcow2:
		case e.Format == FormatRaw && last:
		default:
			return "", 0, fmt.Errorf("disk image %q has format %q: qcow2 is required (raw only at the bottom of the chain)", e.Filename, e.Format)
		}
		if last && e.BackingFilename != "" {
			return "", 0, fmt.Errorf("disk image %q has a backing file that is not part of the chain", e.Filename)
		}
		if !last && e.BackingFilename == "" {
			return "", 0, fmt.Errorf("disk image %q has no backing file but the chain goes on", e.Filename)
		}
		if e.BackingFilename != "" {
			back := e.FullBackingName
			if back == "" {
				back = path.Join(path.Dir(e.Filename), e.BackingFilename)
			}
			if !strings.HasPrefix(path.Clean(back), root) {
				return "", 0, fmt.Errorf("backing file %q of %q lies outside %s: backing names must be relative", e.BackingFilename, e.Filename, dir)
			}
			if exists != nil && !exists(back) {
				return "", 0, fmt.Errorf("backing file %q of %q is missing from the image", e.BackingFilename, e.Filename)
			}
		}
	}
	return chain[0].Format, chain[0].VirtualSize, nil
}

// OverlaySize is the virtual size of the overlay in bytes: the larger of the base image and the requested size.
func OverlaySize(baseVirtual int64, diskSizeGi int) int64 {
	want := int64(diskSizeGi) << 30
	if baseVirtual > want {
		return baseVirtual
	}
	return want
}

// Exists reports whether a regular file is there.
func Exists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
