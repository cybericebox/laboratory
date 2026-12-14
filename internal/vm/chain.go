package vm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
)

// The formats of the disk images the launcher accepts.
const (
	FormatQcow2 = "qcow2"
	FormatRaw   = "raw"
)

// MaxChainDepth is the longest backing chain the launcher follows: the images of the device image (its base chain, and the layers a
// saved state added to it) with room for the snapshots of a run. How long a saved chain may grow is Config.SnapshotMaxDepth.
const MaxChainDepth = 128

const (
	qcow2Magic       = 0x514649fb
	qcow2MaxHeader   = 64 << 10
	extDataFile      = 0x44415441
	extBackingFormat = 0xe2792aca
	incompatExtData  = 1 << 2
	maxBackingName   = 1023
)

// Image is one image of the validated backing chain. Path is absolute and lies inside the disk directory.
type Image struct {
	Path        string
	Format      string
	VirtualSize int64
}

// Header is what the launcher reads from the first bytes of an image itself, without letting qemu-img or QEMU follow any
// reference of an untrusted file.
type Header struct {
	Format        string
	VirtualSize   int64 // qcow2 only; the size of a raw image is its file size
	Backing       string
	BackingFormat string
}

// ParseHeader reads a qcow2 header from head (the start of the file). backingAt reads n bytes at an offset of the file (the backing
// file name). A file without the qcow2 magic is raw. A qcow2 image that references anything outside itself (an external data file),
// is encrypted or uses an unknown layout is refused.
func ParseHeader(head []byte, backingAt func(off uint64, n uint32) ([]byte, error)) (Header, error) {
	if len(head) < 4 || binary.BigEndian.Uint32(head) != qcow2Magic {
		return Header{Format: FormatRaw}, nil
	}
	if len(head) < 72 {
		return Header{}, errors.New("the qcow2 header is truncated")
	}
	be := binary.BigEndian
	version := be.Uint32(head[4:])
	if version != 2 && version != 3 {
		return Header{}, fmt.Errorf("qcow2 version %d is not supported", version)
	}
	if be.Uint32(head[32:]) != 0 {
		return Header{}, errors.New("an encrypted disk image cannot be booted")
	}
	h := Header{Format: FormatQcow2, VirtualSize: int64(be.Uint64(head[24:]))}
	if h.VirtualSize <= 0 {
		return Header{}, errors.New("the qcow2 size is invalid")
	}
	extStart := 72
	if version == 3 {
		if len(head) < 104 {
			return Header{}, errors.New("the qcow2 header is truncated")
		}
		if be.Uint64(head[72:])&incompatExtData != 0 {
			return Header{}, errors.New("a disk image with an external data file is not allowed: the image must be self-contained")
		}
		extStart = int(be.Uint32(head[100:]))
		if extStart < 104 || extStart > len(head) {
			return Header{}, errors.New("the qcow2 header length is invalid")
		}
	}
	for off := extStart; ; {
		if off+8 > len(head) {
			return Header{}, errors.New("the qcow2 header extensions are truncated or too large")
		}
		typ, n := be.Uint32(head[off:]), int(be.Uint32(head[off+4:]))
		if typ == 0 {
			break
		}
		off += 8
		if n < 0 || off+n > len(head) {
			return Header{}, errors.New("the qcow2 header extensions are truncated or too large")
		}
		switch typ {
		case extDataFile:
			return Header{}, errors.New("a disk image with an external data file is not allowed: the image must be self-contained")
		case extBackingFormat:
			h.BackingFormat = string(head[off : off+n])
		}
		off += (n + 7) &^ 7
	}
	bOff, bLen := be.Uint64(head[8:]), be.Uint32(head[16:])
	if bOff != 0 && bLen != 0 {
		if bLen > maxBackingName {
			return Header{}, errors.New("the backing file name is too long")
		}
		raw, err := backingAt(bOff, bLen)
		if err != nil {
			return Header{}, fmt.Errorf("cannot read the backing file name: %w", err)
		}
		h.Backing = string(raw)
	}
	return h, nil
}

// ValidBackingName accepts only a plain relative path: no protocol prefix (nbd:, http:, json:, file:), no absolute path, no "..".
func ValidBackingName(name string) error {
	switch {
	case name == "":
		return errors.New("empty backing file name")
	case strings.ContainsAny(name, ":\\") || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return fmt.Errorf("backing file name %q is not a plain file name (protocols and special characters are refused)", name)
	case path.IsAbs(name):
		return fmt.Errorf("backing file name %q is absolute: backing names must be relative", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return fmt.Errorf("backing file name %q leaves the disk directory", name)
		}
	}
	return nil
}

// TopName cleans the content of /disk/top: a plain relative file name inside the disk directory.
func TopName(content string) (string, error) {
	name := strings.TrimSpace(content)
	if name == "" {
		return "", errors.New("the image has no disk: /disk/top is empty")
	}
	if err := ValidBackingName(name); err != nil || path.Clean(name) != name {
		return "", fmt.Errorf("/disk/top must name a file inside /disk, got %q", name)
	}
	return name, nil
}

// OverlaySize is the virtual size of the overlay in bytes: the larger of the base image and the requested size.
func OverlaySize(baseVirtual int64, diskSizeGi int) int64 {
	want := int64(diskSizeGi) << 30
	if baseVirtual > want {
		return baseVirtual
	}
	return want
}
