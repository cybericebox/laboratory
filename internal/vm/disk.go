package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Disk is the pod's view of its disk volumes. Paths are fields so tests can point them at a temporary directory.
type Disk struct {
	Runner      Runner
	TopFile     string
	DiskDir     string
	OverlayFile string
	VarsFile    string
	VarsImage   string
}

// DefaultDisk is the layout of the pod.
func DefaultDisk(r Runner) Disk {
	return Disk{Runner: r, TopFile: DiskTopFile, DiskDir: DiskDir, OverlayFile: OverlayFile, VarsFile: OVMFVarsFile, VarsImage: OVMFVarsImage}
}

// Exists reports whether a regular file (not a symlink) is there.
func Exists(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

// checkFile refuses anything but a regular file whose real path (every directory on the way resolved) lies inside the disk directory:
// the image is untrusted, so a symlink in it must never lead out of /disk.
func (d Disk) checkFile(p string) error {
	rel := strings.TrimPrefix(p, d.DiskDir+"/")
	st, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("the disk image %s is missing", rel)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("the disk image %s is not a regular file (symlinks and special files are refused)", rel)
	}
	root, err := filepath.EvalSymlinks(d.DiskDir)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil || !strings.HasPrefix(resolved, filepath.Clean(root)+"/") {
		return fmt.Errorf("the disk image %s resolves outside %s", rel, d.DiskDir)
	}
	return nil
}

// Chain walks the backing chain from the named image one image at a time. Every image is checked before the next one is opened: it is a
// regular file inside the disk directory, its qcow2 header has no external data file, and its backing name is a plain relative name.
// The depth is capped. qemu-img is asked about one image only, never to follow the chain (it would follow whatever the file says).
func (d Disk) Chain(ctx context.Context, top string) ([]Image, error) {
	var chain []Image
	cur := top
	for {
		if len(chain) >= MaxChainDepth {
			return nil, fmt.Errorf("the disk chain is longer than %d images", MaxChainDepth)
		}
		full := path.Join(d.DiskDir, cur)
		if err := d.checkFile(full); err != nil {
			return nil, err
		}
		img, h, err := d.readImage(full)
		if err != nil {
			return nil, fmt.Errorf("disk image %s: %w", cur, err)
		}
		if err := d.sanity(ctx, img); err != nil {
			return nil, fmt.Errorf("disk image %s: %w", cur, err)
		}
		chain = append(chain, img)
		if h.Backing == "" {
			return chain, nil
		}
		if err := ValidBackingName(h.Backing); err != nil {
			return nil, fmt.Errorf("disk image %s: %w", cur, err)
		}
		cur = path.Join(path.Dir(cur), h.Backing)
	}
}

func (d Disk) readImage(full string) (Image, Header, error) {
	f, err := os.Open(full)
	if err != nil {
		return Image{}, Header{}, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return Image{}, Header{}, err
	}
	head := make([]byte, qcow2MaxHeader)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return Image{}, Header{}, err
	}
	h, err := ParseHeader(head[:n], func(off uint64, n uint32) ([]byte, error) {
		b := make([]byte, n)
		_, err := f.ReadAt(b, int64(off))
		return b, err
	})
	if err != nil {
		return Image{}, Header{}, err
	}
	img := Image{Path: full, Format: h.Format, VirtualSize: h.VirtualSize}
	if h.Format == FormatRaw {
		img.VirtualSize = st.Size()
		if img.VirtualSize == 0 {
			return Image{}, Header{}, errors.New("the raw image is empty")
		}
	}
	return img, h, nil
}

// sanity asks qemu-img about this one image, with its format given (never probed) and without following the backing chain.
func (d Disk) sanity(ctx context.Context, img Image) error {
	out, err := d.Runner.Output(ctx, "qemu-img", "info", "-U", "--output=json", "-f", img.Format, img.Path)
	if err != nil {
		return fmt.Errorf("not usable: %w", err)
	}
	var info struct {
		Format         string `json:"format"`
		VirtualSize    int64  `json:"virtual-size"`
		FormatSpecific struct {
			Data map[string]any `json:"data"`
		} `json:"format-specific"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("cannot read the output of qemu-img info: %w", err)
	}
	if info.Format != img.Format || info.VirtualSize <= 0 {
		return fmt.Errorf("qemu-img reports format %q, size %d", info.Format, info.VirtualSize)
	}
	if _, ok := info.FormatSpecific.Data["data-file"]; ok {
		return errors.New("an external data file is not allowed")
	}
	return nil
}

// Prepare validates the image's disk chain and creates the overlay when it is missing (a container restart keeps it). It returns the
// chain, top image first.
func (d Disk) Prepare(ctx context.Context, cfg Config) ([]Image, error) {
	if st, err := os.Lstat(d.TopFile); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("the image has no disk: %s is not a regular file", d.TopFile)
	}
	raw, err := os.ReadFile(d.TopFile)
	if err != nil {
		return nil, fmt.Errorf("the image has no disk: cannot read %s: %w", d.TopFile, err)
	}
	name, err := TopName(string(raw))
	if err != nil {
		return nil, err
	}
	chain, err := d.Chain(ctx, name)
	if err != nil {
		return nil, err
	}
	if Exists(d.OverlayFile) {
		return chain, nil
	}
	top := chain[0]
	args := []string{"create", "-f", FormatQcow2, "-F", top.Format, "-b", top.Path, d.OverlayFile, strconv.FormatInt(OverlaySize(top.VirtualSize, cfg.DiskSizeGi), 10)}
	if _, err := d.Runner.Output(ctx, "qemu-img", args...); err != nil {
		return nil, fmt.Errorf("cannot create the overlay: %w", err)
	}
	return chain, nil
}

// VarsName is the name of the UEFI variable store inside a saved state: a capture puts it next to the disk layers, and a device restored
// from the state starts from it instead of the firmware's empty store.
const VarsName = "OVMF_VARS.fd"

// PrepareVars copies the OVMF variable store into the overlay volume once, so the guest's boot entries survive a reboot. A store the
// image carries (a saved state) is the source; else the firmware's own empty one.
func (d Disk) PrepareVars() error {
	if Exists(d.VarsFile) {
		return nil
	}
	from := d.VarsImage
	if saved := path.Join(d.DiskDir, VarsName); d.checkFile(saved) == nil {
		from = saved
	}
	src, err := os.Open(from)
	if err != nil {
		return fmt.Errorf("cannot read the OVMF variables: %w", err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(d.VarsFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create the OVMF variables copy: %w", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(d.VarsFile)
		return fmt.Errorf("cannot copy the OVMF variables: %w", err)
	}
	return dst.Close()
}
