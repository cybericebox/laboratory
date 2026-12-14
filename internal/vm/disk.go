package vm

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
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

// Prepare validates the image's disk chain and creates the overlay when it is missing (a container restart keeps it). It returns
// the path of the top image.
func (d Disk) Prepare(ctx context.Context, cfg Config) (string, error) {
	raw, err := os.ReadFile(d.TopFile)
	if err != nil {
		return "", fmt.Errorf("the image has no disk: cannot read %s: %w", d.TopFile, err)
	}
	name, err := TopName(string(raw))
	if err != nil {
		return "", err
	}
	top := d.DiskDir + "/" + name
	if !Exists(top) {
		return "", fmt.Errorf("the disk image %q named by %s is missing", name, d.TopFile)
	}
	out, err := d.Runner.Output(ctx, "qemu-img", "info", "-U", "--backing-chain", "--output=json", top)
	if err != nil {
		return "", fmt.Errorf("the disk image %q is not usable: %w", name, err)
	}
	chain, err := ParseChain(out)
	if err != nil {
		return "", err
	}
	format, size, err := ValidateChain(chain, d.DiskDir, Exists)
	if err != nil {
		return "", err
	}
	if Exists(d.OverlayFile) {
		return top, nil
	}
	args := []string{"create", "-f", FormatQcow2, "-F", format, "-b", top, d.OverlayFile, strconv.FormatInt(OverlaySize(size, cfg.DiskSizeGi), 10)}
	if _, err := d.Runner.Output(ctx, "qemu-img", args...); err != nil {
		return "", fmt.Errorf("cannot create the overlay: %w", err)
	}
	return top, nil
}

// PrepareVars copies the OVMF variable store into the overlay volume once, so the guest's boot entries survive a reboot.
func (d Disk) PrepareVars() error {
	if Exists(d.VarsFile) {
		return nil
	}
	src, err := os.Open(d.VarsImage)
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
