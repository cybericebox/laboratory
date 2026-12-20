package devicestate

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/cybericebox/laboratory/internal/snapshot"
	"github.com/cybericebox/laboratory/internal/vm"
)

// State persistence of a vm device. The guest's disk is not in the writable layer of the container: the launcher (internal/vm, capture.go)
// freezes the overlay of the guest on request and puts the frozen qcow2 layer, a name for the newest layer and the UEFI variables under
// /var/lib/vmcap/out of its own writable layer. This runtime asks for that (SIGUSR1 to the launcher, then the answer in ctl/state of the
// writable layer, which the node reads from the upper directory like everything else), and turns the files of out/ into the layer of a snapshot
// image: they are the files at the root of the image the next pod boots from (the node mounts it at /disk of the pod). The image the snapshot grows is the disk image of the pod, not the
// image of the launcher.

// ErrVMDepth says the saved state of a VM has reached the limit of disk layers: the last saved state stays and nothing newer is saved.
var ErrVMDepth = errors.New("the saved state of the VM has reached its limit of disk layers")

// vmError is a refusal or failure the launcher reports; its text is the launcher's.
type vmError struct {
	code, msg string
}

func (e *vmError) Error() string { return e.msg }

func (e *vmError) Is(target error) bool { return target == ErrVMDepth && e.code == vm.CodeDepth }

// Signaler sends a signal to the main process of a container.
type Signaler interface {
	Signal(ctx context.Context, containerID string, sig syscall.Signal) error
}

// PodInspector is a Runtime that learns more about a container from its pod (what kind of device it is).
type PodInspector interface {
	InspectPod(ctx context.Context, p PodInfo) (Container, error)
}

// CapturePreparer is a Runtime that must make a container ready for a required capture before it is frozen (a VM saves its disk first).
type CapturePreparer interface {
	PrepareCapture(ctx context.Context, c Container) error
}

// VMRuntime serves the containers of vm devices on top of a Runtime that serves the others.
type VMRuntime struct {
	Runtime
	Signaler Signaler
	// Wait is how long a request for a capture may take (170s when zero: a squash of the saved layers is the longest, and the live snapshot
	// gives up at 3 minutes); Poll is how often the answer is looked at (100ms when zero).
	Wait, Poll time.Duration
	// MinInterval is the least time between two live captures of one VM that made a layer (zero: none). Every capture is one more disk layer of
	// the chain, so a busy guest must not make one per debounce. A required capture and the exit snapshot are never held back.
	MinInterval time.Duration
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	mu   sync.Mutex
	last map[string]time.Time // the container id, and when its last layer was captured
}

func (r *VMRuntime) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// untilNext is how long a live capture of the container must still wait.
func (r *VMRuntime) untilNext(id string) time.Duration {
	if r.MinInterval <= 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.last[id]; ok {
		return at.Add(r.MinInterval).Sub(r.now())
	}
	return 0
}

func (r *VMRuntime) captured(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[string]time.Time{}
	}
	r.last[id] = r.now()
}

func (r *VMRuntime) wait() time.Duration {
	if r.Wait > 0 {
		return r.Wait
	}
	return 170 * time.Second
}

func (r *VMRuntime) poll() time.Duration {
	if r.Poll > 0 {
		return r.Poll
	}
	return 100 * time.Millisecond
}

// InspectPod is Inspect for a pod: a vm device's container is marked, and its image is the disk image of the pod.
func (r *VMRuntime) InspectPod(ctx context.Context, p PodInfo) (Container, error) {
	c, err := r.Inspect(ctx, p.ContainerID)
	if err != nil || !p.VM {
		return c, err
	}
	if p.VMDisk == "" {
		return Container{}, errors.New("the vm device has no disk image volume")
	}
	c.VM, c.ImageRef = true, p.VMDisk
	return c, nil
}

// LoadImageForPod keeps the binding of a runtime that has it.
func (r *VMRuntime) LoadImageForPod(ctx context.Context, c Container, p PodInfo) (v1.Image, error) {
	if s, ok := r.Runtime.(SourceImageRuntime); ok {
		return s.LoadImageForPod(ctx, c, p)
	}
	return r.LoadImage(ctx, c.ImageRef)
}

var errNoRequired = errors.New("the runtime cannot hold a container for a required capture")

// Quiesce, Thaw and TaskAlive are the inner runtime's: a frozen container is a paused guest, which is what a capture of the layer needs.
func (r *VMRuntime) Quiesce(ctx context.Context, c Container) (func() error, error) {
	if rr, ok := r.Runtime.(RequiredRuntime); ok {
		return rr.Quiesce(ctx, c)
	}
	return nil, errNoRequired
}

func (r *VMRuntime) Thaw(ctx context.Context, c Container) error {
	if rr, ok := r.Runtime.(RequiredRuntime); ok {
		return rr.Thaw(ctx, c)
	}
	return errNoRequired
}

func (r *VMRuntime) TaskAlive(ctx context.Context, c Container) (bool, error) {
	if rr, ok := r.Runtime.(RequiredRuntime); ok {
		return rr.TaskAlive(ctx, c)
	}
	return false, errNoRequired
}

// PrepareCapture saves the guest's disk before the container is frozen: a frozen launcher could not answer.
func (r *VMRuntime) PrepareCapture(ctx context.Context, c Container) error {
	if !c.VM {
		return nil
	}
	return r.requestCapture(ctx, c)
}

// Diff is the writable layer of the container; for a VM it is the files the launcher saved, as the files of the root of the disk image (/disk of the pod). A live VM is asked to save
// its disk first (before the freeze, never during it); a VM that has ended has saved the last layer already, and how that went is in ctl/final.
func (r *VMRuntime) Diff(ctx context.Context, c Container, freeze bool, pol snapshot.Policy) (io.ReadCloser, error) {
	if !c.VM {
		return r.Runtime.Diff(ctx, c, freeze, pol)
	}
	if freeze {
		if wait := r.untilNext(c.ID); wait > 0 {
			return nil, &errDeferred{after: wait, reason: fmt.Sprintf("the disk of a VM is saved at most every %s", r.MinInterval)}
		}
		if err := r.requestCapture(ctx, c); err != nil {
			return nil, err
		}
	} else if st, ok := readVMState(c.UpperDir, vm.CaptureFinalFile); ok && !st.OK {
		return nil, stateError("the last disk layer of the VM was not saved", st)
	}
	rc, err := vmOutTar(c.UpperDir)
	if err != nil {
		return nil, err
	}
	if rc == nil {
		// No upper directory known (not an overlay snapshot): the container runtime diffs the layer.
		if rc, err = r.Runtime.Diff(ctx, c, freeze, pol); err != nil {
			return nil, err
		}
	}
	return vmDiskLayer(rc, pol), nil
}

// vmOutTar reads the files the launcher saved straight from the upper directory of its container, as a tar of the layout rewriteVMLayer reads.
// It does not diff the whole layer through the container runtime: that walks every file of the launcher and fails the whole snapshot when
// one of them is replaced during the walk. Only regular files of the out directory are read, through os.Root; the layers first and the
// file that names the newest one last. nil, nil: there is no upper directory to read.
func vmOutTar(upper string) (io.ReadCloser, error) {
	if upper == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(upper)
	if err != nil {
		return nil, fmt.Errorf("open the layer of the VM launcher: %w", err)
	}
	rel := strings.TrimPrefix(vm.CaptureOutDir, "/")
	entries, err := fs.ReadDir(root.FS(), rel)
	if err != nil {
		_ = root.Close()
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("the VM launcher saved no disk layer (its output directory is missing)")
		}
		return nil, fmt.Errorf("read the output of the VM launcher: %w", err)
	}
	var names []string
	hasTop := false
	for _, e := range entries {
		if !e.Type().IsRegular() || !vmLayerFile.MatchString(e.Name()) {
			continue
		}
		if e.Name() == vm.CaptureTopName {
			hasTop = true
			continue
		}
		names = append(names, e.Name())
	}
	if !hasTop {
		_ = root.Close()
		return nil, errors.New("the VM launcher saved no disk layer (the file that names the newest layer is missing)")
	}
	names = append(names, vm.CaptureTopName)
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = root.Close() }()
		pw.CloseWithError(writeVMOut(root, rel, names, pw))
	}()
	return pr, nil
}

func writeVMOut(root *os.Root, rel string, names []string, w io.Writer) error {
	tw := tar.NewWriter(w)
	for _, n := range names {
		f, err := root.Open(path.Join(rel, n))
		if err != nil {
			return fmt.Errorf("open %s: %w", n, err)
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			_ = f.Close()
			return fmt.Errorf("%s is not a regular file", n)
		}
		err = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: path.Join(rel, n), Mode: 0o644, Size: fi.Size(), ModTime: fi.ModTime()})
		if err == nil {
			_, err = io.Copy(tw, io.LimitReader(f, fi.Size()))
		}
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

func stateError(prefix string, st vm.CaptureState) error {
	msg := st.Error
	if st.Code == vm.CodeDepth {
		return &vmError{code: st.Code, msg: msg}
	}
	if msg == "" {
		msg = st.Code
	}
	return &vmError{code: st.Code, msg: prefix + ": " + msg}
}

// requestCapture asks the launcher for a capture and waits for it. The request is a signal; the answer is the counter of finished captures
// in ctl/state, so an answer that was there before the request is never taken for it. A launcher that has not published a state yet (the guest
// is still starting) is not signalled: its signal handler may not be installed, and there is nothing to save.
func (r *VMRuntime) requestCapture(ctx context.Context, c Container) error {
	st, ok := readVMState(c.UpperDir, vm.CaptureStateFile)
	if !ok {
		return nil
	}
	if st.Code == vm.CodeDisabled {
		return stateError("the disk of the VM cannot be saved", st)
	}
	layersBefore := st.Layers
	target := st.Seq + 1
	if st.Busy {
		target++ // the capture that runs started before this request: the next one is for it
	}
	if err := r.Signaler.Signal(ctx, c.ID, syscall.SIGUSR1); err != nil {
		return fmt.Errorf("ask the VM to save its disk: %w", err)
	}
	deadline := time.NewTimer(r.wait())
	defer deadline.Stop()
	tick := time.NewTicker(r.poll())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("the VM did not save its disk in %s", r.wait())
		case <-tick.C:
		}
		now, ok := readVMState(c.UpperDir, vm.CaptureStateFile)
		if !ok || now.Seq < target || now.Busy {
			continue
		}
		if !now.OK {
			return stateError("the VM could not save its disk", now)
		}
		if now.Layers > layersBefore {
			r.captured(c.ID)
		}
		return nil
	}
}

// readVMState reads a state file of the launcher from the writable layer. The layer is the launcher's own file system, but it is walked
// through os.Root like every other: a link in it cannot lead the node out of it.
func readVMState(upper, rel string) (vm.CaptureState, bool) {
	var st vm.CaptureState
	root, err := os.OpenRoot(upper)
	if err != nil {
		return st, false
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(strings.TrimPrefix(rel, "/"))
	if err != nil {
		return st, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 16<<10))
	if err != nil || json.Unmarshal(b, &st) != nil {
		return vm.CaptureState{}, false
	}
	return st, true
}

// ReadVMGuestState reads what the launcher saw of the agents in the guest (vm.GuestStateFile) from the writable layer; false when the launcher
// has not written it (yet) or it is not readable.
func ReadVMGuestState(upper string) (vm.GuestState, bool) {
	var st vm.GuestState
	root, err := os.OpenRoot(upper)
	if err != nil {
		return st, false
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(strings.TrimPrefix(vm.GuestStateFile, "/"))
	if err != nil {
		return st, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4<<10))
	if err != nil || json.Unmarshal(b, &st) != nil {
		return vm.GuestState{}, false
	}
	return st, true
}

var (
	vmLayerFile = regexp.MustCompile(`^(snap-[0-9]{4,}\.qcow2|top|` + regexp.QuoteMeta(vm.VarsName) + `|` + regexp.QuoteMeta(vm.CaptureSupersededName) + `)$`)
	vmSnapFile  = regexp.MustCompile(`^snap-[0-9]{4,}\.qcow2$`)
)

// maxVMSupersededBytes bounds the list of layer files a squash replaced.
const maxVMSupersededBytes = 64 << 10

// maxVMTopBytes bounds the file that names the newest layer.
const maxVMTopBytes = 256

// vmDiskLayer turns the tar of the writable layer into the layer of a snapshot image: the files the launcher saved, at the ROOT of the image (the node
// mounts the image at /disk of the pod, so the root of the image is the /disk the launcher reads: top, snap-NNNN.qcow2, OVMF_VARS.fd) and
// nothing else (its other files, its temporary files and whatever else is in the layer are not part of the state). A layer file over the size
// limit is refused, not skipped: a chain without one of its layers is not a disk. The newest-layer name must name a layer that is there.
func vmDiskLayer(rc io.ReadCloser, pol snapshot.Policy) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(rewriteVMLayer(rc, pw, pol))
	}()
	return &pipeCloser{PipeReader: pr, inner: rc}
}

type pipeCloser struct {
	*io.PipeReader
	inner io.Closer
}

func (p *pipeCloser) Close() error {
	_ = p.PipeReader.Close()
	return p.inner.Close()
}

func rewriteVMLayer(in io.Reader, out io.Writer, pol snapshot.Policy) error {
	tr := tar.NewReader(in)
	tw := tar.NewWriter(out)
	prefix := strings.TrimPrefix(vm.CaptureOutDir, "/") + "/"
	seen := map[string]bool{}
	var superseded []string
	top := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean(h.Name)
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok || h.Typeflag != tar.TypeReg || !vmLayerFile.MatchString(rest) {
			continue
		}
		if rest == vm.CaptureSupersededName {
			if h.Size > maxVMSupersededBytes {
				return fmt.Errorf("the list of replaced disk layers is %d bytes", h.Size)
			}
			b, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(b), "\n") {
				if line = strings.TrimSpace(line); vmSnapFile.MatchString(line) {
					superseded = append(superseded, line)
				}
			}
			continue
		}
		if rest == vm.CaptureTopName && h.Size > maxVMTopBytes {
			return fmt.Errorf("the file that names the newest disk layer is %d bytes", h.Size)
		}
		if pol.MaxFileSize > 0 && h.Size > pol.MaxFileSize {
			return fmt.Errorf("%w: the disk layer %s is %d bytes, over the limit of %d bytes for one file", snapshot.ErrQuota, rest, h.Size, pol.MaxFileSize)
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: rest, Mode: 0o644, Size: h.Size, ModTime: h.ModTime}); err != nil {
			return err
		}
		if rest == vm.CaptureTopName {
			b, err := io.ReadAll(io.LimitReader(tr, maxVMTopBytes+1))
			if err != nil {
				return err
			}
			top = strings.TrimSpace(string(b))
			if _, err := tw.Write(b[:min(len(b), int(h.Size))]); err != nil {
				return err
			}
			continue
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return err
		}
		seen[rest] = true
	}
	if top != "" && !seen[top] {
		return fmt.Errorf("the newest disk layer %q is not among the saved layers", top)
	}
	// The layers a squash replaced and the image still holds are deleted by this layer, so the state is the squashed layer alone.
	for _, name := range superseded {
		if seen[name] {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: ".wh." + name, Mode: 0o644}); err != nil {
			return err
		}
	}
	return tw.Close()
}
