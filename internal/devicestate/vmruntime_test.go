package devicestate

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/cybericebox/laboratory/internal/snapshot"
	"github.com/cybericebox/laboratory/internal/vm"
)

// fakeLauncher plays the launcher: a request (the signal) finishes a capture and moves ctl/state.
type fakeLauncher struct {
	mu      sync.Mutex
	upper   string
	state   vm.CaptureState
	answer  func(st *vm.CaptureState) // what the next capture does to the state
	signals []syscall.Signal
	onSig   func()
	silent  bool
}

func (l *fakeLauncher) put(t *testing.T, rel string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	p := filepath.Join(l.upper, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (l *fakeLauncher) Signal(_ context.Context, _ string, sig syscall.Signal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.signals = append(l.signals, sig)
	if l.onSig != nil {
		l.onSig()
	}
	if l.silent {
		return nil
	}
	l.state.Seq++
	l.state.OK, l.state.Code, l.state.Error = true, "", ""
	if l.answer != nil {
		l.answer(&l.state)
	}
	b, _ := json.Marshal(l.state)
	return os.WriteFile(filepath.Join(l.upper, vm.CaptureStateFile), b, 0o644)
}

// putOut writes files into the out directory of the launcher's writable layer.
func (l *fakeLauncher) putOut(t *testing.T, files map[string]string) {
	t.Helper()
	dir := filepath.Join(l.upper, vm.CaptureOutDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, v := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func newLauncher(t *testing.T) *fakeLauncher {
	t.Helper()
	l := &fakeLauncher{upper: t.TempDir(), state: vm.CaptureState{OK: true}}
	l.put(t, vm.CaptureStateFile, l.state)
	return l
}

func vmRuntimeOf(rt Runtime, l *fakeLauncher) *VMRuntime {
	return &VMRuntime{Runtime: rt, Signaler: l, Wait: 2 * time.Second, Poll: 2 * time.Millisecond}
}

func TestVMRuntimeInspectPodMarksTheLauncherAndUsesTheDiskImage(t *testing.T) {
	l := newLauncher(t)
	rt := &fakeRuntime{upper: l.upper}
	r := vmRuntimeOf(rt, l)
	c, err := r.InspectPod(context.Background(), PodInfo{ContainerID: "c1", VM: true, VMDisk: "reg/disk@sha256:aa"})
	if err != nil || !c.VM || c.ImageRef != "reg/disk@sha256:aa" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := r.InspectPod(context.Background(), PodInfo{ContainerID: "c1", VM: true}); err == nil {
		t.Fatal("a vm device whose pod has no disk volume is not followed")
	}
	c, err = r.InspectPod(context.Background(), PodInfo{ContainerID: "c1"})
	if err != nil || c.VM || c.ImageRef != "docker.io/library/app:1" {
		t.Fatalf("an ordinary device is left alone: %+v %v", c, err)
	}
}

func TestVMRuntimeRequestCapture(t *testing.T) {
	ctx := context.Background()
	t.Run("a launcher with no state yet is not signalled", func(t *testing.T) {
		l := &fakeLauncher{upper: t.TempDir()}
		r := vmRuntimeOf(&fakeRuntime{}, l)
		if err := r.requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper}); err != nil || len(l.signals) != 0 {
			t.Fatalf("%v %v", err, l.signals)
		}
	})
	t.Run("a request waits for a finished capture", func(t *testing.T) {
		l := newLauncher(t)
		r := vmRuntimeOf(&fakeRuntime{}, l)
		if err := r.requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper}); err != nil {
			t.Fatal(err)
		}
		if len(l.signals) != 1 || l.signals[0] != syscall.SIGUSR1 || l.state.Seq != 1 {
			t.Fatalf("%v %+v", l.signals, l.state)
		}
	})
	t.Run("while a capture runs the answer of the next one counts", func(t *testing.T) {
		l := newLauncher(t)
		l.state = vm.CaptureState{Seq: 4, Busy: true, OK: true}
		l.put(t, vm.CaptureStateFile, l.state)
		// the running capture finishes at once (seq 5, idle) and is not the answer; the request is served by seq 6 a little later
		l.onSig = func() {
			l.put(t, vm.CaptureStateFile, vm.CaptureState{Seq: 5, OK: true})
			go func() {
				time.Sleep(60 * time.Millisecond)
				l.put(t, vm.CaptureStateFile, vm.CaptureState{Seq: 6, OK: true})
			}()
		}
		l.silent = true
		r := vmRuntimeOf(&fakeRuntime{}, l)
		start := time.Now()
		if err := r.requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper}); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) < 50*time.Millisecond {
			t.Fatal("the answer of the capture that started before the request was taken for it")
		}
	})
	t.Run("the depth limit is its own error with the launcher's words", func(t *testing.T) {
		l := newLauncher(t)
		l.answer = func(st *vm.CaptureState) { st.OK, st.Code, st.Error = false, vm.CodeDepth, "the limit of 32 layers" }
		err := vmRuntimeOf(&fakeRuntime{}, l).requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper})
		if !errors.Is(err, ErrVMDepth) || err.Error() != "the limit of 32 layers" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a failure says what failed", func(t *testing.T) {
		l := newLauncher(t)
		l.answer = func(st *vm.CaptureState) { st.OK, st.Code, st.Error = false, vm.CodeFailed, "no space left" }
		err := vmRuntimeOf(&fakeRuntime{}, l).requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper})
		if err == nil || errors.Is(err, ErrVMDepth) || !strings.Contains(err.Error(), "no space left") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a disabled capture is refused before any signal", func(t *testing.T) {
		l := newLauncher(t)
		l.put(t, vm.CaptureStateFile, vm.CaptureState{Code: vm.CodeDisabled, Error: "the container restarted"})
		err := vmRuntimeOf(&fakeRuntime{}, l).requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper})
		if err == nil || len(l.signals) != 0 || !strings.Contains(err.Error(), "restarted") {
			t.Fatalf("%v %v", err, l.signals)
		}
	})
	t.Run("a launcher that never answers times out", func(t *testing.T) {
		l := newLauncher(t)
		l.silent = true
		r := vmRuntimeOf(&fakeRuntime{}, l)
		r.Wait = 40 * time.Millisecond
		err := r.requestCapture(ctx, Container{ID: "c1", UpperDir: l.upper})
		if err == nil || !strings.Contains(err.Error(), "did not save") {
			t.Fatalf("%v", err)
		}
	})
}

func vmTar(files map[string]string) []byte {
	m := map[string]string{}
	for k, v := range files {
		m[k] = v
	}
	return tarOf(m)
}

func readTar(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

func TestVMDiskLayerKeepsOnlyTheSavedDiskFiles(t *testing.T) {
	in := vmTar(map[string]string{
		"var/lib/vmcap/out/snap-0001.qcow2":      "layer1",
		"var/lib/vmcap/out/snap-0002.qcow2":      "layer2",
		"var/lib/vmcap/out/top":                  "snap-0002.qcow2\n",
		"var/lib/vmcap/out/OVMF_VARS.fd":         "vars",
		"var/lib/vmcap/out/.tmp-snap-0003.qcow2": "partial",
		"var/lib/vmcap/out/snap-0003.qcow2.tmp":  "partial",
		"var/lib/vmcap/out/evil":                 "x",
		"var/lib/vmcap/out/sub/snap-0009.qcow2":  "x",
		"var/lib/vmcap/ctl/state":                "{}",
		"var/lib/vmcap/dirty":                    "4",
		"etc/passwd":                             "root",
	})
	rc := vmDiskLayer(io.NopCloser(bytes.NewReader(in)), snapshot.NewPolicy(time.Hour, nil, 1<<20, 10))
	got := readTar(t, rc)
	_ = rc.Close()
	want := map[string]string{"snap-0001.qcow2": "layer1", "snap-0002.qcow2": "layer2", "top": "snap-0002.qcow2\n", "OVMF_VARS.fd": "vars"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestVMDiskLayerRefusals(t *testing.T) {
	pol := snapshot.NewPolicy(time.Hour, nil, 1<<20, 10).WithMaxFileSize(100)
	drain := func(in []byte) error {
		rc := vmDiskLayer(io.NopCloser(bytes.NewReader(in)), pol)
		defer func() { _ = rc.Close() }()
		_, err := io.Copy(io.Discard, rc)
		return err
	}
	// a layer over the file size limit is an error that the engine treats like the write quota, never a skipped file
	err := drain(vmTar(map[string]string{"var/lib/vmcap/out/snap-0001.qcow2": strings.Repeat("x", 101), "var/lib/vmcap/out/top": "snap-0001.qcow2"}))
	if !errors.Is(err, snapshot.ErrQuota) {
		t.Fatalf("%v", err)
	}
	// top that names a layer that is not there
	err = drain(vmTar(map[string]string{"var/lib/vmcap/out/snap-0001.qcow2": "x", "var/lib/vmcap/out/top": "snap-0002.qcow2\n"}))
	if err == nil || !strings.Contains(err.Error(), "snap-0002.qcow2") {
		t.Fatalf("%v", err)
	}
	if err := drain(vmTar(map[string]string{"var/lib/vmcap/out/top": strings.Repeat("a", 300)})); err == nil {
		t.Fatal("a long top is refused")
	}
	if err := drain(vmTar(map[string]string{"etc/passwd": "root"})); err != nil {
		t.Fatalf("a layer with no disk files is an empty layer: %v", err)
	}
}

// vmRig is the engine's rig for a vm device: the pod grows its disk image, and the runtime is the VM one over the fake.
func vmRig(t *testing.T) (*rig, *fakeLauncher, v1.Image) {
	t.Helper()
	r := newRig(t, time.Hour, 1<<20)
	l := newLauncher(t)
	l.upper = r.rt.upper
	l.put(t, vm.CaptureStateFile, l.state)
	disk, err := random.Image(1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	r.rt.images["reg/disk:1"] = disk
	r.pod.VM, r.pod.VMDisk = true, "reg/disk:1"
	r.cl.pods = []PodInfo{r.pod}
	r.e.Runtime = vmRuntimeOf(r.rt, l)
	return r, l, disk
}

func layerNames(t *testing.T, ref string) map[string]string {
	t.Helper()
	parsed, err := name.ParseReference(ref, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(parsed)
	if err != nil {
		t.Fatal(err)
	}
	layers, _ := img.Layers()
	rc, err := layers[len(layers)-1].Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	return readTar(t, rc)
}

func TestEngineVMSnapshotGrowsTheDiskImage(t *testing.T) {
	r, l, _ := vmRig(t)
	tr := r.track(t)
	if tr.c.ImageRef != "reg/disk:1" || !tr.c.VM {
		t.Fatalf("the engine follows the disk image: %+v", tr.c)
	}
	l.putOut(t, map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n"})
	if err := tr.snapshot(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(l.signals) != 1 {
		t.Fatalf("the VM was asked once: %v", l.signals)
	}
	recs, warns, _ := r.cl.snapshot()
	if len(recs) != 1 || len(warns) != 0 || recs[0].Layers != 1 {
		t.Fatalf("records %+v warns %v", recs, warns)
	}
	got := layerNames(t, recs[0].Image)
	if got["snap-0001.qcow2"] != "layer1" || got["top"] != "snap-0001.qcow2\n" || len(got) != 2 {
		t.Fatalf("the layer of the snapshot: %v", got)
	}
}

func TestEngineVMDepthLimitKeepsTheLastSnapshotAndWarns(t *testing.T) {
	r, l, _ := vmRig(t)
	l.answer = func(st *vm.CaptureState) {
		st.OK, st.Code, st.Error = false, vm.CodeDepth, "the saved state has reached 32 layers"
	}
	tr := r.track(t)
	ctx := context.Background()
	if err := tr.snapshot(ctx, true); err != nil {
		t.Fatal(err)
	}
	recs, warns, _ := r.cl.snapshot()
	if len(recs) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "reached 32 layers") {
		t.Fatalf("records %v warns %v", recs, warns)
	}
	// the same refusal is not asked for again for a while
	var def *errDeferred
	if err := tr.snapshot(ctx, true); !errors.As(err, &def) || len(l.signals) != 1 {
		t.Fatalf("held back: %v signals %v", err, l.signals)
	}
	// a required capture fails: it never acknowledges a state that was not saved
	req := captureRequest(r)
	result, err := r.e.CaptureRequired(ctx, r.pod, req)
	if err == nil || result.Result != "Failed" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestEngineVMRequiredCaptureSavesTheDiskBeforeTheFreeze(t *testing.T) {
	r, l, _ := vmRig(t)
	req := captureRequest(r)
	l.onSig = func() {
		r.rt.mu.Lock()
		held := r.rt.held
		r.rt.mu.Unlock()
		if held {
			t.Error("the VM was asked to save its disk while it was frozen")
		}
	}
	l.putOut(t, map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n"})
	result, err := r.e.CaptureRequired(context.Background(), r.pod, req)
	if err != nil || result.Result != "Succeeded" || !result.Quiesced || result.Image == "" {
		t.Fatalf("%+v %v", result, err)
	}
	if len(l.signals) != 1 {
		t.Fatalf("signals %v", l.signals)
	}
}

func TestEngineVMExitSnapshotReportsALostLastLayer(t *testing.T) {
	r, l, _ := vmRig(t)
	tr := r.track(t)
	l.put(t, vm.CaptureFinalFile, vm.CaptureState{Code: vm.CodeFailed, Error: "no space left"})
	l.putOut(t, map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n"})
	r.e.finish(context.Background(), tr)
	recs, warns, exits := r.cl.snapshot()
	if len(recs) != 0 || len(exits) != 1 || len(warns) != 1 || !strings.Contains(warns[0], "no space left") {
		t.Fatalf("records %v warns %v exits %v", recs, warns, exits)
	}
	if len(l.signals) != 0 {
		t.Fatal("an ended VM is not signalled")
	}
	if len(r.rt.freeze) != 0 && r.rt.freeze[0] {
		t.Fatal("nothing is frozen at exit")
	}
}

func TestEngineVMExitTimeout(t *testing.T) {
	e := &Engine{ExitTimeout: 7 * time.Second}
	if e.exitTimeout(PodInfo{}) != 7*time.Second || e.exitTimeout(PodInfo{VM: true}) != defaultVMExitTimeout {
		t.Fatal("a vm device has its own default")
	}
	e.VMExitTimeout = 3 * time.Minute
	if e.exitTimeout(PodInfo{VM: true}) != 3*time.Minute || e.exitTimeout(PodInfo{}) != 7*time.Second {
		t.Fatal("the vm timeout is a setting")
	}
	if (&Engine{}).exitTimeout(PodInfo{}) != defaultExitTimeout {
		t.Fatal("default")
	}
}

// Live captures of a VM are held back for MinInterval after one that made a layer; a capture that made none, a required one and the exit
// snapshot are not.
func TestVMRuntimeMinInterval(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	l := newLauncher(t)
	l.answer = func(st *vm.CaptureState) { st.Layers++ }
	rt := &fakeRuntime{upper: l.upper, diff: tarOf(nil)}
	l.putOut(t, map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n"})
	r := vmRuntimeOf(rt, l)
	r.MinInterval, r.Now = 10*time.Minute, func() time.Time { return now }
	c := Container{ID: "c1", UpperDir: l.upper, VM: true}
	pol := snapshot.NewPolicy(time.Hour, nil, 1<<20, 10)
	drain := func(rc io.ReadCloser, err error) error {
		if err == nil {
			_, _ = io.Copy(io.Discard, rc)
			_ = rc.Close()
		}
		return err
	}
	if err := drain(r.Diff(ctx, c, true, pol)); err != nil || len(l.signals) != 1 {
		t.Fatalf("the first capture is not held back: %v %v", err, l.signals)
	}
	now = now.Add(4 * time.Minute)
	var def *errDeferred
	err := drain(r.Diff(ctx, c, true, pol))
	if !errors.As(err, &def) || def.after != 6*time.Minute || len(l.signals) != 1 {
		t.Fatalf("held back for the rest of the interval: %v %v", err, l.signals)
	}
	if err := r.PrepareCapture(ctx, c); err != nil || len(l.signals) != 2 {
		t.Fatalf("a required capture is never held back: %v %v", err, l.signals)
	}
	if err := drain(r.Diff(ctx, c, false, pol)); err != nil || len(l.signals) != 2 {
		t.Fatalf("the exit snapshot asks for nothing: %v %v", err, l.signals)
	}
	now = now.Add(11 * time.Minute)
	l.answer = nil // a capture that makes no layer does not start the interval
	if err := drain(r.Diff(ctx, c, true, pol)); err != nil || len(l.signals) != 3 {
		t.Fatalf("%v %v", err, l.signals)
	}
	if err := drain(r.Diff(ctx, c, true, pol)); err != nil || len(l.signals) != 4 {
		t.Fatalf("no layer, no interval: %v %v", err, l.signals)
	}
}

// A squash leaves the layers of the image it replaced to be deleted by the layer of the snapshot: whiteouts, and none for a file that is
// part of the layer itself.
func TestVMDiskLayerDeletesTheLayersASquashReplaced(t *testing.T) {
	in := vmTar(map[string]string{
		"var/lib/vmcap/out/snap-0005.qcow2":     "squashed",
		"var/lib/vmcap/out/top":                 "snap-0005.qcow2\n",
		"var/lib/vmcap/out/superseded":          "snap-0001.qcow2\nsnap-0002.qcow2\nsnap-0005.qcow2\nevil\n../x\n",
		"var/lib/vmcap/out/snap-0006.qcow2.tmp": "partial",
	})
	rc := vmDiskLayer(io.NopCloser(bytes.NewReader(in)), snapshot.NewPolicy(time.Hour, nil, 1<<20, 10))
	got := readTar(t, rc)
	_ = rc.Close()
	want := map[string]string{"snap-0005.qcow2": "squashed", "top": "snap-0005.qcow2\n", ".wh.snap-0001.qcow2": "", ".wh.snap-0002.qcow2": ""}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (%v), want %q", k, g, ok, v)
		}
	}
}

// The output is read from the upper directory: a file replaced or added next to it, a link and a missing top change nothing or fail plainly.
func TestVMOutTarReadsOnlyTheSavedRegularFiles(t *testing.T) {
	l := newLauncher(t)
	l.putOut(t, map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n", "OVMF_VARS.fd": "vars", ".tmp-snap-0002.qcow2": "partial", "evil": "x"})
	out := filepath.Join(l.upper, vm.CaptureOutDir)
	if err := os.Symlink("/etc/passwd", filepath.Join(out, "snap-0002.qcow2")); err != nil {
		t.Fatal(err)
	}
	rc, err := vmOutTar(l.upper)
	if err != nil {
		t.Fatal(err)
	}
	layer := vmDiskLayer(rc, snapshot.NewPolicy(time.Hour, nil, 1<<20, 10))
	got := readTar(t, layer)
	_ = layer.Close()
	want := map[string]string{"snap-0001.qcow2": "layer1", "top": "snap-0001.qcow2\n", "OVMF_VARS.fd": "vars"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if err := os.Remove(filepath.Join(out, "top")); err != nil {
		t.Fatal(err)
	}
	if _, err := vmOutTar(l.upper); err == nil || !strings.Contains(err.Error(), "newest layer is missing") {
		t.Fatalf("a missing top is refused in plain words: %v", err)
	}
	if _, err := vmOutTar(t.TempDir()); err == nil || !strings.Contains(err.Error(), "output directory is missing") {
		t.Fatalf("%v", err)
	}
}

// ---- the round trip: what the launcher saves, what the node puts into the snapshot image, what the next launcher reads at /disk ----

func vmQcow2Header(backing string) []byte {
	h := make([]byte, 104)
	binary.BigEndian.PutUint32(h[0:], 0x514649fb)
	binary.BigEndian.PutUint32(h[4:], 3)
	binary.BigEndian.PutUint32(h[20:], 16)
	binary.BigEndian.PutUint64(h[24:], 1<<30)
	binary.BigEndian.PutUint32(h[100:], 104)
	h = append(h, make([]byte, 8)...) // the end of the header extensions
	if backing != "" {
		binary.BigEndian.PutUint64(h[8:], uint64(len(h)))
		binary.BigEndian.PutUint32(h[16:], uint32(len(backing)))
		h = append(h, backing...)
	}
	return h
}

// applyLayer lays a layer of an image over a directory the way a runtime does: the files at their paths, a whiteout deleting the file it names.
func applyLayer(t *testing.T, dir string, layer io.Reader) {
	t.Helper()
	tr := tar.NewReader(layer)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		base := path.Base(h.Name)
		if strings.HasPrefix(base, ".wh.") {
			_ = os.Remove(filepath.Join(dir, path.Dir(h.Name), strings.TrimPrefix(base, ".wh.")))
			continue
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, _ := io.ReadAll(tr)
		p := filepath.Join(dir, filepath.FromSlash(h.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

type infoRunner struct{}

func (infoRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "qemu-img" && len(args) > 0 && args[0] == "info" {
		return []byte(fmt.Sprintf(`{"format":%q,"virtual-size":1073741824}`, args[slices.Index(args, "-f")+1])), nil
	}
	return nil, nil
}

// The disk image of the device (disk.qcow2 and top at its root), then the layers the launcher saves: the next pod mounts the image at /disk, and the
// launcher must find top and the whole backing chain there. A squash replaces older layers by whiteouts.
func TestVMSnapshotLayerRoundTripsToWhatTheLauncherReads(t *testing.T) {
	disk := t.TempDir()
	if err := os.WriteFile(filepath.Join(disk, "disk.qcow2"), vmQcow2Header(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(disk, "top"), []byte("disk.qcow2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	save := func(files map[string]string) {
		l := newLauncher(t)
		l.putOut(t, files)
		out, err := vmOutTar(l.upper)
		if err != nil {
			t.Fatal(err)
		}
		layer := vmDiskLayer(out, snapshot.NewPolicy(time.Hour, nil, 1<<20, 10))
		applyLayer(t, disk, layer)
		_ = layer.Close()
	}
	read := func() []vm.Image {
		d := vm.Disk{Runner: infoRunner{}, TopFile: filepath.Join(disk, "top"), DiskDir: disk, OverlayFile: filepath.Join(t.TempDir(), "overlay.qcow2")}
		chain, err := d.Prepare(context.Background(), vm.Config{DiskSizeGi: 1})
		if err != nil {
			t.Fatalf("the launcher cannot read the image the node made: %v", err)
		}
		return chain
	}
	save(map[string]string{"snap-0001.qcow2": string(vmQcow2Header("disk.qcow2")), "top": "snap-0001.qcow2\n", "OVMF_VARS.fd": "vars"})
	chain := read()
	if len(chain) != 2 || filepath.Base(chain[0].Path) != "snap-0001.qcow2" || filepath.Base(chain[1].Path) != "disk.qcow2" {
		t.Fatalf("chain after the first save: %+v", chain)
	}
	if _, err := os.Stat(filepath.Join(disk, "OVMF_VARS.fd")); err != nil {
		t.Errorf("the UEFI variables are not at the root of the image: %v", err)
	}
	save(map[string]string{"snap-0002.qcow2": string(vmQcow2Header("snap-0001.qcow2")), "top": "snap-0002.qcow2\n"})
	if chain := read(); len(chain) != 3 || filepath.Base(chain[0].Path) != "snap-0002.qcow2" {
		t.Fatalf("chain after the second save: %+v", chain)
	}
	// a squash: one layer holds the whole disk, the older ones are deleted by whiteouts
	save(map[string]string{"snap-0003.qcow2": string(vmQcow2Header("")), "top": "snap-0003.qcow2\n", "superseded": "snap-0001.qcow2\nsnap-0002.qcow2\n"})
	chain = read()
	if len(chain) != 1 || filepath.Base(chain[0].Path) != "snap-0003.qcow2" {
		t.Fatalf("chain after the squash: %+v", chain)
	}
	for _, gone := range []string{"snap-0001.qcow2", "snap-0002.qcow2"} {
		if _, err := os.Stat(filepath.Join(disk, gone)); err == nil {
			t.Errorf("%s is still in the image after the squash", gone)
		}
	}
	// nothing is under a disk/ directory of the image
	if _, err := os.Stat(filepath.Join(disk, "disk")); err == nil {
		t.Error("the image has a disk/ directory: the launcher would not see its files")
	}
}
