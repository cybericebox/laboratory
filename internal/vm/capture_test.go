package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// capRunner is the fake qemu-img of a capture: create makes an empty overlay with its backing name, rebase rewrites the backing name of a copy.
type capRunner struct {
	*fakeRunner
	failRebase  int // the number of rebase calls that fail
	failConvert bool
}

func (r *capRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "qemu-img" && len(args) > 0 {
		switch args[0] {
		case "create":
			r.mu.Lock()
			r.calls = append(r.calls, append([]string{name}, args...))
			r.mu.Unlock()
			return nil, os.WriteFile(args[len(args)-2], qcow2(qcow2Opts{backing: args[slices.Index(args, "-b")+1]}), 0o644)
		case "convert":
			if r.failConvert {
				return nil, errors.New("convert failed")
			}
			r.mu.Lock()
			r.calls = append(r.calls, append([]string{name}, args...))
			r.mu.Unlock()
			return nil, os.WriteFile(args[len(args)-1], qcow2(qcow2Opts{backing: args[slices.Index(args, "-B")+1]}), 0o644)
		case "rebase":
			if r.failRebase > 0 {
				r.failRebase--
				return nil, errors.New("rebase failed")
			}
			file := args[len(args)-1]
			return nil, os.WriteFile(file, qcow2(qcow2Opts{backing: args[slices.Index(args, "-b")+1]}), 0o644)
		}
	}
	return r.fakeRunner.Output(ctx, name, args...)
}

// fakeMonitor is a QEMU monitor with the block node the guest writes to.
type fakeMonitor struct {
	mu     sync.Mutex
	node   string
	writes int64
	cmds   []string
	args   []map[string]any
	fail   string
}

func (m *fakeMonitor) dial(t *testing.T) func(context.Context) (*QMP, error) {
	return func(context.Context) (*QMP, error) {
		c, s := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		go func() {
			enc := json.NewEncoder(s)
			_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
			sc := bufio.NewScanner(s)
			for sc.Scan() {
				var msg struct {
					Execute   string         `json:"execute"`
					Arguments map[string]any `json:"arguments"`
				}
				_ = json.Unmarshal(sc.Bytes(), &msg)
				m.mu.Lock()
				if msg.Execute != "qmp_capabilities" && msg.Execute != "query-blockstats" {
					m.cmds = append(m.cmds, msg.Execute)
					m.args = append(m.args, msg.Arguments)
				}
				var ret any = map[string]any{}
				switch msg.Execute {
				case m.fail:
					m.mu.Unlock()
					_ = enc.Encode(map[string]any{"error": map[string]string{"class": "GenericError", "desc": "refused"}})
					continue
				case "query-blockstats":
					ret = []map[string]any{{"node-name": "other", "stats": map[string]any{"wr_operations": 99}}, {"node-name": m.node, "stats": map[string]any{"wr_operations": m.writes}}}
				case "blockdev-snapshot":
					m.node, m.writes = msg.Arguments["overlay"].(string), 0
				}
				m.mu.Unlock()
				_ = enc.Encode(map[string]any{"return": ret})
			}
		}()
		return NewQMP(context.Background(), c)
	}
}

func (m *fakeMonitor) write(n int64) {
	m.mu.Lock()
	m.writes += n
	m.mu.Unlock()
}

type capRig struct {
	c    *Capturer
	mon  *fakeMonitor
	run  *capRunner
	dir  string
	disk Disk
}

func newCapRig(t *testing.T, maxDepth int) *capRig {
	t.Helper()
	d, fr, dir := diskRig(t, goodDisk(), "top.qcow2")
	run := &capRunner{fakeRunner: fr}
	d.Runner = run
	chain, err := d.Prepare(context.Background(), Config{DiskSizeGi: 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.OverlayFile, qcow2(qcow2Opts{backing: "x"}), 0o644); err != nil {
		t.Fatal(err)
	}
	mon := &fakeMonitor{node: "overlay"}
	dirs := CaptureDirs{Out: filepath.Join(dir, "out"), Ctl: filepath.Join(dir, "ctl"), Dirty: filepath.Join(dir, "dirty"), OverlayDir: filepath.Join(dir, "overlay")}
	for _, p := range []string{dirs.Out, dirs.Ctl} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := &Capturer{Disk: d, Runner: run, Dial: mon.dial(t), Dirs: dirs, MaxDepth: maxDepth, Log: func(string, ...any) {}}
	c.Init(chain, true)
	return &capRig{c: c, mon: mon, run: run, dir: dir, disk: d}
}

func (r *capRig) out(name string) string { return filepath.Join(r.c.Dirs.Out, name) }

// guestWrites makes the guest write and the launcher see it (the dirty poll).
func (r *capRig) guestWrites(t *testing.T) {
	t.Helper()
	r.mon.write(7)
	r.c.pollDirty(context.Background())
}

func (r *capRig) header(t *testing.T, name string) Header {
	t.Helper()
	_, h, err := r.disk.readImage(r.out(name))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCaptureSavesTheFrozenLayerAndChainsTheNext(t *testing.T) {
	r := newCapRig(t, 32)
	if st := r.c.capture(context.Background(), false); !st.OK || st.Layers != 0 {
		t.Fatalf("nothing was written yet: %+v", st)
	}
	if len(r.mon.cmds) != 0 {
		t.Fatalf("nothing to freeze: %v", r.mon.cmds)
	}
	r.guestWrites(t)
	if b, _ := os.ReadFile(r.c.Dirs.Dirty); strings.TrimSpace(string(b)) != "1" {
		t.Fatalf("dirty counter %q", b)
	}
	st := r.c.capture(context.Background(), false)
	if !st.OK || st.Layers != 1 || st.Depth != 4 {
		t.Fatalf("%+v", st)
	}
	if want := []string{"blockdev-add", "blockdev-snapshot"}; !slices.Equal(r.mon.cmds, want) {
		t.Fatalf("commands %v", r.mon.cmds)
	}
	if a := r.mon.args[1]; a["node"] != "overlay" || a["overlay"] != "ovl1" {
		t.Fatalf("snapshot arguments %v", a)
	}
	if h := r.header(t, "snap-0001.qcow2"); h.Backing != "top.qcow2" || h.Format != FormatQcow2 {
		t.Fatalf("the first layer is backed by the top of the image: %+v", h)
	}
	if b, _ := os.ReadFile(r.out(CaptureTopName)); string(b) != "snap-0001.qcow2\n" {
		t.Fatalf("top %q", b)
	}
	// the next one is backed by the first, and the frozen file is the previous overlay
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); !st.OK || st.Layers != 2 {
		t.Fatalf("%+v", st)
	}
	if h := r.header(t, "snap-0002.qcow2"); h.Backing != "snap-0001.qcow2" {
		t.Fatalf("%+v", h)
	}
	if a := r.mon.args[len(r.mon.args)-1]; a["node"] != "ovl1" || a["overlay"] != "ovl2" {
		t.Fatalf("snapshot arguments %v", a)
	}
	if ents, _ := os.ReadDir(r.c.Dirs.Out); len(ents) != 3 {
		t.Fatalf("only the two layers and top are left, got %v", ents)
	}
}

func TestCaptureRefusesPastTheDepthLimit(t *testing.T) {
	r := newCapRig(t, 4) // the image chain has 3 images: one capture fits
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); !st.OK {
		t.Fatalf("%+v", st)
	}
	r.guestWrites(t)
	n := len(r.mon.cmds)
	st := r.c.capture(context.Background(), false)
	if st.OK || st.Code != CodeDepth || !strings.Contains(st.Error, "limit of 4") {
		t.Fatalf("%+v", st)
	}
	if len(r.mon.cmds) != n || Exists(r.out("snap-0002.qcow2")) {
		t.Fatal("a refused capture freezes nothing and saves nothing")
	}
	if b, _ := os.ReadFile(r.out(CaptureTopName)); string(b) != "snap-0001.qcow2\n" {
		t.Fatalf("the last good state stays: %q", b)
	}
}

// A capture that froze the overlay but could not save the layer must not lose it: the next capture saves it first.
func TestCaptureKeepsAFrozenLayerThatCouldNotBeSaved(t *testing.T) {
	r := newCapRig(t, 32)
	r.guestWrites(t)
	r.run.failRebase = 1
	st := r.c.capture(context.Background(), false)
	if st.OK || st.Code != CodeFailed {
		t.Fatalf("%+v", st)
	}
	if Exists(r.out("snap-0001.qcow2")) || Exists(r.out(CaptureTopName)) {
		t.Fatal("nothing of a failed save is visible")
	}
	if ents, _ := os.ReadDir(r.c.Dirs.Out); len(ents) != 0 {
		t.Fatalf("the temporary file is removed: %v", ents)
	}
	r.guestWrites(t)
	st = r.c.capture(context.Background(), false)
	if !st.OK || st.Layers != 2 {
		t.Fatalf("%+v", st)
	}
	if r.header(t, "snap-0001.qcow2").Backing != "top.qcow2" || r.header(t, "snap-0002.qcow2").Backing != "snap-0001.qcow2" {
		t.Fatal("the chain skipped a layer")
	}
}

func TestCaptureFailsCleanlyWhenQEMURefuses(t *testing.T) {
	r := newCapRig(t, 32)
	r.guestWrites(t)
	r.mon.fail = "blockdev-snapshot"
	st := r.c.capture(context.Background(), false)
	if st.OK || st.Code != CodeFailed {
		t.Fatalf("%+v", st)
	}
	if Exists(filepath.Join(r.dir, "overlay", "ovl1.qcow2")) {
		t.Fatal("the unused overlay is removed")
	}
	// nothing was frozen, so the same overlay is still the top and the next capture works
	r.mon.fail = ""
	st = r.c.capture(context.Background(), false)
	if !st.OK || st.Layers != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestFinalCaptureSavesTheOverlayAfterTheGuestStopped(t *testing.T) {
	r := newCapRig(t, 32)
	r.guestWrites(t) // also measures the empty overlay
	st := r.c.Final(context.Background())
	if !st.OK || st.Layers != 1 {
		t.Fatalf("%+v", st)
	}
	if len(r.mon.cmds) != 0 {
		t.Fatalf("QEMU is gone: no monitor commands, got %v", r.mon.cmds)
	}
	var fin CaptureState
	b, err := os.ReadFile(filepath.Join(r.c.Dirs.Ctl, "final"))
	if err != nil || json.Unmarshal(b, &fin) != nil || !fin.OK || fin.Seq == 0 {
		t.Fatalf("final %q %v", b, err)
	}
	if r.header(t, "snap-0001.qcow2").Backing != "top.qcow2" {
		t.Fatal("backing")
	}
}

func TestFinalCaptureOfAnUntouchedOverlaySavesNothing(t *testing.T) {
	r := newCapRig(t, 32)
	r.c.pollDirty(context.Background())
	if st := r.c.Final(context.Background()); !st.OK || st.Layers != 0 || Exists(r.out(CaptureTopName)) {
		t.Fatalf("%+v", st)
	}
}

func TestFinalCaptureAtTheDepthLimitKeepsTheLastState(t *testing.T) {
	r := newCapRig(t, 3)
	r.guestWrites(t)
	st := r.c.Final(context.Background())
	if st.OK || st.Code != CodeDepth {
		t.Fatalf("%+v", st)
	}
	var fin CaptureState
	b, _ := os.ReadFile(filepath.Join(r.c.Dirs.Ctl, "final"))
	if json.Unmarshal(b, &fin) != nil || fin.Code != CodeDepth {
		t.Fatalf("final %s", b)
	}
}

func TestCaptureIsDisabledAfterAContainerRestart(t *testing.T) {
	r := newCapRig(t, 32)
	chain, _ := r.disk.Chain(context.Background(), "top.qcow2")
	r.c.Init(chain, false)
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); st.OK || st.Code != CodeDisabled {
		t.Fatalf("%+v", st)
	}
}

// A device restored from a saved state: the image has the layers, and the new ones continue the numbering and are backed by the top.
func TestCaptureContinuesARestoredChain(t *testing.T) {
	files := goodDisk()
	files["snap-0003.qcow2"] = qcow2(qcow2Opts{backing: "top.qcow2"})
	d, fr, dir := diskRig(t, files, "snap-0003.qcow2")
	run := &capRunner{fakeRunner: fr}
	d.Runner = run
	chain, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1})
	if err != nil || len(chain) != 4 {
		t.Fatal(chain, err)
	}
	mon := &fakeMonitor{node: "overlay", writes: 3}
	dirs := CaptureDirs{Out: filepath.Join(dir, "out"), Ctl: filepath.Join(dir, "ctl"), Dirty: filepath.Join(dir, "dirty"), OverlayDir: filepath.Join(dir, "overlay")}
	_ = os.MkdirAll(dirs.Out, 0o755)
	_ = os.MkdirAll(dirs.Ctl, 0o755)
	c := &Capturer{Disk: d, Runner: run, Dial: mon.dial(t), Dirs: dirs, MaxDepth: 32, Log: func(string, ...any) {}}
	c.Init(chain, true)
	c.pollDirty(context.Background())
	if st := c.capture(context.Background(), false); !st.OK || st.Depth != 5 {
		t.Fatalf("%+v", st)
	}
	_, h, err := d.readImage(filepath.Join(dirs.Out, "snap-0004.qcow2"))
	if err != nil || h.Backing != "snap-0003.qcow2" {
		t.Fatalf("%+v %v", h, err)
	}
}

func TestCaptureSavesTheUEFIVariablesWhenTheyChange(t *testing.T) {
	r := newCapRig(t, 32)
	r.c.Vars = true
	if err := os.WriteFile(r.disk.VarsFile, []byte("vars-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); !st.OK {
		t.Fatalf("%+v", st)
	}
	if b, _ := os.ReadFile(r.out(VarsName)); string(b) != "vars-1" {
		t.Fatalf("vars %q", b)
	}
	if err := os.Remove(r.out(VarsName)); err != nil {
		t.Fatal(err)
	}
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); !st.OK {
		t.Fatalf("%+v", st)
	}
	if Exists(r.out(VarsName)) {
		t.Fatal("unchanged variables are not saved again")
	}
}

func TestPrepareVarsPrefersTheSavedStore(t *testing.T) {
	files := goodDisk()
	files[VarsName] = []byte("saved")
	d, _, _ := diskRig(t, files, "top.qcow2")
	if err := os.WriteFile(d.VarsImage, []byte("empty"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.PrepareVars(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(d.VarsFile); string(b) != "saved" {
		t.Fatalf("%q", b)
	}
}

func waitState(t *testing.T, ctl string, ok func(CaptureState) bool) CaptureState {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var st CaptureState
		if b, err := os.ReadFile(filepath.Join(ctl, "state")); err == nil && json.Unmarshal(b, &st) == nil && ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatal("the state never reached what the test waits for")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The loop publishes its state once the monitor answers, serves a request with one more finished capture, and counts it.
func TestCaptureLoopAnswersRequests(t *testing.T) {
	r := newCapRig(t, 32)
	ctx, cancel := context.WithCancel(context.Background())
	requests := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { r.c.Run(ctx, requests); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitState(t, r.c.Dirs.Ctl, func(s CaptureState) bool { return s.OK && s.Seq == 0 && !s.Busy })
	r.mon.write(5)
	requests <- struct{}{}
	st := waitState(t, r.c.Dirs.Ctl, func(s CaptureState) bool { return s.Seq == 1 && !s.Busy })
	if !st.OK || st.Layers != 1 || !Exists(r.out("snap-0001.qcow2")) {
		t.Fatalf("%+v", st)
	}
}

func TestConfigSnapshotSettings(t *testing.T) {
	c, err := ConfigFromEnv(env(baseEnv()))
	if err != nil || c.Persist || c.SnapshotMaxDepth != DefaultSnapshotMaxDepth {
		t.Fatalf("%+v %v", c, err)
	}
	m := baseEnv()
	m["VM_SNAPSHOT"], m["VM_SNAPSHOT_MAX_DEPTH"] = "true", "40"
	if c, err := ConfigFromEnv(env(m)); err != nil || !c.Persist || c.SnapshotMaxDepth != 40 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []map[string]string{{"VM_SNAPSHOT": "yes"}, {"VM_SNAPSHOT_MAX_DEPTH": "1"}, {"VM_SNAPSHOT_MAX_DEPTH": "1000"}, {"VM_SNAPSHOT_MAX_DEPTH": "x"}} {
		m := baseEnv()
		for k, v := range bad {
			m[k] = v
		}
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// The launcher saves the last layer after the guest has stopped and says so in ctl/final, before the pod ends.
func TestLauncherFinalCaptureAfterTheGuestStops(t *testing.T) {
	l, r, p, started, _ := launcherRig(t, true, false)
	dir := t.TempDir()
	dirs := CaptureDirs{Out: filepath.Join(dir, "out"), Ctl: filepath.Join(dir, "ctl"), Dirty: filepath.Join(dir, "dirty"), OverlayDir: dir}
	l.Capture = &Capturer{Disk: l.Disk, Runner: r, Dial: l.Dial, Dirs: dirs, MaxDepth: 32, Log: func(string, ...any) {}}
	l.Requests = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	<-started
	cancel()
	p.done <- nil // the guest powers down
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var fin CaptureState
	b, err := os.ReadFile(filepath.Join(dirs.Ctl, "final"))
	if err != nil || json.Unmarshal(b, &fin) != nil || !fin.OK {
		t.Fatalf("final %q %v", b, err)
	}
}

// At the depth limit the saved layers are squashed into one layer backed by the base, and the layers it replaces are gone from out/.
func TestCaptureSquashesAtTheDepthLimit(t *testing.T) {
	r := newCapRig(t, 5) // the image chain has 3 images: two captures fit
	for i := 0; i < 2; i++ {
		r.guestWrites(t)
		if st := r.c.capture(context.Background(), false); !st.OK {
			t.Fatalf("%d: %+v", i, st)
		}
	}
	r.guestWrites(t)
	st := r.c.capture(context.Background(), false)
	if !st.OK || st.Layers != 1 || st.Depth != 4 {
		t.Fatalf("squash: %+v", st)
	}
	var conv []string
	for _, c := range r.run.calls {
		if len(c) > 1 && c[1] == "convert" {
			conv = c
		}
	}
	if !slices.Contains(conv, "-U") || !slices.Contains(conv, "-B") || conv[slices.Index(conv, "-B")+1] != "top.qcow2" || conv[slices.Index(conv, "-f")+1] != "qcow2" {
		t.Fatalf("convert: %v", conv)
	}
	if src := conv[len(conv)-2]; src != filepath.Join(r.dir, "overlay", "ovl2.qcow2") {
		t.Fatalf("the squash reads the newest frozen layer, got %s", src)
	}
	if h := r.header(t, "snap-0003.qcow2"); h.Backing != "top.qcow2" {
		t.Fatalf("the squashed layer is backed by the base: %+v", h)
	}
	if Exists(r.out("snap-0001.qcow2")) || Exists(r.out("snap-0002.qcow2")) {
		t.Fatal("the layers it replaced are deleted")
	}
	if b, _ := os.ReadFile(r.out(CaptureTopName)); string(b) != "snap-0003.qcow2\n" {
		t.Fatalf("top %q", b)
	}
	// the chain goes on from the squashed layer
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); !st.OK || st.Layers != 2 || st.Depth != 5 {
		t.Fatalf("%+v", st)
	}
	if h := r.header(t, "snap-0004.qcow2"); h.Backing != "snap-0003.qcow2" {
		t.Fatalf("%+v", h)
	}
}

// The layers of a restored state are replaced too: the image holds them, so the layer of the snapshot has to delete them.
func TestCaptureSquashListsTheRestoredLayersItReplaces(t *testing.T) {
	files := goodDisk()
	files["snap-0001.qcow2"] = qcow2(qcow2Opts{backing: "top.qcow2"})
	files["snap-0002.qcow2"] = qcow2(qcow2Opts{backing: "snap-0001.qcow2"})
	d, fr, dir := diskRig(t, files, "snap-0002.qcow2")
	run := &capRunner{fakeRunner: fr}
	d.Runner = run
	chain, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1})
	if err != nil || len(chain) != 5 {
		t.Fatal(chain, err)
	}
	mon := &fakeMonitor{node: "overlay", writes: 3}
	dirs := CaptureDirs{Out: filepath.Join(dir, "out"), Ctl: filepath.Join(dir, "ctl"), Dirty: filepath.Join(dir, "dirty"), OverlayDir: filepath.Join(dir, "overlay")}
	_ = os.MkdirAll(dirs.Out, 0o755)
	_ = os.MkdirAll(dirs.Ctl, 0o755)
	c := &Capturer{Disk: d, Runner: run, Dial: mon.dial(t), Dirs: dirs, MaxDepth: 5, Log: func(string, ...any) {}}
	c.Init(chain, true)
	c.pollDirty(context.Background())
	st := c.capture(context.Background(), false)
	if !st.OK || st.Depth != 4 {
		t.Fatalf("%+v", st)
	}
	b, _ := os.ReadFile(filepath.Join(dirs.Out, CaptureSupersededName))
	if string(b) != "snap-0002.qcow2\nsnap-0001.qcow2\n" {
		t.Fatalf("superseded %q", b)
	}
	if _, h, err := d.readImage(filepath.Join(dirs.Out, "snap-0003.qcow2")); err != nil || h.Backing != "top.qcow2" {
		t.Fatalf("%+v %v", h, err)
	}
}

// A failed squash keeps everything as it was; the frozen layer is kept for the next capture.
func TestCaptureSquashFailureKeepsTheState(t *testing.T) {
	r := newCapRig(t, 4) // 3 images: a squash would leave no room (3+2 > 4) -> refused, not attempted
	r.guestWrites(t)
	r.c.capture(context.Background(), false)
	r.guestWrites(t)
	if st := r.c.capture(context.Background(), false); st.OK || st.Code != CodeDepth {
		t.Fatalf("no room to squash: %+v", st)
	}
	r2 := newCapRig(t, 5)
	for i := 0; i < 2; i++ {
		r2.guestWrites(t)
		r2.c.capture(context.Background(), false)
	}
	r2.guestWrites(t)
	r2.run.failConvert = true
	st := r2.c.capture(context.Background(), false)
	if st.OK || st.Code != CodeFailed || !strings.Contains(st.Error, "squash") {
		t.Fatalf("%+v", st)
	}
	if b, _ := os.ReadFile(r2.out(CaptureTopName)); string(b) != "snap-0002.qcow2\n" || !Exists(r2.out("snap-0001.qcow2")) {
		t.Fatal("the last good state stays")
	}
	r2.run.failConvert = false
	r2.mon.write(1)
	r2.c.pollDirty(context.Background())
	if st := r2.c.capture(context.Background(), false); !st.OK || st.Layers != 1 || !Exists(r2.out("snap-0003.qcow2")) {
		t.Fatalf("the frozen layer is squashed with the next one: %+v", st)
	}
}
