package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// State persistence of a vm device (docs/internal-docs/laboratory/specs, device state): the guest's writes live in /overlay/overlay.qcow2,
// which the node cannot see. A capture freezes the overlay in place (QMP blockdev-snapshot: the layer becomes read-only, a new empty overlay
// takes the writes) and copies the frozen layer into the container's own writable layer, where the node-state engine already looks:
//
//	/var/lib/vmcap/out/snap-0007.qcow2   the frozen layer, its backing name rewritten to the plain name it has in the image
//	/var/lib/vmcap/out/top               the name of the newest layer (the new content of /disk/top of the state, as the pod sees it)
//	/var/lib/vmcap/out/OVMF_VARS.fd      the UEFI variables, when they changed
//	/var/lib/vmcap/dirty                 a counter that moves while the guest writes (so the engine notices a change)
//	/var/lib/vmcap/ctl/state             the answer to the engine's request (JSON, CaptureState)
//	/var/lib/vmcap/ctl/final             how the last capture at the end of the run went (JSON, CaptureState)
//
// The engine asks for a capture with SIGUSR1 to this process and reads ctl/state; nothing in these paths is in the guest's reach, and nothing
// the engine writes is trusted here: the request carries no data. The engine puts the files of out/ at the root of a snapshot image (the pod sees it as /disk); a
// device restored from it boots the chain top points to, and a new overlay starts on top.
const (
	CaptureDir       = "/var/lib/vmcap"
	CaptureOutDir    = CaptureDir + "/out"
	CaptureCtlDir    = CaptureDir + "/ctl"
	CaptureDirtyFile = CaptureDir + "/dirty"
	// CaptureSupersededName is the file of out/ that lists the layer files of the image a squash replaced (one name per line): the layer of a
	// snapshot deletes them (whiteouts), so the squashed state does not keep the layers it was made of.
	CaptureSupersededName = "superseded"
	CaptureStateFile      = CaptureCtlDir + "/state"
	CaptureFinalFile      = CaptureCtlDir + "/final"
	// CaptureTopName is the file of out/ that holds the name of the newest layer.
	CaptureTopName = "top"
	// FinalCaptureLimit bounds the capture after the guest has stopped.
	FinalCaptureLimit = 60 * time.Second
	// captureLimit bounds one live capture (the QMP commands and the copy of the frozen layer).
	captureLimit  = 150 * time.Second // a live capture; a squash reads the whole chain, so it takes the same time at most
	dirtyInterval = 2 * time.Second
	qmpWait       = 60 * time.Second
)

// Codes of CaptureState.Code.
const (
	CodeDepth    = "depth-limit" // the chain is at its limit: nothing was captured, the last saved state stays
	CodeFailed   = "failed"
	CodeDisabled = "disabled"
)

// CaptureState is what the launcher answers to the engine. Seq counts the finished requests, so the engine tells its own capture from an
// older one; Busy is true while one runs.
type CaptureState struct {
	Seq    int64  `json:"seq"`
	Busy   bool   `json:"busy"`
	OK     bool   `json:"ok"`
	Code   string `json:"code,omitempty"`
	Error  string `json:"error,omitempty"`
	Layers int    `json:"layers"` // the layers this run has captured
	Depth  int    `json:"depth"`  // the images of the backing chain now (read-only ones)
}

var snapName = regexp.MustCompile(`^snap-([0-9]{4,})\.qcow2$`)

// CaptureDirs are the places of a capture; fields so that tests can use a temporary directory.
type CaptureDirs struct {
	Out, Ctl, Dirty, OverlayDir string
}

// DefaultCaptureDirs is the layout of the pod.
func DefaultCaptureDirs() CaptureDirs {
	return CaptureDirs{Out: CaptureOutDir, Ctl: CaptureCtlDir, Dirty: CaptureDirtyFile, OverlayDir: OverlayDir}
}

// Capturer takes the captures of one guest. Its methods are not safe for concurrent use: Run is the one goroutine that calls them.
type Capturer struct {
	Disk     Disk
	Runner   Runner
	Dial     func(ctx context.Context) (*QMP, error)
	Dirs     CaptureDirs
	Vars     bool // the guest has UEFI variables to keep
	MaxDepth int
	Log      func(format string, args ...any)

	topPath   string
	topNode   string
	prevName  string // the name the newest saved layer has in the image
	prevFmt   string
	baseDepth int
	topSize   int64    // the size of the empty overlay, to tell at the end whether it was written
	unsaved   []string // frozen layers that are not in out/ yet (a capture failed after the freeze), oldest first
	next      int
	layers    int
	// genesisName and genesisFmt are the newest image of the chain that is not a layer of a saved state (its name relative to the disk
	// directory); genesisDepth is the images of the chain from it down. restored are the layers of earlier saved states above it, newest
	// first; saved are the layer files this run has put in out/; superseded are the names a squash replaced (every squash of this run).
	genesisName, genesisFmt string
	genesisDepth            int
	restored, saved         []string
	superseded              []string
	disabled                string
	varsSum                 string

	writes, capturedWrites int64
	dirtySeq               int64
	seq                    int64
	nextNode               int
}

// Init takes over the disk chain the guest booted from (top image first). fresh is false when the overlay was there before this run (the
// container restarted): its frozen layers are no longer known, so nothing can be captured.
func (c *Capturer) Init(chain []Image, fresh bool) {
	c.topPath, c.topNode = c.Disk.OverlayFile, "overlay"
	c.baseDepth = len(chain)
	c.next = 1
	if len(chain) > 0 {
		c.prevFmt = chain[0].Format
		if raw, err := os.ReadFile(c.Disk.TopFile); err == nil {
			c.prevName, _ = TopName(string(raw))
		}
	}
	for i, img := range chain {
		rel := strings.TrimPrefix(img.Path, c.Disk.DiskDir+"/")
		if snapName.MatchString(path.Base(rel)) {
			c.restored = append(c.restored, rel)
			continue
		}
		c.genesisName, c.genesisFmt, c.genesisDepth = rel, img.Format, len(chain)-i
		break
	}
	if ents, err := os.ReadDir(c.Disk.DiskDir); err == nil {
		for _, e := range ents {
			if m := snapName.FindStringSubmatch(e.Name()); m != nil {
				if n, _ := strconv.Atoi(m[1]); n >= c.next {
					c.next = n + 1
				}
			}
		}
	}
	if !fresh {
		c.disabled = "the container of the VM restarted: the layers it had frozen are gone, so its state can no longer be saved"
	}
	if c.prevName == "" {
		c.disabled = "the disk has no top name"
	}
}

func (c *Capturer) logf(f string, a ...any) {
	if c.Log != nil {
		c.Log(f, a...)
	}
}

func (c *Capturer) state(s CaptureState) CaptureState {
	s.Layers, s.Depth = c.layers, c.baseDepth+c.layers
	return s
}

// Run serves the engine until ctx ends: it waits for QEMU's monitor, then publishes its state, follows the writes of the guest (the dirty
// counter) and takes a capture for every request. A request that arrives during a capture is served by the next one.
func (c *Capturer) Run(ctx context.Context, requests <-chan struct{}) {
	if err := os.MkdirAll(c.Dirs.Ctl, 0o755); err != nil {
		c.logf("capture: %v", err)
		return
	}
	if err := os.MkdirAll(c.Dirs.Out, 0o755); err != nil {
		c.logf("capture: %v", err)
		return
	}
	if !c.waitQMP(ctx) {
		return
	}
	if c.disabled != "" {
		c.publish(c.state(CaptureState{Code: CodeDisabled, Error: c.disabled}))
	} else {
		c.publish(c.state(CaptureState{OK: true}))
	}
	t := time.NewTicker(dirtyInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.pollDirty(ctx)
		case <-requests:
			c.serve(ctx)
		}
	}
}

// waitQMP waits until the monitor answers (QEMU is up): before that a request cannot be served.
func (c *Capturer) waitQMP(ctx context.Context) bool {
	deadline := time.Now().Add(qmpWait)
	for time.Now().Before(deadline) {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		q, err := c.Dial(dctx)
		cancel()
		if err == nil {
			_ = q.Close()
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
	c.logf("capture: the monitor of QEMU never answered")
	return false
}

func (c *Capturer) serve(ctx context.Context) {
	c.publish(c.state(CaptureState{Busy: true, OK: true}))
	cctx, cancel := context.WithTimeout(ctx, captureLimit)
	defer cancel()
	c.pollDirty(cctx) // the writes of the last seconds count
	st := c.capture(cctx, false)
	c.seq++
	st.Seq = c.seq
	c.publish(st)
}

// Final takes the capture after QEMU has exited and writes ctl/final. The overlay on top is complete: nothing writes it any more.
func (c *Capturer) Final(ctx context.Context) CaptureState {
	if err := os.MkdirAll(c.Dirs.Out, 0o755); err == nil {
		_ = os.MkdirAll(c.Dirs.Ctl, 0o755)
	}
	fctx, cancel := context.WithTimeout(ctx, FinalCaptureLimit)
	defer cancel()
	st := c.capture(fctx, true)
	st.Seq = c.seq + 1
	b, _ := json.Marshal(st)
	if err := atomicWrite(path.Join(c.Dirs.Ctl, "final"), b); err != nil {
		c.logf("capture: cannot write the final state: %v", err)
	}
	return st
}

func (c *Capturer) publish(s CaptureState) {
	b, _ := json.Marshal(s)
	if err := atomicWrite(path.Join(c.Dirs.Ctl, "state"), b); err != nil {
		c.logf("capture: cannot write the state: %v", err)
	}
}

// capture freezes the overlay (live) or takes it as it is (final), and saves the layers that are not saved yet, oldest first. Every failure
// leaves the files of the last good state as they were: a layer is written under a temporary name, checked, and only then renamed, and top
// is renamed last. A layer that was frozen but not saved stays in the list and is saved by the next capture, so the chain never skips one.
// When the chain would pass the depth limit the saved layers are squashed into one (squash); only when that cannot be done the capture is
// refused and the last saved state stays.
func (c *Capturer) capture(ctx context.Context, final bool) CaptureState {
	if c.disabled != "" {
		return c.state(CaptureState{Code: CodeDisabled, Error: c.disabled})
	}
	liveNew := false
	if final {
		if info, err := os.Stat(c.topPath); err != nil || (info.Size() == c.topSize && c.writes == c.capturedWrites) {
			if len(c.unsaved) == 0 {
				return c.state(CaptureState{OK: true}) // the overlay was never written
			}
		} else {
			c.unsaved = append(c.unsaved, c.topPath)
		}
	} else {
		if c.writes == c.capturedWrites && len(c.unsaved) == 0 {
			// nothing was written since the last capture: the state on file is current
			return c.state(CaptureState{OK: true})
		}
		liveNew = c.writes != c.capturedWrites
	}
	pending := len(c.unsaved)
	if liveNew {
		pending++
	}
	squash := false
	if c.baseDepth+c.layers+pending > c.MaxDepth {
		if !c.canSquash() {
			return c.state(CaptureState{Code: CodeDepth, Error: fmt.Sprintf(
				"the saved state of the VM has reached the limit of %d disk layers: the last saved state is kept and nothing newer is saved until the device is reset", c.MaxDepth)})
		}
		squash = true
	}
	if liveNew {
		frozen := c.topPath
		if err := c.freeze(ctx); err != nil {
			c.logf("capture: %v", err)
			return c.state(CaptureState{Code: CodeFailed, Error: err.Error()})
		}
		c.unsaved = append(c.unsaved, frozen)
	}
	if squash {
		if err := c.squash(ctx); err != nil {
			c.logf("capture: squash: %v", err)
			return c.state(CaptureState{Code: CodeFailed, Error: "the disk layers could not be squashed: " + err.Error()})
		}
		return c.state(CaptureState{OK: true})
	}
	for len(c.unsaved) > 0 {
		name := fmt.Sprintf("snap-%04d.qcow2", c.next)
		if err := c.save(ctx, c.unsaved[0], name); err != nil {
			c.logf("capture: %v", err)
			return c.state(CaptureState{Code: CodeFailed, Error: err.Error()})
		}
		c.unsaved = c.unsaved[1:]
		c.prevName, c.prevFmt = name, FormatQcow2
		c.saved = append(c.saved, name)
		c.next++
		c.layers++
	}
	return c.state(CaptureState{OK: true})
}

// canSquash says a squash would leave room for the layer it makes and one more.
func (c *Capturer) canSquash() bool {
	return c.genesisName != "" && c.genesisDepth+2 <= c.MaxDepth
}

// squash replaces every saved layer of the state (those of earlier runs, in the image, and those of this run) with one layer that holds
// everything they changed, backed by the newest image that is not such a layer. qemu-img reads the whole chain through the newest frozen
// layer (the files of /overlay name their backing by absolute path, and QEMU has them open, so the share lock is not taken) and writes only
// what differs from the base. The new layer is checked like any other, and top is renamed last; the layers it replaces are deleted from out/
// after that, and the ones of the image are listed in "superseded" for the layer of the snapshot to delete.
func (c *Capturer) squash(ctx context.Context) error {
	if len(c.unsaved) == 0 {
		return errors.New("nothing frozen to squash")
	}
	name := fmt.Sprintf("snap-%04d.qcow2", c.next)
	tmp := path.Join(c.Dirs.Out, ".tmp-"+name)
	defer func() { _ = os.Remove(tmp) }()
	src := c.unsaved[len(c.unsaved)-1]
	if _, err := c.Runner.Output(ctx, "qemu-img", "convert", "-U", "-f", FormatQcow2, "-O", FormatQcow2, "-B", c.genesisName, "-F", c.genesisFmt, src, tmp); err != nil {
		return err
	}
	img, h, err := c.Disk.readImage(tmp)
	if err != nil {
		return fmt.Errorf("the squashed layer is not usable: %w", err)
	}
	if h.Format != FormatQcow2 || h.Backing != c.genesisName {
		return fmt.Errorf("the squashed layer has format %q and backing %q, want qcow2 and %q", h.Format, h.Backing, c.genesisName)
	}
	if err := c.Disk.sanity(ctx, img); err != nil {
		return fmt.Errorf("the squashed layer is not usable: %w", err)
	}
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path.Join(c.Dirs.Out, name)); err != nil {
		return err
	}
	if err := c.saveVars(ctx); err != nil {
		return err
	}
	superseded := append(append([]string{}, c.superseded...), c.restored...)
	if err := atomicWrite(path.Join(c.Dirs.Out, CaptureSupersededName), []byte(strings.Join(superseded, "\n")+"\n")); err != nil {
		return err
	}
	if err := atomicWrite(path.Join(c.Dirs.Out, CaptureTopName), []byte(name+"\n")); err != nil {
		return err
	}
	for _, old := range c.saved {
		_ = os.Remove(path.Join(c.Dirs.Out, old))
	}
	c.superseded, c.restored, c.unsaved = superseded, nil, nil
	c.saved = []string{name}
	c.prevName, c.prevFmt = name, FormatQcow2
	c.baseDepth, c.layers = c.genesisDepth, 1
	c.next++
	return nil
}

// freeze makes the current overlay a read-only backing layer and puts a new, empty overlay on top of it.
func (c *Capturer) freeze(ctx context.Context) error {
	c.nextNode++
	node := fmt.Sprintf("ovl%d", c.nextNode)
	file := path.Join(c.Dirs.OverlayDir, node+".qcow2")
	size, err := c.virtualSize(ctx, c.topPath)
	if err != nil {
		return err
	}
	_ = os.Remove(file)
	if _, err := c.Runner.Output(ctx, "qemu-img", "create", "-f", FormatQcow2, "-F", FormatQcow2, "-b", c.topPath, file, strconv.FormatInt(size, 10)); err != nil {
		return fmt.Errorf("cannot create the next overlay: %w", err)
	}
	q, err := c.Dial(ctx)
	if err != nil {
		_ = os.Remove(file)
		return err
	}
	defer func() { _ = q.Close() }()
	if _, err := q.ExecuteArgs("blockdev-add", map[string]any{
		"driver": FormatQcow2, "node-name": node, "backing": nil,
		"file": map[string]any{"driver": "file", "filename": file},
	}); err != nil {
		_ = os.Remove(file)
		return err
	}
	if _, err := q.ExecuteArgs("blockdev-snapshot", map[string]any{"node": c.topNode, "overlay": node}); err != nil {
		_, _ = q.ExecuteArgs("blockdev-del", map[string]any{"node-name": node})
		_ = os.Remove(file)
		return err
	}
	c.topPath, c.topNode, c.writes, c.capturedWrites, c.topSize = file, node, 0, 0, 0
	return nil
}

// virtualSize is the virtual size of the image in bytes (qemu-img info, format given, shared lock: QEMU has the file open).
func (c *Capturer) virtualSize(ctx context.Context, file string) (int64, error) {
	out, err := c.Runner.Output(ctx, "qemu-img", "info", "-U", "--output=json", "-f", FormatQcow2, file)
	if err != nil {
		return 0, fmt.Errorf("cannot read the size of the overlay: %w", err)
	}
	var info struct {
		VirtualSize int64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(out, &info); err != nil || info.VirtualSize <= 0 {
		return 0, errors.New("cannot read the size of the overlay")
	}
	return info.VirtualSize, nil
}

// save copies the frozen layer to out/<name> with the backing name it has in the image, checks the copy and makes it visible: the layer
// first, then the variables, then top.
func (c *Capturer) save(ctx context.Context, frozen, name string) error {
	tmp := path.Join(c.Dirs.Out, ".tmp-"+name)
	defer func() { _ = os.Remove(tmp) }()
	if err := copyFile(ctx, frozen, tmp); err != nil {
		return fmt.Errorf("cannot copy the layer: %w", err)
	}
	if _, err := c.Runner.Output(ctx, "qemu-img", "rebase", "-u", "-f", FormatQcow2, "-F", c.prevFmt, "-b", c.prevName, tmp); err != nil {
		return fmt.Errorf("cannot name the backing file of the layer: %w", err)
	}
	// The launcher checks its own output like any image: a qcow2 with the one plain backing name it must have, nothing external.
	img, h, err := c.Disk.readImage(tmp)
	if err != nil {
		return fmt.Errorf("the saved layer is not usable: %w", err)
	}
	if h.Format != FormatQcow2 || h.Backing != c.prevName {
		return fmt.Errorf("the saved layer has format %q and backing %q, want qcow2 and %q", h.Format, h.Backing, c.prevName)
	}
	if err := c.Disk.sanity(ctx, img); err != nil {
		return fmt.Errorf("the saved layer is not usable: %w", err)
	}
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path.Join(c.Dirs.Out, name)); err != nil {
		return err
	}
	if err := c.saveVars(ctx); err != nil {
		return err
	}
	return atomicWrite(path.Join(c.Dirs.Out, CaptureTopName), []byte(name+"\n"))
}

// saveVars keeps the UEFI variables with the state when they changed since they were last saved.
func (c *Capturer) saveVars(ctx context.Context) error {
	if !c.Vars || !Exists(c.Disk.VarsFile) {
		return nil
	}
	sum, err := fileSum(c.Disk.VarsFile)
	if err != nil {
		return err
	}
	if sum == c.varsSum {
		return nil
	}
	tmp := path.Join(c.Dirs.Out, ".tmp-"+VarsName)
	defer func() { _ = os.Remove(tmp) }()
	if err := copyFile(ctx, c.Disk.VarsFile, tmp); err != nil {
		return fmt.Errorf("cannot copy the UEFI variables: %w", err)
	}
	if err := os.Rename(tmp, path.Join(c.Dirs.Out, VarsName)); err != nil {
		return err
	}
	c.varsSum = sum
	return nil
}

// pollDirty moves the dirty counter when the guest wrote to its disk since the last look, so the engine's watcher sees a change.
func (c *Capturer) pollDirty(ctx context.Context) {
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	q, err := c.Dial(dctx)
	if err != nil {
		return
	}
	defer func() { _ = q.Close() }()
	raw, err := q.Execute("query-blockstats")
	if err != nil {
		return
	}
	if c.topSize == 0 {
		if info, err := os.Stat(c.topPath); err == nil {
			c.topSize = info.Size() // the size of the overlay before the guest has written to it
		}
	}
	n, ok := writesOf(raw, c.topNode)
	if !ok || n == c.writes {
		return
	}
	c.writes = n
	c.dirtySeq++
	_ = atomicWrite(c.Dirs.Dirty, []byte(strconv.FormatInt(c.dirtySeq, 10)+"\n"))
}

// writesOf is the number of write operations the guest did on the block node (query-blockstats).
func writesOf(raw json.RawMessage, node string) (int64, bool) {
	var stats []struct {
		NodeName string `json:"node-name"`
		Stats    struct {
			WrOperations int64 `json:"wr_operations"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(raw, &stats); err != nil {
		return 0, false
	}
	for _, s := range stats {
		if s.NodeName == node {
			return s.Stats.WrOperations, true
		}
	}
	return 0, false
}

func atomicWrite(file string, data []byte) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func syncFile(p string) error {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyFile copies src to a new file dst, stopping when ctx ends.
func copyFile(ctx context.Context, src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 4<<20)
	for {
		if err := ctx.Err(); err != nil {
			_ = out.Close()
			return err
		}
		n, rerr := in.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				_ = out.Close()
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = out.Close()
			return rerr
		}
	}
	return out.Close()
}
