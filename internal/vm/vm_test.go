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

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func baseEnv() map[string]string {
	return map[string]string{"VM_OS": "linux", "VM_CPUS": "2", "VM_MEMORY_MIB": "2048", "VM_DISK_SIZE_GI": "20", "VM_IFACES": "net1, net2"}
}

func TestConfigFromEnv(t *testing.T) {
	c, err := ConfigFromEnv(env(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Firmware != FWBIOS || c.CPUs != 2 || c.MemoryMiB != 2048 || c.DiskSizeGi != 20 || c.AllowTCG || !slices.Equal(c.Ifaces, []string{"net1", "net2"}) {
		t.Fatalf("%+v", c)
	}
	for name, mut := range map[string]func(map[string]string){
		"os":       func(m map[string]string) { m["VM_OS"] = "bsd" },
		"firmware": func(m map[string]string) { m["VM_FIRMWARE"] = "coreboot" },
		"cpus":     func(m map[string]string) { m["VM_CPUS"] = "0" },
		"memory":   func(m map[string]string) { delete(m, "VM_MEMORY_MIB") },
		"tcg":      func(m map[string]string) { m["VM_ALLOW_TCG"] = "yes" },
		"dupe":     func(m map[string]string) { m["VM_IFACES"] = "a,a" },
		"name":     func(m map[string]string) { m["VM_IFACES"] = "a/b" },
	} {
		m := baseEnv()
		mut(m)
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	m := baseEnv()
	m["VM_ALLOW_TCG"] = "true"
	m["VM_IFACES"] = ""
	if c, err := ConfigFromEnv(env(m)); err != nil || !c.AllowTCG || len(c.Ifaces) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestTopName(t *testing.T) {
	if n, err := TopName("sub/disk.qcow2\n"); err != nil || n != "sub/disk.qcow2" {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"", "  \n", "/etc/passwd", "../x", "a/../b", "./a", ".."} {
		if _, err := TopName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const goodChain = `[
 {"filename":"/disk/top.qcow2","format":"qcow2","virtual-size":10737418240,"backing-filename":"base.qcow2","full-backing-filename":"/disk/base.qcow2"},
 {"filename":"/disk/base.qcow2","format":"qcow2","virtual-size":10737418240,"backing-filename":"raw.img","full-backing-filename":"/disk/raw.img"},
 {"filename":"/disk/raw.img","format":"raw","virtual-size":10737418240}]`

func TestValidateChain(t *testing.T) {
	all := func(string) bool { return true }
	chain, err := ParseChain([]byte(goodChain))
	if err != nil {
		t.Fatal(err)
	}
	if f, s, err := ValidateChain(chain, "/disk", all); err != nil || f != "qcow2" || s != 10<<30 {
		t.Fatal(f, s, err)
	}
	if _, _, err := ValidateChain(chain, "/disk", func(p string) bool { return p != "/disk/base.qcow2" }); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatal(err)
	}
	mut := func(f func(c []ChainEntry)) []ChainEntry {
		c, _ := ParseChain([]byte(goodChain))
		f(c)
		return c
	}
	for name, c := range map[string][]ChainEntry{
		"outside":   mut(func(c []ChainEntry) { c[1].Filename = "/other/base.qcow2" }),
		"backout":   mut(func(c []ChainEntry) { c[0].FullBackingName = "/etc/base.qcow2" }),
		"rawmiddle": mut(func(c []ChainEntry) { c[1].Format = "raw" }),
		"vmdk":      mut(func(c []ChainEntry) { c[2].Format = "vmdk" }),
		"dangling":  mut(func(c []ChainEntry) { c[2].BackingFilename = "x" }),
		"short":     mut(func(c []ChainEntry) { c[1].BackingFilename = "" }),
	} {
		if _, _, err := ValidateChain(c, "/disk", all); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseChain([]byte("nonsense")); err == nil {
		t.Error("garbage parsed")
	}
	if c, err := ParseChain([]byte(`{"filename":"/disk/a","format":"qcow2"}`)); err != nil || len(c) != 1 {
		t.Error(c, err)
	}
	if OverlaySize(10<<30, 20) != 20<<30 || OverlaySize(30<<30, 20) != 30<<30 {
		t.Error("overlay size")
	}
}

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	out   map[string][]byte
	fail  func(args []string) error
}

func (f *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if f.fail != nil {
		if err := f.fail(call); err != nil {
			return nil, err
		}
	}
	return f.out[name+" "+args[0]], nil
}

func diskRig(t *testing.T, chainJSON string) (Disk, *fakeRunner, string) {
	t.Helper()
	dir := t.TempDir()
	for _, n := range []string{"top.qcow2", "base.qcow2", "raw.img"} {
		if err := os.WriteFile(filepath.Join(dir, "disk", n), nil, 0o644); err != nil {
			if err := os.MkdirAll(filepath.Join(dir, "disk"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "disk", n), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "overlay"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "disk", "top"), []byte("top.qcow2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chainJSON = strings.ReplaceAll(chainJSON, "/disk/", dir+"/disk/")
	r := &fakeRunner{out: map[string][]byte{"qemu-img info": []byte(chainJSON)}}
	return Disk{Runner: r, TopFile: filepath.Join(dir, "disk", "top"), DiskDir: filepath.Join(dir, "disk"), OverlayFile: filepath.Join(dir, "overlay", "overlay.qcow2"),
		VarsFile: filepath.Join(dir, "overlay", "vars.fd"), VarsImage: filepath.Join(dir, "disk", "raw.img")}, r, dir
}

func TestDiskPrepareCreatesOverlayOnce(t *testing.T) {
	d, r, dir := diskRig(t, goodChain)
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 20}); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	want := []string{"qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", dir + "/disk/top.qcow2", d.OverlayFile, "21474836480"}
	if !slices.Equal(last, want) {
		t.Fatalf("got %v", last)
	}
	// a restart of the container: the overlay is kept
	if err := os.WriteFile(d.OverlayFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	n := len(r.calls)
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 20}); err != nil {
		t.Fatal(err)
	}
	if r.calls[n][1] != "info" || len(r.calls) != n+1 {
		t.Fatalf("overlay was created again: %v", r.calls[n:])
	}
}

func TestDiskPrepareErrors(t *testing.T) {
	d, _, _ := diskRig(t, strings.ReplaceAll(goodChain, `"format":"raw"`, `"format":"vmdk"`))
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1}); err == nil || !strings.Contains(err.Error(), "vmdk") {
		t.Fatal(err)
	}
	d, _, _ = diskRig(t, goodChain)
	if err := os.WriteFile(d.TopFile, []byte("nothere.qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatal(err)
	}
	d, _, _ = diskRig(t, goodChain)
	if err := os.Remove(d.TopFile); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1}); err == nil || !strings.Contains(err.Error(), "no disk") {
		t.Fatal(err)
	}
	d, r, _ := diskRig(t, goodChain)
	r.fail = func([]string) error { return errors.New("boom") }
	if _, err := d.Prepare(context.Background(), Config{DiskSizeGi: 1}); err == nil {
		t.Fatal("no error")
	}
}

func TestPrepareVarsCopiesOnce(t *testing.T) {
	d, _, _ := diskRig(t, goodChain)
	if err := os.WriteFile(d.VarsImage, []byte("vars"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.PrepareVars(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.VarsFile, []byte("guest wrote"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.PrepareVars(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(d.VarsFile); string(b) != "guest wrote" {
		t.Fatalf("overwritten: %q", b)
	}
}

func TestNICsAndTapPlan(t *testing.T) {
	root := t.TempDir()
	for name, mac := range map[string]string{"net1": "02:00:00:00:00:01", "eth0": "02:00:00:00:00:02"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "address"), []byte(mac+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "mtu"), []byte("1400\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	nics, err := SysNet{Root: root}.NICs([]string{"net1", "eth0"})
	if err != nil {
		t.Fatal(err)
	}
	if nics[0] != (NIC{Iface: "net1", Tap: "vmtap0", MAC: "02:00:00:00:00:01", MTU: 1400}) || nics[1].Tap != "vmtap1" {
		t.Fatalf("%+v", nics)
	}
	if _, err := (SysNet{Root: root}).NICs([]string{"nope"}); err == nil {
		t.Fatal("missing interface accepted")
	}
	steps := PlanTaps(nics[:1])
	var lines []string
	for _, s := range steps {
		lines = append(lines, strings.Join(s.Args, " "))
	}
	for _, want := range []string{
		"ip tuntap add dev vmtap0 mode tap", "ip link set dev vmtap0 up", "ip -4 addr flush dev net1", "ip -6 addr flush dev net1",
		"tc qdisc add dev net1 ingress", "tc qdisc add dev vmtap0 ingress",
		"tc filter add dev net1 parent ffff: protocol all u32 match u8 0 0 action mirred egress redirect dev vmtap0",
		"tc filter add dev vmtap0 parent ffff: protocol all u32 match u8 0 0 action mirred egress redirect dev net1",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing %q in %v", want, lines)
		}
	}
	// what a previous start left is removed first, best effort
	if !steps[0].BestEffort || lines[0] != "ip link del vmtap0" {
		t.Errorf("first step %v", lines[0])
	}
	r := &fakeRunner{fail: func(a []string) error {
		if a[1] == "tuntap" {
			return errors.New("no tun")
		}
		return nil
	}}
	if err := ApplySteps(context.Background(), r, steps); err == nil {
		t.Fatal("setup failure ignored")
	}
}

func TestQEMUArgs(t *testing.T) {
	nics := []NIC{{Iface: "net1", Tap: "vmtap0", MAC: "02:00:00:00:00:01"}}
	lin := strings.Join(QEMUArgs(Machine{Config: Config{OS: OSLinux, Firmware: FWBIOS, CPUs: 2, MemoryMiB: 2048}, NICs: nics, Disk: "/overlay/overlay.qcow2", KVM: true}), " ")
	for _, want := range []string{
		"-machine q35,accel=kvm", "-cpu host ", "-smp 2", "-m 2048", "virtio-blk-pci,drive=disk0", "file=/overlay/overlay.qcow2",
		"tap,id=net0,ifname=vmtap0,script=no,downscript=no", "virtio-net-pci,netdev=net0,mac=02:00:00:00:00:01",
		"-serial tcp:127.0.0.1:5000,server=on,wait=off", "socket,id=qga,path=/run/vm/qga.sock,server=on,wait=off", "isa-serial,chardev=qga",
		"-qmp unix:/run/vm/qmp.sock,server=on,wait=off", "-vnc unix:/run/vm/vnc.sock", "-nodefaults", "-no-user-config", "-display none",
	} {
		if !strings.Contains(lin+" ", want) {
			t.Errorf("linux: missing %q in %s", want, lin)
		}
	}
	for _, not := range []string{"pflash", "localtime", "usb-tablet", "e1000e", "ahci", "hv_"} {
		if strings.Contains(lin, not) {
			t.Errorf("linux has %q", not)
		}
	}
	win := strings.Join(QEMUArgs(Machine{Config: Config{OS: OSWindows, Firmware: FWUEFI, CPUs: 4, MemoryMiB: 8192}, NICs: nics, Disk: "/o.qcow2", KVM: true}), " ")
	for _, want := range []string{
		"-cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time", "-rtc base=localtime", "ahci,id=ahci0", "ide-hd,drive=disk0,bus=ahci0.0", "e1000e,netdev=net0,mac=02:00:00:00:00:01",
		"usb-tablet", "if=pflash,format=raw,unit=0,readonly=on,file=" + OVMFCodeFile, "if=pflash,format=raw,unit=1,file=" + OVMFVarsFile,
	} {
		if !strings.Contains(win, want) {
			t.Errorf("windows: missing %q in %s", want, win)
		}
	}
	if strings.Contains(win, "virtio") {
		t.Error("windows must not use virtio")
	}
	tcg := strings.Join(QEMUArgs(Machine{Config: Config{OS: OSWindows, Firmware: FWBIOS, CPUs: 1, MemoryMiB: 512}, Disk: "/o.qcow2"}), " ")
	if !strings.Contains(tcg, "accel=tcg") || !strings.Contains(tcg, "-cpu max ") || strings.Contains(tcg, "hv_") {
		t.Errorf("tcg: %s", tcg)
	}
}

// fakeQEMU answers QMP on a pipe.
func fakeQEMU(t *testing.T, status string) net.Conn {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	go func() {
		enc := json.NewEncoder(s)
		_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
		sc := bufio.NewScanner(s)
		for sc.Scan() {
			var m map[string]string
			_ = json.Unmarshal(sc.Bytes(), &m)
			_ = enc.Encode(map[string]any{"event": "STOP"})
			switch m["execute"] {
			case "query-status":
				_ = enc.Encode(map[string]any{"return": map[string]any{"status": status, "running": status == "running"}})
			case "bogus":
				_ = enc.Encode(map[string]any{"error": map[string]string{"class": "CommandNotFound", "desc": "nope"}})
			default:
				_ = enc.Encode(map[string]any{"return": map[string]any{}})
			}
		}
	}()
	return c
}

func TestQMP(t *testing.T) {
	q, err := NewQMP(context.Background(), fakeQEMU(t, "running"))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := q.Status(); err != nil || st != "running" {
		t.Fatal(st, err)
	}
	if _, err := q.Execute("bogus"); err == nil || !strings.Contains(err.Error(), "CommandNotFound") {
		t.Fatal(err)
	}
	q2, err := NewQMP(context.Background(), fakeQEMU(t, "paused"))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := q2.Status(); st != "paused" {
		t.Fatal(st)
	}
}

func TestReadyOverSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "q.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets:", err)
	}
	defer func() { _ = ln.Close() }()
	status := "running"
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				enc := json.NewEncoder(c)
				_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					_ = enc.Encode(map[string]any{"return": map[string]any{"status": status}})
				}
			}()
		}
	}()
	if err := Ready(context.Background(), sock); err != nil {
		t.Fatal(err)
	}
	status = "prelaunch"
	if err := Ready(context.Background(), sock); err == nil {
		t.Fatal("prelaunch is not ready")
	}
	if err := Ready(context.Background(), sock+"x"); err == nil {
		t.Fatal("no socket is not ready")
	}
}

// fakeGuest is a guest agent on a pipe: it answers sync with the delimiter, pings and errors.
func fakeGuest(t *testing.T, stale bool) net.Conn {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	go func() {
		sc := bufio.NewScanner(s)
		for sc.Scan() {
			line := strings.TrimPrefix(sc.Text(), "\xff")
			if line == "" {
				continue
			}
			var m struct {
				Execute   string
				Arguments struct{ ID int }
			}
			_ = json.Unmarshal([]byte(line), &m)
			switch m.Execute {
			case "guest-sync-delimited":
				if stale {
					_, _ = s.Write([]byte("{\"return\":12345}\n"))
				}
				_, _ = s.Write([]byte("\xff{\"return\":" + itoa(m.Arguments.ID) + "}\n"))
			case "guest-ping":
				_, _ = s.Write([]byte("{\"return\":{}}\n"))
			default:
				_, _ = s.Write([]byte("{\"error\":{\"class\":\"CommandNotFound\",\"desc\":\"no\"}}\n"))
			}
		}
	}()
	return c
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestGuestExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := GuestExchange(ctx, fakeGuest(t, true), []byte(`{"execute":"guest-ping"}`))
	if err != nil || string(out) != `{"return":{}}` {
		t.Fatal(string(out), err)
	}
	out, err = GuestExchange(ctx, fakeGuest(t, false), []byte(`{"execute":"guest-nothing"}`))
	if !errors.Is(err, ErrGuest) || !strings.Contains(string(out), "CommandNotFound") {
		t.Fatal(string(out), err)
	}
	if _, err := GuestExchange(ctx, fakeGuest(t, false), []byte(`{"foo":1}`)); err == nil {
		t.Fatal("a command without execute accepted")
	}
	if _, err := GuestExchange(ctx, fakeGuest(t, false), []byte(`nope`)); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestGuestExchangeTimeout(t *testing.T) {
	c, s := net.Pipe()
	defer func() { _ = c.Close(); _ = s.Close() }()
	go func() { _, _ = bufio.NewReader(s).ReadBytes('\n') }() // a guest that never answers
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := GuestExchange(ctx, c, []byte(`{"execute":"guest-ping"}`)); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatal(err)
	}
}

type fakeProc struct {
	done chan error
	kill chan struct{}
}

func (p *fakeProc) Wait() error { return <-p.done }
func (p *fakeProc) Kill() error { close(p.kill); p.done <- errors.New("killed"); return nil }

func launcherRig(t *testing.T, kvm bool, tcg bool) (Launcher, *fakeRunner, *fakeProc, chan []string, *[]string) {
	t.Helper()
	d, r, _ := diskRig(t, goodChain)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net1", "address"), []byte("02:00:00:00:00:09\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &fakeProc{done: make(chan error, 1), kill: make(chan struct{})}
	started := make(chan []string, 1)
	var monitored []string
	var mu sync.Mutex
	l := Launcher{
		Config: Config{OS: OSLinux, Firmware: FWBIOS, CPUs: 1, MemoryMiB: 512, DiskSizeGi: 1, Ifaces: []string{"net1"}, AllowTCG: tcg},
		Disk:   d, Net: SysNet{Root: root}, Runner: r,
		HasKVM: func() bool { return kvm },
		Start:  func(args []string) (Process, error) { started <- args; return p, nil },
		Dial: func(context.Context) (*QMP, error) {
			return NewQMP(context.Background(), recordingQEMU(t, &mu, &monitored, p))
		},
		Grace: 50 * time.Millisecond,
		Log:   func(string, ...any) {},
	}
	return l, r, p, started, &monitored
}

// recordingQEMU answers QMP and notes the commands; "quit" ends the fake process.
func recordingQEMU(t *testing.T, mu *sync.Mutex, got *[]string, p *fakeProc) net.Conn {
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	go func() {
		enc := json.NewEncoder(s)
		_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
		sc := bufio.NewScanner(s)
		for sc.Scan() {
			var m map[string]string
			_ = json.Unmarshal(sc.Bytes(), &m)
			mu.Lock()
			*got = append(*got, m["execute"])
			mu.Unlock()
			_ = enc.Encode(map[string]any{"return": map[string]any{}})
			if m["execute"] == "quit" {
				p.done <- nil
			}
		}
	}()
	return c
}

func TestRunRefusesWithoutKVM(t *testing.T) {
	l, _, _, started, _ := launcherRig(t, false, false)
	if err := l.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "KVM") || len(started) != 0 {
		t.Fatal(err, len(started))
	}
}

func TestRunStartsQEMUAndPowersDownOnSIGTERM(t *testing.T) {
	l, r, _, started, monitored := launcherRig(t, true, false)
	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	go func() { res <- l.Run(ctx) }()
	var args []string
	select {
	case args = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("QEMU not started")
	}
	if !slices.Contains(args, "tap,id=net0,ifname=vmtap0,script=no,downscript=no") || !slices.Contains(args, "virtio-net-pci,netdev=net0,mac=02:00:00:00:00:09") {
		t.Fatalf("%v", args)
	}
	if len(r.calls) < 5 {
		t.Fatalf("network not prepared: %v", r.calls)
	}
	cancel()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	// the guest ignored the powerdown: after the grace QEMU is told to quit
	if !slices.Equal(*monitored, []string{"qmp_capabilities", "system_powerdown", "qmp_capabilities", "quit"}) {
		t.Fatalf("%v", *monitored)
	}
}

func TestRunReturnsQEMUExit(t *testing.T) {
	l, _, p, started, _ := launcherRig(t, false, true)
	res := make(chan error, 1)
	go func() { res <- l.Run(context.Background()) }()
	args := <-started
	if !slices.Contains(args, "q35,accel=tcg") {
		t.Fatalf("%v", args)
	}
	p.done <- errors.New("crashed")
	if err := <-res; err == nil || !strings.Contains(err.Error(), "crashed") {
		t.Fatal(err)
	}
}
