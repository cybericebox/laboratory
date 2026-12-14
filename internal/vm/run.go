package vm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Process is the QEMU child.
type Process interface {
	Wait() error
	Kill() error
}

// Launcher is "/vm run" with its dependencies.
type Launcher struct {
	Config Config
	Disk   Disk
	Net    SysNet
	Runner Runner
	// HasKVM reports whether /dev/kvm is usable.
	HasKVM func() bool
	// Start starts qemu-system-x86_64 with the arguments.
	Start func(args []string) (Process, error)
	// Dial opens the QMP connection (used to power the guest down).
	Dial func(ctx context.Context) (*QMP, error)
	// Grace is how long the guest gets to power down before QEMU is told to quit.
	Grace time.Duration
	Log   func(format string, args ...any)
	// Capture saves the guest's writes for state persistence (nil: off, Config.Persist false); Requests carries the engine's requests for a
	// capture (SIGUSR1 in the binary).
	Capture  *Capturer
	Requests <-chan struct{}
}

// PowerdownGrace is the default time a guest gets to shut down; the pod's termination grace period is 30 seconds.
const PowerdownGrace = 20 * time.Second

// Run prepares the disk and the network, starts QEMU and supervises it until it exits or ctx is cancelled (SIGTERM).
func (l Launcher) Run(ctx context.Context) error {
	kvm := l.HasKVM()
	if !kvm && !l.Config.AllowTCG {
		return fmt.Errorf("%s is not available: the node has no KVM (software emulation is only for tests, VM_ALLOW_TCG)", KVMDevice)
	}
	if !kvm {
		l.Log("no %s: using software emulation (VM_ALLOW_TCG)", KVMDevice)
	}
	overlayExisted := Exists(l.Disk.OverlayFile)
	chain, err := l.Disk.Prepare(ctx, l.Config)
	if err != nil {
		return err
	}
	if l.Config.Firmware == FWUEFI {
		if err := l.Disk.PrepareVars(); err != nil {
			return err
		}
	}
	nics, err := l.Net.NICs(l.Config.Ifaces)
	if err != nil {
		return err
	}
	if err := ApplySteps(ctx, l.Runner, PlanTaps(nics)); err != nil {
		return err
	}
	args := QEMUArgs(Machine{Config: l.Config, NICs: nics, Chain: chain, Disk: l.Disk.OverlayFile, KVM: kvm})
	l.Log("%s", QEMUCommandLine(args))
	p, err := l.Start(args)
	if err != nil {
		return fmt.Errorf("cannot start QEMU: %w", err)
	}
	if l.Capture == nil {
		return l.supervise(ctx, p)
	}
	l.Capture.Init(chain, !overlayExisted)
	loopCtx, stopLoop := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		l.Capture.Run(loopCtx, l.Requests)
	}()
	err = l.supervise(ctx, p)
	// The guest is gone: the overlay on top is complete and nothing writes it. The last layer is saved before the pod ends, so the exit snapshot
	// of the engine finds it.
	stopLoop()
	<-loopDone
	if st := l.Capture.Final(context.Background()); !st.OK {
		l.Log("the last capture of the guest's disk failed (%s): the saved state stays as it was: %s", st.Code, st.Error)
	}
	return err
}

func (l Launcher) supervise(ctx context.Context, p Process) error {
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err := <-done:
		return qemuExit(err)
	case <-ctx.Done():
	}
	l.Log("stopping: asking the guest to power down")
	l.monitor("system_powerdown")
	select {
	case err := <-done:
		return qemuExit(err)
	case <-time.After(l.Grace):
	}
	l.Log("the guest did not power down in %s: quitting QEMU", l.Grace)
	l.monitor("quit")
	select {
	case err := <-done:
		return qemuExit(err)
	case <-time.After(5 * time.Second):
	}
	_ = p.Kill()
	return qemuExit(<-done)
}

func (l Launcher) monitor(cmd string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := l.Dial(ctx)
	if err != nil {
		l.Log("qmp: %v", err)
		return
	}
	defer func() { _ = q.Close() }()
	if _, err := q.Execute(cmd); err != nil {
		l.Log("%v", err)
	}
}

func qemuExit(err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Errorf("QEMU exited: %w", err)
	}
	return err
}

type osProcess struct{ cmd *exec.Cmd }

func (p osProcess) Wait() error { return p.cmd.Wait() }
func (p osProcess) Kill() error { return p.cmd.Process.Kill() }

// StartQEMU starts the real qemu-system-x86_64 as a child writing to this process's output.
func StartQEMU(args []string) (Process, error) {
	if err := os.MkdirAll(RunDir, 0o755); err != nil {
		return nil, err
	}
	cmd := exec.Command("qemu-system-x86_64", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return osProcess{cmd}, nil
}

// HasKVM reports whether /dev/kvm can be opened.
func HasKVM() bool {
	f, err := os.OpenFile(KVMDevice, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}
