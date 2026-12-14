// vm is the launcher of a full virtual machine in a pod (internal/vm). Commands:
//
//	vm run                start the guest: disk overlay, taps, QEMU (the main process of the pod)
//	vm ready              exit 0 when the guest is running (the kubelet's exec probe)
//	vm ga [-timeout D] JSON   send one guest agent command and print the answer
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybericebox/laboratory/internal/vm"
)

const gaTimeout = 30 * time.Second

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vm run | vm ready | vm ga [-timeout D] JSON")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(run())
	case "ready":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := vm.Ready(ctx, vm.QMPSocket); err != nil {
			fmt.Fprintln(os.Stderr, "not ready:", err)
			os.Exit(1)
		}
	case "ga":
		os.Exit(ga(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func run() int {
	cfg, err := vm.ConfigFromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vm:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	runner := vm.ExecRunner{}
	l := vm.Launcher{
		Config: cfg,
		Disk:   vm.DefaultDisk(runner),
		Net:    vm.DefaultSysNet,
		Runner: runner,
		HasKVM: vm.HasKVM,
		Start:  vm.StartQEMU,
		Dial:   func(ctx context.Context) (*vm.QMP, error) { return vm.DialQMP(ctx, vm.QMPSocket) },
		Grace:  vm.PowerdownGrace,
		Log:    func(f string, a ...any) { fmt.Fprintf(os.Stderr, "vm: "+f+"\n", a...) },
	}
	if err := l.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "vm:", err)
		return 1
	}
	return 0
}

func ga(args []string) int {
	fs := flag.NewFlagSet("ga", flag.ContinueOnError)
	timeout := fs.Duration("timeout", gaTimeout, "give up after this long")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: vm ga [-timeout D] JSON")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	out, err := vm.GuestCommand(ctx, vm.QGASocket, []byte(fs.Arg(0)))
	if len(out) > 0 {
		fmt.Println(string(out))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vm ga:", err)
		return 1
	}
	return 0
}
