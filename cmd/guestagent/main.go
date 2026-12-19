// guestagent runs inside a full-VM device (profile vm) and answers the host over the second serial port of the guest
// (see package internal/guestagent). On Linux it is a systemd service (cybericebox-guestagent.service), on Windows a
// service of the service manager ("guestagent install" registers it). Built for linux/amd64 and windows/amd64.
//
//	guestagent [-device PATH]       run in the foreground (a service runs the same loop)
//	guestagent [-device PATH] install    Windows only: register the service, started at boot
//	guestagent uninstall                 Windows only: remove the service
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybericebox/laboratory/internal/guestagent"
)

// retryDelay is the pause before the serial port is opened again after it failed or was lost.
const retryDelay = 2 * time.Second

type config struct {
	device string
	log    *log.Logger
}

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("guestagent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	device := fs.String("device", guestagent.DefaultDevice, "serial device of the agent channel (/dev/ttyS1, COM2)")
	version := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version {
		_, _ = fmt.Fprintln(stderr, guestagent.Version)
		return 0
	}
	cfg := config{device: *device, log: log.New(stderr, "guestagent: ", log.LstdFlags)}
	switch fs.NArg() {
	case 0:
		return runAgent(cfg)
	case 1:
		return command(fs.Arg(0), cfg)
	}
	_, _ = fmt.Fprintln(stderr, "usage: guestagent [-device PATH] [install|uninstall]")
	return 2
}

// runConsole serves in the foreground until the process is interrupted.
func runConsole(cfg config) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serve(ctx, cfg)
	return 0
}

// serve answers the host until ctx ends. The port is opened again when it is lost (the host side reconnects, the device
// appears late): the commands and files the host left open survive in the agent.
func serve(ctx context.Context, cfg config) {
	agent := guestagent.New(guestagent.Options{})
	for ctx.Err() == nil {
		port, err := guestagent.OpenSerial(cfg.device)
		if err == nil {
			cfg.log.Printf("serving on %s", cfg.device)
			stop := context.AfterFunc(ctx, func() { _ = port.Close() })
			err = agent.Serve(ctx, port)
			stop()
			_ = port.Close()
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			cfg.log.Printf("%s: %v", cfg.device, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(retryDelay):
		}
	}
}
