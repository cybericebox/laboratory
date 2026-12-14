package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName = "CyberICEBoxGuestAgent"
	serviceDesc = "Cyber ICE Box guest agent: answers the lab host over the second serial port"
)

// runAgent runs as a service when the service manager started the process, else in the foreground.
func runAgent(cfg config) int {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return runConsole(cfg)
	}
	// A service has no console: its messages go nowhere.
	cfg.log = log.New(io.Discard, "", 0)
	if err := svc.Run(serviceName, &service{cfg: cfg}); err != nil {
		return 1
	}
	return 0
}

type service struct{ cfg config }

func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(ctx, s.cfg)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-done:
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}

func command(name string, cfg config) int {
	var err error
	switch name {
	case "install":
		err = install(cfg)
	case "uninstall":
		err = uninstall()
	default:
		err = fmt.Errorf("unknown command %q", name)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "guestagent:", name+":", err)
		return 1
	}
	return 0
}

// install registers this executable as a service that starts at boot, and starts it.
func install(cfg config) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "Cyber ICE Box guest agent",
		Description: serviceDesc,
		StartType:   mgr.StartAutomatic,
	}, "-device", cfg.device)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Start()
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Delete()
}
