package guestagent

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// maxWindowsHostname is the length of a NetBIOS name, which a Windows computer name is.
const maxWindowsHostname = 15

type osConfigurator struct{}

func (osConfigurator) SetHostname(name string) (bool, error) {
	if len(name) > maxWindowsHostname {
		return false, fmt.Errorf("a Windows computer name has at most %d characters", maxWindowsHostname)
	}
	if cur, err := os.Hostname(); err == nil && strings.EqualFold(cur, name) {
		return false, nil
	}
	return true, powershell(windowsHostnameScript(name))
}

func (osConfigurator) SetNetwork(ifaces []iface) error {
	return powershell(windowsNetworkScript(ifaces))
}

// powershell runs a script (read from standard input) and returns its error output on failure.
func powershell(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 600 {
			msg = msg[:600]
		}
		return fmt.Errorf("powershell: %v: %s", err, msg)
	}
	return nil
}
