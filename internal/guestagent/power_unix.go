//go:build !windows

package guestagent

import (
	"fmt"
	"os/exec"
)

// osPower runs the first shutdown command that exists: systemd's, then the classic one.
func osPower(mode string) error {
	var cmds [][]string
	switch mode {
	case ModeReboot:
		cmds = [][]string{{"systemctl", "reboot"}, {"shutdown", "-r", "now"}, {"reboot"}}
	case ModeHalt:
		cmds = [][]string{{"systemctl", "halt"}, {"shutdown", "-H", "now"}, {"halt"}}
	default:
		cmds = [][]string{{"systemctl", "poweroff"}, {"shutdown", "-P", "now"}, {"poweroff"}}
	}
	var last error
	for _, c := range cmds {
		if last = exec.Command(c[0], c[1:]...).Run(); last == nil {
			return nil
		}
	}
	return fmt.Errorf("shutdown %s: %w", mode, last)
}
