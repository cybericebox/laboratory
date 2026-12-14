package guestagent

import "os/exec"

// osPower asks Windows to shut down or restart at once. Halt is a power-off: Windows has no stop-without-power-off.
func osPower(mode string) error {
	flag := "/s"
	if mode == ModeReboot {
		flag = "/r"
	}
	return exec.Command("shutdown", flag, "/t", "0").Run()
}
