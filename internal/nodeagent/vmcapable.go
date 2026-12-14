package nodeagent

import (
	"os"
	"runtime"
)

// VMCapable returns the check behind the node label names.LabelProfileVM: the node can run full VMs when the kvm device is there
// (checkPath, the sysfs entry of the kvm misc device, Config.KVMCheckPath) and the architecture is amd64 (the VM launcher image is
// amd64 only).
func VMCapable(checkPath string) func() bool {
	return func() bool { return vmCapable(checkPath, runtime.GOARCH) }
}

func vmCapable(checkPath, goarch string) bool {
	if goarch != "amd64" {
		return false
	}
	_, err := os.Stat(checkPath)
	return err == nil
}
