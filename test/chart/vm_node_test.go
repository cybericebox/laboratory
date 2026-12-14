package chart_test

import "testing"

// The vm profile is off by default: the node-agent gets no vm environment, so it neither advertises the KVM resource nor labels the node.
// With vm.enabled it is told to do both.
func TestNodeAgentVMSwitch(t *testing.T) {
	env := func(extra ...string) map[string]string {
		ds := nodeAgent(t, extra...)
		out := map[string]string{}
		for _, c := range ds.Spec.Template.Spec.Containers {
			if c.Name != "node-agent" {
				continue
			}
			for k, v := range envOf(c) {
				out[k] = v.Value
			}
		}
		return out
	}
	off := env()
	if _, ok := off["VM_ENABLED"]; ok {
		t.Errorf("VM_ENABLED must not be set by default: %v", off["VM_ENABLED"])
	}
	on := env("--set", "vm.enabled=true", "--set", "nodeAgent.devicePlugin.kvmSlots=7")
	if on["VM_ENABLED"] != "true" || on["KVM_SLOTS"] != "7" {
		t.Errorf("vm.enabled: VM_ENABLED=%q KVM_SLOTS=%q", on["VM_ENABLED"], on["KVM_SLOTS"])
	}
}
