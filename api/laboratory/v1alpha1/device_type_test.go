package v1alpha1

import (
	"os"
	"regexp"
	"testing"
)

// The generated CRDs admit vm as a device profile (the agent still refuses it where no laboratory offers it) and never as a device
// type.
func TestCRDsAdmitVMOnlyAsProfile(t *testing.T) {
	paths := []string{
		"../../../config/crd/bases/laboratory.cybericebox.com_devices.yaml",
		"../../../config/crd/bases/laboratory.cybericebox.com_labs.yaml",
		"../../../charts/laboratory/crds/laboratory.cybericebox.com_devices.yaml",
		"../../../charts/laboratory/crds/laboratory.cybericebox.com_labs.yaml",
	}
	profileEnum := regexp.MustCompile(`- container\s+- microvm\s+- vm\b`)
	typeEnum := regexp.MustCompile(`- container\s+- unmanaged-switch\s+- hub\b`)
	vmAsType := regexp.MustCompile(`- hub\s+- vm\b`)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !profileEnum.Match(data) {
			t.Errorf("%s: the profile enum does not admit vm", path)
		}
		if !typeEnum.Match(data) || vmAsType.Match(data) {
			t.Errorf("%s: the device type enum changed or admits vm", path)
		}
	}
}
