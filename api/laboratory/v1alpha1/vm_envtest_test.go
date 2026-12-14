package v1alpha1

import (
	"context"
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A vm-profile device is checked by the API server: its vm settings are given exactly with the profile, it needs an image (the
// image carries the disk), and the settings take only the known OS families and firmwares.
func TestVMProfileValidation(t *testing.T) {
	c := consoleEnvtest(t)
	ctx := context.Background()
	n := 0
	try := func(d DeviceTemplate) error {
		n++
		lab := &Lab{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("vmlab%d", n), Namespace: "ns"}}
		lab.Spec.Devices = []DeviceTemplate{d}
		return c.Create(ctx, lab)
	}
	vm := func(img string, spec *DeviceVMSpec) DeviceTemplate {
		return DeviceTemplate{Name: "ws1", Type: DeviceTypeContainer, Image: img, Profile: DeviceProfileVM, VM: spec}
	}
	for name, tc := range map[string]struct {
		d    DeviceTemplate
		want string
	}{
		"linux vm":               {vm("registry.example/disks/ubuntu:24.04", &DeviceVMSpec{OS: VMOSLinux}), ""},
		"windows uefi with disk": {vm("registry.example/disks/win:2022", &DeviceVMSpec{OS: VMOSWindows, Firmware: VMFirmwareUEFI, DiskSizeGi: 60}), ""},
		"vm without settings":    {vm("registry.example/disks/ubuntu:24.04", nil), "vm settings are given exactly for a vm-profile device"},
		"vm without an image":    {vm("", &DeviceVMSpec{OS: VMOSLinux}), "a vm-profile device needs an image"},
		"settings on a container": {DeviceTemplate{Name: "c1", Type: DeviceTypeContainer, Image: "alpine", VM: &DeviceVMSpec{OS: VMOSLinux}},
			"vm settings are given exactly for a vm-profile device"},
		"settings on a microvm": {DeviceTemplate{Name: "m1", Type: DeviceTypeContainer, Image: "alpine", Profile: DeviceProfileMicroVM, VM: &DeviceVMSpec{OS: VMOSLinux}},
			"vm settings are given exactly for a vm-profile device"},
		"unknown os":       {vm("img", &DeviceVMSpec{OS: "bsd"}), "Unsupported value"},
		"unknown firmware": {vm("img", &DeviceVMSpec{OS: VMOSLinux, Firmware: "coreboot"}), "Unsupported value"},
		"negative disk":    {vm("img", &DeviceVMSpec{OS: VMOSLinux, DiskSizeGi: -1}), "diskSizeGi"},
		"huge disk":        {vm("img", &DeviceVMSpec{OS: VMOSLinux, DiskSizeGi: 4096}), "diskSizeGi"},
		"vm on a switch": {DeviceTemplate{Name: "sw", Type: DeviceTypeUnmanagedSwitch, Profile: DeviceProfileVM, VM: &DeviceVMSpec{OS: VMOSLinux}},
			"only a container device has a profile"},
	} {
		t.Run(name, func(t *testing.T) {
			err := try(tc.d)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want accepted, got %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("want refused with %q, got accepted", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("want %q in %v", tc.want, err)
			}
		})
	}
}
