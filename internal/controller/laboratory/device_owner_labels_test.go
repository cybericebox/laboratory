package laboratory

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

// The owner of a device pod is marked with labels; the environment the participant reads carries no UID.
func TestDevicePodOwnerIsALabelNotEnvironment(t *testing.T) {
	device := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{UID: "device-uid", OwnerReferences: []metav1.OwnerReference{{Kind: ownerKindLab, UID: "lab-uid"}}}}
	device.Spec.Name = "web"
	device.Spec.LabRef = "lab"
	labels, selector, _, spec := (&DeviceReconciler{}).workloadTemplate(device)
	if labels[names.LabelLabUID] != "lab-uid" || labels[names.LabelDeviceUID] != "device-uid" {
		t.Errorf("owner labels = %v", labels)
	}
	if _, ok := selector[names.LabelLabUID]; ok {
		t.Errorf("owner label leaked into the selector: %v", selector)
	}
	for _, c := range spec.Containers {
		for _, e := range c.Env {
			if e.Name == "LIFECYCLE_LAB_UID" || e.Name == "LIFECYCLE_DEVICE_UID" {
				t.Errorf("container %s still carries %s", c.Name, e.Name)
			}
		}
	}
}

// A device pod carries the screen label exactly when it is a vm whose device asks for a vnc access, and a user cannot set it by a label of their own.
func TestDevicePodScreenLabel(t *testing.T) {
	device := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{UID: "device-uid", Labels: map[string]string{names.LabelVNC: "true"}}}
	device.Spec.Name = "win"
	device.Spec.LabRef = "lab"
	device.Spec.Profile = laboratoryv1alpha1.DeviceProfileVM
	device.Spec.VM = &laboratoryv1alpha1.DeviceVMSpec{OS: laboratoryv1alpha1.VMOSWindows}
	labels, _, _, _ := (&DeviceReconciler{}).workloadTemplate(device)
	if _, ok := labels[names.LabelVNC]; ok {
		t.Errorf("a vm without a vnc access got the label (or a user label set it): %v", labels)
	}
	device.Spec.Access = []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessVNC}}
	labels, selector, _, _ := (&DeviceReconciler{}).workloadTemplate(device)
	if labels[names.LabelVNC] != "true" || labels[names.LabelTerminal] != "" {
		t.Errorf("labels = %v", labels)
	}
	if _, ok := selector[names.LabelVNC]; ok {
		t.Errorf("the screen label leaked into the selector: %v", selector)
	}
	// a container device that asks for a vnc access (the agent refuses it, but the CRD admits it) has no screen
	device.Spec.Profile, device.Spec.VM = "", nil
	if labels, _, _, _ = (&DeviceReconciler{}).workloadTemplate(device); labels[names.LabelVNC] != "" {
		t.Errorf("a container device got the screen label: %v", labels)
	}
}

// A device pod carries the console label exactly when its device asks for a console, and a user cannot set it by a label of their own.
func TestDevicePodConsoleLabel(t *testing.T) {
	device := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{UID: "device-uid", Labels: map[string]string{names.LabelTerminal: "true"}}}
	device.Spec.Name = "web"
	device.Spec.LabRef = "lab"
	labels, _, _, _ := (&DeviceReconciler{}).workloadTemplate(device)
	if _, ok := labels[names.LabelTerminal]; ok {
		t.Errorf("a device without a console got the label (or a user label set it): %v", labels)
	}
	device.Spec.Access = []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessTerminal}}
	labels, selector, _, _ := (&DeviceReconciler{}).workloadTemplate(device)
	if labels[names.LabelTerminal] != "true" {
		t.Errorf("labels = %v", labels)
	}
	if _, ok := selector[names.LabelTerminal]; ok {
		t.Errorf("the console label leaked into the selector: %v", selector)
	}
}
