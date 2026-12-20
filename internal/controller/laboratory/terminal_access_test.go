package laboratory

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devices"
)

// A device that enables the terminal gets an access entry of protocol "terminal" with no port. Its url is the console host of the device,
// <device>-<code> under the lab domain with the kind character t, from the code of the Device. It is empty
// while the device has no code or the lab domain is not set, and a device without a terminal gets no entry.
func TestTerminalAccessEntries(t *testing.T) {
	s := pruneScheme(t)
	lab := &laboratoryv1alpha1.Lab{ObjectMeta: metav1.ObjectMeta{Name: "lab1", Namespace: "team-alpha"}, Spec: laboratoryv1alpha1.LabSpec{Devices: []laboratoryv1alpha1.DeviceTemplate{
		{Name: "web", Type: laboratoryv1alpha1.DeviceTypeContainer, Access: []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessTerminal}}},
		{Name: "new", Type: laboratoryv1alpha1.DeviceTypeContainer, Access: []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessTerminal}}},
		{Name: "off", Type: laboratoryv1alpha1.DeviceTypeContainer},
		{Name: "db", Type: laboratoryv1alpha1.DeviceTypeContainer},
	}}}
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: devices.Name("lab1", "web"), Namespace: "team-alpha"}}
	dev.Spec.Name, dev.Spec.LabRef, dev.Spec.Code = "web", "lab1", "k7x"
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(dev).Build()
	for _, c2 := range []struct{ domain, url string }{{"", ""}, {"labs.example.com", "https://web-k7xt.labs.example.com"}} {
		r := &LabReconciler{Client: c, Scheme: s, BaseDomain: c2.domain}
		got := r.buildAccessEntries(context.Background(), lab)
		want := []laboratoryv1alpha1.AccessEntry{{Device: "web", Protocol: "terminal", URL: c2.url}, {Device: "new", Protocol: "terminal"}}
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("domain %q: %+v", c2.domain, got)
		}
	}
}

// A vm device that has a vnc access gets an entry of protocol "vnc" with no port, whose url is the vnc host of the device (kind character v), and
// the other devices (even with a terminal) get none of that kind (contract 2.9).
func TestVNCAccessEntries(t *testing.T) {
	s := pruneScheme(t)
	vnc := []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessVNC}}
	lab := &laboratoryv1alpha1.Lab{ObjectMeta: metav1.ObjectMeta{Name: "lab1", Namespace: "team-alpha"}, Spec: laboratoryv1alpha1.LabSpec{Devices: []laboratoryv1alpha1.DeviceTemplate{
		{Name: "win", Type: laboratoryv1alpha1.DeviceTypeContainer, Profile: laboratoryv1alpha1.DeviceProfileVM, Access: vnc},
		{Name: "new", Type: laboratoryv1alpha1.DeviceTypeContainer, Profile: laboratoryv1alpha1.DeviceProfileVM, Access: vnc},
		{Name: "sh", Type: laboratoryv1alpha1.DeviceTypeContainer, Access: []laboratoryv1alpha1.DeviceAccess{{Kind: laboratoryv1alpha1.AccessTerminal}}},
	}}}
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: devices.Name("lab1", "win"), Namespace: "team-alpha"}}
	dev.Spec.Name, dev.Spec.LabRef, dev.Spec.Code = "win", "lab1", "q9z"
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(dev).Build()
	for _, c2 := range []struct{ domain, url string }{{"", ""}, {"labs.example.com", "https://win-q9zv.labs.example.com"}} {
		r := &LabReconciler{Client: c, Scheme: s, BaseDomain: c2.domain}
		var got []laboratoryv1alpha1.AccessEntry
		for _, e := range r.buildAccessEntries(context.Background(), lab) {
			if e.Protocol == "vnc" {
				got = append(got, e)
			}
		}
		want := []laboratoryv1alpha1.AccessEntry{{Device: "win", Protocol: "vnc", URL: c2.url}, {Device: "new", Protocol: "vnc"}}
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("domain %q: %+v", c2.domain, got)
		}
	}
}
