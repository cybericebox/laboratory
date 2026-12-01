package laboratory

import (
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/event"

	api "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

func TestDeviceGroupWatchIgnoresAdmissionOnly(t *testing.T) {
	pred := labGroupSpecChangedForDevices()
	mk := func(gen int64, f func(g *api.LabGroup)) *api.LabGroup {
		g := &api.LabGroup{}
		g.Generation = gen
		f(g)
		return g
	}
	none := func(*api.LabGroup) {}
	cases := []struct {
		name    string
		o, n    *api.LabGroup
		wantEnq bool
	}{
		{"status only (same generation)", mk(1, none), mk(1, func(g *api.LabGroup) { g.Status.Phase = api.PhaseReady }), false},
		{"admission claimed", mk(1, none), mk(2, func(g *api.LabGroup) { g.Spec.Admission = &api.GroupChildAdmission{LabName: "l"} }), false},
		{"admission finished", mk(2, func(g *api.LabGroup) { g.Spec.Admission = &api.GroupChildAdmission{LabName: "l"} }), mk(3, none), false},
		{"suspend", mk(1, none), mk(2, func(g *api.LabGroup) { g.Spec.Suspended = true }), true},
		{"suspend together with an admission", mk(1, none), mk(2, func(g *api.LabGroup) { g.Spec.Suspended = true; g.Spec.Admission = &api.GroupChildAdmission{} }), true},
		{"lifecycle intent", mk(1, none), mk(2, func(g *api.LabGroup) { g.Spec.Lifecycle = &api.GroupLifecycleSpec{} }), true},
	}
	for _, c := range cases {
		if got := pred.Update(event.UpdateEvent{ObjectOld: c.o, ObjectNew: c.n}); got != c.wantEnq {
			t.Errorf("%s: enqueue = %v, want %v", c.name, got, c.wantEnq)
		}
	}
}
