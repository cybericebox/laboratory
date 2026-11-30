package laboratory

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	api "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

func TestLabGroupUpdateMatters(t *testing.T) {
	now := metav1.Now()
	base := func() *api.LabGroup { return &api.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: "g", Generation: 1}} }
	cases := []struct {
		name   string
		mutate func(g *api.LabGroup)
		want   bool
	}{
		{"nothing", func(g *api.LabGroup) {}, false},
		{"own status: phase, namespace, vpn, warning", func(g *api.LabGroup) {
			g.Status.Phase, g.Status.Namespace, g.Status.ImageWarning = api.PhaseReady, "lg-x", "w"
			g.Status.VPN = api.LabGroupVPNStatus{PublicKey: "k", Registered: true, Backend: "10.0.0.1:51820"}
		}, false},
		{"admission of a group without lifecycle", func(g *api.LabGroup) { g.Spec.Admission = &api.GroupChildAdmission{LabName: "l"}; g.Generation = 2 }, false},
		{"admission of a group with a lifecycle", func(g *api.LabGroup) {
			g.Spec.Lifecycle = &api.GroupLifecycleSpec{}
			g.Spec.Admission = &api.GroupChildAdmission{LabName: "l"}
		}, true},
		{"spec", func(g *api.LabGroup) { g.Spec.Suspended = true; g.Generation = 2 }, true},
		{"labels", func(g *api.LabGroup) { g.Labels = map[string]string{"a": "b"} }, true},
		{"annotations", func(g *api.LabGroup) { g.Annotations = map[string]string{"a": "b"} }, true},
		{"foreign finalizer", func(g *api.LabGroup) { g.Finalizers = []string{"f"} }, true},
		{"own finalizer added", func(g *api.LabGroup) { g.Finalizers = []string{names.FinalizerLabGroup} }, false},
		{"deletion", func(g *api.LabGroup) { g.DeletionTimestamp = &now }, true},
		{"scheduler pods", func(g *api.LabGroup) { g.Status.Pods = []api.NamedPodSchedule{{Name: "vpn"}} }, true},
		{"lifecycle observation", func(g *api.LabGroup) { g.Status.Lifecycle = &api.LabLifecycleStatus{} }, true},
		{"scheduling", func(g *api.LabGroup) { g.Status.Scheduling = &api.SchedulingStatus{} }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o, n := base(), base()
			c.mutate(n)
			if got := labGroupUpdateMatters(o, n); got != c.want {
				t.Fatalf("matters = %v, want %v", got, c.want)
			}
		})
	}
}

func TestLabGroupOwnFinalizerRemovalMatters(t *testing.T) {
	o := &api.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: "g", Finalizers: []string{names.FinalizerLabGroup}}}
	n := o.DeepCopy()
	n.Finalizers = nil
	if !labGroupUpdateMatters(o, n) {
		t.Fatal("the removal of the group's own finalizer must be looked at")
	}
}
