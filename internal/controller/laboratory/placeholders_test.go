package laboratory

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
)

const phNS = "laboratory-system"

// phFixture is a scheduler with the placeholders on, one node of 4 CPU and 4Gi and a tenant t1.
func phFixture(t *testing.T) *schedFixture {
	t.Helper()
	cfg := schedCfg()
	cfg.MaxPods = 20
	cfg.ResourceCheck = true
	cfg.Placeholders = PlaceholderConfig{Enabled: true, Lead: 10 * time.Minute, BlockMemory: 1 << 30, Image: "registry.k8s.io/pause:3.10",
		Namespace: phNS, PriorityClass: "laboratory-reservation", SchedulerName: "laboratory-binpack"}
	f := newSchedFixture(t, cfg)
	f.s.LabNodeSelector = map[string]string{"pool": "lab"}
	f.s.LabTolerations = []corev1.Toleration{{Key: "lab", Operator: corev1.TolerationOpExists}}
	n := node("n1", "4", "4Gi")
	n.Labels["pool"] = "lab"
	f.create(n)
	f.createPlain(&laboratoryv1alpha1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: "t1"}})
	return f
}

// reservationAt adds a reservation of t1 (2 CPU, 4Gi) that opens after from (negative: it is open) and closes after to.
func (f *schedFixture) reservationAt(name string, from, to time.Duration) {
	f.t.Helper()
	f.addReservationWindow(windowedAt(name, "t1", "2", "4Gi", f.now.Add(from), f.now.Add(to)))
}

func windowedAt(name, tenantName, cpu, mem string, from, to time.Time) laboratoryv1alpha1.Reservation {
	return laboratoryv1alpha1.Reservation{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: laboratoryv1alpha1.ReservationSpec{Tenant: tenantName, From: metav1.NewTime(from), To: metav1.NewTime(to),
			Resources: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(mem)}},
	}
}

// placeholders lists the placeholder pods of the cluster.
func (f *schedFixture) placeholders() []corev1.Pod {
	f.t.Helper()
	var l corev1.PodList
	if err := f.c.List(context.Background(), &l, client.HasLabels{names.LabelPlaceholder}); err != nil {
		f.t.Fatal(err)
	}
	return l.Items
}

// bindPlaceholders puts every placeholder on the node and makes it Running, as the kube-scheduler would.
func (f *schedFixture) bindPlaceholders(node string) {
	f.t.Helper()
	for _, p := range f.placeholders() {
		p.Spec.NodeName, p.Status.Phase = node, corev1.PodRunning
		if p.UID == "" {
			p.UID = types.UID("uid-" + p.Name)
		}
		if err := f.c.Update(context.Background(), &p); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *schedFixture) phStatus(name string) *laboratoryv1alpha1.ReservationPlaceholders {
	return f.reservation(name).Status.Placeholders
}

// A reservation holds its room with placeholders from the lead before its window, not before; the pods are what the autoscaler needs
// to see and what the kube-scheduler places like a lab pod, and carry nothing of a lab.
func TestPlaceholdersAreMadeWithinTheLead(t *testing.T) {
	f := phFixture(t)
	f.reservationAt("res1", 30*time.Minute, 4*time.Hour)
	f.tick()
	if n := len(f.placeholders()); n != 0 {
		t.Fatalf("%d placeholders 30 minutes ahead, the lead is 10", n)
	}
	f.now = f.now.Add(25 * time.Minute)
	f.tick()
	got := f.placeholders()
	if len(got) != 4 {
		t.Fatalf("%d placeholders, want ceil(4Gi / 1Gi) = 4", len(got))
	}
	p := got[0]
	r := p.Spec.Containers[0].Resources
	if r.Requests.Cpu().MilliValue() != 500 || r.Requests.Memory().Value() != 1<<30 || !r.Requests.Cpu().Equal(*r.Limits.Cpu()) || !r.Requests.Memory().Equal(*r.Limits.Memory()) {
		t.Errorf("block = %v / %v, want 500m and 1Gi (the 2:4Gi ratio of the reservation), requests = limits", r.Requests, r.Limits)
	}
	if p.Spec.SchedulerName != "laboratory-binpack" || p.Spec.PriorityClassName != "laboratory-reservation" || p.Spec.NodeSelector["pool"] != "lab" ||
		len(p.Spec.Tolerations) != 1 || p.Spec.Tolerations[0].Key != "lab" || p.Namespace != phNS {
		t.Errorf("placement of the pod: %+v", p.Spec)
	}
	if p.Annotations[names.AnnotationSafeToEvict] != "false" || *p.Spec.TerminationGracePeriodSeconds != 0 || *p.Spec.AutomountServiceAccountToken {
		t.Errorf("pod settings: %v %v", p.Annotations, p.Spec)
	}
	sc, c := p.Spec.SecurityContext, p.Spec.Containers[0].SecurityContext
	if !*sc.RunAsNonRoot || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || !*c.ReadOnlyRootFilesystem || *c.AllowPrivilegeEscalation ||
		len(c.Capabilities.Drop) != 1 || c.Capabilities.Drop[0] != "ALL" {
		t.Errorf("security context: %+v %+v", sc, c)
	}
	if nodecap.IsLabPod(&p) || p.Labels[names.LabelPlaceholder] != "res1" || len(p.Labels) != 1 || len(p.OwnerReferences) != 1 || p.OwnerReferences[0].Kind != "Reservation" {
		t.Errorf("labels %v owners %v: a placeholder is no lab pod and is owned by its reservation", p.Labels, p.OwnerReferences)
	}
	if st := f.phStatus("res1"); st == nil || st.Desired != 4 || st.Bound != 0 || st.Pending != 4 {
		t.Fatalf("status.placeholders = %+v", st)
	}
	// the next pass does not make them again, even when the cache is slow to show them
	f.tick()
	if n := len(f.placeholders()); n != 4 {
		t.Fatalf("%d placeholders after a second pass", n)
	}
	f.bindPlaceholders("n1")
	f.tick()
	if st := f.phStatus("res1"); st == nil || st.Desired != 4 || st.Bound != 4 || st.Pending != 0 {
		t.Fatalf("status.placeholders = %+v", st)
	}
}

// The room the placeholders hold is no foreign load: with four blocks on the node, a lab of another reservation-less tenant still sees
// the node's room less what the reservation withholds, and the reservation's own gang starts although the node is full of blocks: it
// removes the blocks it needs before its pods go out.
func TestGangReleasesPlaceholdersBeforeDispatch(t *testing.T) {
	f := phFixture(t)
	f.reservationAt("res1", -time.Minute, 4*time.Hour)
	f.tick() // active: the placeholders are made
	f.bindPlaceholders("n1")
	f.addLab("a", "g1", nil, "p1", "p2")
	f.labUnder("a", "res1", "t1")
	f.tick()
	f.wantStates("a/p1=S a/p2=S")
	// the gang needs 200m / 200Mi on a node that the four blocks fill: one block goes (200Mi of 1Gi)
	if n := len(f.placeholders()); n != 3 {
		t.Fatalf("%d placeholders left, want 3 (one released)", n)
	}
	// its pods are not on a node yet: no block is made in the meantime, it could take the room the pods wait for
	f.tick()
	if n := len(f.placeholders()); n != 3 {
		t.Fatalf("%d placeholders while the gang's pods wait for a node", n)
	}
	f.onNode("a", "p1", "n1")
	f.onNode("a", "p2", "n1")
	f.tick()
	// inside the window the count only goes down: floor((4Gi - 200Mi) / 1Gi) = 3, nothing is made back
	if n := len(f.placeholders()); n != 3 {
		t.Fatalf("%d placeholders after the gang is up", n)
	}
	if st := f.phStatus("res1"); st == nil || st.Desired != 3 || st.Bound != 3 {
		t.Fatalf("status.placeholders = %+v", st)
	}
}

// Inside the window the count never goes up: a withdrawn gang gives its room back to the reservation but no placeholder comes back.
func TestPlaceholdersOnlyGoDownInTheWindow(t *testing.T) {
	f := phFixture(t)
	f.reservationAt("res1", -time.Minute, 4*time.Hour)
	r := f.reservation("res1")
	r.Status.Placeholders = &laboratoryv1alpha1.ReservationPlaceholders{Desired: 2, Bound: 2}
	if err := f.c.Status().Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	f.tick()
	if n := len(f.placeholders()); n != 2 {
		t.Fatalf("%d placeholders, want the 2 the status remembers, not the 4 the unused room would give", n)
	}
}

// A reservation that holds nothing (placeholders switched off, ended, its tenant gone, deleted) has no placeholder left.
func TestPlaceholdersAreCleanedUp(t *testing.T) {
	cases := map[string]func(f *schedFixture){
		"switched off": func(f *schedFixture) { f.s.Config.Placeholders.Enabled = false },
		"ended": func(f *schedFixture) {
			r := f.reservation("res1")
			r.Status.Phase = laboratoryv1alpha1.ReservationPhaseEnded
			if err := f.c.Status().Update(context.Background(), r); err != nil {
				f.t.Fatal(err)
			}
		},
		"tenant gone": func(f *schedFixture) {
			if err := f.c.Delete(context.Background(), f.tenant("t1")); err != nil {
				f.t.Fatal(err)
			}
		},
		"reservation deleted": func(f *schedFixture) {
			if err := f.c.Delete(context.Background(), f.reservation("res1")); err != nil {
				f.t.Fatal(err)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := phFixture(t)
			f.reservationAt("res1", -time.Minute, 4*time.Hour)
			f.tick()
			f.bindPlaceholders("n1")
			if len(f.placeholders()) != 4 {
				t.Fatal("setup: no placeholders")
			}
			change(f)
			f.tick()
			if n := len(f.placeholders()); n != 0 {
				t.Fatalf("%d placeholders left", n)
			}
			if name != "reservation deleted" {
				if st := f.phStatus("res1"); st != nil {
					t.Fatalf("status.placeholders = %+v, want none", st)
				}
			}
		})
	}
}

// A block is never so small that a full node of them runs out of pod slots: half of the free slots are left for the lab pods.
func TestPlaceholderBlockRespectsPodSlots(t *testing.T) {
	cfg := PlaceholderConfig{BlockMemory: 256 << 20}
	a := amount{cpu: 40000, mem: 160 * gi}
	for _, tc := range []struct {
		name                           string
		podSlots, nodePods, nodeMemory int64
		wantMem                        int64
	}{
		{"nothing known: the configured block", 0, 0, 0, 256 << 20},
		{"infra nodes: 512 slots, 20 pods, 64Gi", 512, 20, 64 * gi, 267 << 20},
		{"default 110 slots, 20 pods, 64Gi", 110, 20, 64 * gi, 1457 << 20},
		{"small node: the configured block is enough", 110, 10, 8 * gi, 256 << 20},
		{"no slots left: one block per node's worth", 110, 108, 64 * gi, 64 * gi},
	} {
		c := &capacitySnapshot{podSlots: tc.podSlots, nodePods: tc.nodePods, maxAllocMem: tc.nodeMemory}
		b := placeholderBlock(a, cfg, c)
		if b.mem != tc.wantMem {
			t.Errorf("%s: block memory %d Mi, want %d Mi", tc.name, b.mem>>20, tc.wantMem>>20)
		}
		if b.cpu != ceilDiv(b.mem*a.cpu, a.mem) {
			t.Errorf("%s: cpu %d does not follow the ratio of the reservation", tc.name, b.cpu)
		}
		if tc.nodeMemory > 0 {
			slots := tc.podSlots
			if slots == 0 {
				slots = defaultPodSlots
			}
			if per := ceilDiv(tc.nodeMemory, b.mem); per+tc.nodePods > slots {
				t.Errorf("%s: %d placeholders on a node with %d other pods and %d slots", tc.name, per, tc.nodePods, slots)
			}
		}
	}
	if b := placeholderBlock(amount{}, cfg, nil); b != (amount{}) {
		t.Errorf("a reservation of nothing has block %+v", b)
	}
}

// What a reservation has taken lowers the number of blocks: before the window it rounds up, inside it down.
func TestWantedPlaceholders(t *testing.T) {
	block := amount{cpu: 500, mem: gi}
	if n := wantedPlaceholders(amount{cpu: 2000, mem: 4*gi + 1}, block, false); n != 5 {
		t.Errorf("before the window: %d, want ceil = 5", n)
	}
	if n := wantedPlaceholders(amount{cpu: 2000, mem: 4*gi + 1}, block, true); n != 4 {
		t.Errorf("inside the window: %d, want floor = 4", n)
	}
	if n := wantedPlaceholders(amount{cpu: 400, mem: 4 * gi}, block, true); n != 0 {
		t.Errorf("both dimensions must be covered: %d", n)
	}
	if n := wantedPlaceholders(amount{}, block, false); n != 0 {
		t.Errorf("nothing unused: %d", n)
	}
}

// When a placeholder cannot be deleted the gang that needed its room does not go out in that tick; the next pass sends it.
func TestFailedReleaseHoldsTheGangBack(t *testing.T) {
	f := phFixture(t)
	f.reservationAt("res1", -time.Minute, 4*time.Hour)
	f.tick()
	f.bindPlaceholders("n1")
	failing := true
	f.s.Client = interceptor.NewClient(f.c.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*corev1.Pod); ok && failing {
				return errors.New("boom")
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	f.addLab("a", "g1", nil, "p1", "p2")
	f.labUnder("a", "res1", "t1")
	f.tick()
	f.wantStates("a/p1=Q a/p2=Q")
	failing = false
	f.tick()
	f.wantStates("a/p1=S a/p2=S")
}
