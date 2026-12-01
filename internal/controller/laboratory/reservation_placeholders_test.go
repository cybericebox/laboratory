package laboratory

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

func (f *resFixture) withPlaceholders() {
	f.r.Placeholders = PlaceholderConfig{Enabled: true, Lead: 10 * time.Minute, Namespace: phNS}
}

func (f *resFixture) placeholderPod(name, reservation string) {
	f.t.Helper()
	if err := f.c.Create(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: phNS, Name: name, UID: types.UID("uid-" + name),
		Labels: map[string]string{names.LabelPlaceholder: reservation}}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *resFixture) placeholderCount() int {
	f.t.Helper()
	var l corev1.PodList
	if err := f.c.List(context.Background(), &l); err != nil {
		f.t.Fatal(err)
	}
	return len(l.Items)
}

func (f *resFixture) setPlaceholderStatus(name string, ph *laboratoryv1alpha1.ReservationPlaceholders) {
	f.t.Helper()
	r := f.get(name)
	r.Status.Placeholders = ph
	if err := f.c.Status().Update(context.Background(), r); err != nil {
		f.t.Fatal(err)
	}
}

// The condition PlaceholdersReady follows what the scheduler counted in status.placeholders and the clock: pending placeholders are
// "starting" for twice the lead from the start of the holding, then the autoscaler is blamed; all bound is True; nothing wanted, none.
func TestPlaceholdersReadyCondition(t *testing.T) {
	f := newResFixture(t, nil)
	f.withPlaceholders()
	f.tenant("t1")
	f.reservation("r1", nil)
	cond := func(r *laboratoryv1alpha1.Reservation) *metav1.Condition {
		return meta.FindStatusCondition(r.Status.Conditions, laboratoryv1alpha1.ReservationConditionPlaceholdersReady)
	}
	if _, r := f.at(-15*time.Minute, "r1"); cond(r) != nil {
		t.Fatal("a condition for a reservation that holds nothing")
	}
	f.setPlaceholderStatus("r1", &laboratoryv1alpha1.ReservationPlaceholders{Desired: 4, Bound: 1, Pending: 3})
	// the holding started 10 minutes before from: at from + 5m it is 15 minutes old, within twice the lead (20)
	if _, r := f.at(5*time.Minute, "r1"); cond(r) == nil || cond(r).Status != metav1.ConditionFalse || cond(r).Reason != laboratoryv1alpha1.ReservationReasonPlaceholdersStarting {
		t.Fatalf("condition = %+v, want False/PlaceholdersStarting", cond(r))
	}
	if _, r := f.at(15*time.Minute, "r1"); cond(r) == nil || cond(r).Status != metav1.ConditionFalse || cond(r).Reason != laboratoryv1alpha1.ReservationReasonPlaceholdersPending {
		t.Fatalf("condition = %+v, want False/PlaceholdersPending after twice the lead", cond(r))
	}
	f.setPlaceholderStatus("r1", &laboratoryv1alpha1.ReservationPlaceholders{Desired: 4, Bound: 4})
	if _, r := f.at(16*time.Minute, "r1"); cond(r) == nil || cond(r).Status != metav1.ConditionTrue || cond(r).Reason != laboratoryv1alpha1.ReservationReasonPlaceholdersBound {
		t.Fatalf("condition = %+v, want True", cond(r))
	}
	// the end: no placeholder is left, no condition
	f.placeholderPod("ph-r1-aaaaa", "r1")
	if _, r := f.at(time.Hour, "r1"); cond(r) != nil || f.placeholderCount() != 0 {
		t.Fatalf("condition %+v, %d pods after the end", cond(r), f.placeholderCount())
	}
}

// The placeholders of a reservation go when it ends, when its tenant is gone, and when it is deleted; those of another stay; with
// the placeholders off the reconciler touches no pod.
func TestPlaceholdersDeletedByTheController(t *testing.T) {
	t.Run("tenant gone", func(t *testing.T) {
		f := newResFixture(t, nil)
		f.withPlaceholders()
		f.tenant("t1")
		f.reservation("r1", nil)
		f.reservation("r2", nil)
		f.placeholderPod("ph-r1-aaaaa", "r1")
		f.placeholderPod("ph-r2-aaaaa", "r2")
		f.at(10*time.Minute, "r1")
		if f.placeholderCount() != 2 {
			t.Fatal("deleted while the window runs")
		}
		f.dropTenant("t1")
		f.at(11*time.Minute, "r1")
		var l corev1.PodList
		if err := f.c.List(context.Background(), &l); err != nil {
			t.Fatal(err)
		}
		if len(l.Items) != 1 || l.Items[0].Labels[names.LabelPlaceholder] != "r2" {
			t.Fatalf("pods left: %+v, want only the one of r2", l.Items)
		}
	})
	t.Run("deleted", func(t *testing.T) {
		f := newResFixture(t, nil)
		f.withPlaceholders()
		f.placeholderPod("ph-r1-aaaaa", "r1")
		if _, err := f.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "r1"}}); err != nil {
			t.Fatal(err)
		}
		if f.placeholderCount() != 0 {
			t.Fatal("the placeholders of a reservation that is gone are left")
		}
	})
	t.Run("off", func(t *testing.T) {
		f := newResFixture(t, nil)
		f.tenant("t1")
		f.reservation("r1", nil)
		f.placeholderPod("ph-r1-aaaaa", "r1")
		f.at(time.Hour, "r1")
		if f.placeholderCount() != 1 {
			t.Fatal("a reconciler without placeholders deleted a pod")
		}
	})
}
