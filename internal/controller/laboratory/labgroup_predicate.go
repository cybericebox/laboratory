package laboratory

import (
	"reflect"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

// labGroupReconcileWorthy is the predicate of the LabGroup controller's own watch: it drops the update of a group that changes nothing
// the reconcile reads, so the status the reconcile has just written does not queue the same full pass again. Create, delete and
// generic events always pass; the VPN pod watch has its own handler and is not filtered.
func labGroupReconcileWorthy() builder.Predicates {
	return builder.WithPredicates(predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		oldG, ok1 := e.ObjectOld.(*laboratoryv1alpha1.LabGroup)
		newG, ok2 := e.ObjectNew.(*laboratoryv1alpha1.LabGroup)
		return !ok1 || !ok2 || labGroupUpdateMatters(oldG, newG)
	}})
}

// labGroupUpdateMatters says whether the change from old to new is one the reconcile must look at. It is not when only these changed:
//   - the status the reconcile itself computes from other inputs and writes last: Phase, Namespace, Suspended, VPN and ImageWarning
//     (nobody else writes them; the VPN pod has its own watch);
//   - the group's own finalizer being added (the reconcile adds it and goes on in the same pass); its removal passes;
//   - spec.admission of a group without a lifecycle intent: a Lab create/start admission only fences StopLabGroups and is read
//     by the reconcile only while a stop is requested (then the update passes, so the stop does not wait for the 3 s requeue).
//
// A change of metadata (labels, annotations, finalizers, deletion), of any other spec field or status field (the scheduler's Pods,
// the lifecycle observation, the reports of the node) always passes.
func hasOwnFinalizer(fs []string) bool { return slices.Contains(fs, names.FinalizerLabGroup) }

func withoutOwnFinalizer(fs []string) []string {
	var out []string
	for _, f := range fs {
		if f != names.FinalizerLabGroup {
			out = append(out, f)
		}
	}
	return out
}

func labGroupUpdateMatters(oldG, newG *laboratoryv1alpha1.LabGroup) bool {
	if !reflect.DeepEqual(oldG.Labels, newG.Labels) || !reflect.DeepEqual(oldG.Annotations, newG.Annotations) ||
		!reflect.DeepEqual(withoutOwnFinalizer(oldG.Finalizers), withoutOwnFinalizer(newG.Finalizers)) || (oldG.DeletionTimestamp.IsZero() && hasOwnFinalizer(oldG.Finalizers) && !hasOwnFinalizer(newG.Finalizers)) || !reflect.DeepEqual(oldG.OwnerReferences, newG.OwnerReferences) ||
		!oldG.DeletionTimestamp.Equal(newG.DeletionTimestamp) {
		return true
	}
	os, ns := oldG.Spec.DeepCopy(), newG.Spec.DeepCopy()
	if os.Lifecycle == nil && ns.Lifecycle == nil {
		os.Admission, ns.Admission = nil, nil
	}
	if !equality.Semantic.DeepEqual(os, ns) {
		return true
	}
	ost, nst := oldG.Status.DeepCopy(), newG.Status.DeepCopy()
	for _, st := range []*laboratoryv1alpha1.LabGroupStatus{ost, nst} {
		st.Phase, st.Namespace, st.Suspended, st.VPN, st.ImageWarning = "", "", false, laboratoryv1alpha1.LabGroupVPNStatus{}, ""
	}
	return !equality.Semantic.DeepEqual(ost, nst)
}
