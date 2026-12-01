package laboratory

import (
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// labGroupSpecChangedForDevices is the predicate of the Device controller's LabGroup watch: a change of the group's spec that a device
// reads (suspend, lifecycle, ...). The agent's child admission (spec.admission, written twice for every lab it creates or starts, each
// write bumping the generation) is a fence for the group stop and no input of a device, so it does not enqueue every device of the group.
func labGroupSpecChangedForDevices() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		oldG, ok1 := e.ObjectOld.(*laboratoryv1alpha1.LabGroup)
		newG, ok2 := e.ObjectNew.(*laboratoryv1alpha1.LabGroup)
		if !ok1 || !ok2 {
			return e.ObjectNew.GetGeneration() != e.ObjectOld.GetGeneration()
		}
		if oldG.Generation == newG.Generation {
			return false
		}
		return groupSpecDiffersBesidesAdmission(oldG, newG)
	}}
}

func groupSpecDiffersBesidesAdmission(oldG, newG *laboratoryv1alpha1.LabGroup) bool {
	os, ns := oldG.Spec.DeepCopy(), newG.Spec.DeepCopy()
	os.Admission, ns.Admission = nil, nil
	return !equality.Semantic.DeepEqual(os, ns)
}
