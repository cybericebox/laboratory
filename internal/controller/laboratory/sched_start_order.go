package laboratory

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// held says the pod of the device is up and waits for the devices it starts after (see device_start_order.go).
func held(d *laboratoryv1alpha1.Device) bool {
	return d.Status.StartOrder != nil && d.Status.StartOrder.ReleasedAt == nil && d.Status.StartOrder.Held
}

// holdsSlot says a sent pod counts against the window: not while it waits for a node, nor while it waits for other devices.
func holdsSlot(p *schedPod, waiting map[*schedPod]bool) bool { return !waiting[p] && !p.held }

// failedDependency is the first device of startAfter that did not start: failed by the scheduler, or refused for its memory and so
// never sent. Empty for a released device, one that already has the verdict, and while every dependency may still come up.
func failedDependency(snap *clusterView, d *laboratoryv1alpha1.Device, defaults DeviceDefaults) string {
	if startReleased(d) || dependencyFailed(d) {
		return ""
	}
	for _, name := range d.Spec.StartAfter {
		dep := snap.devices[devicePodKey(d.Namespace, d.Spec.LabRef, name)]
		if dep == nil || dep.Status.Ready {
			continue
		}
		s := dep.Status.Scheduling
		if s != nil && s.State == laboratoryv1alpha1.PodFailed ||
			refusedForMemory(dep, dep.Spec.Profile, dep.Spec.Name, dep.Spec.Resources, defaults) {
			return name
		}
	}
	return ""
}

// failDependent records that the device is not started because a dependency did not start. It stands until the lab is started again,
// and a chain follows it one scheduling pass at a time.
func (s *Scheduler) failDependent(ctx context.Context, d *laboratoryv1alpha1.Device, cur *laboratoryv1alpha1.PodSchedule, dep string, now time.Time) error {
	stamp := metav1.NewTime(now)
	ps := cur.DeepCopy()
	ps.State, ps.Withdrawals = laboratoryv1alpha1.PodFailed, 0
	ps.Failure = &laboratoryv1alpha1.PodFailure{Reason: laboratoryv1alpha1.FailureDependency, Dependency: dep,
		Message: fmt.Sprintf("did not start because %s did not start", dep), At: &stamp}
	if err := s.setDevice(ctx, d, ps); err != nil {
		return err
	}
	if s.Recorder != nil {
		s.Recorder.Eventf(d, "Warning", "PodStartFailed", "%s: %s", ps.Failure.Reason, ps.Failure.Message)
	}
	return nil
}
