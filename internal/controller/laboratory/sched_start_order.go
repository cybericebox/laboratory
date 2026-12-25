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

// failedDependency is the cause that keeps a device with startAfter from starting: the first device of the chain that did not start,
// failed by the scheduler, refused for its memory and so never sent, or switched off. Empty for a released device and while every dependency may
// still come up. A failed device may still become ready, so the cause is read again on every pass.
func failedDependency(snap *clusterView, d *laboratoryv1alpha1.Device, defaults DeviceDefaults) string {
	if startReleased(d) {
		return ""
	}
	for _, name := range d.Spec.StartAfter {
		dep := snap.devices[devicePodKey(d.Namespace, d.Spec.LabRef, name)]
		if dep == nil {
			continue
		}
		if dep.Spec.Stopped {
			return name // it will not come up until it is switched on; its Ready may still say what was before
		}
		if dep.Status.Ready {
			continue
		}
		if dependencyFailed(dep) {
			return dep.Status.Scheduling.Failure.Dependency
		}
		s := dep.Status.Scheduling
		if s != nil && s.State == laboratoryv1alpha1.PodFailed ||
			refusedForMemory(dep, dep.Spec.Profile, dep.Spec.Name, dep.Spec.Resources, defaults) {
			return name
		}
	}
	return ""
}

// observeStartOrder records that a device is not started because a dependency did not start, and takes that back when the dependency
// came up after all: a device that was sent goes on waiting in its pod, one that was not sent is queued again. handled says the pass
// has nothing else to decide about the device. A chain follows its cause one scheduling pass at a time.
func (s *Scheduler) observeStartOrder(ctx context.Context, snap *clusterView, d *laboratoryv1alpha1.Device, now time.Time) (handled bool, err error) {
	cur := d.Status.Scheduling
	if cur == nil {
		return false, nil
	}
	waits := cur.State == laboratoryv1alpha1.PodQueued || cur.State == laboratoryv1alpha1.PodStarting
	if len(d.Spec.StartAfter) == 0 || !waits && !dependencyFailed(d) {
		return false, nil
	}
	cause := failedDependency(snap, d, s.Defaults)
	ps := cur.DeepCopy()
	switch {
	case cause != "" && dependencyFailed(d) && cur.Failure.Dependency == cause:
		return true, nil
	case cause != "":
		stamp := metav1.NewTime(now)
		ps.State, ps.Withdrawals = laboratoryv1alpha1.PodFailed, 0
		ps.Failure = &laboratoryv1alpha1.PodFailure{Reason: laboratoryv1alpha1.FailureDependency, Dependency: cause,
			Message: fmt.Sprintf("did not start because %s did not start", cause), At: &stamp}
	case dependencyFailed(d):
		ps.State, ps.Failure = laboratoryv1alpha1.PodQueued, nil
		if cur.DispatchedAt != nil {
			ps.State = laboratoryv1alpha1.PodStarting
		}
	default:
		return false, nil
	}
	if err := s.setDevice(ctx, d, ps); err != nil {
		return true, err
	}
	if cause != "" && s.Recorder != nil {
		s.Recorder.Eventf(d, "Warning", "PodStartFailed", "%s: %s", ps.Failure.Reason, ps.Failure.Message)
	}
	return true, nil
}
