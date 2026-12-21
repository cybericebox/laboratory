package laboratory

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devicestate"
)

// The state of a device that is switched off by itself (StopDevices, Device.spec.stopped) is saved BEFORE its pod is deleted. The kubelet removes the
// container of a deleted pod, and its writable layer with it, about a second after the container exits, so an exit snapshot of a state of any
// size races it (and lost). The stop uses the required capture of a lab stop: the node-agent freezes the container, saves its state (a vm
// saves its disk first) and holds it; the pod is deleted when the capture is committed. It is bounded and never keeps the device running: a capture that
// fails or is not done in time is reported with an event and the device is stopped as it was before (its exit snapshot is then taken as it can be).
const (
	// defaultStopCaptureTimeout is the time the node-agent has for the capture of a stopping device.
	defaultStopCaptureTimeout = 90 * time.Second
	// stopCaptureGrace is how long the controller waits beyond that for the answer (the node-agent's own deadline ends first).
	stopCaptureGrace = 20 * time.Second
	stopCaptureRetry = time.Second
)

func (r *DeviceReconciler) stopCaptureTimeout() time.Duration {
	if r.StopCaptureTimeout > 0 {
		return r.StopCaptureTimeout
	}
	return defaultStopCaptureTimeout
}

// stopCaptureOp is the operation of the capture of this pod before the stop of its device.
func stopCaptureOp(pod *corev1.Pod) string { return devicestate.DeviceStopOperationPrefix + pod.Name }

func isStopCapture(req *laboratoryv1alpha1.DeviceCaptureRequest) bool {
	return req != nil && strings.HasPrefix(req.OperationID, devicestate.DeviceStopOperationPrefix)
}

// captureBeforeStop runs the capture of the state of a device that is being switched off. It returns true when the pod may be deleted now (the
// state is saved and held, or the capture failed, timed out, or does not apply); false with a result to wait for it.
func (r *DeviceReconciler) captureBeforeStop(ctx context.Context, device *laboratoryv1alpha1.Device, cur *corev1.Pod) (bool, ctrl.Result, error) {
	if !stopCaptureApplies(device, cur) {
		return true, ctrl.Result{}, nil
	}
	var fresh laboratoryv1alpha1.Device
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(device), &fresh); err != nil {
		return false, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if fresh.Status.State == nil || fresh.Spec.State == nil || !fresh.Spec.Stopped {
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
	}
	var pod corev1.Pod
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(cur), &pod); err != nil {
		return false, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if pod.DeletionTimestamp != nil {
		return true, ctrl.Result{}, nil
	}
	op := stopCaptureOp(&pod)
	req := fresh.Spec.State.CaptureRequest
	if req != nil && !isStopCapture(req) {
		// the capture of a lab stop is in progress: it deletes the pod itself
		return true, ctrl.Result{}, nil
	}
	key := string(fresh.UID) + "/" + op
	if req == nil || req.OperationID != op || req.PodUID != string(pod.UID) || req.Epoch != fresh.Status.State.Epoch || req.Incarnation != fresh.Status.State.Incarnation {
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, r.askStopCapture(ctx, &fresh, &pod, op, key)
	}
	started := r.now()
	if v, ok := r.stopCaptureStarted.Load(key); ok {
		started = v.(time.Time)
	} else {
		r.stopCaptureStarted.Store(key, started) // the controller restarted: the clock starts again
	}
	giveUp := func(reason string) (bool, ctrl.Result, error) {
		r.stopCaptureStarted.Delete(key)
		r.warnDevice(&fresh, "StopCaptureFailed", fmt.Sprintf("the state of the device was not saved before it stopped (%s); it is stopped anyway", reason))
		return true, ctrl.Result{}, nil
	}
	result := fresh.Status.State.Capture
	matches := result != nil && result.OperationID == op && result.PodUID == string(pod.UID)
	if matches && result.Result == "Failed" {
		return giveUp(strings.TrimSpace("the capture failed: " + result.Error))
	}
	if r.now().Sub(started) > r.stopCaptureTimeout()+stopCaptureGrace {
		return giveUp("the capture was not done in " + r.stopCaptureTimeout().String())
	}
	if !matches || !devicestate.CaptureGuardMatches(&pod, req, result) {
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
	}
	if req.CommitNodeAgentEpoch != result.NodeAgentEpoch {
		base := fresh.DeepCopy()
		fresh.Spec.State.CaptureRequest.CommitNodeAgentEpoch = result.NodeAgentEpoch
		if err := r.Patch(ctx, &fresh, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil && !errors.IsConflict(err) {
			return false, ctrl.Result{}, err
		}
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
	}
	return r.deleteCapturedPod(ctx, &pod, req, result, key)
}

// stopCaptureApplies says the pod is the running pod of a device that is switched off and keeps its state.
func stopCaptureApplies(device *laboratoryv1alpha1.Device, cur *corev1.Pod) bool {
	return device.Spec.Stopped && deviceStateEnabled(device) && device.Status.State != nil && cur.DeletionTimestamp == nil && !isTerminal(cur) && cur.Status.Phase == corev1.PodRunning
}

// askStopCapture writes the request of the capture of pod before the stop of the device.
func (r *DeviceReconciler) askStopCapture(ctx context.Context, fresh *laboratoryv1alpha1.Device, pod *corev1.Pod, op, key string) error {
	base := fresh.DeepCopy()
	fresh.Spec.State.CaptureRequest = &laboratoryv1alpha1.DeviceCaptureRequest{
		OperationID: op, LifecycleRevision: devicestate.DeviceStopRevision, PodUID: string(pod.UID), PodResourceVersion: pod.ResourceVersion,
		Epoch: fresh.Status.State.Epoch, Incarnation: fresh.Status.State.Incarnation, DeadlineSeconds: int32(r.stopCaptureTimeout() / time.Second),
	}
	if err := r.Patch(ctx, fresh, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		if errors.IsConflict(err) {
			return nil
		}
		return err
	}
	r.stopCaptureStarted.Store(key, r.now())
	return nil
}

// deleteCapturedPod deletes the pod whose capture is committed, on the exact pod it was made for.
func (r *DeviceReconciler) deleteCapturedPod(ctx context.Context, pod *corev1.Pod, req *laboratoryv1alpha1.DeviceCaptureRequest, result *laboratoryv1alpha1.DeviceCaptureResult, key string) (bool, ctrl.Result, error) {
	if !devicestate.CaptureCommittedGuardMatches(pod, req, result) {
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
	}
	pre, err := devicestate.CaptureCommittedDeletePreconditions(pod, req, result)
	if err != nil {
		return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
	}
	r.stopCaptureStarted.Delete(key)
	if err := r.Delete(ctx, pod, client.Preconditions(*pre)); err != nil && !errors.IsNotFound(err) {
		if errors.IsConflict(err) {
			return false, ctrl.Result{RequeueAfter: stopCaptureRetry}, nil
		}
		return false, ctrl.Result{}, err
	}
	return false, ctrl.Result{RequeueAfter: 2 * time.Second}, nil
}

// clearStopCapture removes the request of a stop capture that is over: the pod is gone, or the device runs again.
func (r *DeviceReconciler) clearStopCapture(ctx context.Context, device *laboratoryv1alpha1.Device) error {
	if device.Spec.State == nil || !isStopCapture(device.Spec.State.CaptureRequest) {
		return nil
	}
	var fresh laboratoryv1alpha1.Device
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: device.Namespace, Name: device.Name}, &fresh); err != nil {
		return client.IgnoreNotFound(err)
	}
	if fresh.Spec.State == nil || !isStopCapture(fresh.Spec.State.CaptureRequest) {
		return nil
	}
	base := fresh.DeepCopy()
	fresh.Spec.State.CaptureRequest = nil
	if err := r.Patch(ctx, &fresh, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil && !errors.IsConflict(err) && !errors.IsNotFound(err) {
		return err
	}
	return nil
}

// warnDevice records a warning event of the device, when the reconciler has a recorder.
func (r *DeviceReconciler) warnDevice(device *laboratoryv1alpha1.Device, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(device, corev1.EventTypeWarning, reason, msg)
	}
}
