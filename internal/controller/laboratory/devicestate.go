package laboratory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodeagent"
	"github.com/cybericebox/laboratory/internal/snapshot"
)

const (
	// defaultExitSnapshotTimeout is how long a finished pod waits for the
	// node-agent's exit snapshot before the device is recreated from the last one.
	defaultExitSnapshotTimeout = 30 * time.Second
	// defaultVMExitTimeout is the exit snapshot time of a vm device (the node-state default).
	defaultVMExitTimeout = 120 * time.Second
	// quickExit: a pod that ended sooner than this after starting counts as a crash loop step.
	quickExit = 30 * time.Second
	// defaultNodeLossForceDelete is how long a pod may stay Terminating on a node that is NotReady or gone
	// before it is force-deleted (STATE_NODE_LOSS_FORCE_DELETE_AFTER, chart devices.statePersistence.nodeLossForceDeleteAfter).
	defaultNodeLossForceDelete = 5 * time.Minute
	// maxRestartDelay caps the back-off between recreations of a crashing device.
	maxRestartDelay = 2 * time.Minute
)

// SnapshotRegistry is the part of the snapshot registry the controller needs:
// dropping a device's snapshots on reset.
type SnapshotRegistry interface {
	DeleteRepo(ctx context.Context, repo string) error
}

// deviceStateEnabled reports whether the device runs as a snapshot-backed Pod.
func deviceStateEnabled(d *laboratoryv1alpha1.Device) bool {
	return d.Spec.State != nil && d.Spec.State.Enabled
}

// stableDeviceMAC derives a locally administered unicast MAC from the device
// identity, so every incarnation of a device has the same hardware address.
func stableDeviceMAC(namespace, device, iface string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + device + "/" + iface))
	return fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", sum[0], sum[1], sum[2], sum[3], sum[4])
}

// podIncarnation is the incarnation number a pod was created for; 0 if unknown.
func podIncarnation(p *corev1.Pod) int32 {
	n, _ := strconv.ParseInt(p.Annotations[names.AnnotationStateIncarnation], 10, 32)
	return int32(n)
}

// workloadName is the name of the device's Deployment, and the prefix of its pods.
func workloadName(device *laboratoryv1alpha1.Device) string {
	return names.WorkloadName(device.Spec.Name, device.Spec.Code, device.Name)
}

func podName(device *laboratoryv1alpha1.Device, incarnation int32) string {
	return fmt.Sprintf("%s-%d", workloadName(device), incarnation)
}

// reader reads straight from the API server when one is configured.
func (r *DeviceReconciler) reader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

func (r *DeviceReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// exitTimeoutFor is how long the pod of the device waits for its exit snapshot: the last disk layer of a VM is saved after the guest stops and
// is the largest thing the node pushes, so the node-state engine gives it VMExitTimeout (the same chart value) and the operator waits that and
// the usual margin.
func (r *DeviceReconciler) exitTimeoutFor(device *laboratoryv1alpha1.Device) time.Duration {
	if isVM(device) {
		vmWait := r.VMExitTimeout
		if vmWait <= 0 {
			vmWait = defaultVMExitTimeout
		}
		return vmWait + r.exitTimeout()
	}
	return r.exitTimeout()
}

func (r *DeviceReconciler) exitTimeout() time.Duration {
	if r.ExitSnapshotTimeout > 0 {
		return r.ExitSnapshotTimeout
	}
	return defaultExitSnapshotTimeout
}

// nodeLossForceDelete is how long a Terminating pod waits on a lost node; negative means never.
func (r *DeviceReconciler) nodeLossForceDelete() time.Duration {
	if r.NodeLossForceDeleteAfter != 0 {
		return r.NodeLossForceDeleteAfter
	}
	return defaultNodeLossForceDelete
}

// forceDeleteLostPod force-deletes a pod that has been Terminating for longer than the timeout on a node that is
// NotReady or no longer in the cluster: its kubelet cannot confirm the deletion, so the pod would stay forever and the
// device with it. The state comes from the last live snapshot. It reports whether it deleted the pod.
func (r *DeviceReconciler) forceDeleteLostPod(ctx context.Context, pod *corev1.Pod) (bool, error) {
	limit := r.nodeLossForceDelete()
	if limit < 0 || pod.DeletionTimestamp == nil || pod.Spec.NodeName == "" {
		return false, nil
	}
	if r.now().Sub(pod.DeletionTimestamp.Time) < limit {
		return false, nil
	}
	var node corev1.Node
	switch err := r.Get(ctx, types.NamespacedName{Name: pod.Spec.NodeName}, &node); {
	case errors.IsNotFound(err):
	case err != nil:
		return false, err
	default:
		for _, c := range node.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				return false, nil // the node is alive: the pod is going away on its own, however slowly
			}
		}
	}
	zero := int64(0)
	if err := r.Delete(ctx, pod, client.GracePeriodSeconds(zero)); client.IgnoreNotFound(err) != nil {
		return false, err
	}
	ctrl.LoggerFrom(ctx).Info("force-deleted a device pod stuck terminating on a lost node", "pod", pod.Name, "node", pod.Spec.NodeName, "terminatingFor", r.now().Sub(pod.DeletionTimestamp.Time).Round(time.Second).String())
	return true, nil
}

// restartDelay is the back-off before recreating a device whose pods keep
// ending right after they start.
func restartDelay(streak int32) time.Duration {
	if streak <= 0 {
		return 0
	}
	if streak > 10 {
		return maxRestartDelay
	}
	d := 2 * time.Second << (streak - 1)
	if d > maxRestartDelay {
		return maxRestartDelay
	}
	return d
}

// statePatch is a JSON merge patch of status.state. A nil map value removes the field.
type statePatch map[string]any

func (r *DeviceReconciler) patchState(ctx context.Context, device *laboratoryv1alpha1.Device, p statePatch) error {
	raw, err := json.Marshal(map[string]any{"status": map[string]any{"state": p}})
	if err != nil {
		return err
	}
	if err := r.Status().Patch(ctx, device, client.RawPatch(types.MergePatchType, raw)); err != nil {
		return err
	}
	if device.Status.State == nil {
		device.Status.State = &laboratoryv1alpha1.DeviceStateStatus{}
	}
	return nil
}

func isTerminal(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

func podReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// devicePods lists the pods owned by the device, sorted by name.
func (r *DeviceReconciler) devicePods(ctx context.Context, device *laboratoryv1alpha1.Device) ([]corev1.Pod, error) {
	var list corev1.PodList
	if err := r.List(ctx, &list, client.InNamespace(device.Namespace), client.MatchingLabels{
		names.LabelLab:    device.Spec.LabRef,
		names.LabelDevice: device.Spec.Name,
	}); err != nil {
		return nil, err
	}
	var pods []corev1.Pod
	for i := range list.Items {
		if metav1.IsControlledBy(&list.Items[i], device) {
			pods = append(pods, list.Items[i])
		}
	}
	sort.Slice(pods, func(i, j int) bool { return pods[i].Name < pods[j].Name })
	return pods, nil
}

// reconcilePod runs a snapshot-backed device as a bare Pod (restartPolicy
// Never) that this controller owns and recreates. A pod that ends (crash, OOM,
// eviction, node loss) is replaced from the latest snapshot of the device's
// writable layer, once the node-agent finished the exit snapshot or the wait for
// it timed out. The pod name carries an incarnation number, so a replacement
// never shares a name (and an OVS port) with the pod it replaces.
func (r *DeviceReconciler) reconcilePod(ctx context.Context, device *laboratoryv1alpha1.Device) (ctrl.Result, error) {
	suspended, err := r.deviceSuspended(ctx, device)
	if err != nil {
		return ctrl.Result{}, err
	}
	// Voluntary disruption of the pod is blocked by the lab group's PodDisruptionBudget.
	if device.Status.State == nil {
		if err := r.patchState(ctx, device, statePatch{"epoch": 0}); err != nil {
			return ctrl.Result{}, err
		}
	}
	st := device.Status.State
	spec := device.Spec.State
	pods, err := r.devicePods(ctx, device)
	if err != nil {
		return ctrl.Result{}, err
	}

	// A pod stuck Terminating on a lost node is force-deleted after a timeout; the device is then recreated from its last snapshot.
	if gone, err := r.forceDeleteLostPods(ctx, pods); err != nil {
		return ctrl.Result{}, err
	} else if gone {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	if spec.ResetToken != st.ResetToken {
		return r.resetDevice(ctx, device, pods)
	}

	// A device whose memory is above the maximum is refused before it is queued, and never gets a pod; one that has a pod, or ran
	// (its pod ended), is recreated at its declared size and warned.
	if stop, err := r.refuseMemoryAboveMaximum(ctx, device, len(pods) > 0); stop {
		return ctrl.Result{}, err
	}

	// A device that was never dispatched has no pod and waits for the scheduler. A
	// pod that ran once and ended is a recovery: it is recreated at once, with no
	// slot, as before. A device with no record is recorded as running if it ever had a pod.
	if err := r.initScheduling(ctx, device, len(pods) > 0 || st.Incarnation > 0); err != nil {
		return ctrl.Result{}, err
	}
	if r.queuedByScheduler(device) {
		if err := r.deleteWithdrawnPods(ctx, device, pods); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.publishPlacement(ctx, device, nil); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	name := podName(device, st.Incarnation)
	var cur *corev1.Pod
	for i := range pods {
		switch inc := podIncarnation(&pods[i]); {
		case pods[i].Name == name:
			cur = &pods[i]
		case inc > st.Incarnation:
			// The pod is newer than this status: the cached Device is behind the
			// patch that created the pod. Wait for the cache, never act on it.
			return ctrl.Result{RequeueAfter: time.Second}, nil
		case pods[i].DeletionTimestamp == nil:
			// A pod of an older incarnation that is still around: drop it.
			if err := r.Delete(ctx, &pods[i]); client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
		}
	}

	if cur != nil {
		return r.reconcileCurrentPod(ctx, device, cur, suspended)
	}

	// No pod of the current incarnation.
	if err := r.publishPlacement(ctx, device, nil); err != nil {
		return ctrl.Result{}, err
	}
	if suspended {
		return ctrl.Result{}, r.clearStopCapture(ctx, device)
	}
	if bootstrapFailed(device) {
		return ctrl.Result{}, nil // the bootstrap used its attempts: no pod until the device is reset
	}
	if len(pods) > 0 {
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil // an old pod is still going away
	}
	if wait := r.recreateWait(device); wait > 0 {
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	// The pod of the current incarnation may exist although the cache does not show
	// it yet (it was created by the previous reconcile): creating the next one
	// then would start the device twice. Ask the API server.
	if st.Incarnation > 0 {
		var existing corev1.Pod
		err := r.reader().Get(ctx, types.NamespacedName{Namespace: device.Namespace, Name: name}, &existing)
		if err == nil {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		if !errors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
	}
	if err := r.createDevicePod(ctx, device); err != nil {
		if refused, serr := r.refusedForGood(ctx, device, err); refused {
			return ctrl.Result{}, serr // refused with an event: nothing to retry
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// deleteWithdrawnPods deletes the pods of a device the scheduler withdrew (its group did not get every pod a node in time): the
// stop is recorded first, so the next pod waits for this one's exit snapshot; the scheduler sends the device again later.
func (r *DeviceReconciler) deleteWithdrawnPods(ctx context.Context, device *laboratoryv1alpha1.Device, pods []corev1.Pod) error {
	if !r.withdrawnByScheduler(device) || len(pods) == 0 {
		return nil
	}
	if err := r.inventoryWithdrawnPods(ctx, device, pods); err != nil {
		return err
	}
	if err := r.markStopped(ctx, device, r.now()); err != nil {
		return err
	}
	for i := range pods {
		if pods[i].DeletionTimestamp == nil {
			if err := r.Delete(ctx, &pods[i]); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
	}
	return nil
}

// recreateWait is how long to hold off creating the next pod: until the exit
// snapshot of the previous one is done (or timed out) and the crash back-off passed.
func (r *DeviceReconciler) recreateWait(device *laboratoryv1alpha1.Device) time.Duration {
	st := device.Status.State
	if st.Incarnation == 0 || st.StoppedAt == nil {
		return 0
	}
	now := r.now()
	var wait time.Duration
	if st.ExitSnapshotPod != podName(device, st.Incarnation) {
		if left := r.exitTimeoutFor(device) - now.Sub(st.StoppedAt.Time); left > 0 {
			wait = left
		}
	}
	if left := restartDelay(st.CrashStreak) - now.Sub(st.StoppedAt.Time); left > wait {
		wait = left
	}
	return wait
}

func (r *DeviceReconciler) reconcileCurrentPod(ctx context.Context, device *laboratoryv1alpha1.Device, cur *corev1.Pod, suspended bool) (ctrl.Result, error) {
	st := device.Status.State
	spec := device.Spec.State
	now := r.now()

	if cur.DeletionTimestamp != nil {
		if err := r.markStopped(ctx, device, now); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.publishPlacement(ctx, device, nil); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}

	if isTerminal(cur) {
		return r.reconcileEndedPod(ctx, device, cur)
	}

	// A running or starting pod that no longer matches the wanted mode is
	// recycled: its exit snapshot is taken, then it is recreated.
	epoch := fmt.Sprint(st.Epoch)
	if suspended {
		// the state is saved before the pod goes (see captureBeforeStop)
		if proceed, res, err := r.captureBeforeStop(ctx, device, cur); !proceed || err != nil {
			return res, err
		}
	} else if err := r.clearStopCapture(ctx, device); err != nil {
		return ctrl.Result{}, err
	}
	if suspended || cur.Annotations[names.AnnotationStateEpoch] != epoch ||
		(cur.Annotations[names.AnnotationStateRescue] == valueTrue) != spec.Rescue {
		if err := r.markStopped(ctx, device, now); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Delete(ctx, cur); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		if err := r.publishPlacement(ctx, device, nil); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}

	if err := r.publishPlacement(ctx, device, cur); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.reportSnapshotPull(ctx, device, cur); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.reportNodePersistence(ctx, device, cur); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.syncStateBootstrap(ctx, device, cur); err != nil {
		return ctrl.Result{}, err
	}
	if !podReady(cur) || cur.Status.PodIP == "" {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

// pullWarning prefixes the warning the controller sets when a snapshot image cannot be pulled.
const pullWarning = "snapshot image unavailable"

// reportSnapshotPull surfaces a pod stuck pulling its snapshot image as a device
// warning (there is no silent fallback to the base image, which would lose the
// state), and clears the warning once the pod runs.
func (r *DeviceReconciler) reportSnapshotPull(ctx context.Context, device *laboratoryv1alpha1.Device, pod *corev1.Pod) error {
	st := device.Status.State
	failing := ""
	if st.Image != "" && len(pod.Spec.Containers) > 0 && pod.Spec.Containers[0].Image == st.Image {
		for _, cs := range pod.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil && (w.Reason == "ErrImagePull" || w.Reason == "ImagePullBackOff") {
				failing = w.Reason
			}
		}
	}
	if vmSnapshotStuck(pod, st.Image, r.now()) {
		failing = "ImageVolumePending"
	}
	switch {
	case failing != "" && !strings.HasPrefix(st.Warning, pullWarning):
		return r.patchState(ctx, device, statePatch{warningKey: pullWarning + " (" + failing + "): the registry cannot be reached; reset the device to start from the base image"})
	case failing == "" && strings.HasPrefix(st.Warning, pullWarning) && pod.Status.Phase == corev1.PodRunning:
		return r.patchState(ctx, device, statePatch{warningKey: nil})
	}
	return nil
}

// warningKey is the field of the state status that holds the warning of a device.
const warningKey = "warning"

// nodePersistenceWarning prefixes the warning set while the node of the pod says state persistence is not working on it.
const nodePersistenceWarning = "snapshots are not taken on this node"

// reportNodePersistence warns while a device with state persistence runs on a node whose node-state says the feature is unavailable (its
// start-up check failed): the pod runs, but nothing is saved, and without the warning that is invisible. The warning goes away when the
// node reports ready. A node that is not there, or a pod not placed yet, says nothing.
func (r *DeviceReconciler) reportNodePersistence(ctx context.Context, device *laboratoryv1alpha1.Device, pod *corev1.Pod) error {
	st := device.Status.State
	if st == nil || pod.Spec.NodeName == "" {
		return nil
	}
	var node corev1.Node
	if err := r.reader().Get(ctx, client.ObjectKey{Name: pod.Spec.NodeName}, &node); err != nil {
		return client.IgnoreNotFound(err)
	}
	v, ok := node.Annotations[names.AnnotationStatePersistence]
	reason := ""
	switch {
	case ok && v == nodeagent.PreflightReady:
	case !ok:
		reason = "the node has not confirmed it"
	case v == nodeagent.PreflightDisabled:
		reason = "it is switched off on the node"
	default:
		detail, _ := nodeagent.IsUnavailable(v)
		reason = clipReason(strings.Join(strings.Fields(detail), " "))
	}
	switch {
	case reason != "" && !strings.HasPrefix(st.Warning, nodePersistenceWarning):
		return r.patchState(ctx, device, statePatch{warningKey: nodePersistenceWarning + " (" + node.Name + "): " + reason})
	case reason == "" && strings.HasPrefix(st.Warning, nodePersistenceWarning):
		return r.patchState(ctx, device, statePatch{warningKey: nil})
	}
	return nil
}

// reconcileEndedPod handles a pod whose container finished: wait for the exit
// snapshot, count crash-loop steps, delete the pod; the next reconcile creates
// its replacement.
func (r *DeviceReconciler) reconcileEndedPod(ctx context.Context, device *laboratoryv1alpha1.Device, cur *corev1.Pod) (ctrl.Result, error) {
	st := device.Status.State
	now := r.now()
	started, finished := containerTimes(cur)
	if finished.IsZero() {
		finished = now
	}
	if st.StoppedAt == nil {
		if err := r.patchState(ctx, device, statePatch{"stoppedAt": finished.UTC().Format(time.RFC3339)}); err != nil {
			return ctrl.Result{}, err
		}
		st = device.Status.State
		st.StoppedAt = &metav1.Time{Time: finished}
	}
	if err := r.publishPlacement(ctx, device, nil); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.recordEndedBootstrapPod(ctx, device, cur); err != nil {
		return ctrl.Result{}, err
	}
	if st.ExitSnapshotPod != cur.Name {
		if left := r.exitTimeoutFor(device) - now.Sub(st.StoppedAt.Time); left > 0 {
			return ctrl.Result{RequeueAfter: left}, nil
		}
	}
	streak := int32(0)
	if !started.IsZero() && finished.Sub(started) < quickExit {
		streak = st.CrashStreak + 1
	}
	if streak != st.CrashStreak {
		if err := r.patchState(ctx, device, statePatch{"crashStreak": streak}); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := r.Delete(ctx, cur); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: time.Second}, nil
}

// containerTimes returns when the device container started and finished.
func containerTimes(p *corev1.Pod) (started, finished time.Time) {
	for _, cs := range p.Status.ContainerStatuses {
		if t := cs.State.Terminated; t != nil {
			return t.StartedAt.Time, t.FinishedAt.Time
		}
	}
	return time.Time{}, time.Time{}
}

// markStopped records when the controller first saw the current pod end or ordered it to.
func (r *DeviceReconciler) markStopped(ctx context.Context, device *laboratoryv1alpha1.Device, at time.Time) error {
	if device.Status.State.StoppedAt != nil {
		return nil
	}
	if err := r.patchState(ctx, device, statePatch{"stoppedAt": at.UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	device.Status.State.StoppedAt = &metav1.Time{Time: at}
	return nil
}

// publishPlacement mirrors the live pod into the device status (nil: none).
func (r *DeviceReconciler) publishPlacement(ctx context.Context, device *laboratoryv1alpha1.Device, pod *corev1.Pod) error {
	var node, ip, name string
	ready, rescue := false, false
	if pod != nil {
		node, name = pod.Spec.NodeName, pod.Name
		if pod.Status.Phase == corev1.PodRunning {
			ip = pod.Status.PodIP
		}
		ready = podReady(pod)
		rescue = pod.Annotations[names.AnnotationStateRescue] == valueTrue
	}
	st := device.Status.State
	if node == device.Status.NodeName && ip == device.Status.PodIP && name == device.Status.PodName &&
		ready == device.Status.Ready && rescue == st.Rescue {
		return nil
	}
	orig := device.DeepCopy()
	device.Status.NodeName, device.Status.PodIP, device.Status.PodName, device.Status.Ready = node, ip, name, ready
	device.Status.State.Rescue = rescue
	return r.Status().Patch(ctx, device, client.MergeFrom(orig))
}

// forceDeleteLostPods force-deletes the pods stuck Terminating on a lost node (see forceDeleteLostPod); gone: one was deleted.
func (r *DeviceReconciler) forceDeleteLostPods(ctx context.Context, pods []corev1.Pod) (bool, error) {
	for i := range pods {
		if gone, err := r.forceDeleteLostPod(ctx, &pods[i]); gone || err != nil {
			return gone, err
		}
	}
	return false, nil
}

// createDevicePod starts the next incarnation of the device.
func (r *DeviceReconciler) createDevicePod(ctx context.Context, device *laboratoryv1alpha1.Device) error {
	if err := r.refuseUnrunnableProfile(device); err != nil {
		return err
	}
	if err := r.memoryAboveMaximum(device); err != nil && !deviceRan(device) {
		return err
	}
	if err := r.refuseUnbootstrappable(device); err != nil {
		return err
	}
	if err := r.repinPlatformImages(ctx, device); err != nil {
		return err
	}
	if err := r.refuseUncached(device); err != nil {
		return err
	}
	st := device.Status.State
	spec := device.Spec.State
	next := st.Incarnation + 1
	plan, discard := planForStatePod(device, st.Image != "", spec.Rescue)
	image, restored := "", plan.Restored
	if restored {
		image = st.Image
	}
	patch := statePatch{"incarnation": next, "stoppedAt": nil}
	if discard {
		// The saved state comes from a filesystem whose bootstrap did not finish: it is never restored. The pod starts from the
		// base image and bootstraps it again.
		if r.Registry != nil {
			repo := snapshot.Repo(device.Namespace, device.Spec.LabRef, device.Spec.Name)
			if err := r.Registry.DeleteRepo(ctx, repo); err != nil {
				return fmt.Errorf("delete snapshots %s: %w", repo, err)
			}
		}
		patch["image"], patch["snapshotAt"], patch["sizeBytes"], patch["layers"], patch["restoredAt"] = nil, nil, nil, nil, nil
	}
	if launchModeFor(device, plan) == launchRun && bootstrapDone(device) {
		// A clean filesystem again (no state was saved before the pod ended): the bootstrap starts over.
		if err := r.setBootstrapStatus(ctx, device, &laboratoryv1alpha1.DeviceBootstrapStatus{Phase: laboratoryv1alpha1.BootstrapPending}); err != nil {
			return err
		}
	}
	if restored {
		patch["restoredAt"] = r.now().UTC().Format(time.RFC3339)
	}
	if err := r.patchState(ctx, device, patch); err != nil {
		return err
	}
	device.Status.State.Incarnation = next
	device.Status.State.StoppedAt = nil

	labels, _, annotations, podSpec := r.workloadTemplateFor(device, true, plan)
	if err := r.stampGroupName(ctx, device, labels); err != nil {
		return err
	}
	annotations[names.AnnotationStateEpoch] = fmt.Sprint(st.Epoch)
	annotations[names.AnnotationStateDevice] = device.Name
	annotations[names.AnnotationStateIncarnation] = fmt.Sprint(next)
	if spec.Rescue {
		annotations[names.AnnotationStateRescue] = valueTrue
	}
	podSpec.RestartPolicy = corev1.RestartPolicyNever
	c := &podSpec.Containers[0]
	if restored && isVM(device) {
		withSavedDisk(&podSpec, image) // the launcher stays; the disk is the snapshot
	} else if restored {
		c.Image = image // a snapshot image is already local; the template holds the base image
	}
	if spec.Rescue {
		// Start the snapshot with a shell instead of the entrypoint, so a
		// configuration that makes the service crash can be repaired in place.
		// The shell leaves on every signal an image may name as its stop signal
		// (nginx stops on QUIT, not TERM) and polls with short sleeps: the busybox
		// shell runs a trap only between commands.
		c.Command = []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT QUIT HUP USR1 USR2; while :; do sleep 1; done"}
		c.Args = nil
		// The shell is not the application: nothing in it creates /run/ready or serves the port, and the pod is for repair.
		c.ReadinessProbe = nil
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        podName(device, next),
			Namespace:   device.Namespace,
			Labels:      labels,
			Annotations: annotations,
		},
		Spec: podSpec,
	}
	if err := controllerutil.SetControllerReference(device, pod, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, pod); err != nil && !errors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// resetDevice discards the snapshots of a device and starts it from its base
// image: stop the pods, wait for their exit snapshots to end (so none lands
// after the delete), delete the repository, then bump the epoch.
func (r *DeviceReconciler) resetDevice(ctx context.Context, device *laboratoryv1alpha1.Device, pods []corev1.Pod) (ctrl.Result, error) {
	st := device.Status.State
	now := r.now()
	if len(pods) > 0 {
		if err := r.markStopped(ctx, device, now); err != nil {
			return ctrl.Result{}, err
		}
		for i := range pods {
			if pods[i].DeletionTimestamp == nil {
				if err := r.Delete(ctx, &pods[i]); client.IgnoreNotFound(err) != nil {
					return ctrl.Result{}, err
				}
			}
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}
	if st.Incarnation > 0 && st.StoppedAt != nil && st.ExitSnapshotPod != podName(device, st.Incarnation) {
		if left := r.exitTimeoutFor(device) - now.Sub(st.StoppedAt.Time); left > 0 {
			return ctrl.Result{RequeueAfter: left}, nil
		}
	}
	if r.Registry != nil {
		repo := snapshot.Repo(device.Namespace, device.Spec.LabRef, device.Spec.Name)
		if err := r.Registry.DeleteRepo(ctx, repo); err != nil {
			return ctrl.Result{}, fmt.Errorf("delete snapshots %s: %w", repo, err)
		}
	}
	if err := r.patchState(ctx, device, statePatch{
		"epoch":           st.Epoch + 1,
		"resetToken":      device.Spec.State.ResetToken,
		"image":           nil,
		"snapshotAt":      nil,
		"sizeBytes":       nil,
		"layers":          nil,
		"warning":         nil,
		"restoredAt":      nil,
		"stoppedAt":       nil,
		"crashStreak":     nil,
		"exitSnapshotPod": nil,
	}); err != nil {
		return ctrl.Result{}, err
	}
	if bootstrapEnabled(device) {
		// Back to the original image: the bootstrap starts over, and a device that gave up may try again.
		if err := r.setBootstrapStatus(ctx, device, &laboratoryv1alpha1.DeviceBootstrapStatus{Phase: laboratoryv1alpha1.BootstrapPending}); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{Requeue: true}, nil
}
