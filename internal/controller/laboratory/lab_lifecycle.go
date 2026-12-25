package laboratory

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devicestate"
	"github.com/cybericebox/laboratory/internal/names"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

func (r *LabReconciler) lifecycleReader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

// requiredTemplates says which devices of the lab keep state (by name). Required means a snapshot for those; the other devices of the lab stop
// without one and never make the request fail. A lab with writable devices and none that keeps state has nothing to snapshot, which is a
// mistaken request; a device that keeps state must be a container, and the snapshot capability must be there for it.
func (r *LabReconciler) requiredTemplates(l *lab.Lab) (map[string]bool, error) {
	writable := 0
	persistent := map[string]bool{}
	for _, d := range l.Spec.Devices {
		if d.Type == lab.DeviceTypeHub || d.Type == lab.DeviceTypeUnmanagedSwitch {
			continue
		}
		writable++
		if d.Persistence == nil || !d.Persistence.Enabled {
			continue
		}
		if d.Type != lab.DeviceTypeContainer {
			return nil, fmt.Errorf("device %s does not support required persistence", d.Name)
		}
		persistent[d.Name] = true
	}
	if writable > 0 && len(persistent) == 0 {
		return nil, fmt.Errorf("no device of the lab keeps state: there is nothing to snapshot")
	}
	if len(persistent) > 0 && !r.RequiredSnapshotAvailable {
		return nil, fmt.Errorf("required snapshot freezer/registry capability is unavailable")
	}
	return persistent, nil
}

// ValidateRequiredSnapshot is the preparation/acceptance seam. Task4 must call it
// before writing Required intent. Capability stays off until the native proof.
func (r *LabReconciler) ValidateRequiredSnapshot(ctx context.Context, l *lab.Lab) error {
	templatePersistent, err := r.requiredTemplates(l)
	if err != nil {
		return err
	}
	var ds lab.DeviceList
	if err := r.lifecycleReader().List(ctx, &ds, client.InNamespace(l.Namespace)); err != nil {
		return err
	}
	materialized := map[string]bool{}
	for i := range ds.Items {
		d := &ds.Items[i]
		if !ownedLabDevice(l, d) {
			continue
		}
		if d.Spec.Type == lab.DeviceTypeHub || d.Spec.Type == lab.DeviceTypeUnmanagedSwitch {
			continue
		}
		materialized[d.Spec.Name] = true
		if !templatePersistent[d.Spec.Name] {
			continue // a device that keeps no state has no checkpoint to wait for
		}
		complete, err := requiredNeverCreatedScope(l, d)
		if err != nil {
			return err
		}
		if complete {
			continue
		}
		ready := false
		for _, report := range d.Status.RuntimeReports {
			if requiredCheckpointReport(l, d, report) {
				ready = true
				break
			}
		}
		if !ready {
			return fmt.Errorf("device %s has no fresh native checkpoint handshake", d.Name)
		}
		if d.Spec.Type != lab.DeviceTypeContainer || !deviceStateEnabled(d) {
			return fmt.Errorf("device %s has no supported persistence", d.Name)
		}
	}
	var ten lab.Tenant
	tenantName := names.TenantOf(l.Labels)
	var tenantPolicy *lab.Tenant
	for _, template := range l.Spec.Devices {
		if template.Type != lab.DeviceTypeContainer || materialized[template.Name] || !templatePersistent[template.Name] {
			continue
		}
		if tenantPolicy == nil {
			err := r.lifecycleReader().Get(ctx, client.ObjectKey{Name: tenantName}, &ten)
			if err != nil && !apierrors.IsNotFound(err) {
				return err
			}
			if err == nil {
				tenantPolicy = &ten
			}
		}
		if r.deviceStateSpec(tenantPolicy, template) == nil {
			return fmt.Errorf("device %s cannot prepare persistence under current platform/tenant policy", template.Name)
		}
	}
	return nil
}
func ownedLabDevice(l *lab.Lab, d *lab.Device) bool {
	if d.Spec.LabRef != l.Name {
		return false
	}
	for _, o := range d.OwnerReferences {
		if o.Kind == ownerKindLab && o.UID == l.UID && o.Name == l.Name {
			return true
		}
	}
	return false
}
func ownedDevicePod(d *lab.Device, p *corev1.Pod) bool {
	for _, o := range p.OwnerReferences {
		if o.Kind == ownerKindDevice && o.UID == d.UID && o.Name == d.Name {
			return true
		}
	}
	return false
}
func (r *DeviceReconciler) deviceStopped(ctx context.Context, d *lab.Device) (bool, error) {
	if d.Spec.LabRef == "" {
		return false, nil
	}
	var l lab.Lab
	if err := r.reader().Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: d.Spec.LabRef}, &l); err != nil {
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return true, err
	}
	for _, owner := range d.OwnerReferences {
		if owner.Kind == ownerKindLab && owner.Name == l.Name && owner.UID != l.UID {
			return true, nil
		}
	}

	return l.Spec.Lifecycle.IsStopped() || l.Spec.Lifecycle != nil && l.Spec.Lifecycle.Terminal || !labStartPrepared(&l), nil
}

// Lifecycle is checked before every ordinary materialization path. This owner
// requests stop but never infers native death or release from an absent API Pod.
func (r *LabReconciler) reconcileLifecycle(ctx context.Context, l *lab.Lab) (bool, ctrl.Result, error) {
	var current lab.Lab
	if err := r.lifecycleReader().Get(ctx, client.ObjectKeyFromObject(l), &current); err != nil {
		return true, ctrl.Result{}, err
	}
	*l = current
	intent := l.Spec.Lifecycle
	if intent == nil {
		if err := r.prepareLabScopes(ctx, l); err != nil {
			return true, ctrl.Result{RequeueAfter: 5 * time.Second}, err
		}
		return false, ctrl.Result{}, nil
	}
	if !intent.IsStopped() {
		if err := r.prepareLabScopes(ctx, l); err != nil {
			if statusErr := r.publishUnknownRunningAllocation(ctx, l); statusErr != nil {
				return true, ctrl.Result{}, statusErr
			}
			return true, ctrl.Result{RequeueAfter: 5 * time.Second}, err
		}
		return r.reconcileLifecycleStart(ctx, l)
	}
	// Task5 is the only native release producer. A matching existing native
	// observation is consumed without inventing one or repeating capture/deletion.
	if exactStoppedRelease(l) {
		next := l.Status.Lifecycle.DeepCopy()
		ok, at, boot, err := r.currentAccessFence(ctx, l)
		if err != nil {
			return true, ctrl.Result{}, err
		}
		next.AccessFenced = ok
		next.AccessFencedAt = at
		next.AccessFenceVPNBootID = boot
		return true, ctrl.Result{RequeueAfter: 30 * time.Second}, r.patchLifecycle(ctx, l, next)
	}
	next := &lab.LabLifecycleStatus{ObservedState: "Stopping", OperationID: intent.OperationID, Revision: intent.Revision, LabUID: string(l.UID), ObservedGeneration: l.Generation, RequestedAt: ptrTime(metav1.Now())}
	if old := l.Status.Lifecycle; currentLifecycleStopObservation(l, old) {
		next.RequestedAt = old.RequestedAt
		next.SnapshotComplete = old.SnapshotComplete
	}
	finish := r.lifecycleStopFinish(ctx, l, next)
	// A current durable barrier has already accepted and committed these writers;
	// released runtime cannot supply another live checkpoint handshake.
	if intent.SnapshotMode == snapshotModeRequired && !next.SnapshotComplete {
		if err := r.ValidateRequiredSnapshot(ctx, l); err != nil {
			return finish("StopFailed", "PreparationFailed", err)
		}
	}
	if intent.SnapshotMode != "Skip" && intent.SnapshotMode != snapshotModeRequired {
		return finish("StopFailed", "InvalidSnapshotPolicy", fmt.Errorf("explicit snapshot mode required"))
	}
	fenced, at, boot, err := r.currentAccessFence(ctx, l)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	next.AccessFenced = fenced
	next.AccessFencedAt = at
	next.AccessFenceVPNBootID = boot
	if old := l.Status.Lifecycle; old != nil && old.ObservedState == "StopFailed" && old.OperationID == intent.OperationID && old.Revision == intent.Revision && old.ObservedGeneration == l.Generation {
		return finish("StopFailed", old.Reason, fmt.Errorf("%s", old.Error))
	}
	if !fenced {
		return finish("Stopping", "WaitingForAccessFence", nil)
	}
	targets, err := r.lifecycleStopTargets(ctx, l)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	if err := r.prepareLabScopes(ctx, l); err != nil {
		return finish(observationStateUnknown, "WaitingForNativeScopeInventory", err)
	}
	if handled, result, err := r.inventoryLifecycleStop(ctx, l, targets, finish); handled {
		return handled, result, err
	}
	if intent.SnapshotMode == snapshotModeRequired {
		if handled, result, err := r.prepareLifecycleCaptures(ctx, l, next, targets, finish); handled {
			return handled, result, err
		}
		if handled, result, err := r.commitLifecycleCaptures(ctx, l, next, targets, finish); handled {
			return handled, result, err
		}
	}
	if handled, result, err := r.deleteLifecycleRuntime(ctx, l, targets, finish); handled {
		return handled, result, err
	}
	return r.publishLifecycleStopAllocation(ctx, l, next, targets, finish)
}
func ptrTime(t metav1.Time) *metav1.Time { return &t }
func (r *LabReconciler) patchLifecycle(ctx context.Context, l *lab.Lab, next *lab.LabLifecycleStatus) error {
	if reflect.DeepEqual(l.Status.Lifecycle, next) {
		return nil
	}
	base := l.DeepCopy()
	l.Status.Lifecycle = next
	return r.Status().Patch(ctx, l, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}
func (r *LabReconciler) reconcileLifecycleStart(ctx context.Context, l *lab.Lab) (bool, ctrl.Result, error) {
	old := l.Status.Lifecycle
	current := old != nil && old.OperationID == l.Spec.Lifecycle.OperationID && old.Revision == l.Spec.Lifecycle.Revision && old.LabUID == string(l.UID) && old.ObservedGeneration == l.Generation
	if l.Spec.Lifecycle.Terminal {
		return true, ctrl.Result{}, fmt.Errorf("terminal laboratory cannot start")
	}
	var ds lab.DeviceList
	if err := r.lifecycleReader().List(ctx, &ds, client.InNamespace(l.Namespace)); err != nil {
		return true, ctrl.Result{}, err
	}
	for i := range ds.Items {
		d := &ds.Items[i]
		if !ownedLabDevice(l, d) {
			continue
		}
		base := d.DeepCopy()
		if !current && d.Spec.State != nil {
			d.Spec.State.CaptureRequest = nil
		}
		if !reflect.DeepEqual(base.Spec, d.Spec) {
			if err := r.Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
				return true, ctrl.Result{}, err
			}
		}
		if d.Spec.Type == lab.DeviceTypeContainer {
			orig := d.DeepCopy()
			// Drop only independently certified retired identities. Unknown old
			// runtime remains held across start and cannot be silently replaced.
			var retained []lab.OwnedRuntimeIdentity
			for _, id := range d.Status.RuntimeInventory {
				if !runtimeRowsReleased([]lab.OwnedRuntimeIdentity{id}, d.Status.RuntimeReports, id.OwnerUID, id.OperationID, id.Revision) {
					retained = append(retained, id)
				}
			}
			d.Status.RuntimeInventory = retained
			if !current {
				d.Status.Ready = false
				now := metav1.Now()
				d.Status.Scheduling = &lab.PodSchedule{State: lab.PodQueued, QueuedAt: &now}
				d.Status.StartOrder = nil // the whole lab starts again: the start order holds again
			}
			if !reflect.DeepEqual(orig.Status, d.Status) {
				if err := r.Status().Patch(ctx, d, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{})); err != nil {
					return true, ctrl.Result{}, err
				}
			}
		}
	}
	if current {
		return false, ctrl.Result{}, nil
	}
	next := &lab.LabLifecycleStatus{ObservedState: "Starting", OperationID: l.Spec.Lifecycle.OperationID, Revision: l.Spec.Lifecycle.Revision, LabUID: string(l.UID), ObservedGeneration: l.Generation}
	allocation, err := r.runningLabAllocation(ctx, l, ds.Items)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	base := l.DeepCopy()
	l.Status.Lifecycle, l.Status.Resources = next, allocation
	l.Status.StartReleased = nil // the whole lab starts again: the start order holds again
	return true, ctrl.Result{RequeueAfter: time.Second}, r.Status().Patch(ctx, l, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// Clear all requests on collective failure. Node-agent invalidation precedes
// thaw, so this never deletes or silently releases a successful held runtime.
func (r *LabReconciler) cancelLifecycleCaptures(ctx context.Context, l *lab.Lab) error {
	var ds lab.DeviceList
	if err := r.lifecycleReader().List(ctx, &ds, client.InNamespace(l.Namespace)); err != nil {
		return err
	}
	for i := range ds.Items {
		d := &ds.Items[i]
		if !ownedLabDevice(l, d) || d.Spec.State == nil || d.Spec.State.CaptureRequest == nil {
			continue
		}
		req := d.Spec.State.CaptureRequest
		if req.OperationID != l.Spec.Lifecycle.OperationID || req.LifecycleRevision != l.Spec.Lifecycle.Revision {
			continue
		}
		base := d.DeepCopy()
		d.Spec.State.CaptureRequest = nil
		if err := r.Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	}
	return nil
}

// Explicit Start publishes its current operation only after every owned device
// is queued. A Lab watch may reach Device or Scheduler before that preparation.
// Legacy labs without lifecycle retain their original Running behavior.
func labStartPrepared(l *lab.Lab) bool {
	intent := l.Spec.Lifecycle
	if intent == nil || intent.DesiredState != lifecycleStateRunning {
		return true
	}
	for _, scope := range l.Status.ScopeInventory {
		if scope.OperationID != intent.OperationID || scope.Revision != intent.Revision {
			if !runtimeRowsReleased([]lab.OwnedRuntimeIdentity{scope}, l.Status.ScopeReports, scope.OwnerUID, scope.OperationID, scope.Revision) {
				return false
			}
		}
	}
	observed := l.Status.Lifecycle
	return observed != nil && observed.LabUID == string(l.UID) && observed.OperationID == intent.OperationID && observed.Revision == intent.Revision && observed.ObservedGeneration == l.Generation && (observed.ObservedState == "Starting" || observed.ObservedState == lifecycleStateRunning)
}

// Deployment Pods are fenced through both immutable owner UIDs, never labels.
func (r *LabReconciler) ownedRuntimeDevicePod(ctx context.Context, d *lab.Device, p *corev1.Pod) (bool, error) {
	if ownedDevicePod(d, p) {
		return true, nil
	}
	for _, o := range p.OwnerReferences {
		if o.Kind != "ReplicaSet" {
			continue
		}
		var rs appsv1.ReplicaSet
		if e := r.lifecycleReader().Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: o.Name}, &rs); e != nil {
			return false, client.IgnoreNotFound(e)
		}
		if rs.UID != o.UID {
			continue
		}
		for _, owner := range rs.OwnerReferences {
			if owner.Kind != "Deployment" {
				continue
			}
			var dep appsv1.Deployment
			if e := r.lifecycleReader().Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: owner.Name}, &dep); e != nil {
				return false, client.IgnoreNotFound(e)
			}
			if dep.UID != owner.UID {
				continue
			}
			for _, parent := range dep.OwnerReferences {
				if parent.Kind == ownerKindDevice && parent.UID == d.UID && parent.Name == d.Name {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func requiredNeverCreatedScope(l *lab.Lab, d *lab.Device) (bool, error) {
	never := d.Status.PodName == "" && d.Status.NodeName == "" && (d.Status.State == nil || d.Status.State.Incarnation == 0)
	if never {
		complete := false
		for _, scope := range l.Status.ScopeInventory {
			if scope.ScopeKind != scopeKindNeverMaterialized || scope.ScopeUID != string(d.UID) || scope.Generation != l.Generation {
				continue
			}
			seen := false
			for _, report := range l.Status.ScopeReports {
				seen = seen || sameDeclaredScope(scope, report.Identity) && report.RuntimeState == "Vacant" && report.Error == "" && nonzeroTime(report.ObservedAt) && time.Since(report.ObservedAt.Time) >= 0 && time.Since(report.ObservedAt.Time) <= 60*time.Second && nonzeroTime(report.RuntimeAbsentAt) && nonzeroTime(report.CgroupAbsentAt) && nonzeroTime(report.AttachmentsAbsentAt)
			}
			if !seen {
				return false, fmt.Errorf("device %s native never-created scope unavailable", d.Name)
			}
			complete = true
		}
		if complete {
			return true, nil
		}
	}
	return false, nil
}
func requiredCheckpointReport(l *lab.Lab, d *lab.Device, report lab.OwnedRuntimeReport) bool {
	id := report.Identity
	return report.Error == "" && (report.RuntimeState == runtimeStateAllocated || report.RuntimeState == "Present") && report.ObservedAt != nil && time.Since(report.ObservedAt.Time) >= 0 && time.Since(report.ObservedAt.Time) <= 60*time.Second && id.OwnerUID == string(l.UID) && id.NodeName == d.Status.NodeName && id.PodUID != "" && id.NodeBootID != "" && len(id.ContainerIDs) > 0 && len(id.CgroupPaths) > 0 && d.Status.State != nil && id.Epoch == d.Status.State.Epoch && id.Incarnation == d.Status.State.Incarnation
}

type lifecycleStopFinish func(string, string, error) (bool, ctrl.Result, error)

type lifecycleStopRuntime struct {
	d    *lab.Device
	pods []corev1.Pod
}

func (r *LabReconciler) lifecycleStopFinish(ctx context.Context, l *lab.Lab, next *lab.LabLifecycleStatus) lifecycleStopFinish {
	return func(state, reason string, err error) (bool, ctrl.Result, error) {
		if next.SnapshotComplete && (state == "StopFailed" || state == "Snapshotting") {
			state = observationStateUnknown
			reason = "CommittedStopBlocked: " + reason
		}
		next.ObservedState = state
		if state == "StopFailed" {
			next.SnapshotComplete = false
			if cancelErr := r.cancelLifecycleCaptures(ctx, l); cancelErr != nil {
				return true, ctrl.Result{}, cancelErr
			}
		}
		next.Reason = reason
		if err != nil {
			next.Error = err.Error()
		}
		return true, ctrl.Result{RequeueAfter: 2 * time.Second}, r.patchLifecycle(ctx, l, next)
	}
}
func (r *LabReconciler) lifecycleStopTargets(ctx context.Context, l *lab.Lab) ([]lifecycleStopRuntime, error) {
	var ds lab.DeviceList
	if err := r.lifecycleReader().List(ctx, &ds, client.InNamespace(l.Namespace)); err != nil {
		return nil, err
	}
	var targets []lifecycleStopRuntime
	for i := range ds.Items {
		d := &ds.Items[i]
		if !ownedLabDevice(l, d) {
			continue
		}
		var ps corev1.PodList
		if err := r.lifecycleReader().List(ctx, &ps, client.InNamespace(l.Namespace)); err != nil {
			return nil, err
		}
		var pods []corev1.Pod
		for _, p := range ps.Items {
			owned, e := r.ownedRuntimeDevicePod(ctx, d, &p)
			if e != nil {
				return nil, e
			}
			if owned {
				pods = append(pods, p)
			}
		}
		targets = append(targets, lifecycleStopRuntime{d, pods})
	}
	return targets, nil
}

// withdrawnStopGrace is how long a lab stop waits for the native inventory of a device the scheduler withdrew before it goes on
// without it.
const withdrawnStopGrace = 2 * time.Minute

// withdrawnDevice says the scheduler withdrew the device's runtime (its record is Queued again after a withdrawal).
func withdrawnDevice(d *lab.Device) bool {
	return d.Status.Scheduling != nil && d.Status.Scheduling.State == lab.PodQueued && d.Status.Scheduling.Withdrawals > 0
}

// withdrawnStopGraceOver says the current stop of the lab was asked withdrawnStopGrace ago or more.
func withdrawnStopGraceOver(l *lab.Lab) bool {
	old := l.Status.Lifecycle
	return currentLifecycleStopObservation(l, old) && old.RequestedAt != nil && time.Since(old.RequestedAt.Time) >= withdrawnStopGrace
}

// noRuntimeTrace decides on a device with no pod and no native inventory at a stop: missing, the stop waits for its inventory;
// skip, the scheduler withdrew its runtime and no native identity of it was kept (its pod never got a node, or no report came
// before the withdrawal), and the bounded wait is over: the stop goes on without it, and the lab says so. Neither: a device that
// never materialized, which the native scope report decides.
func (r *LabReconciler) noRuntimeTrace(l *lab.Lab, d *lab.Device) (skip, missing bool) {
	never := d.Status.PodName == "" && d.Status.NodeName == "" && (d.Status.State == nil || d.Status.State.Incarnation == 0) && d.Status.Scheduling != nil && d.Status.Scheduling.State == lab.PodQueued
	switch {
	case withdrawnDevice(d) && withdrawnStopGraceOver(l):
		return true, false
	case !r.RuntimeObservation || !never:
		return false, true
	}
	return false, false
}

// conditionWithdrawnRuntimeUnverified is set on a lab whose stop went on without the native inventory of withdrawn devices.
const conditionWithdrawnRuntimeUnverified = "WithdrawnRuntimeUnverified"

// markWithdrawnUnverified sets the WithdrawnRuntimeUnverified condition on the lab, naming the devices.
func (r *LabReconciler) markWithdrawnUnverified(ctx context.Context, l *lab.Lab, devices []string) {
	base := l.DeepCopy()
	if !meta.SetStatusCondition(&l.Status.Conditions, metav1.Condition{
		Type: conditionWithdrawnRuntimeUnverified, Status: metav1.ConditionTrue, Reason: "WithdrawnWithoutInventory", ObservedGeneration: l.Generation,
		Message: fmt.Sprintf("the stop went on without the native inventory of the withdrawn devices %s (none was kept within %s)", strings.Join(devices, ", "), withdrawnStopGrace),
	}) {
		return
	}
	if err := r.Status().Patch(ctx, l, client.MergeFrom(base)); err != nil {
		log.FromContext(ctx).Error(err, "mark the withdrawn devices of a stopped lab", "lab", client.ObjectKeyFromObject(l))
	}
}

func (r *LabReconciler) inventoryLifecycleStop(ctx context.Context, l *lab.Lab, targets []lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	intent := l.Spec.Lifecycle
	var unverified []string // withdrawn devices that left no native inventory
	defer func() {
		if len(unverified) > 0 {
			r.markWithdrawnUnverified(ctx, l, unverified)
		}
	}()
	// Capture the complete native identity in controller-owned durable inventory
	// before any scale/delete. Unknown and force-deleted Pods keep prior holdings.
	for _, target := range targets {
		d := target.d
		if d.Spec.Type != lab.DeviceTypeContainer {
			continue
		}
		base := d.DeepCopy()
		for _, p := range target.pods {
			found := false
			for _, report := range d.Status.RuntimeReports {
				id := report.Identity
				if id.OwnerUID == string(l.UID) && id.OperationID == intent.OperationID && id.Revision == intent.Revision && id.PodUID == string(p.UID) && id.NodeName == p.Spec.NodeName && id.NodeBootID != "" && len(id.ContainerIDs) > 0 && len(id.CgroupPaths) > 0 && (len(id.PortKeys) > 0 || id.AttachmentsComplete) {
					exists := false
					for _, old := range d.Status.RuntimeInventory {
						exists = exists || reflect.DeepEqual(old, id)
					}
					if !exists {
						d.Status.RuntimeInventory = append(d.Status.RuntimeInventory, id)
					}
					found = true
					break
				}
			}
			if !found {
				return finish(observationStateUnknown, "WaitingForNativeInventory", nil)
			}
		}
		if len(target.pods) == 0 && len(d.Status.RuntimeInventory) == 0 {
			skip, missing := r.noRuntimeTrace(l, d)
			if missing {
				return finish(observationStateUnknown, "MissingNativeInventory", nil)
			}
			if skip {
				unverified = append(unverified, d.Spec.Name)
			}
		}
		if !reflect.DeepEqual(base.Status.RuntimeInventory, d.Status.RuntimeInventory) {
			if err := r.Status().Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
				return true, ctrl.Result{}, err
			}
		}
	}
	return false, ctrl.Result{}, nil
}
func (r *LabReconciler) prepareLifecycleCaptures(ctx context.Context, l *lab.Lab, next *lab.LabLifecycleStatus, targets []lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	intent := l.Spec.Lifecycle
	// First prepare every request; then validate every guard; no deletion can occur
	// in either pass. Capture-time RV is audit data only.
	pending := false
	for _, target := range targets {
		d := target.d
		if d.Spec.Type != lab.DeviceTypeContainer || !deviceStateEnabled(d) {
			continue // a device that keeps no state is not captured
		}
		for i := range target.pods {
			p := &target.pods[i]
			if p.DeletionTimestamp != nil && next.SnapshotComplete {
				continue
			}
			if p.DeletionTimestamp != nil {
				return finish(observationStateUnknown, "CapturePodDeleting", nil)
			}
			if d.Status.State == nil {
				return finish(observationStateUnknown, "MissingDeviceState", nil)
			}
			req := d.Spec.State.CaptureRequest
			if req == nil || req.OperationID != intent.OperationID || req.LifecycleRevision != intent.Revision || req.PodUID != string(p.UID) || req.Epoch != d.Status.State.Epoch || req.Incarnation != d.Status.State.Incarnation {
				base := d.DeepCopy()
				d.Spec.State.CaptureRequest = &lab.DeviceCaptureRequest{OperationID: intent.OperationID, LifecycleRevision: intent.Revision, PodUID: string(p.UID), PodResourceVersion: p.ResourceVersion, Epoch: d.Status.State.Epoch, Incarnation: d.Status.State.Incarnation, DeadlineSeconds: 300}
				if err := r.Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
					return true, ctrl.Result{}, err
				}
				pending = true
				continue
			}
			result := d.Status.State.Capture
			if result != nil && result.OperationID == intent.OperationID && result.LifecycleRevision == intent.Revision && result.PodUID == string(p.UID) && result.Result == "Failed" {
				return finish("StopFailed", "RequiredCaptureFailed", fmt.Errorf("%s: %s", d.Name, result.Error))
			}
			if !devicestate.CaptureGuardMatches(p, req, result) {
				pending = true
			}
		}
		if len(target.pods) == 0 && (d.Status.PodName != "" || d.Status.State != nil && d.Status.State.Incarnation > 0) && !next.SnapshotComplete {
			return finish(observationStateUnknown, "MissingRuntimeObservation", nil)
		}
	}
	if pending {
		return finish("Snapshotting", "WaitingForRequiredCapture", nil)
	}
	return false, ctrl.Result{}, nil
}
func (r *LabReconciler) commitLifecycleCaptures(ctx context.Context, l *lab.Lab, next *lab.LabLifecycleStatus, targets []lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	// Captures are collectively successful and held. Ask every exact boot to
	// fsync its commit journal and acknowledge in both Pod guard and Device.
	// No first delete is authorized by capture success alone.
	commitsPending := false
	for _, target := range targets {
		d := target.d
		if d.Spec.Type != lab.DeviceTypeContainer || !deviceStateEnabled(d) {
			continue // a device that keeps no state is not captured
		}
		for i := range target.pods {
			p := &target.pods[i]
			if p.DeletionTimestamp != nil && next.SnapshotComplete {
				continue
			}
			if d.Status.State == nil || d.Status.State.Capture == nil {
				return finish(observationStateUnknown, "MissingCommitCapture", nil)
			}
			result := d.Status.State.Capture
			request := d.Spec.State.CaptureRequest
			if request.CommitNodeAgentEpoch != result.NodeAgentEpoch {
				base := d.DeepCopy()
				d.Spec.State.CaptureRequest.CommitNodeAgentEpoch = result.NodeAgentEpoch
				if err := r.Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
					return true, ctrl.Result{}, err
				}
				commitsPending = true
				continue
			}
			if !devicestate.CaptureCommittedGuardMatches(p, request, result) {
				commitsPending = true
			}
		}
	}
	if commitsPending {
		return finish("Snapshotting", "WaitingForDurableCaptureCommit", nil)
	}
	next.SnapshotComplete = true
	// Persist the barrier before any irreversible delete request; retries retain
	// the exact operation only. Native release is still a separate observation.
	if err := r.patchLifecycle(ctx, l, next); err != nil {
		return true, ctrl.Result{}, err
	}
	return false, ctrl.Result{}, nil
}
func (r *LabReconciler) deleteLifecycleDevicePods(ctx context.Context, l *lab.Lab, target lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	intent := l.Spec.Lifecycle
	d := target.d
	for _, old := range target.pods {
		var fresh lab.Device
		if err := r.lifecycleReader().Get(ctx, client.ObjectKeyFromObject(d), &fresh); err != nil {
			return true, ctrl.Result{}, err
		}
		if fresh.UID != d.UID {
			return finish(observationStateUnknown, "DeviceIdentityChanged", nil)
		}
		var pod corev1.Pod
		if err := r.lifecycleReader().Get(ctx, client.ObjectKeyFromObject(&old), &pod); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return true, ctrl.Result{}, err
		}
		if !ownedDevicePod(&fresh, &pod) {
			return finish(observationStateUnknown, "PodIdentityChanged", nil)
		}
		if pod.DeletionTimestamp != nil {
			continue
		}
		pre := &metav1.Preconditions{UID: &pod.UID, ResourceVersion: &pod.ResourceVersion}
		if intent.SnapshotMode == snapshotModeRequired && deviceStateEnabled(&fresh) {
			if fresh.Status.State == nil || fresh.Spec.State == nil {
				return finish(observationStateUnknown, "CaptureMissing", nil)
			}
			var err error
			pre, err = devicestate.CaptureCommittedDeletePreconditions(&pod, fresh.Spec.State.CaptureRequest, fresh.Status.State.Capture)
			if err != nil {
				return finish("Snapshotting", "CaptureGuardChanged", nil)
			}
			req := fresh.Spec.State.CaptureRequest
			if req.OperationID != intent.OperationID || req.LifecycleRevision != intent.Revision || req.Epoch != fresh.Status.State.Epoch || req.Incarnation != fresh.Status.State.Incarnation {
				return finish("Snapshotting", "CaptureIdentityChanged", nil)
			}
		}
		if err := r.Delete(ctx, &pod, client.Preconditions(*pre)); err != nil {
			if apierrors.IsConflict(err) {
				return true, ctrl.Result{RequeueAfter: time.Second}, nil
			}
			if !apierrors.IsNotFound(err) {
				return true, ctrl.Result{}, err
			}
		}
	}
	return false, ctrl.Result{}, nil
}
func (r *LabReconciler) deleteLifecycleRuntime(ctx context.Context, l *lab.Lab, targets []lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	intent := l.Spec.Lifecycle
	for _, target := range targets {
		d := target.d
		var live lab.Lab
		if err := r.lifecycleReader().Get(ctx, client.ObjectKeyFromObject(l), &live); err != nil {
			return true, ctrl.Result{}, err
		}
		if live.UID != l.UID || !reflect.DeepEqual(live.Spec.Lifecycle, intent) {
			return true, ctrl.Result{RequeueAfter: time.Second}, nil
		}
		if ok, _, _, err := r.currentAccessFence(ctx, &live); err != nil || !ok {
			return true, ctrl.Result{RequeueAfter: time.Second}, err
		}
		var dep appsv1.Deployment
		if err := r.lifecycleReader().Get(ctx, client.ObjectKey{Name: workloadName(d), Namespace: d.Namespace}, &dep); err == nil {
			owned := false
			for _, o := range dep.OwnerReferences {
				owned = owned || o.Kind == ownerKindDevice && o.UID == d.UID
			}
			if owned && (dep.Spec.Replicas == nil || *dep.Spec.Replicas != 0) {
				base := dep.DeepCopy()
				dep.Spec.Replicas = ptrInt32(0)
				if err := r.Patch(ctx, &dep, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
					return true, ctrl.Result{}, err
				}
			}
		} else if !apierrors.IsNotFound(err) {
			return true, ctrl.Result{}, err
		}
		if !deviceStateEnabled(d) {
			continue
		}
		if handled, result, err := r.deleteLifecycleDevicePods(ctx, l, target, finish); handled {
			return handled, result, err
		}
	}
	return false, ctrl.Result{}, nil
}

func currentLifecycleStopObservation(l *lab.Lab, old *lab.LabLifecycleStatus) bool {
	intent := l.Spec.Lifecycle
	return old != nil && old.OperationID == intent.OperationID && old.Revision == intent.Revision && old.LabUID == string(l.UID) && old.ObservedGeneration == l.Generation
}

func (r *LabReconciler) publishLifecycleStopAllocation(ctx context.Context, l *lab.Lab, next *lab.LabLifecycleStatus, targets []lifecycleStopRuntime, finish lifecycleStopFinish) (bool, ctrl.Result, error) {
	intent := l.Spec.Lifecycle
	// Task5 is the native observation owner. No API-only path can fabricate its
	// Released acknowledgement, including queued or switch-only topology.
	rows := append([]lab.OwnedRuntimeIdentity(nil), l.Status.ScopeInventory...)
	reports := append([]lab.OwnedRuntimeReport(nil), l.Status.ScopeReports...)
	var quota int64
	for _, target := range targets {
		rows = append(rows, target.d.Status.RuntimeInventory...)
		reports = append(reports, target.d.Status.RuntimeReports...)
		if target.d.Status.State != nil {
			quota += target.d.Status.State.SizeBytes
		}
	}
	allocation := aggregateRuntime(rows, reports, string(l.UID), intent.OperationID, intent.Revision)
	allocation.SnapshotQuotaBytes = quota
	if quota > 0 {
		allocation.StorageState = "Retained"
	}
	base := l.DeepCopy()
	l.Status.Resources = allocation
	if err := r.Status().Patch(ctx, l, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return true, ctrl.Result{}, err
	}
	if allocation.RuntimeState == runtimeStateReleased {
		next.StoppedAt = ptrTime(metav1.Now())
		return finish("Stopped", "NativeRuntimeAndFabricReleased", nil)
	}
	return finish(observationStateUnknown, "WaitingForNativeRuntimeAndFabricObservation", nil)
}
