package laboratory

import (
	"context"
	"reflect"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/probe"
)

// The start order of a device (spec.startAfter). Its pod is made, placed and counted like any other, so admission, placement and
// reservations know nothing about the order; a first init container then waits until the operator, having seen every dependency ready,
// sets an annotation on the pod. A released device stays released until the whole lab is started again: its restarts wait for nothing.

// startOrderFallback is how often a device that still waits is looked at again without an event. What moves it is an event: a change of a
// dependency (devicesAfterDependency) or of its own pod (devicesForStartWaitPod); this only covers one that was lost.
const startOrderFallback = time.Minute

// dependencyUp says a dependency holds nobody back: ready, and not switched off (the Ready of a switched-off device may be an old one).
func dependencyUp(d *laboratoryv1alpha1.Device) bool { return d.Status.Ready && !d.Spec.Stopped }

// withStartWait adds the init container that holds the pod, first of all.
func (r *DeviceReconciler) withStartWait(device *laboratoryv1alpha1.Device, spec *corev1.PodSpec) {
	if len(device.Spec.StartAfter) == 0 || r.NetConfigImage == "" {
		return
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: names.StartWaitVolume, VolumeSource: corev1.VolumeSource{
		DownwardAPI: &corev1.DownwardAPIVolumeSource{Items: []corev1.DownwardAPIVolumeFile{{
			Path:     "released",
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['" + names.AnnotationStartReleased + "']"},
		}}},
	}})
	small := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("20m"), corev1.ResourceMemory: resource.MustParse("32Mi")}
	spec.InitContainers = append([]corev1.Container{{
		Name:            names.StartWaitInitContainer,
		Image:           r.deviceImage(device, r.NetConfigImage),
		ImagePullPolicy: corev1.PullIfNotPresent,
		Command:         []string{names.ProbeImageBinary, probe.CommandWaitFile, names.StartWaitFile},
		VolumeMounts:    []corev1.VolumeMount{{Name: names.StartWaitVolume, MountPath: names.StartWaitDir, ReadOnly: true}},
		Resources:       corev1.ResourceRequirements{Requests: small, Limits: small},
		SecurityContext: &corev1.SecurityContext{Capabilities: capsOf(), AllowPrivilegeEscalation: ptrBool(false), ReadOnlyRootFilesystem: ptrBool(true)},
	}}, spec.InitContainers...)
}

// dependencyFailed says the device is not started because a dependency did not start. The scheduler takes it back if that one comes up.
func dependencyFailed(device *laboratoryv1alpha1.Device) bool {
	s := device.Status.Scheduling
	return s != nil && s.State == laboratoryv1alpha1.PodFailed && s.Failure != nil && s.Failure.Reason == laboratoryv1alpha1.FailureDependency
}

// startReleased says the device waits for nothing.
func startReleased(device *laboratoryv1alpha1.Device) bool {
	return len(device.Spec.StartAfter) == 0 || device.Status.StartOrder != nil && device.Status.StartOrder.ReleasedAt != nil
}

// reconcileStartOrder releases a device whose dependencies are ready and keeps its pods marked as released.
func (r *DeviceReconciler) reconcileStartOrder(ctx context.Context, device *laboratoryv1alpha1.Device) error {
	if len(device.Spec.StartAfter) == 0 {
		return nil
	}
	// A gang the scheduler withdrew, and a group that is suspended, start over: the order holds again.
	suspended, err := r.deviceSuspended(ctx, device)
	if err != nil {
		return err
	}
	if r.withdrawnByScheduler(device) || suspended && !device.Spec.Stopped {
		return r.setStartOrder(ctx, device, nil)
	}
	// the pods of a Deployment are not owned by the Device, so they are found by their labels
	var list corev1.PodList
	if err := r.List(ctx, &list, client.InNamespace(device.Namespace),
		client.MatchingLabels{names.LabelLab: device.Spec.LabRef, names.LabelDevice: device.Spec.Name}); err != nil {
		return err
	}
	pods := list.Items
	if startReleased(device) {
		return r.markReleased(ctx, pods)
	}
	waiting, err := dependenciesDown(ctx, r.Client, device)
	if err != nil {
		return err
	}
	next := &laboratoryv1alpha1.DeviceStartOrder{WaitingFor: waiting}
	live := 0
	for i := range pods {
		if pods[i].DeletionTimestamp != nil {
			continue
		}
		live++
		for _, s := range pods[i].Status.InitContainerStatuses {
			next.Held = next.Held || s.Name == names.StartWaitInitContainer && s.State.Running != nil
		}
	}
	// Released only with a pod to tell: the pod exists once the lab was started, so no dependency is left over from before.
	if len(next.WaitingFor) == 0 && live > 0 {
		// The release is for the whole start of the lab and cannot be taken back, and the cache may still hold the Ready of before a stop
		// of the lab: this one time the dependencies are read from the API server.
		if next.WaitingFor, err = dependenciesDown(ctx, r.reader(), device); err != nil {
			return err
		}
	}
	if len(next.WaitingFor) == 0 && live > 0 {
		now := metav1.NewTime(r.now())
		next.ReleasedAt, next.Held = &now, false
		if err := r.setStartOrder(ctx, device, next); err != nil {
			return err
		}
		return r.markReleased(ctx, pods)
	}
	return r.setStartOrder(ctx, device, next)
}

// rememberReleased records on the lab, before the device is deleted to be made again, that it was already let go.
func (r *LabReconciler) rememberReleased(ctx context.Context, lab *laboratoryv1alpha1.Lab, tmpl laboratoryv1alpha1.DeviceTemplate, old *laboratoryv1alpha1.Device) error {
	have := old.Annotations[names.AnnotationTemplateHash]
	if len(tmpl.StartAfter) == 0 || !old.DeletionTimestamp.IsZero() || have == "" || have == templateHash(tmpl) || !startReleased(old) ||
		slices.Contains(lab.Status.StartReleased, tmpl.Name) {
		return nil
	}
	return r.patchStartReleased(ctx, lab, append(slices.Clone(lab.Status.StartReleased), tmpl.Name))
}

// keepReleased carries the release of an existing device over its replacement, at whichever end of it this pass is.
func (r *LabReconciler) keepReleased(ctx context.Context, lab *laboratoryv1alpha1.Lab, tmpl laboratoryv1alpha1.DeviceTemplate, d *laboratoryv1alpha1.Device) error {
	if err := r.releaseReplaced(ctx, lab, tmpl, d); err != nil {
		return err
	}
	return r.rememberReleased(ctx, lab, tmpl, d)
}

// createDevice creates the Device of a template; one made in place of a released one is released.
func (r *LabReconciler) createDevice(ctx context.Context, lab *laboratoryv1alpha1.Lab, tmpl laboratoryv1alpha1.DeviceTemplate, d *laboratoryv1alpha1.Device) error {
	if err := r.Create(ctx, d); err != nil {
		return err
	}
	return r.releaseReplaced(ctx, lab, tmpl, d)
}

// releaseReplaced releases the device that was made in place of a released one, and forgets it once that is written.
func (r *LabReconciler) releaseReplaced(ctx context.Context, lab *laboratoryv1alpha1.Lab, tmpl laboratoryv1alpha1.DeviceTemplate, d *laboratoryv1alpha1.Device) error {
	i := slices.Index(lab.Status.StartReleased, tmpl.Name)
	if i < 0 || !d.DeletionTimestamp.IsZero() || d.Annotations[names.AnnotationTemplateHash] != templateHash(tmpl) {
		return nil
	}
	if !startReleased(d) {
		orig := d.DeepCopy()
		now := metav1.Now()
		d.Status.StartOrder = &laboratoryv1alpha1.DeviceStartOrder{ReleasedAt: &now}
		if err := r.Status().Patch(ctx, d, client.MergeFrom(orig)); err != nil {
			return err
		}
	}
	return r.patchStartReleased(ctx, lab, slices.Delete(slices.Clone(lab.Status.StartReleased), i, i+1))
}

// patchStartReleased writes the list alone, leaving what else this pass has changed in the status of the lab in memory.
func (r *LabReconciler) patchStartReleased(ctx context.Context, lab *laboratoryv1alpha1.Lab, list []string) error {
	base := lab.DeepCopy()
	next := base.DeepCopy()
	next.Status.StartReleased = list
	if err := r.Status().Patch(ctx, next, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	lab.ResourceVersion, lab.Status.StartReleased = next.ResourceVersion, list
	return nil
}

// dependenciesDown are the devices of startAfter that are not up, as the reader sees them.
func dependenciesDown(ctx context.Context, reader client.Reader, device *laboratoryv1alpha1.Device) ([]string, error) {
	var down []string
	for _, name := range device.Spec.StartAfter {
		d, err := devices.Get(ctx, reader, device.Namespace, device.Spec.LabRef, name)
		if client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		if err != nil || !dependencyUp(d) {
			down = append(down, name)
		}
	}
	return down, nil
}

// devicesAfterDependency are the devices of the lab that start after the changed one.
func (r *DeviceReconciler) devicesAfterDependency(ctx context.Context, obj client.Object) []reconcile.Request {
	dep, ok := obj.(*laboratoryv1alpha1.Device)
	if !ok {
		return nil
	}
	var list laboratoryv1alpha1.DeviceList
	if err := r.List(ctx, &list, client.InNamespace(dep.Namespace)); err != nil {
		return nil // the fallback recheck covers it
	}
	var out []reconcile.Request
	for i := range list.Items {
		if d := &list.Items[i]; d.Spec.LabRef == dep.Spec.LabRef && slices.Contains(d.Spec.StartAfter, dep.Spec.Name) {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(d)})
		}
	}
	return out
}

// dependencyMoved passes the changes of a device that can move its dependents: whether it is up.
func dependencyMoved() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		was, ok1 := e.ObjectOld.(*laboratoryv1alpha1.Device)
		is, ok2 := e.ObjectNew.(*laboratoryv1alpha1.Device)
		return !ok1 || !ok2 || dependencyUp(was) != dependencyUp(is)
	}}
}

// devicesForStartWaitPod is the device of a pod that has the wait: a pod of a Deployment is not owned by its Device, and a new one, or
// one that started to wait, is to be told or counted.
func devicesForStartWaitPod(_ context.Context, obj client.Object) []reconcile.Request {
	pod, ok := obj.(*corev1.Pod)
	if !ok || !slices.ContainsFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == names.StartWaitInitContainer }) {
		return nil
	}
	var out []reconcile.Request
	for _, n := range devices.Candidates(pod.Labels[names.LabelLab], pod.Labels[names.LabelDevice]) {
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: n, Namespace: pod.Namespace}})
	}
	return out
}

func (r *DeviceReconciler) setStartOrder(ctx context.Context, device *laboratoryv1alpha1.Device, next *laboratoryv1alpha1.DeviceStartOrder) error {
	if reflect.DeepEqual(device.Status.StartOrder, next) {
		return nil
	}
	orig := device.DeepCopy()
	device.Status.StartOrder = next
	return r.Status().Patch(ctx, device, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{}))
}

func (r *DeviceReconciler) markReleased(ctx context.Context, pods []corev1.Pod) error {
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Annotations[names.AnnotationStartReleased] == valueTrue {
			continue
		}
		orig := p.DeepCopy()
		if p.Annotations == nil {
			p.Annotations = map[string]string{}
		}
		p.Annotations[names.AnnotationStartReleased] = valueTrue
		if err := r.Patch(ctx, p, client.MergeFrom(orig)); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	return nil
}
