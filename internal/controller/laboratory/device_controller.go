package laboratory

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/consolespec"
	"github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/netattach"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/profiles"
	"github.com/cybericebox/laboratory/internal/reconcileutil"
)

// DeviceReconciler reconciles a Device object.
type DeviceReconciler struct {
	client.Client
	// Workers is how many devices are reconciled at once (0 = 1). A device is never reconciled by two workers at once.
	Workers         int
	Scheme          *runtime.Scheme
	LabNodeSelector map[string]string
	LabTolerations  []corev1.Toleration
	// PriorityClass is the class of the device pods (the lowest; it never preempts). Empty = none.
	PriorityClass string
	// SchedulerName is the kube-scheduler profile of the device pods (bin-packing); empty = the default scheduler.
	SchedulerName string
	// Profiles says how device profiles map to nodes; MicroVMRuntimeClass is the RuntimeClass of the pods of a microVM device.
	Profiles            nodecap.ProfilePolicy
	MicroVMRuntimeClass string
	// VMLauncherImage is the image of the launcher of a vm-profile device's pod (QEMU), pinned and mirrored like NetConfigImage; empty:
	// the vm profile cannot run here. VMAllowTCG lets the guest run without KVM (tests only).
	VMLauncherImage string
	VMAllowTCG      bool
	// VMSnapshotMaxDepth is the most images a vm device's disk chain may reach when its state is saved (default 32); VMTerminationGraceSeconds is
	// the grace period of the pod of a vm device with saved state (default 120: the guest powers down, then its last disk layer is saved).
	VMSnapshotMaxDepth        int
	VMTerminationGraceSeconds int64
	// VMExitTimeout is how long the node-state engine may take for the exit snapshot of a vm device (default 120s).
	VMExitTimeout time.Duration
	// TerminationGraceSeconds is the terminationGracePeriodSeconds of the device pods; 0 = the Kubernetes default.
	TerminationGraceSeconds int64
	// NetConfigImage is the image used for the optional init-container that
	// assigns static IP/routes inside a device pod. Must contain `ip` (iproute2)
	// and `sh`. Empty disables static addressing via init-container.
	NetConfigImage string
	// Defaults are the CPU and memory of a device container that declares none.
	Defaults DeviceDefaults
	// Registry is the snapshot registry, nil when state persistence is off; it
	// is used to drop a device's snapshots on reset.
	Registry SnapshotRegistry
	// Recorder records the events of a Device (a lab pull Secret that is missing); nil records none.
	Recorder record.EventRecorder
	// Reader reads from the API server without the cache; nil means Client. Used
	// where a stale cache would start a device twice.
	Reader client.Reader
	// MirrorRegistries are the upstream registries the image cache serves; a
	// device whose spec names a cache prefix (Spec.ImageMirror) pulls its images
	// through it.
	MirrorRegistries []string
	// ExitSnapshotTimeout is how long a finished pod waits for the node-agent's
	// exit snapshot; zero means 30s.
	ExitSnapshotTimeout time.Duration
	// NodeLossForceDeleteAfter is how long a snapshot-backed pod may stay Terminating on a NotReady
	// or missing node before it is force-deleted; zero means 5m, negative never.
	NodeLossForceDeleteAfter time.Duration
	// StopCaptureTimeout is how long the state of a device that is switched off may take to save before its pod is deleted (zero means 90s).
	StopCaptureTimeout time.Duration
	// stopCaptureStarted holds when the capture before a stop began, by device and pod (in memory: a restart starts the clock again).
	stopCaptureStarted sync.Map
	// Now is the clock; nil means time.Now. A field so tests can move time.
	Now func() time.Time
	// Security is the hardening of the device pods (capabilities, user namespaces, ephemeral storage).
	Security PodSecurity
	// Scheduled makes the device wait for the scheduler to dispatch its pod
	// (see device_sched.go). Off: the pod is created as soon as the device is.
	Scheduled bool
}

// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=devices,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=devices/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=devices/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;delete;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=connections,verbs=get;list;watch

func (r *DeviceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, err error) {
	var device laboratoryv1alpha1.Device
	if err := r.Get(ctx, req.NamespacedName, &device); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !device.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&device, names.FinalizerOVSCleanup) {
			// node-agent removes this finalizer after OVS cleanup; poll.
			return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
		}
		return ctrl.Result{}, nil
	}

	if stopped, err := r.deviceStopped(ctx, &device); stopped || err != nil {
		return ctrl.Result{RequeueAfter: 2 * time.Second}, err
	}
	// Full group stop blocks provisioning/recreation only. Existing child runtime
	// is stopped exclusively by the child's guarded lifecycle/capture owner.
	group, groupErr := r.labGroupOfNamespace(ctx, device.Namespace)
	if groupErr != nil {
		return ctrl.Result{}, groupErr
	}
	if group != nil && group.Spec.Lifecycle.IsStopped() {
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}
	switch device.Spec.Type {
	case laboratoryv1alpha1.DeviceTypeUnmanagedSwitch, laboratoryv1alpha1.DeviceTypeHub:
		return r.reconcileSwitch(ctx, &device)
	}

	if err := r.syncPodLabels(ctx, &device); err != nil {
		return ctrl.Result{}, err
	}

	if err := r.reconcileStartOrder(ctx, &device); err != nil {
		return ctrl.Result{}, err
	}
	// events move a waiting device; this is for one that was lost
	if !startReleased(&device) {
		defer func() {
			if res.RequeueAfter == 0 {
				res.RequeueAfter = startOrderFallback
			}
		}()
	}

	if deviceStateEnabled(&device) {
		if err := r.refuseVMRescue(&device); err != nil {
			return ctrl.Result{}, err
		}
		return r.reconcilePod(ctx, &device)
	}
	return r.reconcileWorkload(ctx, &device)
}

// reconcileSwitch resolves readiness for a switch/hub device, which runs no pod.
// A switch is a broadcast domain: it is Ready only once its VNI is allocated AND
// every Connection that attaches to it is wired (Ready) — with at least one such
// Connection. An unwired switch (no Connection selected yet, or a link still
// coming up) is NOT Ready, so the lab does not report a half-built fabric as up.
func (r *DeviceReconciler) reconcileSwitch(ctx context.Context, device *laboratoryv1alpha1.Device) (ctrl.Result, error) {
	ready, err := r.switchReady(ctx, device)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ready != device.Status.Ready {
		device.Status.Ready = ready
		if err := r.Status().Update(ctx, device); err != nil {
			return ctrl.Result{}, err
		}
	}
	// Connection changes enqueue this device (Watches), but requeue as a fallback
	// while not ready in case a status write on the connection side is missed.
	if !ready {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

// switchReady reports whether a switch/hub's fabric is fully established: its VNI
// is allocated and every Connection in the lab that references it is Ready. False
// when no Connection references it yet (nothing to be ready for).
func (r *DeviceReconciler) switchReady(ctx context.Context, device *laboratoryv1alpha1.Device) (bool, error) {
	if device.Status.VNI == nil {
		return false, nil
	}
	// A switch the lab does not cable to anything has no link to wait for: its VNI is
	// the whole fabric, so a lab made only of switches can become Ready.
	var lab laboratoryv1alpha1.Lab
	if err := r.Get(ctx, types.NamespacedName{Namespace: device.Namespace, Name: device.Spec.LabRef}, &lab); err == nil {
		if !labCablesDevice(&lab, device.Spec.Name) {
			return true, nil
		}
	} else if !errors.IsNotFound(err) {
		return false, err
	}
	var conns laboratoryv1alpha1.ConnectionList
	if err := r.List(ctx, &conns, client.InNamespace(device.Namespace)); err != nil {
		return false, err
	}
	found := false
	for i := range conns.Items {
		c := &conns.Items[i]
		if c.Spec.LabRef != device.Spec.LabRef || !connectionRefsDevice(c, device.Spec.Name) {
			continue
		}
		found = true
		if !c.Status.Ready && !cabledToSwitchedOff(&lab, c.Spec.Endpoints) {
			return false, nil
		}
	}
	return found, nil
}

// cabledToSwitchedOff says an end of the connection is a switched-off device of the lab: it has no pod, so the connection cannot be
// wired, and neither its switch nor the lab waits for it.
func cabledToSwitchedOff(lab *laboratoryv1alpha1.Lab, ends []laboratoryv1alpha1.EndpointSpec) bool {
	for _, d := range lab.Spec.Devices {
		if !d.Stopped {
			continue
		}
		for _, e := range ends {
			if e.Device == d.Name {
				return true
			}
		}
	}
	return false
}

// labCablesDevice reports whether any connection of the lab spec has the named device as an endpoint.
func labCablesDevice(lab *laboratoryv1alpha1.Lab, deviceName string) bool {
	for _, c := range lab.Spec.Connections {
		for _, e := range c.Endpoints {
			if e.Device == deviceName {
				return true
			}
		}
	}
	return false
}

// connectionRefsDevice reports whether a Connection has the named device as one
// of its endpoints.
func connectionRefsDevice(c *laboratoryv1alpha1.Connection, deviceName string) bool {
	for _, e := range c.Spec.Endpoints {
		if e.Device == deviceName {
			return true
		}
	}
	return false
}

// reconcileWorkload ensures the device's Deployment exists (replicas=1, Recreate
// strategy) and mirrors its readiness into the Device status. The ReplicaSet
// keeps exactly one pod alive — recreating it on node loss/eviction — so the
// device survives a pod death without the controller re-creating pods by hand.
// NodeName/PodIP come from the live pod (looked up by label), since a Deployment
// pod's name is non-deterministic.
func (r *DeviceReconciler) reconcileWorkload(ctx context.Context, device *laboratoryv1alpha1.Device) (ctrl.Result, error) {
	suspended, err := r.deviceSuspended(ctx, device)
	if err != nil {
		return ctrl.Result{}, err
	}
	replicas := int32(1)
	if suspended {
		replicas = 0
	}

	var dep appsv1.Deployment
	err = r.Get(ctx, types.NamespacedName{Name: workloadName(device), Namespace: device.Namespace}, &dep)

	// A device above the memory maximum that never ran is refused for good (condition and event; a change of the device or of the
	// maximum starts it again); one whose workload exists, or that ran, is only warned.
	if stop, refuseErr := r.refuseMemoryAboveMaximum(ctx, device, !errors.IsNotFound(err)); stop {
		return ctrl.Result{}, refuseErr
	}
	if errors.IsNotFound(err) {
		// A device that is switched off and has no workload gets none: it is recorded as queued, so that switched on it waits for the
		// scheduler instead of counting as running.
		if device.Spec.Stopped {
			return ctrl.Result{}, r.initScheduling(ctx, device, false)
		}
		if !suspended {
			if ok, gateErr := r.mayCreateWorkload(ctx, device); gateErr != nil || !ok {
				return ctrl.Result{}, gateErr // the scheduler's dispatch triggers the next reconcile
			}
		}
		if err := r.createDeployment(ctx, device, replicas); err != nil {
			if stderrors.Is(err, errProfileUnsupported) || isMemoryRefusal(err) {
				return ctrl.Result{}, nil // refused for good, with an event: nothing to retry
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if r.withdrawnByScheduler(device) {
		return ctrl.Result{}, r.deleteWithdrawnWorkload(ctx, device, &dep)
	}
	if !suspended && dep.Spec.Replicas != nil && *dep.Spec.Replicas == 0 {
		if ok, gateErr := r.mayResumeWorkload(ctx, device); gateErr != nil || !ok {
			return ctrl.Result{RequeueAfter: 2 * time.Second}, gateErr
		}
	}
	// A workload that already runs needs no dispatch.
	if err := r.initScheduling(ctx, device, true); err != nil {
		return ctrl.Result{}, err
	}

	// Voluntary disruption is blocked by the lab group's PodDisruptionBudget; the
	// per-device budget of older versions would overlap it (an eviction fails for
	// a pod under two budgets), so it is removed.
	if err := r.deleteLegacyPodDisruptionBudget(ctx, device); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.syncWorkload(ctx, device, &dep, replicas); err != nil {
		return ctrl.Result{}, err
	}

	nodeName, podIP, podName := r.devicePodPlacement(ctx, device)
	ready := dep.Status.AvailableReplicas >= 1

	if err := r.publishWorkloadPlacement(ctx, device, nodeName, podIP, podName, ready); err != nil {
		return ctrl.Result{}, err
	}
	// Deployment changes trigger reconcile, but a pod getting its IP does not
	// (the pod is owned by the ReplicaSet, not the Device) — requeue until the
	// placement is fully observed.
	if !suspended && (!ready || podIP == "" || podName == "") {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

// mayResumeWorkload says a retained zero-replica Deployment may be scaled up. Stop retains it: its existence cannot bypass the new
// Start queue, and a device queued again (switched on after it was switched off before it ever ran) waits for its turn as well.
func (r *DeviceReconciler) mayResumeWorkload(ctx context.Context, device *laboratoryv1alpha1.Device) (bool, error) {
	if device.Spec.LabRef == "" {
		return true, nil
	}
	var parent laboratoryv1alpha1.Lab
	if err := r.reader().Get(ctx, client.ObjectKey{Name: device.Spec.LabRef, Namespace: device.Namespace}, &parent); err != nil {
		return false, err
	}
	if !r.queuedByScheduler(device) && (parent.Spec.Lifecycle == nil || parent.Spec.Lifecycle.DesiredState != lifecycleStateRunning) {
		return true, nil
	}
	return r.mayCreateWorkload(ctx, device)
}

// syncWorkload writes the replicas and, for a device on the cache, the images of the Deployment, in one update when either differs.
//
// The platform images (the netconfig image, the vm launcher) are repinned first: after an upgrade their tags are new and the digests of the
// device are older than the tags, so a convergence made without the digests would move the Deployment to a reference by tag, which the
// registry gate refuses (CIB_UNPINNED). While the lab has not pinned a new tag the images are left as they are and the device waits (the
// replicas are still written).
func (r *DeviceReconciler) syncWorkload(ctx context.Context, device *laboratoryv1alpha1.Device, dep *appsv1.Deployment, replicas int32) error {
	repinErr := r.repinPlatformImages(ctx, device)
	if repinErr != nil && !reconcileutil.IsWaiting(repinErr) {
		return repinErr
	}
	changed := false
	if repinErr == nil {
		changed = r.convergeDeviceImages(device, dep)
	}
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas != replicas {
		dep.Spec.Replicas = ptrInt32(replicas)
		changed = true
	}
	if changed {
		if err := r.Update(ctx, dep); err != nil {
			return err
		}
	}
	return repinErr
}

// convergeDeviceImages brings the Deployment of a device made by an earlier version to what a new one is made with: the cache references with
// the tenant segment, the pull policy Always, and no image pull secret. A reference without the segment is refused by the registry gate,
// so such a Deployment would fail at its next pull. The pod template changes, and the Recreate rollout restarts the device: the upgrade is
// made between events (the release notes say so). It touches nothing else and does nothing for a device that is not on the cache or whose
// Deployment already matches; the pods of a state device are made new for every incarnation and need no convergence.
// It reports whether it changed the Deployment.
func (r *DeviceReconciler) convergeDeviceImages(device *laboratoryv1alpha1.Device, dep *appsv1.Deployment) bool {
	if device.Spec.ImageMirror == "" {
		return false
	}
	_, _, _, want := r.workloadTemplate(device)
	have := &dep.Spec.Template.Spec
	changed := false
	sync := func(cur, wanted []corev1.Container) {
		for i := range cur {
			for j := range wanted {
				if cur[i].Name != wanted[j].Name {
					continue
				}
				if cur[i].Image != wanted[j].Image || cur[i].ImagePullPolicy != wanted[j].ImagePullPolicy {
					cur[i].Image, cur[i].ImagePullPolicy = wanted[j].Image, wanted[j].ImagePullPolicy
					changed = true
				}
			}
		}
	}
	sync(have.InitContainers, want.InitContainers)
	sync(have.Containers, want.Containers)
	if len(have.ImagePullSecrets) > 0 {
		have.ImagePullSecrets = nil
		changed = true
	}
	return changed
}

// deleteWithdrawnWorkload deletes the Deployment of a device the scheduler withdrew (its group did not get every pod a node
// in time); the scheduler sends it again later. The native identity of what ran is kept first, for a later stop of the lab.
func (r *DeviceReconciler) deleteWithdrawnWorkload(ctx context.Context, device *laboratoryv1alpha1.Device, dep *appsv1.Deployment) error {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(device.Namespace), client.MatchingLabels{names.LabelLab: device.Spec.LabRef, names.LabelDevice: device.Spec.Name}); err != nil {
		return err
	}
	if err := r.inventoryWithdrawnPods(ctx, device, pods.Items); err != nil {
		return err
	}
	if err := r.Delete(ctx, dep, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
		return err
	}
	return r.publishDevicePlacement(ctx, device, "", "", "", false, nil)
}

// devicePodPlacement returns the NodeName/PodIP/PodName of the device's live pod,
// found by label (the Deployment pod name carries a random suffix). On a brief
// overlap during recreation it takes the last Running match (the newest pod), so
// the node-agent binds the connection to the incoming pod's port.
func (r *DeviceReconciler) devicePodPlacement(ctx context.Context, device *laboratoryv1alpha1.Device) (nodeName, podIP, podName string) {
	var pods corev1.PodList
	if err := r.List(ctx, &pods,
		client.InNamespace(device.Namespace),
		client.MatchingLabels{
			names.LabelLab:    device.Spec.LabRef,
			names.LabelDevice: device.Spec.Name,
		},
	); err != nil {
		return "", "", ""
	}
	running := false
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		switch {
		case p.Status.Phase == corev1.PodRunning:
			nodeName, podIP, podName, running = p.Spec.NodeName, p.Status.PodIP, p.Name, true
		case !running && startingWithNetwork(p):
			nodeName, podIP, podName = p.Spec.NodeName, p.Status.PodIP, p.Name
		}
	}
	return nodeName, podIP, podName
}

// startingWithNetwork says the pod is placed and its sandbox is up (the CNI ran, so its OVS ports exist) but it is still in its init
// containers. Its node is published already: the netconfig init container of a device with a dhcp-preset interface asks the lab's DHCP
// server for its address through the port, and the port gets its flows only when the Connection is bound, which needs the node and the
// pod. Waiting for Running would be a deadlock for such a device. Only Ready (the Deployment's availability) says the device works.
func startingWithNetwork(p *corev1.Pod) bool {
	return p.Spec.NodeName != "" && p.Status.PodIP != "" && p.Status.Phase == corev1.PodPending && len(p.Spec.InitContainers) > 0
}

// networkAnnotation builds the network.cybericebox.com/networks annotation value.
// Lists OVS attachments only; default k8s network is controlled by AnnotationDefaultNetwork.
// The value is a JSON array of netattach.Attachment. At pod creation time we don't know
// the Connection name yet, so entries carry no name. With stableMAC every interface
// without an explicit MAC gets one derived from the device identity, so a
// recreated pod gets the same hardware address and therefore the same DHCP lease.
// An interface whose name or MAC is not valid is left out: the API validates both, so
// this only keeps a value that bypassed it from reaching the node.
func networkAnnotation(device *laboratoryv1alpha1.Device, stableMAC bool) string {
	var list []netattach.Attachment
	for _, iface := range device.Spec.Interfaces {
		mac := iface.MAC
		if stableMAC && (mac == "" || mac == "random") {
			mac = stableDeviceMAC(device.Namespace, device.Name, iface.Name)
		}
		if netattach.ValidateInterfaceName(iface.Name) != nil || netattach.ValidateMAC(mac) != nil {
			continue
		}
		list = append(list, netattach.Attachment{Iface: iface.Name, MAC: mac})
	}
	return netattach.Encode(list)
}

// workloadTemplate is the pod of a device, shared by the Deployment and the
// bare-Pod (state persistence) modes: the labels, selector labels, pod
// annotations and the pod spec running the device image.
func (r *DeviceReconciler) workloadTemplate(device *laboratoryv1alpha1.Device) (labels, selectorLabels, annotations map[string]string, podSpec corev1.PodSpec) {
	return r.workloadTemplateFor(device, false, podPlan{})
}

// workloadTemplateFor is workloadTemplate for a pod whose start is known: from a saved state, for repair, or as an attempt
// of a bootstrap (see device_bootstrap.go).
func (r *DeviceReconciler) workloadTemplateFor(device *laboratoryv1alpha1.Device, stableMAC bool, plan podPlan) (labels, selectorLabels, annotations map[string]string, podSpec corev1.PodSpec) {
	annotations = map[string]string{
		names.AnnotationDevice:   device.Spec.Name,
		names.AnnotationNetworks: networkAnnotation(device, stableMAC),
		// a running lab is never evicted by a cluster autoscaler
		names.AnnotationSafeToEvict: "false",
	}
	if laboratoryv1alpha1.HTTPAccess(device.Spec.Access) != nil {
		annotations[names.AnnotationDefaultNetwork] = names.EDAIface
	} else if len(device.Spec.Interfaces) > 0 {
		annotations[names.AnnotationDefaultNetwork] = ""
	}

	// The labels the caller put on the lab (see deviceLabels) reach the pod, the
	// platform's own keys below always win.
	labels = names.PropagatedLabels(device.Labels)
	labels[names.LabelLab] = device.Spec.LabRef
	labels[labelApp] = device.Spec.Name
	labels[names.LabelDevice] = device.Spec.Name
	// The selector must be immutable and uniquely identify this device's pod:
	// (lab, device-name) is unique within the namespace.
	selectorLabels = map[string]string{
		names.LabelLab:    device.Spec.LabRef,
		names.LabelDevice: device.Spec.Name,
	}
	// The user labels of the lab, copied onto the device, go onto its pods too.
	wanted := userLabels(device.Labels)
	for k, v := range wanted {
		labels[k] = v
	}
	if len(wanted) > 0 {
		annotations[names.AnnotationUserLabels] = joinKeys(wanted)
	}

	profile := string(device.Spec.Profile.Effective())
	podSpec = corev1.PodSpec{
		NodeSelector:      r.profileNodeSelector(profile),
		Tolerations:       r.LabTolerations,
		PriorityClassName: r.PriorityClass,
		SchedulerName:     r.SchedulerName,
		RuntimeClassName:  r.runtimeClassFor(profile),
		// Best-effort co-location, soft (preferred) so a full node never blocks a lab from being placed:
		// 1. prefer a node that already runs another device of the same lab, so a lab's intra-fabric
		//    traffic stays node-local (no Geneve hop) whenever capacity allows;
		// 2. then prefer a node that runs any pod of the same group (the pods of the namespace: the
		//    group's other labs, its VPN and gateway), so a group's labs end together on few nodes and
		//    a node is emptied for maintenance sooner (see DEPLOY.md, "Maintenance of a node").
		Affinity: &corev1.Affinity{
			PodAffinity: &corev1.PodAffinity{
				PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{
					{
						Weight: 100,
						PodAffinityTerm: corev1.PodAffinityTerm{
							LabelSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{names.LabelLab: device.Spec.LabRef},
							},
							TopologyKey: names.TopologyKeyHostname,
						},
					},
					{
						Weight: 50,
						PodAffinityTerm: corev1.PodAffinityTerm{
							// An empty selector matches every pod of the namespace, and the namespace is the group's.
							LabelSelector: &metav1.LabelSelector{},
							TopologyKey:   names.TopologyKeyHostname,
						},
					},
				},
			},
		},
		Containers: []corev1.Container{
			{
				Name:  device.Spec.Name,
				Image: r.deviceImage(device, device.Spec.Image),
				// Run the image as-is (no entrypoint override). Capabilities are
				// opt-in: an image that only serves a port gets none; one that
				// runs networking/testing tools or an in-image DHCP client gets
				// the curated set it requested (plus NET_ADMIN+NET_RAW when it
				// has a DHCP interface). Isolation is enforced host-side by OVS
				// flows, so these caps cannot break a pod out of its VNI.
				SecurityContext: deviceSecurityContext(device),
				Resources:       withTUN(withEphemeralStorage(deviceResources(device, r.Defaults), r.Security.EphemeralStorage), profiles.Get(string(device.Spec.SecurityPreset)).TUN && r.runtimeClassFor(profile) == nil),
				// Env vars come from a per-device Secret (<device>-env) the agent
				// wrote write-only — referenced here, never read by the controller
				// (the kubelet resolves envFrom at pod start). optional=true so a
				// device with no env simply has no secret; values never live in the CR.
				EnvFrom: []corev1.EnvFromSource{
					{SecretRef: &corev1.SecretEnvSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: device.Name + "-env"},
						Optional:             ptrBool(true),
					}},
				},
			},
		},
	}
	parentUID := ""
	for _, owner := range device.OwnerReferences {
		if owner.Kind == ownerKindLab {
			parentUID = string(owner.UID)
		}
	}
	// The owner is marked on the pod, never in the environment the participant can read. The runtime exposes pod labels to the
	// node-agent, which reads them to attribute the containers.
	labels[names.LabelLabUID] = parentUID
	labels[names.LabelDeviceUID] = string(device.UID)
	// The device access service reads this label from the runtime and refuses a console to a device without it.
	if enabled, command, user := device.TerminalSettings(); enabled {
		labels[names.LabelTerminal] = valueTrue
		labels[names.LabelTerminalSpec] = names.TerminalSpecHash(command, user)
	}
	// The device access service reads this label from the runtime and refuses a screen to a device without it: a vm with a vnc access.
	if isVM(device) && laboratoryv1alpha1.AccessOf(device.Spec.Access, laboratoryv1alpha1.AccessVNC) != nil {
		labels[names.LabelVNC] = valueTrue
	}
	// The device access service attaches a console line only to a port of the list whose digest is this label (it reads sandbox labels
	// only, never the Kubernetes API).
	if device.Spec.HasPorts() {
		labels[names.LabelPorts] = consolespec.PortsHash(consolespec.KeeperSpec(&device.Spec))
	}
	// Optional init-container: address static and dhcp-preset interfaces inside
	// the pod netns (node-agent only wires the L2 veth), so those device pods
	// need no capabilities of their own. addr.type=dhcp interfaces are handled by
	// the image's own client instead. Skipped when neither mode is present.
	vmDevice := isVM(device)
	if ic := r.netConfigInitContainer(device); ic != nil && !vmDevice {
		podSpec.InitContainers = append(podSpec.InitContainers, *ic)
	}
	if vmDevice {
		// A VM has no launcher, bootstrap or service of its own: the guest owns its addresses and its readiness is QEMU's.
		labels[names.LabelDeviceProfile] = names.LabelDeviceProfileVM
		r.withVM(device, &podSpec, annotations)
	} else {
		mode := launchModeFor(device, plan)
		r.withReadiness(device, &podSpec, mode == launchRun)
		r.withLauncher(device, &podSpec, annotations, mode, plan)
	}
	r.withStartWait(device, &podSpec)
	// The participant is root in the device: it gets no service account token, the runtime's seccomp profile, and
	// optionally its own user namespace.
	hardenPod(&podSpec, false, r.TerminationGraceSeconds)
	if vmDevice && deviceStateEnabled(device) {
		// The guest powers down, QEMU quits, and the last disk layer is saved, all before the pod ends.
		setTerminationGrace(&podSpec, r.vmGraceSeconds())
	}
	// Every device may ping: unprivileged ICMP echo sockets (a safe sysctl), so ping needs no NET_RAW.
	podSpec.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.ping_group_range", Value: profiles.PingGroupRange}}
	// A microVM has its own kernel: the VM is the wall, and Kata does not run a pod in a user namespace of the host.
	// A vm has its own kernel too, and QEMU needs the host's /dev/kvm and /dev/net/tun, which a user namespace would not map.
	if r.Security.UserNamespaces && podSpec.RuntimeClassName == nil && !vmDevice {
		hostUsers := false
		podSpec.HostUsers = &hostUsers
	}
	// Every container and init container with a cache reference pulls with Always; the pod has no image pull secret.
	setPullPolicies(&podSpec, device.Spec.ImageMirror)
	return labels, selectorLabels, annotations, podSpec
}

// errPlatformPinPending is why a device waits: the lab has not pinned the current platform images yet.
var errPlatformPinPending = stderrors.New("pinning pending: the digests of the platform images are not recorded yet")

// repinPlatformImages gives the device the digests of the platform images it injects (the netconfig image, the vm launcher) when its own
// spec has none for them: after an upgrade the tags are new, the digests of the lab and the device were taken before it, and the registry
// gate refuses a reference that is not pinned. The lab pins the current images (its status); the device copies them. A tag the lab could not
// pin (named in its warning) is left to the tag, as at creation. Waiting: the lab has not recorded them yet.
func (r *DeviceReconciler) repinPlatformImages(ctx context.Context, device *laboratoryv1alpha1.Device) error {
	if device.Spec.ImageMirror == "" || device.Spec.Type != laboratoryv1alpha1.DeviceTypeContainer {
		return nil
	}
	refs := []string{r.NetConfigImage}
	if isVM(device) {
		refs = append(refs, r.VMLauncherImage)
	}
	rw := imagecache.Rewriter{Prefix: device.Spec.ImageMirror, Registries: r.MirrorRegistries}.For(names.TenantOf(device.Labels))
	var missing []string
	for _, ref := range refs {
		if _, ok := device.Spec.ImageDigests[ref]; ref != "" && !ok && rw.Rewrite(ref) != ref {
			missing = append(missing, ref)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var lab laboratoryv1alpha1.Lab
	if err := r.reader().Get(ctx, client.ObjectKey{Name: device.Spec.LabRef, Namespace: device.Namespace}, &lab); err != nil {
		return client.IgnoreNotFound(err)
	}
	add := map[string]string{}
	waiting := false
	for _, ref := range missing {
		switch d, ok := lab.Status.ImageDigests[ref]; {
		case ok:
			add[ref] = d
		case len(lab.Status.ImageDigests) > 0 && !strings.Contains(lab.Status.ImageWarning, ref):
			waiting = true // the lab pins its images, and has not pinned this one yet (a lab that pins nothing leaves the tag)
		}
	}
	if len(add) > 0 {
		patch := client.MergeFrom(device.DeepCopy())
		merged := make(map[string]string, len(device.Spec.ImageDigests)+len(add))
		maps.Copy(merged, device.Spec.ImageDigests)
		maps.Copy(merged, add)
		device.Spec.ImageDigests = merged
		if err := r.Patch(ctx, device, patch); err != nil {
			return err
		}
	}
	if waiting {
		return reconcileutil.Waiting(errPlatformPinPending, pinningRecheck)
	}
	return nil
}

// refuseUncached refuses to start a device made for the image cache whose image the cache cannot serve (the list of served registries
// changed since the lab was admitted): it is never pulled directly.
func (r *DeviceReconciler) refuseUncached(device *laboratoryv1alpha1.Device) error {
	if device.Spec.ImageMirror == "" {
		return nil
	}
	rw := imagecache.Rewriter{Prefix: device.Spec.ImageMirror, Registries: r.MirrorRegistries}.For(names.TenantOf(device.Labels))
	images := []string{device.Spec.Image, r.NetConfigImage}
	if isVM(device) {
		images = append(images, r.VMLauncherImage)
	}
	for _, img := range images {
		if _, err := rw.RewriteRequired(img); err != nil {
			return err
		}
	}
	return nil
}

// deviceImage is the reference the node pulls for an image of the device:
// through the image cache when the device was created for it, else as is.
func (r *DeviceReconciler) deviceImage(device *laboratoryv1alpha1.Device, image string) string {
	if device.Spec.ImageMirror == "" {
		return image
	}
	rw := imagecache.Rewriter{Prefix: device.Spec.ImageMirror, Registries: r.MirrorRegistries}.For(names.TenantOf(device.Labels))
	return rw.RewritePinned(image, device.Spec.ImageDigests[image])
}

func (r *DeviceReconciler) createDeployment(ctx context.Context, device *laboratoryv1alpha1.Device, replicas int32) error {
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
	labels, selectorLabels, annotations, podSpec := r.workloadTemplate(device)
	if err := r.stampGroupName(ctx, device, labels); err != nil {
		return err
	}

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      workloadName(device),
			Namespace: device.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptrInt32(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: selectorLabels},
			// Recreate, never RollingUpdate: a device is a single L2 identity with
			// one OVS port — two pods cannot share it. The old pod (held by the OVS
			// finalizer until node-agent cleanup) is fully torn down before the new
			// one is scheduled, so the port is free to re-attach to the replacement.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      labels,
					Annotations: annotations,
				},
				Spec: podSpec,
			},
		},
	}

	if err := controllerutil.SetControllerReference(device, dep, r.Scheme); err != nil {
		return err
	}
	return r.Create(ctx, dep)
}

func ptrBool(b bool) *bool    { return &b }
func ptrInt32(i int32) *int32 { return &i }

// deleteLegacyPodDisruptionBudget removes the per-device PodDisruptionBudget that
// older versions created (same name as the device, owned by it). Idempotent.
func (r *DeviceReconciler) deleteLegacyPodDisruptionBudget(ctx context.Context, device *laboratoryv1alpha1.Device) error {
	var pdb policyv1.PodDisruptionBudget
	err := r.Get(ctx, types.NamespacedName{Name: device.Name, Namespace: device.Namespace}, &pdb)
	if errors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(&pdb, device) {
		return nil
	}
	return client.IgnoreNotFound(r.Delete(ctx, &pdb))
}

// ifaceNameRE matches a valid Linux interface name (IFNAMSIZ-bounded, no shell
// metacharacters) so it is safe to interpolate into the init-container script.
var ifaceNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func validIfaceName(name string) (string, bool) {
	if ifaceNameRE.MatchString(name) {
		return name, true
	}
	return "", false
}

// canonicalCIDR parses a CIDR and returns its canonical "ip/prefix" form, which
// by construction contains no shell metacharacters.
func canonicalCIDR(s string) (string, bool) {
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return "", false
	}
	ones, _ := ipNet.Mask.Size()
	return fmt.Sprintf("%s/%d", ip.String(), ones), true
}

// canonicalIP parses a bare IP and returns its canonical string form.
func canonicalIP(s string) (string, bool) {
	ip := net.ParseIP(s)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}

// netconfigIfaces is the address configuration of the interfaces of a device: the static and the dhcp-preset ones, canonicalised. An interface without
// an address, or with a value that is not canonical, has no entry.
func netconfigIfaces(device *laboratoryv1alpha1.Device) []netconfigIface {
	var ifaces []netconfigIface
	for _, iface := range device.Spec.Interfaces {
		name, ok := validIfaceName(iface.Name)
		if !ok {
			continue
		}
		if iface.Addr == nil {
			continue
		}
		switch iface.Addr.Type {
		case laboratoryv1alpha1.AddrTypeStatic:
			ipCIDR, ok := canonicalCIDR(iface.Addr.IP)
			if !ok {
				continue
			}
			nc := netconfigIface{Name: name, Mode: "static", IP: ipCIDR}
			if gw, ok := canonicalIP(iface.Addr.Gateway); ok {
				nc.Gateway = gw
			}
			for _, rt := range iface.Addr.Routes {
				if dst, dok := canonicalCIDR(rt.Dst); dok {
					if via, vok := canonicalIP(rt.Via); vok {
						nc.Routes = append(nc.Routes, netconfigRoute{Dst: dst, Via: via})
					}
				}
			}
			ifaces = append(ifaces, nc)
		case laboratoryv1alpha1.AddrTypeDHCPPreset:
			ifaces = append(ifaces, netconfigIface{Name: name, Mode: "dhcp-preset"})
		}
	}
	return ifaces
}

// netconfigIface is one entry passed to the netconfig binary via the NETCONFIG
// env var (JSON). No user value is ever interpolated into a shell.
type netconfigIface struct {
	Name    string           `json:"name"`
	Mode    string           `json:"mode"` // "static" | "dhcp-preset"
	IP      string           `json:"ip,omitempty"`
	Gateway string           `json:"gateway,omitempty"`
	Routes  []netconfigRoute `json:"routes,omitempty"`
}

type netconfigRoute struct {
	Dst string `json:"dst"`
	Via string `json:"via"`
}

// netConfigInitContainer builds the init-container that addresses interfaces the
// device image does not handle itself: static (apply the fixed IP/routes) and
// dhcp-preset (lease a dynamic address for images with no DHCP client). Values
// are canonicalised and passed as JSON, so nothing user-controlled reaches a
// shell. Returns nil when there is no such interface or no NetConfigImage.
func (r *DeviceReconciler) netConfigInitContainer(device *laboratoryv1alpha1.Device) *corev1.Container {
	if r.NetConfigImage == "" {
		return nil
	}
	ifaces := netconfigIfaces(device)
	if len(ifaces) == 0 {
		return nil
	}
	cfg, err := json.Marshal(ifaces)
	if err != nil {
		return nil
	}
	return &corev1.Container{
		Name:            "netconfig",
		Image:           r.deviceImage(device, r.NetConfigImage),
		ImagePullPolicy: corev1.PullIfNotPresent,
		Command:         []string{"/node", "netconfig"},
		Env:             []corev1.EnvVar{{Name: "NETCONFIG", Value: string(cfg)}},
		// Requests equal limits: the init container is small and fixed, it does not burst (the device container may, so the pod is Burstable).
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("20m"), corev1.ResourceMemory: resource.MustParse("32Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("20m"), corev1.ResourceMemory: resource.MustParse("32Mi")},
		},
		SecurityContext: &corev1.SecurityContext{
			// NET_ADMIN to set addresses/routes; NET_RAW for the DHCP raw socket; nothing else.
			Capabilities:             capsOf("NET_ADMIN", "NET_RAW"),
			AllowPrivilegeEscalation: ptrBool(false),
		},
	}
}

// deviceSecurityContext resolves the device's profile (profiles.Standard or Extended; empty is Standard) to concrete
// capabilities and adds the DHCP-implied caps when the image runs its own DHCP client (addr.type=dhcp), whatever the
// profile. Every capability is dropped first; only the base set, the profile's and the DHCP ones are added back.
// Privilege escalation stays allowed on purpose: lab images run sudo and setuid binaries.
func deviceSecurityContext(device *laboratoryv1alpha1.Device) *corev1.SecurityContext {
	p := profiles.Get(string(device.Spec.SecurityPreset))
	want := append([]string(nil), profiles.Base...)
	want = append(want, p.Caps...)
	if deviceHasInImageDHCP(device) {
		want = append(want, names.DHCPImpliedCapabilities...)
	}
	return &corev1.SecurityContext{Capabilities: capsOf(want...)}
}

// deviceHasInImageDHCP reports whether any interface expects the image's own
// DHCP client (addr.type=dhcp) — those need pod capabilities. "managed" DHCP is
// handled by the netconfig init-container and needs no device-container caps.
func deviceHasInImageDHCP(device *laboratoryv1alpha1.Device) bool {
	for _, iface := range device.Spec.Interfaces {
		if iface.Addr != nil && iface.Addr.Type == laboratoryv1alpha1.AddrTypeDHCP {
			return true
		}
	}
	return false
}

func (r *DeviceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&laboratoryv1alpha1.Device{}).
		Watches(&laboratoryv1alpha1.Lab{}, handler.EnqueueRequestsFromMapFunc(r.devicesForLab)).
		// A device with startAfter: its dependencies coming up, and its own pod that waits.
		Watches(&laboratoryv1alpha1.Device{}, handler.EnqueueRequestsFromMapFunc(r.devicesAfterDependency), builder.WithPredicates(dependencyMoved())).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(devicesForStartWaitPod)).
		Owns(&appsv1.Deployment{}).
		// Devices with state persistence run as bare Pods owned by the Device.
		Owns(&corev1.Pod{}).
		// The pods of a Deployment are not owned by the Device; those that bootstrap are watched, to see a container that
		// restarted in place and has to be recreated.
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.devicesForBootstrapPod)).
		Watches(&laboratoryv1alpha1.LabGroup{}, handler.EnqueueRequestsFromMapFunc(r.devicesForLabGroup), builder.WithPredicates(labGroupSpecChangedForDevices())).
		// A switch/hub's readiness depends on its Connections — re-reconcile the
		// referenced devices whenever a Connection changes.
		Watches(&laboratoryv1alpha1.Connection{}, handler.EnqueueRequestsFromMapFunc(r.devicesForConnection)).
		WithOptions(controller.Options{MaxConcurrentReconciles: max(r.Workers, 1)}).
		Complete(reconcileutil.Quiet(r))
}

// labGroupSuspended resolves the LabGroup that owns this namespace through the
// namespace's group label (the namespace is lg-<name>-<hash>, not the group
// name). A namespace without a LabGroup is retained for standalone controller
// tests and runs its devices normally.
// deviceSuspended says the device keeps no pod: its group is suspended, or the device itself was switched off (Spec.Stopped).
func (r *DeviceReconciler) deviceSuspended(ctx context.Context, device *laboratoryv1alpha1.Device) (bool, error) {
	if device.Spec.Stopped {
		return true, nil
	}
	return r.labGroupSuspended(ctx, device.Namespace)
}

func (r *DeviceReconciler) labGroupSuspended(ctx context.Context, namespace string) (bool, error) {
	group, err := r.labGroupOfNamespace(ctx, namespace)
	if err != nil || group == nil {
		return false, err
	}
	return group.Spec.Suspended, nil
}

// stampGroupName puts the name of the device's LabGroup on the labels of its pod (names.LabelGroupName). The device access service requires
// it to equal the group of a console grant: lab and device names repeat across groups, so it is what binds a grant to the namespace it is for.
// The tenant of the group goes with it (names.LabelTenant, names.TenantOf of the LabGroup): the service requires it to equal the issuer of the
// grant, so a tenant that holds a valid key cannot open the device of another tenant's group. Both labels are operator-made
// (names.LabelPrefix labels are never copied from a user), so a participant cannot set them. A namespace with no LabGroup gets neither, and
// then no console opens in it.
func (r *DeviceReconciler) stampGroupName(ctx context.Context, device *laboratoryv1alpha1.Device, labels map[string]string) error {
	group, err := r.labGroupOfNamespace(ctx, device.Namespace)
	if err != nil {
		return err
	}
	if group != nil {
		labels[names.LabelGroupName] = group.Name
		labels[names.LabelTenant] = names.TenantOf(group.Labels)
	}
	return nil
}

// labGroupOfNamespace returns the LabGroup named by the namespace label, or the
// one whose status records the namespace; nil when the namespace has no group.
func (r *DeviceReconciler) labGroupOfNamespace(ctx context.Context, namespace string) (*laboratoryv1alpha1.LabGroup, error) {
	var ns corev1.Namespace
	if err := r.reader().Get(ctx, types.NamespacedName{Name: namespace}, &ns); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if owner := ns.Labels[names.LabelGroup]; owner != "" {
		var group laboratoryv1alpha1.LabGroup
		if err := r.reader().Get(ctx, types.NamespacedName{Name: owner}, &group); err != nil {
			if errors.IsNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		return &group, nil
	}
	var groups laboratoryv1alpha1.LabGroupList
	if err := r.reader().List(ctx, &groups); err != nil {
		return nil, err
	}
	for i := range groups.Items {
		if groups.Items[i].Status.Namespace == namespace {
			return &groups.Items[i], nil
		}
	}
	return nil, nil
}

// devicesForLabGroup enqueues every Device in the group's namespace when its
// desired state changes, allowing resume without a user edit to a Device.
func (r *DeviceReconciler) devicesForLabGroup(ctx context.Context, obj client.Object) []reconcile.Request {
	group, ok := obj.(*laboratoryv1alpha1.LabGroup)
	if !ok {
		return nil
	}
	var devices laboratoryv1alpha1.DeviceList
	if err := r.List(ctx, &devices, client.InNamespace(laboratoryv1alpha1.LabGroupNamespaceOf(group))); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(devices.Items))
	for i := range devices.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{
			Name:      devices.Items[i].Name,
			Namespace: devices.Items[i].Namespace,
		}})
	}
	return requests
}

// devicesForConnection maps a Connection to reconcile requests for the devices
// at its endpoints (CR name: devices.Name, or the old "<labRef>-<device>"). Enqueuing a non-switch
// device is harmless — its reconcile ignores Connections.
func (r *DeviceReconciler) devicesForConnection(_ context.Context, obj client.Object) []reconcile.Request {
	conn, ok := obj.(*laboratoryv1alpha1.Connection)
	if !ok {
		return nil
	}
	reqs := make([]reconcile.Request, 0, 2*len(conn.Spec.Endpoints))
	for _, e := range conn.Spec.Endpoints {
		// The device may carry its current name or the old one; the one that does not exist is ignored.
		for _, n := range devices.Candidates(conn.Spec.LabRef, e.Device) {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: n, Namespace: conn.Namespace}})
		}
	}
	return reqs
}

func (r *DeviceReconciler) devicesForLab(ctx context.Context, obj client.Object) []reconcile.Request {
	var ds laboratoryv1alpha1.DeviceList
	if err := r.List(ctx, &ds, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var out []reconcile.Request
	for _, d := range ds.Items {
		if d.Spec.LabRef == obj.GetName() {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&d)})
		}
	}
	return out
}

// publishWorkloadPlacement publishes the placement of a Deployment's pod together with the state of its bootstrap.
func (r *DeviceReconciler) publishWorkloadPlacement(ctx context.Context, device *laboratoryv1alpha1.Device, nodeName, podIP, podName string, ready bool) error {
	bootstrap, err := r.workloadBootstrap(ctx, device)
	if err != nil {
		return err
	}
	return r.publishDevicePlacement(ctx, device, nodeName, podIP, podName, ready, bootstrap)
}

func (r *DeviceReconciler) publishDevicePlacement(ctx context.Context, device *laboratoryv1alpha1.Device, nodeName, podIP, podName string, ready bool, bootstrap *laboratoryv1alpha1.DeviceBootstrapStatus) error {
	updated := false
	if bootstrap != nil && !equality.Semantic.DeepEqual(device.Status.Bootstrap, bootstrap) {
		device.Status.Bootstrap = bootstrap
		updated = true
	}
	if nodeName != device.Status.NodeName {
		device.Status.NodeName = nodeName
		updated = true
	}
	if podIP != device.Status.PodIP {
		device.Status.PodIP = podIP
		updated = true
	}
	if podName != device.Status.PodName {
		device.Status.PodName = podName
		updated = true
	}
	if ready != device.Status.Ready {
		device.Status.Ready = ready
		updated = true
	}
	if updated {
		if err := r.Status().Update(ctx, device); err != nil {
			return err
		}
	}
	return nil
}

// errProfileUnsupported: the device asks for a profile this laboratory does not run. No pod is made, whatever the path.
var errProfileUnsupported = stderrors.New("the device profile is not supported by this laboratory")

// profileRunnable says the profile can start here: it is offered, a microVM has its RuntimeClass and a vm has its launcher image. An unrunnable profile must never
// become a plain container (weaker isolation), so every path that makes a pod asks first.
func (r *DeviceReconciler) profileRunnable(profile laboratoryv1alpha1.DeviceProfile) bool {
	p := string(profile.Effective())
	if !r.Profiles.Supported(p) {
		return false
	}
	switch p {
	case nodecap.ProfileMicroVM:
		return r.runtimeClassFor(p) != nil
	case nodecap.ProfileVM:
		return r.VMLauncherImage != ""
	}
	return true
}

// refuseUnrunnableProfile fails closed: it records the reason and returns errProfileUnsupported for a device whose profile cannot run.
func (r *DeviceReconciler) refuseUnrunnableProfile(device *laboratoryv1alpha1.Device) error {
	if r.profileRunnable(device.Spec.Profile) {
		return nil
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(device, corev1.EventTypeWarning, "ProfileUnsupported", "the profile %q is not supported by this laboratory; the device does not start", device.Spec.Profile.Effective())
	}
	return errProfileUnsupported
}

// profileNodeSelector is the lab node selector plus the label of the device's profile. A container device selects its label only
// when the chart turned the profile labels on, so a cluster whose nodes carry none schedules as before.
func (r *DeviceReconciler) profileNodeSelector(profile string) map[string]string {
	extra := r.Profiles.Selector(profile)
	if len(extra) == 0 {
		return r.LabNodeSelector
	}
	out := make(map[string]string, len(r.LabNodeSelector)+len(extra))
	maps.Copy(out, r.LabNodeSelector)
	maps.Copy(out, extra)
	return out
}

// runtimeClassFor is the RuntimeClass of the pod: only a microVM device has one. The class carries the implementation label
// and the pod overhead.
func (r *DeviceReconciler) runtimeClassFor(profile string) *string {
	if profile != nodecap.ProfileMicroVM || !r.Profiles.MicroVM || r.MicroVMRuntimeClass == "" {
		return nil
	}
	return &r.MicroVMRuntimeClass
}
