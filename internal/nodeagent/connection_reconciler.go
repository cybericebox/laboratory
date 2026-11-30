//go:build linux

package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/reconcileutil"
	labstatus "github.com/cybericebox/laboratory/internal/status"
)

// gatewayOf says an endpoint of a Connection is not a Device but a gateway of the Lab (a VPN entry or an Internet exit, served by the VPN or
// the gateway pod of the group), and of which kind. A Lab that is gone has no gateways.
func (r *ConnectionReconciler) gatewayOf(ctx context.Context, conn *laboratoryv1alpha1.Connection, name string) (laboratoryv1alpha1.GatewayKind, bool, error) {
	var l laboratoryv1alpha1.Lab
	if err := r.Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: conn.Spec.LabRef}, &l); err != nil {
		return "", false, client.IgnoreNotFound(err)
	}
	g, ok := l.Spec.Gateway(name)
	return g.Kind, ok, nil
}

// ConnectionReconciler programs br-ovs based on Connection CRDs.
//
// Three connection scenarios (spec §8):
//
//  1. Device↔Device   — both ports in connVNI; t6 floods within connVNI.
//  2. Device↔Switch   — device port enters SW_VNI; t6 is rebuilt by aggregating
//     ALL connections to that switch (devices on any node).
//  3. Switch↔Switch   — local patch-pair; each end registers in its switch's VNI;
//     t6 for each switch VNI is rebuilt to include the patch port.
//
// Pod migration is handled by the DevicePortReconciler stamping a new NodeAddress
// on the Device, which triggers connectionsForDevice → requeue this reconciler.
// reconcileCreate is fully idempotent: it removes and re-adds t0 before setting
// a new value, and atomically replaces the t6 flood entry for the affected VNI.
type ConnectionReconciler struct {
	client.Client
	Reader      client.Reader
	NodeName    string
	NodeAddress string
	OVS         *OVSManager
	Flows       *FlowManager
	Recorder    record.EventRecorder
}

// warnf emits a Warning event on the Connection if a recorder is configured.
// Used to surface programming failures that would otherwise be silent requeues.
func (r *ConnectionReconciler) warnf(conn *laboratoryv1alpha1.Connection, reason, format string, args ...interface{}) {
	if r.Recorder != nil {
		r.Recorder.Eventf(conn, corev1.EventTypeWarning, reason, format, args...)
	}
}

// epInfo holds resolved endpoint state for one reconcile cycle.
type epInfo struct {
	endpoint  laboratoryv1alpha1.EndpointSpec
	device    laboratoryv1alpha1.Device
	isSwitch  bool
	nodeReady bool
	// gateway is the kind of the gateway the endpoint is, "" for a device.
	gateway laboratoryv1alpha1.GatewayKind
}

func (r *ConnectionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var conn laboratoryv1alpha1.Connection
	if err := r.Get(ctx, req.NamespacedName, &conn); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !conn.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, &conn)
	}
	active, err := labRuntimeActive(ctx, r.directReader(), conn.Namespace, conn.Spec.LabRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !active {
		return r.reconcileDelete(ctx, &conn)
	}
	return r.reconcileCreate(ctx, &conn)
}

// reconcileCreate dispatches to the appropriate scenario handler after loading
// endpoints and ensuring the shared Geneve port + its t0 ingress entry exist.
func (r *ConnectionReconciler) reconcileCreate(ctx context.Context, conn *laboratoryv1alpha1.Connection) (
	ctrl.Result,
	error,
) {
	eps, needsRequeue, err := r.loadEndpoints(ctx, conn)
	if err != nil {
		return ctrl.Result{}, err
	}
	if needsRequeue {
		return r.wait(ctx, conn, WaitEndpointNode, "an endpoint device has no node yet", wiredRetryOnWaitSlow)
	}

	if !controllerutil.ContainsFinalizer(conn, names.FinalizerOVSCleanup) {
		controllerutil.AddFinalizer(conn, names.FinalizerOVSCleanup)
		if err := r.Update(ctx, conn); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Get(ctx, types.NamespacedName{Name: conn.Name, Namespace: conn.Namespace}, conn); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Ensure shared Geneve port and its permanent t0 rule.
	if err := r.OVS.AddGenevePort("", ""); err != nil {
		r.warnf(conn, labstatus.ReasonProgrammingFailed, "ensure Geneve port failed: %v", err)
		return ctrl.Result{}, fmt.Errorf("ensure geneve port: %w", err)
	}
	if err := r.Flows.InitGeneveIngress(); err != nil {
		r.warnf(conn, labstatus.ReasonProgrammingFailed, "program Geneve ingress flow failed: %v", err)
		return ctrl.Result{}, fmt.Errorf("init geneve ingress: %w", err)
	}

	sw0, sw1 := eps[0].isSwitch, eps[1].isSwitch
	var res ctrl.Result
	switch {
	case sw0 && sw1:
		res, err = r.reconcileSwitchSwitch(ctx, conn, eps)
	case sw0 || sw1:
		res, err = r.reconcileDeviceSwitch(ctx, conn, eps)
	default:
		res, err = r.reconcileDeviceDevice(ctx, conn, eps)
	}
	if portOwnerPending(err) {
		return r.wait(ctx, conn, WaitPortOwner, waitMessage(WaitPortOwner), wiredRetryOnWait)
	}
	// Self-healing resync: veth recovery paths (SetupNetworks, NetworkAttach)
	// can delete and re-create ports, after which OVS assigns new ofport numbers.
	// Nothing requeues this Connection on such events, so periodically re-program
	// t0/t6 (idempotent) to converge flows onto the current numbers.
	if err == nil && res.IsZero() {
		if err = markWired(ctx, r.Client, ctrl.Log.WithName("connection"), conn, true, ReasonProgrammed, "the ports are programmed"); err != nil {
			return ctrl.Result{}, err
		}
		res.RequeueAfter = 60 * time.Second
	}
	return res, err
}

// reconcileDeviceDevice handles direct device-to-device connections.
// Both device ports go into connVNI; t6 floods within that VNI.
func (r *ConnectionReconciler) reconcileDeviceDevice(
	ctx context.Context,
	conn *laboratoryv1alpha1.Connection,
	eps []epInfo,
) (ctrl.Result, error) {
	var vni uint
	if conn.Status.VNI != nil {
		vni = *conn.Status.VNI
	}
	if vni == 0 {
		return r.wait(ctx, conn, WaitVNI, "the VNI is not allocated yet", wiredRetryOnWaitSlow)
	}

	desired := make([]laboratoryv1alpha1.ConnectionPortStatus, 0, len(eps))
	var localPorts []string
	seenVTEPs := make(map[string]struct{})
	var remoteVTEPs []string

	for _, ep := range eps {
		portStatus := laboratoryv1alpha1.ConnectionPortStatus{
			Device:      ep.endpoint.Device,
			Interface:   ep.endpoint.Interface,
			NodeName:    ep.device.Status.NodeName,
			NodeAddress: ep.device.Status.NodeAddress,
		}

		if ep.device.Status.NodeName == r.NodeName {
			pKey, waitFor, err := r.resolveLocalPortKey(ctx, conn, ep)
			if err != nil {
				return ctrl.Result{}, err
			}
			if waitFor != "" {
				return r.wait(ctx, conn, waitFor, "endpoint "+ep.endpoint.Device+"/"+ep.endpoint.Interface+": "+waitMessage(waitFor), wiredRetryOnWait)
			}
			exists, err := r.OVS.PortExists(pKey)
			if err != nil {
				return ctrl.Result{}, fmt.Errorf("check port %q: %w", pKey, err)
			}
			if !exists {
				return r.wait(ctx, conn, WaitOVSPort, "endpoint "+ep.endpoint.Device+"/"+ep.endpoint.Interface+": "+waitMessage(WaitOVSPort), wiredRetryOnWait)
			}

			if err := r.Flows.AddT0Port(pKey, vni); err != nil {
				return ctrl.Result{}, err
			}
			localPorts = append(localPorts, pKey)
			owner, err := r.ownedConnectionPort(ctx, conn, pKey, ep.device.Status.PodName)
			if err != nil {
				return ctrl.Result{}, err
			}
			portStatus.PodUID = string(owner)
			r.OVS.mu.Lock()
			row, err := r.OVS.portSnapshotLocked(pKey)
			r.OVS.mu.Unlock()
			if err != nil || row == nil || row.ExternalIDs[portOwnerExternalID] != string(owner) {
				return ctrl.Result{}, ErrPortOwnerChanged
			}
			portStatus.RowUUID = row.UUID
			portStatus.PortID = pKey
			portStatus.Connected = true
		} else {
			for _, existing := range conn.Status.Ports {
				if existing.Device == ep.endpoint.Device && existing.Interface == ep.endpoint.Interface {
					portStatus.PodUID = existing.PodUID
					portStatus.RowUUID = existing.RowUUID
					portStatus.PortID = existing.PortID
					portStatus.Connected = existing.Connected
					break
				}
			}
			if ep.device.Status.NodeAddress != "" {
				if _, seen := seenVTEPs[ep.device.Status.NodeAddress]; !seen {
					seenVTEPs[ep.device.Status.NodeAddress] = struct{}{}
					remoteVTEPs = append(remoteVTEPs, ep.device.Status.NodeAddress)
				}
			}
		}
		desired = append(desired, portStatus)
	}

	if len(localPorts) > 0 {
		if err := r.Flows.RebuildT6Flood(vni, localPorts, remoteVTEPs); err != nil {
			return ctrl.Result{}, err
		}
	}

	if reflect.DeepEqual(conn.Status.Ports, desired) {
		return ctrl.Result{}, nil
	}
	conn.Status.Ports = desired
	return ctrl.Result{}, r.Status().Update(ctx, conn)
}

// reconcileDeviceSwitch handles device-to-switch/hub connections.
// The device port enters the switch's VNI (SW_VNI); t6 for SW_VNI is rebuilt
// by aggregating all connections that share the same switch endpoint.
func (r *ConnectionReconciler) reconcileDeviceSwitch(
	ctx context.Context,
	conn *laboratoryv1alpha1.Connection,
	eps []epInfo,
) (ctrl.Result, error) {
	var swEp, devEp epInfo
	for _, ep := range eps {
		if ep.isSwitch {
			swEp = ep
		} else {
			devEp = ep
		}
	}

	var vni uint
	if swEp.device.Status.VNI != nil {
		vni = *swEp.device.Status.VNI
	}
	if vni == 0 {
		return r.wait(ctx, conn, WaitVNI, "the VNI is not allocated yet", wiredRetryOnWaitSlow)
	}

	desired := make([]laboratoryv1alpha1.ConnectionPortStatus, 0, 2)
	desired = append(
		desired, laboratoryv1alpha1.ConnectionPortStatus{
			Device:    swEp.endpoint.Device,
			Interface: swEp.endpoint.Interface,
			Connected: true,
		},
	)

	portStatus := laboratoryv1alpha1.ConnectionPortStatus{
		Device:      devEp.endpoint.Device,
		Interface:   devEp.endpoint.Interface,
		NodeName:    devEp.device.Status.NodeName,
		NodeAddress: devEp.device.Status.NodeAddress,
	}

	var currentLocalPort string

	if devEp.device.Status.NodeName == r.NodeName {
		pKey, waitFor, err := r.resolveLocalPortKey(ctx, conn, devEp)
		if err != nil {
			return ctrl.Result{}, err
		}
		if waitFor != "" {
			return r.wait(ctx, conn, waitFor, "endpoint "+devEp.endpoint.Device+"/"+devEp.endpoint.Interface+": "+waitMessage(waitFor), wiredRetryOnWait)
		}
		exists, err := r.OVS.PortExists(pKey)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("check port %q: %w", pKey, err)
		}
		if !exists {
			return r.wait(ctx, conn, WaitOVSPort, "endpoint "+devEp.endpoint.Device+"/"+devEp.endpoint.Interface+": "+waitMessage(WaitOVSPort), wiredRetryOnWait)
		}

		if err := r.Flows.AddT0Port(pKey, vni); err != nil {
			return ctrl.Result{}, err
		}
		currentLocalPort = pKey
		owner, err := r.ownedConnectionPort(ctx, conn, pKey, devEp.device.Status.PodName)
		if err != nil {
			return ctrl.Result{}, err
		}
		portStatus.PodUID = string(owner)
		r.OVS.mu.Lock()
		row, err := r.OVS.portSnapshotLocked(pKey)
		r.OVS.mu.Unlock()
		if err != nil || row == nil || row.ExternalIDs[portOwnerExternalID] != string(owner) {
			return ctrl.Result{}, ErrPortOwnerChanged
		}
		portStatus.RowUUID = row.UUID
		portStatus.PortID = pKey
		portStatus.Connected = true
	} else {
		for _, existing := range conn.Status.Ports {
			if existing.Device == devEp.endpoint.Device && existing.Interface == devEp.endpoint.Interface {
				portStatus.PodUID = existing.PodUID
				portStatus.RowUUID = existing.RowUUID
				portStatus.PortID = existing.PortID
				portStatus.Connected = existing.Connected
				break
			}
		}
	}
	desired = append(desired, portStatus)

	// Rebuild t6 for SW_VNI aggregating all connections to this switch.
	// Inject currentLocalPort in case Status.Ports hasn't been written yet.
	localPorts, remoteVTEPs, err := r.buildSwitchVNIFlood(ctx, conn.Namespace, conn.Spec.LabRef, swEp.endpoint.Device)
	if err != nil {
		return ctrl.Result{}, err
	}
	if currentLocalPort != "" {
		found := false
		for _, p := range localPorts {
			if p == currentLocalPort {
				found = true
				break
			}
		}
		if !found {
			localPorts = append(localPorts, currentLocalPort)
		}
	}
	if len(localPorts) > 0 {
		if err := r.Flows.SetVNILearning(vni, learnsMACs(swEp.device.Spec.Type)); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Flows.RebuildT6Flood(vni, localPorts, remoteVTEPs); err != nil {
			return ctrl.Result{}, err
		}
	}

	if reflect.DeepEqual(conn.Status.Ports, desired) {
		return ctrl.Result{}, nil
	}
	conn.Status.Ports = desired
	return ctrl.Result{}, r.Status().Update(ctx, conn)
}

// reconcileSwitchSwitch handles switch-to-switch connections.
// A patch-pair is created on every node (pair is intra-node per spec §7).
// Each patch port is registered in its switch's VNI via t0, and t6 for both
// switch VNIs is rebuilt to include the patch ports and all member devices.
func (r *ConnectionReconciler) reconcileSwitchSwitch(
	ctx context.Context,
	conn *laboratoryv1alpha1.Connection,
	eps []epInfo,
) (ctrl.Result, error) {
	ep0, ep1 := eps[0], eps[1]

	var vni0, vni1 uint
	if ep0.device.Status.VNI != nil {
		vni0 = *ep0.device.Status.VNI
	}
	if ep1.device.Status.VNI != nil {
		vni1 = *ep1.device.Status.VNI
	}
	if vni0 == 0 || vni1 == 0 {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}

	// Patch port names: each end lives in its switch's VNI domain.
	patchA := patchPortName(conn.Namespace, conn.Name, ep0.endpoint.Device) // registered in vni0
	patchB := patchPortName(conn.Namespace, conn.Name, ep1.endpoint.Device) // registered in vni1

	if err := r.migrateLegacySwitchPair(ctx, conn, ep0.device, ep1.device); err != nil {
		return ctrl.Result{}, err
	}

	if err := r.OVS.AddPatchPairOwned(patchA, patchB, conn.UID); err != nil {
		return ctrl.Result{}, fmt.Errorf("add patch pair: %w", err)
	}

	// Bind each patch port to its switch's VNI in t0 (idempotent via AddT0Port).
	if err := r.Flows.AddT0Port(patchA, vni0); err != nil {
		return ctrl.Result{}, fmt.Errorf("t0 %s→VNI%d: %w", patchA, vni0, err)
	}
	if err := r.Flows.AddT0Port(patchB, vni1); err != nil {
		return ctrl.Result{}, fmt.Errorf("t0 %s→VNI%d: %w", patchB, vni1, err)
	}

	// Rebuild t6 for both switch VNIs (patches are now in OVS; buildSwitchVNIFlood
	// will find them via PortExists).
	localPorts0, remoteVTEPs0, err := r.buildSwitchVNIFlood(ctx, conn.Namespace, conn.Spec.LabRef, ep0.endpoint.Device)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(localPorts0) > 0 {
		if err := r.Flows.SetVNILearning(vni0, learnsMACs(ep0.device.Spec.Type)); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Flows.RebuildT6Flood(vni0, localPorts0, remoteVTEPs0); err != nil {
			return ctrl.Result{}, err
		}
	}

	localPorts1, remoteVTEPs1, err := r.buildSwitchVNIFlood(ctx, conn.Namespace, conn.Spec.LabRef, ep1.endpoint.Device)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(localPorts1) > 0 {
		if err := r.Flows.SetVNILearning(vni1, learnsMACs(ep1.device.Spec.Type)); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Flows.RebuildT6Flood(vni1, localPorts1, remoteVTEPs1); err != nil {
			return ctrl.Result{}, err
		}
	}

	desired := []laboratoryv1alpha1.ConnectionPortStatus{
		{Device: ep0.endpoint.Device, Interface: ep0.endpoint.Interface, Connected: true},
		{Device: ep1.endpoint.Device, Interface: ep1.endpoint.Interface, Connected: true},
	}
	if reflect.DeepEqual(conn.Status.Ports, desired) {
		return ctrl.Result{}, nil
	}
	conn.Status.Ports = desired
	return ctrl.Result{}, r.Status().Update(ctx, conn)
}

// buildSwitchVNIFlood collects all local OVS port names and remote VTEP IPs
// for a given switch's VNI domain by inspecting every connection in the lab
// that has switchLogicalName as an endpoint.
//
// Device↔Switch connections: port IDs are read from conn.Status.Ports.
// Switch↔Switch connections: the local patch port is checked via OVS PortExists.
//
// Connections with a non-nil DeletionTimestamp are skipped so that in-progress
// deletions do not appear in the rebuilt flood list.
func (r *ConnectionReconciler) buildSwitchVNIFlood(
	ctx context.Context,
	namespace, labRef, switchLogicalName string,
) (localPorts, remoteVTEPs []string, _ error) {
	active, err := labRuntimeActive(ctx, r.directReader(), namespace, labRef)
	if err != nil {
		return nil, nil, err
	}
	if !active {
		return nil, nil, nil
	}
	var connList laboratoryv1alpha1.ConnectionList
	if err := r.List(
		ctx, &connList,
		client.InNamespace(namespace),
		client.MatchingLabels{names.LabelLab: labRef},
	); err != nil {
		return nil, nil, err
	}

	seenVTEPs := make(map[string]struct{})

	for i := range connList.Items {
		c := &connList.Items[i]
		if c.DeletionTimestamp != nil {
			continue
		}

		// Skip connections that don't involve our switch.
		hasSw := false
		for _, ep := range c.Spec.Endpoints {
			if ep.Device == switchLogicalName {
				hasSw = true
				break
			}
		}
		if !hasSw {
			continue
		}

		// Determine whether all other endpoints are also switches.
		allOtherSwitches := true
		for _, ep := range c.Spec.Endpoints {
			if ep.Device == switchLogicalName {
				continue
			}
			found, err := devices.Get(ctx, r.Client, namespace, labRef, ep.Device)
			if err != nil {
				allOtherSwitches = false
				break
			}
			dev := *found
			if dev.Spec.Type != laboratoryv1alpha1.DeviceTypeUnmanagedSwitch &&
				dev.Spec.Type != laboratoryv1alpha1.DeviceTypeHub {
				allOtherSwitches = false
				break
			}
		}

		if allOtherSwitches {
			// Switch↔Switch: include patch port on our switch's side if it exists.
			pName := patchPortName(c.Namespace, c.Name, switchLogicalName)
			if exists, err := r.OVS.PortExists(pName); err == nil && exists {
				localPorts = append(localPorts, pName)
			}
		} else {
			// Device↔Switch: read recorded port IDs from Status.Ports.
			for _, sp := range c.Status.Ports {
				if sp.Device == switchLogicalName || sp.PortID == "" {
					continue
				}
				if sp.NodeName == r.NodeName {
					if exists, _ := r.OVS.PortExists(sp.PortID); exists {
						localPorts = append(localPorts, sp.PortID)
					}
				} else if sp.NodeAddress != "" {
					if _, seen := seenVTEPs[sp.NodeAddress]; !seen {
						seenVTEPs[sp.NodeAddress] = struct{}{}
						remoteVTEPs = append(remoteVTEPs, sp.NodeAddress)
					}
				}
			}
		}
	}

	return localPorts, remoteVTEPs, nil
}

func (r *ConnectionReconciler) reconcileDelete(ctx context.Context, conn *laboratoryv1alpha1.Connection) (
	ctrl.Result,
	error,
) {
	res, err := r.cleanup(ctx, conn)
	if err == nil {
		return res, nil
	}
	// A cleanup that cannot finish says why on the Connection (condition Wired, reason CleanupBlocked) instead of staying silent: a
	// NotFound and a Waiting error are swallowed by the controller wrapper, and the finalizer would stay with no word of what it waits for.
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if mErr := markWired(ctx, r.Client, ctrl.Log.WithName("connection"), conn, false, WaitCleanupBlocked, msg); mErr != nil && !apierrors.IsNotFound(mErr) {
		ctrl.Log.WithName("connection").Info("cannot publish what the cleanup waits for", "connection", conn.Namespace+"/"+conn.Name, "error", mErr.Error())
	}
	if apierrors.IsNotFound(err) || reconcileutil.IsWaiting(err) {
		return ctrl.Result{RequeueAfter: wiredRetryOnWait}, nil
	}
	return res, err
}

// cleanup is the removal of the Connection's ports, flows and VNI, and of its finalizer (see reconcileDelete).
func (r *ConnectionReconciler) cleanup(ctx context.Context, conn *laboratoryv1alpha1.Connection) (
	ctrl.Result,
	error,
) {
	// A cached stop/delete may not authorize work against a replacement or a
	// newer Running intent. Exact current reads precede each owned primitive.
	var current laboratoryv1alpha1.Connection
	if err := r.directReader().Get(ctx, client.ObjectKeyFromObject(conn), &current); err != nil {
		return ctrl.Result{}, err
	}
	if current.UID != conn.UID || current.ResourceVersion != conn.ResourceVersion {
		return ctrl.Result{}, ErrPortOwnerChanged
	}
	active, err := labRuntimeActive(ctx, r.directReader(), conn.Namespace, conn.Spec.LabRef)
	if err != nil {
		return ctrl.Result{}, err
	}
	var parent laboratoryv1alpha1.Lab
	if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: conn.Spec.LabRef}, &parent); err != nil {
		return ctrl.Result{}, err
	}
	if current.DeletionTimestamp.IsZero() && parent.DeletionTimestamp.IsZero() && !parent.Spec.Lifecycle.IsStopped() {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	if active && current.DeletionTimestamp.IsZero() {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	// Remove local device ports from OVS and their t0 entries. Each retired port is cleared from the status at once, so a
	// repeated pass (a requeue, the finalizer after a stop, a node-agent restart) never asks for a row that is gone.
	for i, port := range conn.Status.Ports {
		if port.NodeName != r.NodeName || port.PortID == "" {
			continue
		}
		if port.PodUID == "" {
			return ctrl.Result{}, ErrPortOwnerUnknown
		}
		network := &NetworkAttachReconciler{OVS: r.OVS, Flows: r.Flows}
		if err := network.DelVethWithFlowsExpected(port.PortID, types.UID(port.PodUID), port.RowUUID); err != nil {
			return ctrl.Result{}, err
		}
		before := conn.DeepCopy()
		conn.Status.Ports[i].PortID, conn.Status.Ports[i].RowUUID, conn.Status.Ports[i].Connected = "", "", false
		if err := r.Status().Patch(ctx, conn, client.MergeFrom(before)); err != nil {
			return ctrl.Result{}, err
		}
	}

	// Remove t6 flood for the connection's own VNI (device↔device case).
	if conn.Status.VNI != nil {
		binding, err := r.connectionVNIBinding(ctx, conn, ownerKindConnection, conn.Name, string(conn.UID), *conn.Status.VNI)
		if err != nil {
			return ctrl.Result{}, err
		}
		if err := r.OVS.RetireVNIOwned(ctx, binding, r.Flows, r.zeroVNIRetirementAuthority()); err != nil {
			return ctrl.Result{}, err
		}
	}

	if err := r.retireSwitchEndpoints(ctx, conn); err != nil {
		return ctrl.Result{}, err
	}

	if r.OVS.VNIRetirement != nil {
		var parent laboratoryv1alpha1.Lab
		if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: conn.Spec.LabRef}, &parent); err != nil {
			return ctrl.Result{}, err
		}
		for _, scope := range parent.Status.ScopeInventory {
			for _, binding := range scope.VNIBindings {
				if binding.UID == string(conn.UID) && !laboratoryv1alpha1.VNILeaseReleased(&parent, binding) {
					return r.wait(ctx, conn, WaitVNIRelease, waitMessage(WaitVNIRelease), time.Second)
				}
			}
		}
	}
	controllerutil.RemoveFinalizer(conn, names.FinalizerOVSCleanup)
	return ctrl.Result{}, r.Update(ctx, conn)
}

// loadEndpoints fetches Device objects for all endpoints in a connection and
// returns them as []epInfo. needsRequeue=true means at least one endpoint is not
// yet ready (pod not scheduled or VNI not allocated); the caller should requeue.
func (r *ConnectionReconciler) loadEndpoints(ctx context.Context, conn *laboratoryv1alpha1.Connection) (
	[]epInfo,
	bool,
	error,
) {
	eps := make([]epInfo, 0, len(conn.Spec.Endpoints))
	needsRequeue := false

	for _, ep := range conn.Spec.Endpoints {
		kind, isGateway, err := r.gatewayOf(ctx, conn, ep.Device)
		if err != nil {
			return nil, false, err
		}
		// A gateway has no Device CRD — synthesize. A VPN gateway is served by the VPN Deployment, an Internet gateway by the gateway
		// Deployment; their pods carry the component label.
		if isGateway {
			component := names.ComponentVPN
			if kind == laboratoryv1alpha1.GatewayKindInternet {
				component = names.ComponentGateway
			}
			var pods corev1.PodList
			if err := r.List(
				ctx, &pods,
				client.InNamespace(conn.Namespace),
				client.MatchingLabels{names.LabelComponent: component},
				client.Limit(1),
			); err != nil {
				return nil, false, err
			}
			if len(pods.Items) == 0 {
				// A pod made before the component label: it is the one with app=<component> that is no device's.
				req, err := labels.NewRequirement(names.LabelLab, selection.DoesNotExist, nil)
				if err != nil {
					return nil, false, err
				}
				if err := r.List(
					ctx, &pods,
					client.InNamespace(conn.Namespace),
					client.MatchingLabelsSelector{Selector: labels.SelectorFromSet(labels.Set{"app": component}).Add(*req)},
					client.Limit(1),
				); err != nil {
					return nil, false, err
				}
			}
			if len(pods.Items) == 0 || pods.Items[0].Spec.NodeName == "" {
				needsRequeue = true
				eps = append(eps, epInfo{ep, laboratoryv1alpha1.Device{}, false, false, kind})
				continue
			}
			pod := pods.Items[0]
			synth := laboratoryv1alpha1.Device{}
			synth.Spec.Type = laboratoryv1alpha1.DeviceTypeContainer
			synth.Status.PodName = pod.Name
			synth.Status.NodeName = pod.Spec.NodeName
			synth.Status.NodeAddress = r.nodeAddressForNode(ctx, pod.Spec.NodeName)
			synth.Name = fmt.Sprintf("%s-%s", conn.Spec.LabRef, ep.Device)
			eps = append(eps, epInfo{ep, synth, false, true, kind})
			continue
		}

		found, err := devices.Get(ctx, r.Client, conn.Namespace, conn.Spec.LabRef, ep.Device)
		if err != nil {
			return nil, false, client.IgnoreNotFound(err)
		}
		dev := *found
		isSwitch := dev.Spec.Type == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch ||
			dev.Spec.Type == laboratoryv1alpha1.DeviceTypeHub
		nodeReady := isSwitch || dev.Status.NodeName != ""
		if !nodeReady {
			needsRequeue = true
		}
		eps = append(eps, epInfo{ep, dev, isSwitch, nodeReady, ""})
	}

	return eps, needsRequeue, nil
}

// resolveLocalPortKey returns the OVS port key for a local endpoint.
// For vpn/internet singletons the key comes from the LabVPN/LabGateway CRD;
// for regular devices it is the per-pod DevicePortKey of the device's CURRENT
// pod (Device Status.PodName). Because a device's pod is a Deployment replica
// whose name changes on recreation, the key is resolved from the live status,
// not the Device name — so when the pod is replaced this reconciler rebinds the
// VNI onto the new pod's port (the old port drops out with the terminating pod).
func (r *ConnectionReconciler) resolveLocalPortKey(
	ctx context.Context,
	conn *laboratoryv1alpha1.Connection,
	ep epInfo,
) (pKey string, waitFor string, err error) {
	switch ep.gateway {
	case laboratoryv1alpha1.GatewayKindVPN:
		var labvpn laboratoryv1alpha1.LabVPN
		if err := r.Get(
			ctx, types.NamespacedName{
				Name:      names.LabVPNObjectName(conn.Spec.LabRef, ep.endpoint.Device),
				Namespace: conn.Namespace,
			}, &labvpn,
		); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return "", "", err
			}
			return "", WaitNetworkObject, nil
		}
		if !validLabIndex(labvpn.Spec.NetworkIndex) {
			return "", WaitInvalidNetworkIdx, nil
		}
		return names.VPNHostPortKey(conn.Namespace, labvpn.Spec.NetworkIndex), "", nil
	case laboratoryv1alpha1.GatewayKindInternet:
		var labgw laboratoryv1alpha1.LabGateway
		if err := r.Get(
			ctx, types.NamespacedName{
				Name:      names.LabGatewayObjectName(conn.Spec.LabRef, ep.endpoint.Device),
				Namespace: conn.Namespace,
			}, &labgw,
		); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return "", "", err
			}
			return "", WaitNetworkObject, nil
		}
		if !validLabIndex(labgw.Spec.NetworkIndex) {
			return "", WaitInvalidNetworkIdx, nil
		}
		return names.GWHostPortKey(conn.Namespace, labgw.Spec.NetworkIndex), "", nil
	default:
		// The device's pod must exist before its port can be wired; wait until the operator publishes the current pod name.
		if ep.device.Status.PodName == "" {
			return "", WaitDevicePod, nil
		}
		return names.DevicePortKey(conn.Namespace, ep.device.Status.PodName, ep.endpoint.Interface), "", nil
	}
}

// wait records why the Connection is not programmed yet (condition Wired, one log line per change of reason) and asks for a retry.
func (r *ConnectionReconciler) wait(ctx context.Context, conn *laboratoryv1alpha1.Connection, reason, message string, after time.Duration) (ctrl.Result, error) {
	if err := markWired(ctx, r.Client, ctrl.Log.WithName("connection"), conn, false, reason, message); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

// nodeAddressForNode returns the Geneve VTEP address for the given node name:
// the node's InternalIP, which is what every node-agent uses as its own VTEP
// (NODE_ADDRESS = status.hostIP). Device statuses are only a fallback: a vpn or
// gateway pod may sit on a node where no Device of any lab runs yet, and an
// empty address leaves that side without the tunnel back (one-way traffic).
func (r *ConnectionReconciler) nodeAddressForNode(ctx context.Context, nodeName string) string {
	if nodeName == r.NodeName {
		return r.NodeAddress
	}
	var node corev1.Node
	if err := r.Get(ctx, types.NamespacedName{Name: nodeName}, &node); err == nil {
		for _, addr := range node.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
				return addr.Address
			}
		}
	}
	var devList laboratoryv1alpha1.DeviceList
	if err := r.List(ctx, &devList); err != nil {
		return ""
	}
	for _, d := range devList.Items {
		if d.Status.NodeName == nodeName && d.Status.NodeAddress != "" {
			return d.Status.NodeAddress
		}
	}
	return ""
}

func (r *ConnectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.Reader = mgr.GetAPIReader()
	return ctrl.NewControllerManagedBy(mgr).
		For(&laboratoryv1alpha1.Connection{}).
		Watches(&laboratoryv1alpha1.Lab{}, handler.EnqueueRequestsFromMapFunc(r.connectionsForLab)).
		Watches(
			&laboratoryv1alpha1.Device{},
			handler.EnqueueRequestsFromMapFunc(r.connectionsForDevice),
			builder.WithPredicates(connectionDeviceInputs()),
		).
		Complete(reconcileutil.QuietIgnoreNotFound(r))
}

func (r *ConnectionReconciler) connectionsForDevice(ctx context.Context, obj client.Object) []reconcile.Request {
	dev := obj.(*laboratoryv1alpha1.Device)
	var connList laboratoryv1alpha1.ConnectionList
	if err := r.List(
		ctx, &connList, client.InNamespace(dev.Namespace),
		client.MatchingLabels{names.LabelLab: dev.Spec.LabRef},
	); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for _, conn := range connList.Items {
		for _, ep := range conn.Spec.Endpoints {
			if ep.Device == dev.Spec.Name {
				reqs = append(
					reqs, reconcile.Request{
						NamespacedName: types.NamespacedName{Name: conn.Name, Namespace: conn.Namespace},
					},
				)
				break
			}
		}
	}
	return reqs
}

func (r *ConnectionReconciler) connectionsForLab(ctx context.Context, obj client.Object) []reconcile.Request {
	var cs laboratoryv1alpha1.ConnectionList
	if err := r.List(ctx, &cs, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var out []reconcile.Request
	for _, c := range cs.Items {
		if c.Spec.LabRef == obj.GetName() {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&c)})
		}
	}
	return out
}

func (r *ConnectionReconciler) directReader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

func (r *ConnectionReconciler) ownedConnectionPort(ctx context.Context, conn *laboratoryv1alpha1.Connection, key, podName string) (types.UID, error) {
	if podName == "" {
		return "", ErrPortOwnerUnknown
	}
	var pod corev1.Pod
	if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: podName}, &pod); err != nil {
		return "", err
	}
	if pod.UID == "" {
		return "", ErrPortOwnerChanged
	}
	if pod.Labels[names.LabelLab] != conn.Spec.LabRef {
		owned, err := groupsOfNamespace(ctx, r.Client, r.directReader(), conn.Namespace, func(groups []laboratoryv1alpha1.LabGroup) (bool, error) {
			owned := false
			for _, group := range groups {
				for _, ref := range pod.OwnerReferences {
					if ref.Kind == ownerKindReplicaSet {
						var rs appsv1.ReplicaSet
						if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: ref.Name}, &rs); err != nil {
							return false, err
						}
						if rs.UID != ref.UID {
							return false, ErrPortOwnerChanged
						}
						for _, parent := range rs.OwnerReferences {
							if parent.Kind == "Deployment" {
								var dep appsv1.Deployment
								if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: parent.Name}, &dep); err != nil {
									return false, err
								}
								owned = owned || dep.UID == parent.UID && nativeGroupDeploymentOwned(&dep, string(group.UID))
							}
						}
					}
				}
			}
			return owned, nil
		})
		if err != nil {
			return "", err
		}
		if !owned {
			return "", ErrPortOwnerChanged
		}
	}
	owners, err := r.OVS.PortOwners()
	if err != nil {
		return "", err
	}
	if owners[key] != pod.UID {
		return "", ErrPortOwnerChanged
	}
	return pod.UID, nil
}

func (r *ConnectionReconciler) connectionVNIBinding(ctx context.Context, conn *laboratoryv1alpha1.Connection, kind, name, uid string, vni uint) (laboratoryv1alpha1.OwnedVNI, error) {
	var parent laboratoryv1alpha1.Lab
	if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: conn.Spec.LabRef}, &parent); err != nil {
		return laboratoryv1alpha1.OwnedVNI{}, err
	}
	op, rev := nativeLabOperation(&parent)
	var lease *laboratoryv1alpha1.VNILease
	if kind == ownerKindConnection {
		lease = conn.Status.VNILease
	} else {
		var d laboratoryv1alpha1.Device
		if err := r.directReader().Get(ctx, client.ObjectKey{Namespace: conn.Namespace, Name: name}, &d); err != nil {
			return laboratoryv1alpha1.OwnedVNI{}, err
		}
		lease = d.Status.VNILease
	}
	if r.OVS.VNIRetirement != nil && lease == nil {
		return laboratoryv1alpha1.OwnedVNI{}, ErrPortOwnerUnknown
	}
	binding := laboratoryv1alpha1.OwnedVNI{Kind: kind, Name: name, Namespace: conn.Namespace, UID: uid, VNI: vni, OwnerUID: string(parent.UID), OperationID: op, Revision: rev, Generation: parent.Generation}
	if lease != nil {
		binding.PoolUID = lease.PoolUID
		binding.LeaseGeneration = lease.Generation
	}
	return binding, nil
}

func (r *ConnectionReconciler) retireSwitchEndpoints(ctx context.Context, conn *laboratoryv1alpha1.Connection) error {
	// For each switch endpoint: remove patch port + rebuild t6 from remaining connections.
	for _, ep := range conn.Spec.Endpoints {
		if _, isGateway, err := r.gatewayOf(ctx, conn, ep.Device); err != nil {
			return err
		} else if isGateway {
			continue
		}
		found, err := devices.Get(ctx, r.Client, conn.Namespace, conn.Spec.LabRef, ep.Device)
		if apierrors.IsNotFound(err) {
			continue // the endpoint device is gone: its own cleanup took its ports and flows, there is nothing of it to retire here
		}
		if err != nil {
			return err
		}
		dev := *found
		isSwitch := dev.Spec.Type == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch ||
			dev.Spec.Type == laboratoryv1alpha1.DeviceTypeHub
		if !isSwitch {
			continue
		}

		// Remove patch port for this side (switch↔switch case).
		pName := patchPortName(conn.Namespace, conn.Name, ep.Device)
		if len(conn.Spec.Endpoints) == 2 {
			peerName := conn.Spec.Endpoints[1].Device
			if peerName == ep.Device {
				peerName = conn.Spec.Endpoints[0].Device
			}
			// A gateway is not a Device and not a switch: there is no patch pair with it.
			if _, peerIsGateway, err := r.gatewayOf(ctx, conn, peerName); err != nil {
				return err
			} else if !peerIsGateway {
				peer, err := devices.Get(ctx, r.directReader(), conn.Namespace, conn.Spec.LabRef, peerName)
				// A peer that is gone may have been the other half of a patch pair: this side's port, owned by this Connection, is removed.
				if err != nil && !apierrors.IsNotFound(err) {
					return err
				}
				if err != nil || peer.Spec.Type == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch || peer.Spec.Type == laboratoryv1alpha1.DeviceTypeHub {
					if err := r.OVS.DelFabricPortOwned(pName, conn.UID, r.Flows); err != nil {
						return err
					}
				}
			}
		}

		// Rebuild t6 for this switch's VNI from the remaining connections.
		if dev.Status.VNI != nil {
			localPorts, remoteVTEPs, err := r.buildSwitchVNIFlood(ctx, conn.Namespace, conn.Spec.LabRef, ep.Device)
			if err != nil {
				return err
			}
			if len(localPorts) > 0 {
				if err := r.Flows.SetVNILearning(*dev.Status.VNI, learnsMACs(dev.Spec.Type)); err != nil {
					return err
				}
				if err := r.Flows.RebuildT6Flood(*dev.Status.VNI, localPorts, remoteVTEPs); err != nil {
					return err
				}
			} else {
				binding, err := r.connectionVNIBinding(ctx, conn, ownerKindDevice, dev.Name, string(dev.UID), *dev.Status.VNI)
				if err != nil {
					return err
				}
				if err := r.OVS.RetireVNIOwned(ctx, binding, r.Flows, r.zeroVNIRetirementAuthority()); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// portOwnerPending says whether an error of the Connection reconciler is only "the endpoint's port is not the current pod's yet": a pod
// was replaced and its legs are being wired. It is waited for on a short timer; an error would back off for tens of seconds, and the
// labs of the group would stay cut off that long after their legs were wired.
func portOwnerPending(err error) bool {
	return errors.Is(err, ErrPortOwnerChanged) || errors.Is(err, ErrPortOwnerUnknown)
}
