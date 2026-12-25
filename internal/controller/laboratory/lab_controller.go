package laboratory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/source"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/consolespec"
	"github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/keylock"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/reconcileutil"
	"github.com/cybericebox/laboratory/internal/startorder"
	labstatus "github.com/cybericebox/laboratory/internal/status"
	"github.com/cybericebox/laboratory/internal/switches"
	poolpkg "github.com/cybericebox/laboratory/pkg/api/pool"
)

// LabReconciler reconciles a Lab object.
type LabReconciler struct {
	client.Client
	// CheckerEnabled gates the Role that lets the lab checker read the checks Secret of a lab with checks (the chart's checks.enabled).
	CheckerEnabled bool
	// VNI batches the retirement of VNIs (nil: each one is retired at once).
	VNI      *VNIRetirer
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	// BaseDomain is the public DNS suffix under which task URLs are advertised,
	// e.g. "challenges.cybericebox.com". An exposed device named "web" inside a
	// lab is reachable as https://web-<code>w.<BaseDomain> (names.WebHostLabel; code is 3-4 random
	// base36 chars fixed by the name of the device's Service). Written to
	// Lab.Status.Access on Ready.
	BaseDomain string
	// ProxySourceCIDRs is an optional list of CIDRs added as ipBlock peers in the
	// web-exposure NetworkPolicy. Required when the proxy runs with hostNetwork (its
	// source IP is the node IP, not a pod IP, so namespace/label selectors don't apply).
	ProxySourceCIDRs []string
	// newWebCode draws the random code of a web host label; nil means
	// names.NewWebCode. A field so tests can force collisions.
	newWebCode func(n int) (string, error)
	// LabBaseNetwork is the one address space of the lab networks (e.g. "10.128.0.0/9"): its first block (the client subnet) is the VPN
	// clients, every /24 after it goes to a gateway of a lab, VPN or Internet, first free number.
	LabBaseNetwork string
	// ClientPrefixLength is the client prefix length of a group that has no vpn-clients pool yet (0 = 23); a group that has one keeps its own.
	ClientPrefixLength int
	// MaxLabGateways is the most gateways one lab may have (0 = 10). The agent refuses more at creation; this is the second check.
	MaxLabGateways int
	// Switches is what the laboratory serves (the chart's vpn.enabled, inetGateway.enabled, proxy.enabled and its accesses, checks.enabled):
	// a Lab that asks for what is off is refused (Failed, ValidationFailed) whoever made it. Nil: nothing is checked.
	Switches *switches.Cluster
	// Reader reads from the API server without the cache; nil means Client. Used
	// where a stale cache would hand out a device code twice.
	Reader client.Reader
	// State is the device state persistence policy applied to labs created
	// while the platform switch is on.
	State StatePolicy
	// Same defaults and maxima used by Device and Scheduler materialization.
	Defaults DeviceDefaults
	// Native capability is enabled only after the Task5 proof.
	RuntimeObservation        bool
	RequiredSnapshotAvailable bool
	// The same parsed placement rules used by Device/Group pods and Scheduler.
	LabNodeSelector map[string]string
	LabTolerations  []corev1.Toleration
	// Mirror rewrites image references for the image cache; the zero value
	// (cache off) rewrites nothing. The Lab records the decision once.
	Mirror imagecache.Rewriter
	// Pinner resolves image tags to digests, in the background, for a lab created with the image cache on; nil pins nothing. A lab
	// whose digests are not all there yet waits (it is woken through PinEvents).
	Pinner *imagecache.AsyncResolver
	// RequireDigest refuses a lab whose image tags cannot be pinned to a digest (the registry gate runs with GATE_REQUIRE_DIGEST, on by
	// default, and would refuse the pull by tag anyway); off, such a lab pulls by tag and says so in Status.ImageWarning.
	RequireDigest bool
	// CredentialResolver builds the resolver of a lab's own credentials (a keychain made of the lab's and its tenant's pull documents
	// only): the Pinner keeps one per credential fingerprint. Nil: a lab with credentials is not pinned (its tags stay tags).
	CredentialResolver func(kc authn.Keychain) imagecache.Resolver
	// PinEvents wakes a lab when a resolution it waited for is done (the Pinner's Notify sends the lab's key here); nil: the lab looks
	// again after pinningRecheck.
	PinEvents <-chan event.TypedGenericEvent[*laboratoryv1alpha1.Lab]
	// AllowedRegistries are the registries lab images may come from (empty or "*": every one); the agent refuses the same at creation.
	AllowedRegistries []string
	// NetConfigImage is the image of the device netconfig init-container, pinned
	// together with the device images.
	NetConfigImage string
	// VMLauncherImage is the image of the launcher of a vm-profile device's pod, pinned with the images of a lab that has one; empty: no
	// vm profile.
	VMLauncherImage string
	// Workers is how many labs are reconciled at once (0 = 1). A lab is never reconciled by two workers at once; what the
	// reconciles of different labs share (the codes of one namespace, the pools) is guarded, see device_code.go.
	Workers int
	// codeLocks makes the labs of one namespace take their device codes one after another: the check that a code is free reads
	// the namespace, and the Device or Service that makes the code taken is written after it.
	codeLocks keylock.Set
}

// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labtrafficreports,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=tenants,verbs=get;list;watch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labs/finalizers,verbs=update
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=devices;connections,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=devices/status;connections/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=consolecables,verbs=get;list;watch;create;delete;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labvpns;labgateways,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labvpns/status;labgateways/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=laboratory.cybericebox.com,resources=labvpns/finalizers;labgateways/finalizers,verbs=update

func (r *LabReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("reconciling Lab", "name", req.Name, "namespace", req.Namespace)

	var lab laboratoryv1alpha1.Lab
	if err := r.Get(ctx, req.NamespacedName, &lab); err != nil {
		return ctrl.Result{}, r.labGone(ctx, req, err)
	}

	if err := r.releaseRecordedVNIs(ctx, &lab); err != nil {
		return ctrl.Result{}, err
	}

	if !lab.DeletionTimestamp.IsZero() {
		logger.Info("lab is being deleted", "name", lab.Name)
		return r.reconcileDelete(ctx, &lab)
	}

	// Fail closed first, on the raw spec: whatever else is wrong with it (or whatever returns early below), a device that must not reach the
	// internet is cut off from an Internet gateway's network.
	if conflicts := lab.Spec.InternetConflicts(); len(conflicts) > 0 {
		if err := r.cutInternetDenied(ctx, &lab, conflicts); err != nil {
			return ctrl.Result{}, err
		}
	}

	if !controllerutil.ContainsFinalizer(&lab, names.FinalizerLab) {
		controllerutil.AddFinalizer(&lab, names.FinalizerLab)
		if err := r.Update(ctx, &lab); err != nil {
			return ctrl.Result{}, err
		}
	}

	if err := r.ensureCheckerSecretAccess(ctx, &lab); err != nil {
		return ctrl.Result{}, err
	}

	if lab.Annotations[names.AnnotationLifecycleRetirement] != "" {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	if handled, result, err := r.reconcileLifecycle(ctx, &lab); handled || err != nil {
		return result, err
	}

	// Full group stop blocks all child provisioning. Child stopped intent is
	// reconciled above; group start never changes it.
	group, groupErr := (&DeviceReconciler{Client: r.Client, Reader: r.Reader}).labGroupOfNamespace(ctx, lab.Namespace)
	if groupErr != nil {
		return ctrl.Result{}, groupErr
	}
	if group != nil && group.Spec.Lifecycle.IsStopped() {
		return ctrl.Result{RequeueAfter: 3 * time.Second}, nil
	}

	// The modes are fixed before anything is created, so the scheduler knows which image
	// references the lab will pull. The status write leaves the answer of the API server in lab; it is not read again,
	// because the cache may still hold the object without the modes, and the devices
	// created below would run in the wrong mode.
	if refused, res, err := r.modesOrRefuse(ctx, &lab); refused || err != nil {
		return res, err
	}

	// What the lab declares as gateways is checked before anything is taken from the address pool for them.
	// A lab also needs the servers of its group: the VPN server for a VPN gateway, the gateway for an Internet gateway.
	validationErr, serverOff, err := r.validateGatewaysAndServers(ctx, &lab)
	if err != nil {
		return ctrl.Result{}, err
	}
	if validationErr == nil {
		// Like the modes, the subnets stay in lab as the status write answered them (a read
		// from the cache could return the object without them).
		if _, err := r.ensureSubnetAllocation(ctx, &lab); err != nil {
			return ctrl.Result{}, err
		}

		if err := r.ensureLabNetworkObjects(ctx, &lab); err != nil {
			return ctrl.Result{}, err
		}
		validationErr = r.validateGraph(&lab)
	}
	var resolvedInterfaces map[string][]laboratoryv1alpha1.InterfaceSpec
	if validationErr == nil {
		resolvedInterfaces, validationErr = resolveLabDeviceInterfaces(&lab)
	}
	if validationErr == nil {
		clients, err := r.groupClientSubnet(ctx, lab.Namespace)
		if err != nil {
			validationErr = fmt.Errorf("derive VPN client subnet: %w", err)
		}
		addVPNReturnRoutes(&lab, resolvedInterfaces, clients)
	}
	if validationErr != nil {
		return r.refuseLab(ctx, &lab, validationErr, serverOff)
	}

	// After validation: the web host label relies on validated device names.
	services := r.serviceSnapshot(&lab)
	if err := r.ensureWebServices(ctx, &lab, services); err != nil {
		logger.Error(err, "ensure web services")
		return ctrl.Result{}, err
	}

	if err := r.materializeDevices(ctx, &lab, resolvedInterfaces, services); err != nil {
		logger.Error(err, "materialize devices")
		return ctrl.Result{}, err
	}

	if err := r.materializeLinks(ctx, &lab); err != nil {
		logger.Error(err, "materialize connections and console cables")
		return ctrl.Result{}, err
	}

	// Prune what the spec no longer wants (edit = add via materialize + remove
	// via prune). Connections first so a removed device's link is gone before
	// the device itself.
	if err := r.pruneConnections(ctx, &lab); err != nil {
		logger.Error(err, "prune connections")
		return ctrl.Result{}, err
	}
	if err := r.pruneDevices(ctx, &lab); err != nil {
		logger.Error(err, "prune devices")
		return ctrl.Result{}, err
	}

	return r.updateStatus(ctx, &lab, services)
}

// validateGraph checks device names, endpoint ports, occupancy and switch/hub cycles.
//
//nolint:gocyclo // one decision over many cases; splitting it would scatter the rule
func (r *LabReconciler) validateGraph(lab *laboratoryv1alpha1.Lab) error {
	for _, d := range lab.Spec.Devices {
		if err := names.ValidateDeviceName(d.Name); err != nil {
			return fmt.Errorf("InvalidDeviceName: %w", err)
		}
	}
	switchDevices := map[string]bool{}
	deviceIfaces := map[string]map[string]bool{}
	for _, d := range lab.Spec.Devices {
		if d.Type == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch || d.Type == laboratoryv1alpha1.DeviceTypeHub {
			switchDevices[d.Name] = true
		}
		ifaces := make(map[string]bool, len(d.Interfaces))
		for _, iface := range d.Interfaces {
			ifaces[iface.Name] = true
		}
		deviceIfaces[d.Name] = ifaces
	}

	// Lab interface names must not shadow the reserved EDA name:
	// SetupNetworks would delete/replace the delegated interface on a CNI retry.
	for _, d := range lab.Spec.Devices {
		for _, iface := range d.Interfaces {
			if names.IsEDAIface(iface.Name) {
				return fmt.Errorf(
					"ReservedInterfaceName: device %q uses reserved interface name %q",
					d.Name,
					iface.Name,
				)
			}
		}
	}

	// Every endpoint must reference a declared device. For container devices,
	// the endpoint interface must exist in the device's interface list.
	// The OVS port key is derived from (pod, interface) on one side and
	// (device, endpoint.Interface) on the other — a name mismatch would silently
	// program flows against a port that was never created.
	// A device interface is one veth in one VNI: it may appear in at most one
	// connection, otherwise the later t0 programming silently overwrites the earlier.
	usedIfaces := map[string]bool{}
	usedGateways := map[string]bool{}
	for _, conn := range lab.Spec.Connections {
		for _, ep := range conn.Endpoints {
			if _, isGateway := gatewayEndpoint(lab, ep); isGateway {
				// A gateway exposes exactly one logical port: eth0.
				if ep.Interface != "eth0" {
					return fmt.Errorf("InvalidGatewayPort: %s has no port %q", ep.Device, ep.Interface)
				}
				if usedGateways[ep.Device] {
					return fmt.Errorf("DuplicateGatewayPort: %s eth0 is used by more than one connection", ep.Device)
				}
				usedGateways[ep.Device] = true
				continue // a gateway has no Device template
			}
			ifaces, ok := deviceIfaces[ep.Device]
			if !ok {
				return fmt.Errorf(
					"UnknownEndpointDevice: connection endpoint references undeclared device %q",
					ep.Device,
				)
			}
			if switchDevices[ep.Device] {
				if !validForwardingPort(ep.Interface) {
					return fmt.Errorf("InvalidForwardingPort: device %q has no port %q", ep.Device, ep.Interface)
				}
			} else if !ifaces[ep.Interface] {
				return fmt.Errorf(
					"UnknownEndpointInterface: device %q has no interface %q declared",
					ep.Device,
					ep.Interface,
				)
			}
			key := ep.Device + "/" + ep.Interface
			if usedIfaces[key] {
				return fmt.Errorf(
					"DuplicateEndpointInterface: interface %q of device %q is used by more than one connection",
					ep.Interface,
					ep.Device,
				)
			}
			usedIfaces[key] = true
		}
	}

	adj := map[string][]string{}
	for _, conn := range lab.Spec.Connections {
		var switches []string
		for _, ep := range conn.Endpoints {
			if switchDevices[ep.Device] {
				switches = append(switches, ep.Device)
			}
		}
		for i := 0; i < len(switches); i++ {
			for j := i + 1; j < len(switches); j++ {
				adj[switches[i]] = append(adj[switches[i]], switches[j])
				adj[switches[j]] = append(adj[switches[j]], switches[i])
			}
		}
	}

	visited := map[string]bool{}
	var dfs func(node, parent string) bool
	dfs = func(node, parent string) bool {
		visited[node] = true
		for _, neighbor := range adj[node] {
			if neighbor == parent {
				continue
			}
			if visited[neighbor] || dfs(neighbor, node) {
				return true
			}
		}
		return false
	}

	for node := range switchDevices {
		if !visited[node] {
			if dfs(node, "") {
				return fmt.Errorf("SwitchCycleDetected: connection graph contains a switch/hub cycle")
			}
		}
	}
	if conflicts := lab.Spec.InternetConflicts(); len(conflicts) > 0 {
		return &internetDeniedError{conflicts: conflicts}
	}
	if err := startorder.Validate(&lab.Spec); err != nil {
		return err
	}
	// Console ports and console cables: the rules the CRD cannot express (the agent refuses the same spec earlier).
	if err := consolespec.Validate(&lab.Spec); err != nil {
		return err
	}
	return r.validateBroadcastDomains(lab, switchDevices)
}

func validForwardingPort(name string) bool {
	const prefix = "GigabitEthernet0/"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	number, err := strconv.Atoi(strings.TrimPrefix(name, prefix))
	return err == nil && number >= 1 && number <= 48 && name == fmt.Sprintf("%s%d", prefix, number)
}

// validateBroadcastDomains groups Connections into broadcast components
// (transitively merged through shared switch/hub endpoints) and rejects:
//   - REQ-OP-026: same domain contains more than one gateway (each gateway is attached to a network of its own).
//   - REQ-OP-027: same domain has more than one DHCP source.
//
// A non-switch device (container) does not propagate the domain — it sits
// as a leaf in whichever single connection it appears.
func (r *LabReconciler) validateBroadcastDomains(lab *laboratoryv1alpha1.Lab, switchDevices map[string]bool) error {
	n := len(lab.Spec.Connections)
	if n == 0 {
		return nil
	}
	// Union-Find over Connection indices; merge through shared switch/hub.
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}

	// switchEnds[device] = list of connection indices touching that switch.
	switchEnds := map[string][]int{}
	for ci, conn := range lab.Spec.Connections {
		for _, ep := range conn.Endpoints {
			if switchDevices[ep.Device] {
				switchEnds[ep.Device] = append(switchEnds[ep.Device], ci)
			}
		}
	}
	for _, conns := range switchEnds {
		for i := 1; i < len(conns); i++ {
			union(conns[0], conns[i])
		}
	}

	// Per-component flags.
	type domainFlags struct {
		gateways    int
		dhcpSources int
	}
	domains := map[int]*domainFlags{}
	for ci, conn := range lab.Spec.Connections {
		root := find(ci)
		d, ok := domains[root]
		if !ok {
			d = &domainFlags{}
			domains[root] = d
		}
		for _, ep := range conn.Endpoints {
			if g, ok := gatewayEndpoint(lab, ep); ok {
				d.gateways++
				if g.DHCPServer != nil && g.DHCPServer.Enabled {
					d.dhcpSources++
				}
			}
		}
	}

	for _, d := range domains {
		if d.gateways > 1 {
			return fmt.Errorf("BroadcastDomainHasSeveralGateways: a broadcast domain holds at most one gateway, VPN or Internet (found %d)", d.gateways)
		}
		if d.dhcpSources > 1 {
			return fmt.Errorf(
				"MultipleDHCPServersInBroadcastDomain: at most one DHCP server is allowed per broadcast domain (found %d)",
				d.dhcpSources,
			)
		}
	}
	return nil
}

func (r *LabReconciler) materializeDevices(ctx context.Context, lab *laboratoryv1alpha1.Lab, resolvedInterfaces map[string][]laboratoryv1alpha1.InterfaceSpec, snapshots ...*labServiceSnapshot) error {
	vniAllocator := poolpkg.NewRotatingAllocator(r.Client, names.VNIPoolPrefix, names.SystemNamespace, names.VNIPoolSize)
	defer r.codeLocks.Lock(lab.Namespace)()
	codes := r.newCodeAllocator(lab, snapshots...)
	wantLabels := userLabels(lab.Labels)
	ten, err := r.tenantOf(ctx, lab)
	if err != nil {
		return err
	}

	for _, tmpl := range lab.Spec.Devices {
		deviceName := devices.Name(lab.Name, tmpl.Name)
		var existing laboratoryv1alpha1.Device
		if found, err := devices.Get(ctx, r.Client, lab.Namespace, lab.Name, tmpl.Name); err == nil {
			existing = *found
			deviceName = existing.Name
			if err := r.keepReleased(ctx, lab, tmpl, &existing); err != nil {
				return err
			}
			// The user labels of the lab follow it onto its devices.
			if err := r.syncExistingDevice(ctx, tmpl, &existing, wantLabels); err != nil {
				return err
			}
			if tmpl.Type == laboratoryv1alpha1.DeviceTypeContainer {
				continue
			}
			// For switch/hub devices, ensure VNI is written even if the status update failed on a previous reconcile.
			isSwitch := deviceTypeIsSwitch(existing.Spec.Type)
			if isSwitch && !r.RuntimeObservation && existing.Status.VNI != nil && existing.UID != "" && existing.Status.VNILease == nil {
				if err := r.ensureOwnedVNI(ctx, &existing, false); err != nil {
					return err
				}
			}
			if isSwitch && r.RuntimeObservation {
				if err := r.ensureOwnedVNI(ctx, &existing, true); err != nil {
					return err
				}
				continue
			}
			if !isSwitch || existing.Status.VNI != nil {
				continue
			}
			// Device exists but VNI was not written — allocate and write it now.
			vni, err := vniAllocator.AllocateIndex(ctx)
			if err != nil {
				return fmt.Errorf("allocate VNI for switch %s: %w", deviceName, err)
			}
			existing.Status.VNI = &vni
			if err := r.Status().Update(ctx, &existing); err != nil {
				return err
			}
			continue
		} else if !errors.IsNotFound(err) {
			return err
		}

		var code string
		if tmpl.Type == laboratoryv1alpha1.DeviceTypeContainer {
			var err error
			if code, err = codes.codeFor(ctx, tmpl.Name); err != nil {
				return fmt.Errorf("device code of %s: %w", tmpl.Name, err)
			}
		}
		d := &laboratoryv1alpha1.Device{
			ObjectMeta: metav1.ObjectMeta{
				Name:        deviceName,
				Namespace:   lab.Namespace,
				Labels:      deviceLabels(lab),
				Annotations: map[string]string{names.AnnotationTemplateHash: templateHash(tmpl)},
				Finalizers:  []string{names.FinalizerOVSCleanup},
			},
			Spec: laboratoryv1alpha1.DeviceSpec{
				LabRef:         lab.Name,
				Name:           tmpl.Name,
				Code:           code,
				Type:           tmpl.Type,
				Image:          tmpl.Image,
				Profile:        tmpl.Profile,
				VM:             tmpl.VM,
				SecurityPreset: tmpl.SecurityPreset,
				Interfaces:     resolvedInterfaces[tmpl.Name],
				Access:         tmpl.Access,
				ConsolePorts:   tmpl.ConsolePorts,
				SerialPorts:    tmpl.SerialPorts,
				Resources:      tmpl.Resources,
				WaitReadyFile:  tmpl.WaitReadyFile,
				Service:        tmpl.Service,
				Bootstrap:      tmpl.Bootstrap,
				Stopped:        tmpl.Stopped,
				StartAfter:     tmpl.StartAfter,
				State:          r.deviceStateSpec(ten, tmpl),
				ImageMirror:    r.deviceMirror(lab, tmpl.Type),
				ImageDigests:   r.deviceDigests(lab, tmpl),
			},
		}
		applyUserLabels(d, wantLabels)
		if err := controllerutil.SetOwnerReference(lab, d, r.Scheme); err != nil {
			return err
		}
		if err := r.createDevice(ctx, lab, tmpl, d); err != nil {
			return err
		}

		if deviceTypeIsSwitch(tmpl.Type) {
			if r.RuntimeObservation {
				if err := r.ensureOwnedVNI(ctx, d, true); err != nil {
					return err
				}
				continue
			}
			vni, err := vniAllocator.AllocateIndex(ctx)
			if err != nil {
				return fmt.Errorf("allocate VNI for switch %s: %w", deviceName, err)
			}
			d.Status.VNI = &vni
			if err := r.Status().Update(ctx, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// deviceLabels are the labels of a Device: the labels the caller put on its Lab (they
// reach the pod from here) and the lab's own key.
func deviceLabels(lab *laboratoryv1alpha1.Lab) map[string]string {
	labels := names.PropagatedLabels(lab.Labels)
	labels[names.LabelLab] = lab.Name
	return labels
}

func isSwitchDevice(name string, lab *laboratoryv1alpha1.Lab) bool {
	for _, d := range lab.Spec.Devices {
		if d.Name == name {
			return d.Type == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch || d.Type == laboratoryv1alpha1.DeviceTypeHub
		}
	}
	return false
}

func (r *LabReconciler) materializeConnections(ctx context.Context, lab *laboratoryv1alpha1.Lab) error {
	vniAllocator := poolpkg.NewRotatingAllocator(r.Client, names.VNIPoolPrefix, names.SystemNamespace, names.VNIPoolSize)

	for _, tmpl := range lab.Spec.Connections {
		connName := connectionName(lab.Name, tmpl.Endpoints)

		isDirect := true
		for _, ep := range tmpl.Endpoints {
			if isSwitchDevice(ep.Device, lab) {
				isDirect = false
				break
			}
		}

		var existing laboratoryv1alpha1.Connection
		if err := r.Get(ctx, types.NamespacedName{Name: connName, Namespace: lab.Namespace}, &existing); err == nil {
			// Repair: a direct connection whose VNI status write failed after
			// Create would otherwise stay VNI-less forever, and the node-agent
			// requeues indefinitely waiting for it.
			if isDirect && r.RuntimeObservation {
				if err := r.ensureOwnedVNI(ctx, &existing, true); err != nil {
					return err
				}
				continue
			}
			if isDirect && existing.Status.VNI == nil {
				vni, vniErr := vniAllocator.AllocateIndex(ctx)
				if vniErr != nil {
					return fmt.Errorf("allocate VNI for connection %s: %w", connName, vniErr)
				}
				existing.Status.VNI = &vni
				if err := r.Status().Update(ctx, &existing); err != nil {
					// Nothing records the index: retire it (the error of the status write stays the one returned, and a retirement
					// that cannot be made is still caught by the sweep, which finds a held slot nobody references).
					if retireErr := r.retireIndex(ctx, vni); retireErr != nil {
						ctrl.LoggerFrom(ctx).Error(retireErr, "retire the unrecorded VNI", "vni", vni)
					}
					return err
				}
			}
			continue
		} else if !errors.IsNotFound(err) {
			return err
		}

		conn := &laboratoryv1alpha1.Connection{
			ObjectMeta: metav1.ObjectMeta{
				Name:       connName,
				Namespace:  lab.Namespace,
				Labels:     deviceLabels(lab),
				Finalizers: []string{names.FinalizerOVSCleanup},
			},
			Spec: laboratoryv1alpha1.ConnectionSpec{
				LabRef:    lab.Name,
				Endpoints: tmpl.Endpoints,
			},
		}
		if err := controllerutil.SetOwnerReference(lab, conn, r.Scheme); err != nil {
			return err
		}

		if isDirect && r.RuntimeObservation {
			if err := r.Create(ctx, conn); err != nil {
				return err
			}
			if err := r.ensureOwnedVNI(ctx, conn, true); err != nil {
				return err
			}
			continue
		}
		// Legacy allocation keeps its original behavior when native observation is off.
		// Allocate VNI before Create; save it because Create() zeroes Status from server response.
		var allocatedVNI *uint
		if isDirect {
			vni, vniErr := vniAllocator.AllocateIndex(ctx)
			if vniErr != nil {
				return fmt.Errorf("allocate VNI for connection %s: %w", connName, vniErr)
			}
			allocatedVNI = &vni
		}

		if err := r.Create(ctx, conn); err != nil {
			// Return the VNI: the Connection does not exist, so nothing records
			// this index and the delete path would never release it.
			if allocatedVNI != nil {
				if retireErr := r.retireIndex(ctx, *allocatedVNI); retireErr != nil {
					ctrl.LoggerFrom(ctx).Error(retireErr, "retire the unrecorded VNI", "vni", *allocatedVNI)
				}
			}
			return err
		}
		if allocatedVNI != nil {
			conn.Status.VNI = allocatedVNI
			if err := r.Status().Update(ctx, conn); err != nil {
				return err
			}
		}
	}
	return nil
}

// pruneConnections deletes Connection CRs owned by the lab whose names are no
// longer produced by lab.Spec.Connections, releasing any direct-link VNI first.
// This is what makes "remove a connection from the spec" tear down its OVS link
// (materializeConnections only ever creates).
func (r *LabReconciler) pruneConnections(ctx context.Context, lab *laboratoryv1alpha1.Lab) error {
	desired := make(map[string]bool, len(lab.Spec.Connections))
	for i := range lab.Spec.Connections {
		desired[connectionName(lab.Name, lab.Spec.Connections[i].Endpoints)] = true
	}
	var list laboratoryv1alpha1.ConnectionList
	if err := r.List(ctx, &list, client.InNamespace(lab.Namespace), client.MatchingLabels{names.LabelLab: lab.Name}); err != nil {
		return err
	}
	for i := range list.Items {
		c := &list.Items[i]
		if desired[c.Name] || !c.DeletionTimestamp.IsZero() {
			continue
		}
		if err := r.deleteConnection(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// deleteConnection releases the VNI of a Connection and deletes it.
func (r *LabReconciler) deleteConnection(ctx context.Context, c *laboratoryv1alpha1.Connection) error {
	if !r.RuntimeObservation && c.Status.VNI != nil {
		if err := r.releaseDefaultOffVNI(ctx, *c.Status.VNI, c.Status.VNILease, string(c.UID)); err != nil {
			return fmt.Errorf("release VNI %d for connection %s: %w", *c.Status.VNI, c.Name, err)
		}
		c.Status.VNI = nil
		c.Status.VNILease = nil
		if err := r.Status().Update(ctx, c); err != nil {
			return err
		}
	}
	return client.IgnoreNotFound(r.Delete(ctx, c))
}

// pruneDevices deletes Device CRs owned by the lab whose names are no longer in
// lab.Spec.Devices, releasing any switch/hub VNI first. This is what makes
// "remove a device from the spec" tear down its pod (materializeDevices only
// ever creates).
func (r *LabReconciler) pruneDevices(ctx context.Context, lab *laboratoryv1alpha1.Lab) error {
	desired := make(map[string]bool, len(lab.Spec.Devices))
	for i := range lab.Spec.Devices {
		desired[lab.Spec.Devices[i].Name] = true
	}
	var list laboratoryv1alpha1.DeviceList
	if err := r.List(ctx, &list, client.InNamespace(lab.Namespace), client.MatchingLabels{names.LabelLab: lab.Name}); err != nil {
		return err
	}
	for i := range list.Items {
		d := &list.Items[i]
		if desired[d.Spec.Name] || !d.DeletionTimestamp.IsZero() {
			continue
		}
		if err := r.deleteDevice(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

// deleteDevice releases the switch VNI of a Device and deletes it.
func (r *LabReconciler) deleteDevice(ctx context.Context, d *laboratoryv1alpha1.Device) error {
	if !r.RuntimeObservation && d.Status.VNI != nil {
		if err := r.releaseDefaultOffVNI(ctx, *d.Status.VNI, d.Status.VNILease, string(d.UID)); err != nil {
			return fmt.Errorf("release switch VNI %d for device %s: %w", *d.Status.VNI, d.Name, err)
		}
		d.Status.VNI = nil
		d.Status.VNILease = nil
		if err := r.Status().Update(ctx, d); err != nil {
			return err
		}
	}
	return client.IgnoreNotFound(r.Delete(ctx, d))
}

// connectionName produces a deterministic, length-bounded Connection name from lab name + endpoints.
// Endpoints are sorted so ordering differences in the spec don't produce different names.
func connectionName(labName string, endpoints []laboratoryv1alpha1.EndpointSpec) string {
	parts := make([]string, 0, len(endpoints))
	unsafe := false
	for _, ep := range endpoints {
		if !dnsSafeNamePart(ep.Device) || !dnsSafeNamePart(ep.Interface) {
			unsafe = true
		}
		if ep.Interface != "" {
			parts = append(parts, ep.Device+"-"+ep.Interface)
		} else {
			parts = append(parts, ep.Device)
		}
	}
	sort.Strings(parts)
	if unsafe {
		identity := make([]string, 0, len(endpoints))
		for _, ep := range endpoints {
			identity = append(identity, fmt.Sprintf("%d:%s%d:%s", len(ep.Device), ep.Device, len(ep.Interface), ep.Interface))
		}
		sort.Strings(identity)
		sum := sha256.Sum256([]byte(strings.Join(identity, "|")))
		prefix := labName
		if len(prefix) > 220 {
			prefix = strings.TrimRight(prefix[:220], "-")
		}
		return prefix + "--" + hex.EncodeToString(sum[:12])
	}
	full := labName + "--" + strings.Join(parts, "--")
	if len(full) <= 253 {
		return full
	}
	sum := sha256.Sum256([]byte(full))
	suffix := hex.EncodeToString(sum[:4])
	prefix := strings.TrimRight(full[:243], "-")
	return prefix + "--" + suffix
}

func dnsSafeNamePart(value string) bool {
	for _, ch := range value {
		if ch != '-' && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

//nolint:gocyclo // one decision over many cases; splitting it would scatter the rule
func (r *LabReconciler) updateStatus(ctx context.Context, lab *laboratoryv1alpha1.Lab, snapshots ...*labServiceSnapshot) (ctrl.Result, error) {
	var deviceList laboratoryv1alpha1.DeviceList
	if err := r.List(
		ctx, &deviceList, client.InNamespace(lab.Namespace),
		client.MatchingLabels{names.LabelLab: lab.Name},
	); err != nil {
		return ctrl.Result{}, err
	}
	resources := lab.Status.Resources
	if intent := lab.Spec.Lifecycle; intent != nil && intent.DesiredState == lifecycleStateRunning {
		var err error
		resources, err = r.runningLabAllocation(ctx, lab, deviceList.Items)
		if err != nil {
			return ctrl.Result{}, err
		}
	}

	var refs []laboratoryv1alpha1.DeviceRef
	deviceNodes := nodesOfDevices(deviceList.Items)
	allReady := len(deviceList.Items) > 0 || len(lab.Spec.Devices) == 0 && len(lab.Spec.Connections) == 0
	pods, queuedPods := 0, 0
	for _, d := range deviceList.Items {
		var failure *laboratoryv1alpha1.PodFailure
		if sc := d.Status.Scheduling; sc != nil && sc.State == laboratoryv1alpha1.PodFailed {
			failure = sc.Failure
		}
		var waiting []string
		if o := d.Status.StartOrder; o != nil {
			waiting = o.WaitingFor
		}
		refs = append(refs, laboratoryv1alpha1.DeviceRef{Name: d.Spec.Name, WaitingFor: waiting, Ready: d.Status.Ready, State: deviceStateInfo(&d), Failure: failure, CPUThrottle: d.Status.CPUThrottle, Guest: d.Status.Guest, Bootstrap: d.Status.Bootstrap, Stopped: d.Spec.Stopped})
		ready := d.Status.Ready
		if d.Spec.Stopped {
			// switched off on purpose: nothing to wait for, no pod to count
			continue
		}
		if intent := lab.Spec.Lifecycle; intent != nil && intent.DesiredState == lifecycleStateRunning && d.Spec.Type == laboratoryv1alpha1.DeviceTypeContainer {
			ready = false
			for _, report := range d.Status.RuntimeReports {
				if report.Identity.OwnerUID == string(lab.UID) && report.Identity.OperationID == intent.OperationID && report.Identity.Revision == intent.Revision && report.Identity.Generation == lab.Generation && report.Identity.ScopeUID == string(d.UID) && report.Identity.PodUID != "" && report.Identity.NodeName == d.Status.NodeName && report.Identity.NodeName != "" && report.Identity.NodeBootID != "" && len(report.Identity.ContainerIDs) > 0 && len(report.Identity.CgroupPaths) > 0 && nonzeroTime(report.ObservedAt) && time.Since(report.ObservedAt.Time) >= 0 && time.Since(report.ObservedAt.Time) <= 60*time.Second && report.Error == "" && report.RuntimeState == runtimeStateAllocated && d.Status.Ready {
					ready = true
					break
				}
			}
		}
		if !ready {
			allReady = false
		}
		if d.Spec.Type == laboratoryv1alpha1.DeviceTypeContainer {
			pods++
			if sc := d.Status.Scheduling; sc != nil && sc.State == laboratoryv1alpha1.PodQueued {
				queuedPods++
			}
		}
	}
	if r.RuntimeObservation && lab.Spec.Lifecycle != nil && lab.Spec.Lifecycle.DesiredState == lifecycleStateRunning {
		scopesReady := false
		for _, scope := range lab.Status.ScopeInventory {
			if scope.ScopeKind != scopeKindLabFabric || scope.OperationID != lab.Spec.Lifecycle.OperationID || scope.Revision != lab.Spec.Lifecycle.Revision || scope.Generation != lab.Generation {
				continue
			}
			scopesReady = true
			found := false
			for _, report := range lab.Status.ScopeReports {
				found = found || sameDeclaredScope(scope, report.Identity) && report.Error == "" && report.RuntimeState == runtimeStateAllocated && nonzeroTime(report.ObservedAt)
			}
			if !found {
				allReady = false
			}
		}
		if !scopesReady {
			allReady = false
		}
	}
	// Every pod still waits in the scheduler queue: nothing has started.
	allQueued := pods > 0 && queuedPods == pods

	throttled := throttleStateInfo(lab.Status.Devices, refs)

	var connList laboratoryv1alpha1.ConnectionList
	if err := r.List(
		ctx, &connList, client.InNamespace(lab.Namespace),
		client.MatchingLabels{names.LabelLab: lab.Name},
	); err != nil {
		return ctrl.Result{}, err
	}

	var connRefs []laboratoryv1alpha1.ConnectionRef
	for _, c := range connList.Items {
		connRefs = append(connRefs, laboratoryv1alpha1.ConnectionRef{Name: c.Name, Ready: c.Status.Ready})
		if !c.Status.Ready && !cabledToSwitchedOff(lab, c.Spec.Endpoints) {
			allReady = false
		}
	}

	cableRefs, err := r.consoleCableRefs(ctx, lab)
	if err != nil {
		return ctrl.Result{}, err
	}

	// A gateway is ready once its LabVPN / LabGateway reports Ready. The VPN pod admits client traffic to a gateway only while
	// its status.gateways entry is ready, so this must be kept in sync.
	gateways, err := r.readGatewayReadiness(ctx, lab)
	if err != nil {
		return ctrl.Result{}, err
	}
	publishLabInitiatedDropped(lab.Namespace, lab.Name, gateways.Dropped, gateways.Blocked)
	if !gateways.AllReady {
		allReady = false
	}

	newPhase := laboratoryv1alpha1.PhaseProvisioning
	switch {
	case allReady:
		newPhase = laboratoryv1alpha1.PhaseReady
	case allQueued:
		newPhase = laboratoryv1alpha1.PhaseQueued
	}

	access := r.buildAccessEntries(ctx, lab, snapshots...)

	// Reflect readiness as a condition; on the Ready edge emit a Normal event.
	wasReady := labstatus.IsReady(lab.Status.Conditions)
	var provisioningSince time.Time
	if c := meta.FindStatusCondition(lab.Status.Conditions, labstatus.ConditionReady); c != nil && c.Status == metav1.ConditionFalse {
		provisioningSince = c.LastTransitionTime.Time
	}
	if allReady {
		labstatus.SetReady(
			&lab.Status.Conditions,
			lab.Generation,
			true,
			labstatus.ReasonReady,
			"all devices and connections ready",
		)
		if !wasReady {
			r.Recorder.Event(lab, corev1.EventTypeNormal, labstatus.ReasonReady, "lab is ready")
		}
	} else {
		reason, message := labstatus.ReasonProvisioning, "waiting for devices and connections to become ready"
		if allQueued {
			reason, message = labstatus.ReasonQueued, "waiting in the scheduler queue"
		}
		labstatus.SetReady(&lab.Status.Conditions, lab.Generation, false, reason, message)
	}

	lifecycleChanged := false
	if intent := lab.Spec.Lifecycle; intent != nil && intent.DesiredState == lifecycleStateRunning && labStartPrepared(lab) {
		next := lab.Status.Lifecycle.DeepCopy()
		if next != nil {
			state := "Starting"
			if allReady {
				state = lifecycleStateRunning
			}
			lifecycleChanged = next.ObservedState != state || next.ObservedGeneration != lab.Generation
			next.ObservedState = state
			next.ObservedGeneration = lab.Generation
			lab.Status.Lifecycle = next
		}
	}
	if !lifecycleChanged && reflect.DeepEqual(resources, lab.Status.Resources) && newPhase == lab.Status.Phase &&
		reflect.DeepEqual(gateways.Status, lab.Status.Gateways) &&
		sameRefsByName(refs, lab.Status.Devices, func(ref laboratoryv1alpha1.DeviceRef) string { return ref.Name }) &&
		slices.Equal(deviceNodes, lab.Status.DeviceNodes) &&
		sameRefsByName(connRefs, lab.Status.Connections, func(ref laboratoryv1alpha1.ConnectionRef) string { return ref.Name }) &&
		sameRefsByName(cableRefs, lab.Status.ConsoleCables, func(ref laboratoryv1alpha1.ConsoleCableRef) string { return ref.Name }) &&
		reflect.DeepEqual(access, lab.Status.Access) &&
		wasReady == allReady {
		if newPhase != laboratoryv1alpha1.PhaseReady {
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		if throttled {
			return ctrl.Result{RequeueAfter: snapshotInfoInterval}, nil
		}
		return runningAllocationRequeue(lab), nil
	}

	lab.Status.Resources = resources
	lab.Status.Gateways = gateways.Status
	lab.Status.Devices = refs
	lab.Status.DeviceNodes = deviceNodes
	lab.Status.Connections = connRefs
	lab.Status.ConsoleCables = cableRefs
	lab.Status.Phase = newPhase
	lab.Status.Access = access

	if err := r.Status().Update(ctx, lab); err != nil {
		return ctrl.Result{}, err
	}
	if allReady && !wasReady && !provisioningSince.IsZero() {
		labReadySeconds.Observe(max(time.Since(provisioningSince), 0).Seconds())
	}
	if newPhase != laboratoryv1alpha1.PhaseReady {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return runningAllocationRequeue(lab), nil
}

// buildAccessEntries returns the externally-visible URL for each web-exposed
// device in the lab (none if BaseDomain is unset), then one entry with protocol
// "terminal" for each device that enables the browser terminal. A terminal entry
// has no port; its URL is the console host of the device (names.AccessHostLabel:
// <device>-<code>t, the web host's <device>-<code>w with the kind character t),
// empty until the device has its code.
// The host of a web port is the name of the device's existing web Service, never
// recomputed; a device whose Service does not exist yet is skipped.
func (r *LabReconciler) buildAccessEntries(ctx context.Context, lab *laboratoryv1alpha1.Lab, snapshots ...*labServiceSnapshot) []laboratoryv1alpha1.AccessEntry {
	return append(append(r.buildWebAccessEntries(ctx, lab, snapshots...), r.terminalAccessEntries(ctx, lab)...), r.vncAccessEntries(ctx, lab)...)
}

// terminalAccessEntries is one entry per device with a terminal access.
func (r *LabReconciler) terminalAccessEntries(ctx context.Context, lab *laboratoryv1alpha1.Lab) []laboratoryv1alpha1.AccessEntry {
	return r.hostAccessEntries(ctx, lab, laboratoryv1alpha1.AccessTerminal, "terminal", names.AccessKindTerminal)
}

// vncAccessEntries is one entry per device with a vnc access (the screen of a vm): protocol "vnc", no port, the url is the vnc host of the device
// (<device>-<code>v), empty until the device has its code (contract 2.9).
func (r *LabReconciler) vncAccessEntries(ctx context.Context, lab *laboratoryv1alpha1.Lab) []laboratoryv1alpha1.AccessEntry {
	return r.hostAccessEntries(ctx, lab, laboratoryv1alpha1.AccessVNC, "vnc", names.AccessKindVNC)
}

// hostAccessEntries is one entry per device that has the access kind and no port, whose url is the access host of that kind.
func (r *LabReconciler) hostAccessEntries(ctx context.Context, lab *laboratoryv1alpha1.Lab, kind laboratoryv1alpha1.AccessKind, protocol, hostKind string) []laboratoryv1alpha1.AccessEntry {
	var out []laboratoryv1alpha1.AccessEntry
	for _, d := range lab.Spec.Devices {
		if laboratoryv1alpha1.AccessOf(d.Access, kind) == nil {
			continue
		}
		entry := laboratoryv1alpha1.AccessEntry{Device: d.Name, Protocol: protocol}
		if r.BaseDomain != "" {
			if dev, err := devices.Get(ctx, r.reader(), lab.Namespace, lab.Name, d.Name); err == nil && dev.Spec.Code != "" {
				if label, ok := names.AccessHostLabel(d.Name, dev.Spec.Code, hostKind); ok {
					entry.URL = fmt.Sprintf("https://%s.%s", label, r.BaseDomain)
				}
			}
		}
		out = append(out, entry)
	}
	return out
}

func (r *LabReconciler) buildWebAccessEntries(ctx context.Context, lab *laboratoryv1alpha1.Lab, snapshots ...*labServiceSnapshot) []laboratoryv1alpha1.AccessEntry {
	if r.BaseDomain == "" {
		return nil
	}
	var out []laboratoryv1alpha1.AccessEntry
	services := r.serviceSnapshot(lab, snapshots...)
	for _, d := range lab.Spec.Devices {
		web := laboratoryv1alpha1.HTTPAccess(d.Access)
		if web == nil {
			continue
		}
		proto := web.Protocol
		if proto == "" {
			proto = "http"
		}
		svc, err := services.find(ctx, d.Name)
		if err != nil || svc == nil {
			continue
		}
		out = append(
			out, laboratoryv1alpha1.AccessEntry{
				Device:   d.Name,
				Port:     web.Port,
				Protocol: proto,
				URL:      fmt.Sprintf("https://%s.%s", svc.Name, r.BaseDomain),
			},
		)
	}
	return out
}

func (r *LabReconciler) reconcileDelete(ctx context.Context, lab *laboratoryv1alpha1.Lab) (ctrl.Result, error) {
	if err := r.prepareLabScopes(ctx, lab); err != nil {
		return ctrl.Result{}, err
	}
	logger := log.FromContext(ctx)

	var deviceList laboratoryv1alpha1.DeviceList
	if err := r.List(
		ctx, &deviceList, client.InNamespace(lab.Namespace),
		client.MatchingLabels{names.LabelLab: lab.Name},
	); err != nil {
		return ctrl.Result{}, err
	}
	logger.Info("reconcileDelete: listed devices", "count", len(deviceList.Items))

	// Delete connections and devices concurrently. Connections must be deleted
	// alongside devices (not after) to avoid a deadlock: DevicePortReconciler
	// waits for Connection OVS-cleanup finalizers before removing the Device
	// finalizer, but connections are only deleted by this function.

	var connList laboratoryv1alpha1.ConnectionList
	if err := r.List(
		ctx, &connList, client.InNamespace(lab.Namespace),
		client.MatchingLabels{names.LabelLab: lab.Name},
	); err != nil {
		return ctrl.Result{}, err
	}
	for i := range connList.Items {
		c := &connList.Items[i]
		if !r.RuntimeObservation && c.Status.VNI != nil {
			if err := r.releaseDefaultOffVNI(ctx, *c.Status.VNI, c.Status.VNILease, string(c.UID)); err != nil {
				logger.Error(err, "release VNI", "connection", c.Name, "vni", *c.Status.VNI)
			}
			c.Status.VNI = nil
			c.Status.VNILease = nil
			if err := r.Status().Update(ctx, c); err != nil {
				return ctrl.Result{}, err
			}
		}
		if c.DeletionTimestamp.IsZero() {
			if err := r.Delete(ctx, c); client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
		}
	}

	deletedAny := false
	for i := range deviceList.Items {
		d := &deviceList.Items[i]
		if !r.RuntimeObservation && d.Status.VNI != nil {
			if err := r.releaseDefaultOffVNI(ctx, *d.Status.VNI, d.Status.VNILease, string(d.UID)); err != nil {
				return ctrl.Result{}, fmt.Errorf("release switch VNI %d for device %s: %w", *d.Status.VNI, d.Name, err)
			}
			d.Status.VNI = nil
			d.Status.VNILease = nil
			if err := r.Status().Update(ctx, d); err != nil {
				return ctrl.Result{}, err
			}
		}
		if d.DeletionTimestamp.IsZero() {
			if err := r.Delete(ctx, d); client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
			deletedAny = true
		}
	}

	if len(deviceList.Items) > 0 || deletedAny || len(connList.Items) > 0 {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}

	// Delete every LabVPN and LabGateway of the lab and wait for the VPN and gateway programs to complete their cleanup.
	if done, err := r.ensureGatewaysDeleted(ctx, lab); err != nil {
		return ctrl.Result{}, err
	} else if !done {
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}

	// The lab subnet index is not given back: the pool of a group only moves forward and goes with the group (see ForwardAllocator).

	controllerutil.RemoveFinalizer(lab, names.FinalizerLab)
	return ctrl.Result{}, r.Update(ctx, lab)
}

// labGone answers the failure to read a Lab: any error but "not found" is returned; for a Lab that does not exist (any more) its
// credentials Secret of the upstream namespace, which the Lab could not own, goes.
func (r *LabReconciler) labGone(ctx context.Context, req ctrl.Request, err error) error {
	if !errors.IsNotFound(err) {
		return err
	}
	publishLabInitiatedDropped(req.Namespace, req.Name, 0, false)
	return deleteUpstreamLab(ctx, r.Client, req.Namespace, req.Name)
}

// modesOrRefuse is ensureModes that turns the refusal of a lab whose tags cannot be pinned (digests are required) into the failure of the
// lab, looked at again later: the registry may answer next time.
func (r *LabReconciler) modesOrRefuse(ctx context.Context, lab *laboratoryv1alpha1.Lab) (refused bool, res ctrl.Result, err error) {
	if _, err := r.ensureModes(ctx, lab); err != nil {
		var required *digestRequiredError
		if stderrors.As(err, &required) {
			res, err = r.refuseLab(ctx, lab, err, true)
			return true, res, err
		}
		return false, ctrl.Result{}, err
	}
	return false, ctrl.Result{}, nil
}

// refuseLab fails the lab with the reason of its validation, as a condition and an event: the coded reason of a refusal that has one
// (a Reason() method, e.g. DeviceMemoryAboveMaximum), else ValidationFailed. A lab refused for a server its group has
// switched off is looked at again later (the switch may be turned on), any other refusal waits for a change of the lab.
func (r *LabReconciler) refuseLab(ctx context.Context, lab *laboratoryv1alpha1.Lab, validationErr error, serverOff bool) (ctrl.Result, error) {
	// Surface the specific validation reason — it was previously discarded, leaving the Lab in Failed with no user-visible cause.
	lab.Status.Phase = laboratoryv1alpha1.PhaseFailed
	reason := labstatus.ReasonValidationFailed
	var coded interface{ Reason() string }
	if stderrors.As(validationErr, &coded) && coded.Reason() != "" {
		reason = coded.Reason()
	}
	labstatus.SetReady(&lab.Status.Conditions, lab.Generation, false, reason, validationErr.Error())
	r.Recorder.Event(lab, corev1.EventTypeWarning, reason, validationErr.Error())
	if statusErr := r.Status().Update(ctx, lab); statusErr != nil {
		log.FromContext(ctx).Error(statusErr, "update status after graph validation failure")
	}
	if serverOff {
		return ctrl.Result{RequeueAfter: groupServerRecheck}, nil
	}
	return ctrl.Result{}, nil
}

// releaseFinalizerOfAbsentGroupPod strips the finalizer of the group pod's binary (it cleans inside the pod: DHCP, firewall rules, the lab
// network) when the pod is gone for good: a suspended group, or one being deleted, runs no VPN or gateway pod, and with the pod went
// everything the cleanup would have cleaned. Without this a Lab deleted in a suspended group waits forever for a binary that is not there.
func (r *LabReconciler) releaseFinalizerOfAbsentGroupPod(ctx context.Context, obj client.Object, finalizer, component string) (bool, error) {
	if !controllerutil.ContainsFinalizer(obj, finalizer) {
		return false, nil
	}
	absent, err := groupPodAbsent(ctx, r.lifecycleReader(), obj.GetNamespace(), component)
	if err != nil || !absent {
		return false, err
	}
	log.FromContext(ctx).Info("the pod of the group is gone: releasing the finalizer of its binary", "object", client.ObjectKeyFromObject(obj), "finalizer", finalizer)
	controllerutil.RemoveFinalizer(obj, finalizer)
	return false, r.Update(ctx, obj)
}

// groupPodAbsent says the pod of a component of the group (the VPN, the gateway) is not there and will not be: its Deployment is missing or
// scaled to zero, and no pod of the component is left (read without the cache).
func groupPodAbsent(ctx context.Context, reader client.Reader, namespace, component string) (bool, error) {
	var dep appsv1.Deployment
	err := reader.Get(ctx, types.NamespacedName{Name: component, Namespace: namespace}, &dep)
	if err == nil && (dep.Spec.Replicas == nil || *dep.Spec.Replicas > 0) {
		return false, nil
	}
	if err != nil && !errors.IsNotFound(err) {
		return false, err
	}
	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.InNamespace(namespace), client.MatchingLabels{names.LabelComponent: component}); err != nil {
		return false, err
	}
	return len(pods.Items) == 0, nil
}

func ownedByLab(obj metav1.Object, lab *laboratoryv1alpha1.Lab) bool {
	for _, ref := range obj.GetOwnerReferences() {
		if ref.UID == lab.UID && ref.Kind == ownerKindLab {
			return true
		}
	}
	return false
}

// createWebService creates the device's Service under a fresh random host
// label. Kubernetes settles uniqueness in the group namespace: on AlreadyExists
// another code is drawn, WebCodeAttempts times at WebCodeLen and then
// WebCodeAttempts more at WebCodeMaxLen, never longer.
func (r *LabReconciler) createWebService(ctx context.Context, lab *laboratoryv1alpha1.Lab, device string, fill func(*corev1.Service) error) (*corev1.Service, error) {
	for attempt := 0; attempt < 2*names.WebCodeAttempts; attempt++ {
		n := names.WebCodeLen
		if attempt >= names.WebCodeAttempts {
			n = names.WebCodeMaxLen
		}
		draw := r.newWebCode
		if draw == nil {
			draw = names.NewWebCode
		}
		code, err := draw(n)
		if err != nil {
			return nil, err
		}
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: names.WebHostLabel(device, code), Namespace: lab.Namespace},
		}
		if err := fill(svc); err != nil {
			return nil, err
		}
		err = r.Create(ctx, svc)
		if err == nil {
			return svc, nil
		}
		if !errors.IsAlreadyExists(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no free web host label for device %s", device)
}

func (r *LabReconciler) ensureWebServices(ctx context.Context, lab *laboratoryv1alpha1.Lab, snapshots ...*labServiceSnapshot) error {
	services := r.serviceSnapshot(lab, snapshots...)
	defer r.codeLocks.Lock(lab.Namespace)()
	codes := r.newCodeAllocator(lab, services)
	for _, d := range lab.Spec.Devices {
		web := laboratoryv1alpha1.HTTPAccess(d.Access)
		if web == nil {
			continue
		}
		// The Service name is the host label <device>-<code>. The labels let the
		// proxy attribute a request to the lab and the device.
		fill := func(svc *corev1.Service) error {
			if svc.Labels == nil {
				svc.Labels = map[string]string{}
			}
			svc.Labels[names.LabelLab] = lab.Name
			svc.Labels[names.LabelDevice] = d.Name
			svc.Spec.Selector = map[string]string{
				names.LabelLab:    lab.Name,
				names.LabelDevice: d.Name,
			}
			protocol := web.Protocol
			if protocol == "" {
				protocol = "http"
			}
			svc.Spec.Ports = []corev1.ServicePort{
				{
					Name:       protocol,
					Port:       web.Port,
					TargetPort: intstr.FromInt32(web.Port),
					Protocol:   corev1.ProtocolTCP,
				},
			}
			svc.Spec.Type = corev1.ServiceTypeClusterIP
			svc.Spec.ClusterIP = "None" // headless: DNS returns pod IP directly
			return controllerutil.SetOwnerReference(lab, svc, r.Scheme)
		}

		existing, err := services.find(ctx, d.Name)
		if err != nil {
			return fmt.Errorf("find Service of device %s: %w", d.Name, err)
		}
		var svc *corev1.Service
		if existing == nil {
			var code string
			if d.Type == laboratoryv1alpha1.DeviceTypeContainer {
				code, err = codes.codeFor(ctx, d.Name)
			}
			if err != nil {
				return fmt.Errorf("device code of %s: %w", d.Name, err)
			}
			if code != "" {
				// The host label is the device's workload label: <device>-<code>.
				svc = &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: names.WebHostLabel(d.Name, code), Namespace: lab.Namespace}}
				if err = fill(svc); err == nil {
					err = r.Create(ctx, svc)
				}
			} else {
				svc, err = r.createWebService(ctx, lab, d.Name, fill)
			}
		} else {
			svc = existing
			_, err = controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error { return fill(svc) })
		}
		if err != nil {
			return fmt.Errorf("ensure Service of device %s: %w", d.Name, err)
		}
		services.remember(svc)
		svcName := svc.Name

		np := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: svcName + "-web", Namespace: lab.Namespace},
		}
		_, err = controllerutil.CreateOrUpdate(
			ctx, r.Client, np, func() error {
				// Allow ingress from the proxy pod identified by namespace+label.
				peers := []networkingv1.NetworkPolicyPeer{
					{
						NamespaceSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"kubernetes.io/metadata.name": names.ProxyNamespace},
						},
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{labelApp: names.ProxyL7App},
						},
					},
				}
				// When the proxy uses hostNetwork its source IP is the node IP, not a pod
				// IP, so the namespace/label selector above is ineffective for that traffic.
				// Add explicit ipBlock peers for each configured CIDR.
				for _, cidr := range r.ProxySourceCIDRs {
					peers = append(
						peers, networkingv1.NetworkPolicyPeer{
							IPBlock: &networkingv1.IPBlock{CIDR: cidr},
						},
					)
				}
				np.Spec = networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{names.LabelLab: lab.Name, names.LabelDevice: d.Name}},
					PolicyTypes: []networkingv1.PolicyType{
						networkingv1.PolicyTypeIngress,
						networkingv1.PolicyTypeEgress,
					},
					Ingress: []networkingv1.NetworkPolicyIngressRule{
						{
							From: peers,
							Ports: []networkingv1.NetworkPolicyPort{
								{
									Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: web.Port},
									Protocol: func() *corev1.Protocol { p := corev1.ProtocolTCP; return &p }(),
								},
							},
						},
					},
					Egress: []networkingv1.NetworkPolicyEgressRule{},
				}
				return controllerutil.SetOwnerReference(lab, np, r.Scheme)
			},
		)
		if err != nil {
			return fmt.Errorf("ensure NetworkPolicy %s: %w", svcName, err)
		}
	}
	return nil
}

// The VPN and gateway pods carry no list of the labs' interfaces: the node-agent derives them from the group's LabVPN and LabGateway objects
// and attaches and detaches them in the running pod (see nodeagent.GroupPodAttachments), so adding or removing a lab never changes the
// Deployment and never restarts the pod.

// labOwnerHandler queues the Lab that owns an object. The Lab is an owner, not the
// controller, of what it creates (SetOwnerReference), and Owns() follows controller
// references only, so a change of a Device, Connection or Service would never reach the Lab.
func labOwnerHandler(scheme *runtime.Scheme, mapper meta.RESTMapper) handler.EventHandler {
	return handler.EnqueueRequestForOwner(scheme, mapper, &laboratoryv1alpha1.Lab{})
}

func (r *LabReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&laboratoryv1alpha1.Lab{}).
		Watches(&laboratoryv1alpha1.Device{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		Watches(&laboratoryv1alpha1.Connection{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		Watches(&laboratoryv1alpha1.LabVPN{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		Watches(&laboratoryv1alpha1.LabGateway{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		Watches(&corev1.Service{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		Watches(&networkingv1.NetworkPolicy{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper())).
		WithOptions(controller.Options{MaxConcurrentReconciles: max(r.Workers, 1)})
	// The ConsoleCable watch only while the laboratory serves console lines: with the switch off the operator needs no ConsoleCable CRD.
	if r.consoleCablesOn() {
		b = b.Watches(&laboratoryv1alpha1.ConsoleCable{}, labOwnerHandler(mgr.GetScheme(), mgr.GetRESTMapper()))
	}
	if r.PinEvents != nil {
		b = b.WatchesRawSource(source.Channel(r.PinEvents, &handler.TypedEnqueueRequestForObject[*laboratoryv1alpha1.Lab]{}))
	}
	return b.Complete(reconcileutil.Quiet(r))
}

func deviceTypeIsSwitch(deviceType laboratoryv1alpha1.DeviceType) bool {
	return deviceType == laboratoryv1alpha1.DeviceTypeUnmanagedSwitch || deviceType == laboratoryv1alpha1.DeviceTypeHub
}
