package names

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	pubnames "github.com/cybericebox/laboratory/pkg/names"
)

// LabelPrefix is the prefix of every operator-internal label and annotation of
// this platform. Labels with it are never copied from a Lab or LabGroup onto its
// devices and pods: they are not user labels.
const LabelPrefix = "laboratory.cybericebox.com/"

// Kubernetes label keys.
const (
	LabelLab    = "laboratory.cybericebox.com/lab"
	LabelDevice = "laboratory.cybericebox.com/device"
	// LabelDeviceProfile is on the pod of a device that runs as a full VM, with the value LabelDeviceProfileVM. Only the operator sets it (the
	// prefix is reserved); the admission policy of the operator's pods reads it with the launcher image to allow a pod without a user namespace.
	LabelDeviceProfile   = "laboratory.cybericebox.com/device-profile"
	LabelDeviceProfileVM = "vm"
	LabelGroup           = "laboratory.cybericebox.com/group"
	// LabelGroupVPN and LabelGroupInternet are the switches of a LabGroup's servers (spec.vpn.enabled, spec.gateway.enabled), copied by the
	// operator onto the group's namespace as "true" or "false": the admission policies read them there (a policy cannot read the LabGroup).
	// Only the operator may set them (policy laboratory-group-namespace-label).
	LabelGroupVPN      = "laboratory.cybericebox.com/vpn-enabled"
	LabelGroupInternet = "laboratory.cybericebox.com/internet-enabled"
	// LabelLabUID and LabelDeviceUID mark the pod of a device with the UIDs of its Lab and its Device. The node-agent reads them
	// from the runtime to attribute containers; they replace the environment variables the containers used to carry (a participant
	// sees the environment, never the labels).
	LabelLabUID    = LabelPrefix + "lab-uid"
	LabelDeviceUID = LabelPrefix + "device-uid"
	// LabelGroupName is the name of the LabGroup (the CR name, names.EncodeName of the platform's group id) on the pod of a device. The
	// device access service requires it to equal the group of a console grant: lab and device names repeat across groups, so this binds a
	// grant to the namespace it is for. It is operator-internal (LabelPrefix): a participant cannot set it on a pod.
	LabelGroupName = LabelPrefix + "group-name"
	// LabelTerminal is "true" on the pod of a device whose lab asks for a console. The device access service reads it from the sandbox
	// of the pod in the container runtime and refuses every device without it, so the proxy is not the only place that knows which
	// devices have a console.
	LabelTerminal = LabelPrefix + "terminal"
	// LabelTerminalSpec is the digest (TerminalSpecHash) of the terminal command and user the lab author set, stamped by the operator next to
	// LabelTerminal. The device access service runs only the command and user whose digest equals it, so a compromised proxy that holds a
	// valid grant cannot choose a program or a user: it can only repeat what the Device says. Pod labels cannot carry a list, hence a digest.
	LabelTerminalSpec = LabelPrefix + "terminal-spec"
	// VMBinary is the launcher of a vm device in its container: the main process (vm run), the probe (vm ready) and the screen bridge the device
	// access service starts (vm vnc-bridge).
	VMBinary = "/vm"
	// LabelVNC is "true" on the pod of a vm device whose lab asks for a vnc access (the screen of the guest in the browser). The device access service
	// reads it from the sandbox like LabelTerminal and refuses a screen to a device without it.
	LabelVNC = LabelPrefix + "vnc"
	// LabelPorts is the digest (consolespec.PortsHash) of the console and serial ports of a device, stamped by the operator on its pod. The
	// device access service trusts sandbox labels only: it attaches a line only to a port of a list whose digest equals this label.
	LabelPorts = LabelPrefix + "ports"
	// AnnotationConsoleNode is the node of the console end of a ConsoleCable (the Device's status.nodeName), stamped by the operator. The
	// admission policy of the node-agent lets only the node-agent of that node write the status of the cable.
	AnnotationConsoleNode = LabelPrefix + "console-node"
	// AnnotationPortsSpec is the port list itself (JSON, package portkeeper) on the pod of a device with ports; the device container reads it
	// through a downward API volume (PortsSpecVolume). Not secret: it is what the Device says.
	AnnotationPortsSpec = LabelPrefix + "ports-spec"
	// LabelDeployGroup is the scheduler group of a Lab or LabGroup (a key of at
	// most 63 characters). Objects with the same key are dispatched together.
	// Operator-internal: the scheduler reads it and no user label.
	LabelDeployGroup = LabelPrefix + "deploy-group"
	// LabelReservation is the name of the Reservation a Lab or LabGroup runs under. Objects without it are unreserved.
	LabelReservation = LabelPrefix + "reservation"
	// LabelPlaceholder is on a placeholder pod (see internal/controller/laboratory/placeholders.go): its value is the name of the
	// Reservation whose room the pod holds on a node. A placeholder carries no other label of the platform, so no code that looks for
	// lab pods (the lab label, the VPN and gateway components) ever takes it for one.
	LabelPlaceholder = LabelPrefix + "placeholder"

	// LabelNodeAgentReady is set to "true" on a node by the node-agent running there once it can serve pods, and removed when it stops.
	// Every lab pod requires it (through the lab node selector of the chart), so no lab pod lands on a node without a working
	// node-agent (a pod there would have no cni-gate and no OVS wiring).
	LabelNodeAgentReady = LabelPrefix + "node-agent-ready"

	// VMDiskVolume is the name of the image volume of a vm device's pod that holds its disk (/disk); the node-state engine reads the image it was
	// pulled from to know what a snapshot of the device grows.
	VMDiskVolume = "vm-disk"

	// LabelProfileContainer, LabelProfileMicroVM and LabelProfileVM are set on a node for every device profile it can run (a KVM node
	// usually carries all three; the node-agent sets LabelProfileVM itself, from /dev/kvm). LabelRuntimeKataCLH is the implementation label: the node has Kata with Cloud Hypervisor. It stays inside the
	// laboratory; the microVM RuntimeClass selects it.
	LabelProfileContainer = "cybericebox.com/profile-container"
	LabelProfileMicroVM   = "cybericebox.com/profile-microvm"
	// VMSerialPort is the TCP port on the loopback of a vm pod where QEMU serves the first serial port of the guest (console0).
	VMSerialPort = 5000
	// LabelProfileVM is set on a node that can run a full-VM device: /dev/kvm is there, the CPU is amd64 and the chart offers the profile.
	LabelProfileVM      = "cybericebox.com/profile-vm"
	LabelRuntimeKataCLH = "cybericebox.com/runtime-kata-clh"

	// AnnotationStatePersistence and AnnotationRuntimeObservation are set on a node with the result of the check made at
	// start (state persistence by its node-state, runtime observation by its node-agent): "ready", "disabled" (not asked for) or "unavailable: <reason>". The management agent reports what the cluster really
	// supports from them, not from the chart values.
	AnnotationStatePersistence   = "cybericebox.com/state-persistence"
	AnnotationRuntimeObservation = "cybericebox.com/runtime-observation"
	// AnnotationConsoleRelay is set on a node by its node-agent while console cables are on: "ready" when the device access service of the
	// node answers on cable.sock with the relay of this release, "disabled" with the switch off, else "unavailable: <CODE>: <detail>". The
	// management agent reports console cables only when every lab node says ready.
	AnnotationConsoleRelay = "cybericebox.com/console-relay"
	// AnnotationTemplateHash is on a Device: the hash of the Lab's device template it was made from (without Stopped). A template that
	// no longer matches replaces the device. A Device without it (made before) is taken as current and gets it.
	AnnotationTemplateHash = "laboratory.cybericebox.com/template-hash"
	// AnnotationConsoleKernelLog is set on a node by its node-agent while console cables are on: "ready" when the device access service of
	// the node understands port lists with the kernel log of a console port (wire.FeatureKernelLog), else "unavailable: <CODE>: <detail>".
	// The management agent reports console_cables.kernel_log only when every lab node says ready, so a port list with kernel_log never
	// reaches a service that would refuse it (a rolling upgrade).
	AnnotationConsoleKernelLog = "cybericebox.com/console-kernel-log"
	// AnnotationConsoleRelayKey is the public key (Ed25519, base64url without padding) of the device access process of a node, put on the
	// node by its node-agent: the device access services of the other nodes verify the cable streams of this node with it. Only the
	// node-agent of the node may set it (admission policy laboratory-node-agent-label).
	AnnotationConsoleRelayKey = LabelPrefix + "console-relay-key"

	// TopologyKeyHostname is the well-known node label used as the topology key
	// for per-node scheduling constraints (device co-location).
	TopologyKeyHostname = "kubernetes.io/hostname"
)

// Kubernetes annotation keys.
const (
	// AnnotationDeployAfter lists, comma separated, the deploy groups that must be
	// complete (every pod Ready or failed) before the group of this object starts.
	AnnotationDeployAfter = LabelPrefix + "deploy-after"
	// AnnotationStartReleased on the pod of a device with startAfter lets its application start: the operator sets it, the pod reads it
	// through the downward API.
	AnnotationStartReleased = LabelPrefix + "start-released"

	// AnnotationDeployPriority is an explicit dispatch priority of a Lab or LabGroup (an integer, 0 when absent or not a
	// number): within the same deploy group (or among independent objects) a higher one is dispatched first, whatever the
	// size; at equal priority the larger lab goes first.
	AnnotationDeployPriority = LabelPrefix + "deploy-priority"

	// AnnotationEvictAt is set by the scheduler on every unreserved Lab and LabGroup (no reservation label) of a tenant whose
	// running work holds room that active reservations cannot get: the RFC 3339 time it is deleted at, unless the shortfall
	// clears first (then the annotation is removed).
	AnnotationEvictAt = LabelPrefix + "evict-at"

	// AnnotationSpecHash is written by the management agent on the objects it
	// creates; the operator ignores it.
	AnnotationSpecHash = LabelPrefix + "spec-hash"

	// AnnotationRunChecks is written on a Lab by the management agent's RunChecks call: JSON {"token":N,"ids":[...]} where
	// token grows by one with every accepted request and ids are the check ids to run (empty = all manual-run checks). The
	// checker takes the request and writes N into status.checksRunAck.
	AnnotationRunChecks = LabelPrefix + "run-checks"

	// AnnotationUserLabels lists the user labels copied onto an object from its
	// Lab or LabGroup, so a label removed there is removed here too.
	AnnotationUserLabels = LabelPrefix + "user-labels"

	// AnnotationNetworks is the pod annotation listing the OVS network attachments of a DEVICE pod. The VPN and gateway pods of a group have none:
	// the node-agent derives their lab interfaces from the group's LabVPN and LabGateway objects.
	// Format: comma-separated "iface@name[|MAC]" entries.
	AnnotationNetworks = "network.cybericebox.com/networks"

	// AnnotationDefaultNetwork controls how cni-gate handles the default k8s network.
	// Missing: regular pod — delegate eth0 to k8s CNI as normal.
	// Empty "": no default network — cni-gate returns stub eth0 only.
	// Non-empty: interface name to wire via k8s CNI (e.g. "eda").
	AnnotationDefaultNetwork = "network.cybericebox.com/default-network"

	// AnnotationConntrackAccounting on a pod asks the node-agent to switch on conntrack byte accounting and flow
	// timestamps in the pod's network namespace when the pod is wired (CNI ADD). The pod cannot do it itself without
	// being privileged (/proc/sys is read-only for an unprivileged container).
	AnnotationConntrackAccounting = "network.cybericebox.com/conntrack-accounting"

	// AnnotationSafeToEvict "false" on a lab pod tells a cluster autoscaler never to evict it to remove its node: a running lab
	// is never moved (the lab-group PodDisruptionBudget says the same for a drain).
	AnnotationSafeToEvict = "cluster-autoscaler.kubernetes.io/safe-to-evict"

	// AnnotationDevice tags a pod/resource with its logical device name.
	AnnotationDevice = "cybericebox.com/device"

	// LabelNodeBandwidth is the label of a node with the bandwidth of its network in Mbit/s ("1562"; a trailing M or G is
	// accepted). A node without it is taken as the chart default. AWS sets it from the launch template of the node group, Proxmox
	// from the inventory.
	LabelNodeBandwidth = "cybericebox.com/node-bandwidth"

	// AnnotationBandwidthReserve on a platform pod is the bandwidth in Mbit/s the pod keeps for itself; it is taken off the bandwidth
	// of the node the pod runs on, and of no other node.
	AnnotationBandwidthReserve = "cybericebox.com/bandwidth-reserve"

	// AnnotationBandwidthLimits is what the operator writes for the bandwidth protection: on a node the Geneve ceilings the
	// node-agent applies, on a gateway, demux or L7 proxy pod the class and per-participant (per-lab) ceilings the pod applies
	// itself. See package bandwidth for the format.
	AnnotationBandwidthLimits = "cybericebox.com/bandwidth-limits"

	// DefaultEth0 is the standard container ethernet interface name.
	DefaultEth0 = "eth0"

	// EDAIface is the reserved in-pod interface name that carries the
	// delegated Kubernetes network for web-exposed device pods. Lab interface
	// names must not collide with it: SetupNetworks would delete/replace the
	// delegated interface on a kubelet CNI retry.
	EDAIface = "eda"

	// LegacyAccessPortIface is the name EDAIface had before the rename. Pods created earlier still carry it (the
	// default-network annotation and the interface inside the pod); they keep working until they are recreated. It stays
	// reserved as a lab interface name, and nothing new is created with it.
	LegacyAccessPortIface = "accessport"

	// EDARouteTable is the routing table that holds every route of the EDA interface inside the pod. The rule
	// "from <EDA interface address> lookup <table>" sends the replies back out of the port; the main table, where the lab
	// interfaces and their default gateway live, never holds a route through it (see package edaroute).
	EDARouteTable = 100
	// EDARulePriority is the priority of that rule: above the main table (32766), so the replies never reach
	// the lab's default route.
	EDARulePriority = 1000
)

// The readiness probe of a device (see package internal/probe). A static program is copied by an init container into an
// emptyDir that the device container mounts read-only, because a device image may carry no shell.
const (
	// ProbeInitContainer installs the probe; ProbeVolume is the emptyDir it writes to.
	ProbeInitContainer = "cib-probe"
	// StartWaitInitContainer holds the pod of a device with startAfter until it is released; StartWaitVolume carries the release to it.
	StartWaitInitContainer = "cib-start-wait"
	StartWaitVolume        = "cib-start"
	StartWaitDir           = "/etc/cib-start"
	StartWaitFile          = StartWaitDir + "/released"
	ProbeVolume            = "cib-probe"
	// ProbeDir is where the device container sees the probe; ProbeBinary is the program in it.
	ProbeDir    = "/.cib/probe"
	ProbeBinary = ProbeDir + "/probe"
	// ProbeImageBinary is the probe in the node image, the image of the installing init container.
	ProbeImageBinary = "/probe"
	// PortsSpecVolume is the downward API volume with the port list of a device (portkeeper.SpecDir); PortsSocketVolume is the memory
	// emptyDir of the keeper's unix sockets (portkeeper.SocketDir).
	PortsSpecVolume   = "cib-portspec"
	PortsSocketVolume = "cib-ports"
	// ReadyFile is the marker an application creates when it is ready (WaitReadyFile).
	ReadyFile = "/run/ready"
)

// DHCPImpliedCapabilities are added to any device with an in-image DHCP
// interface (addr.type=dhcp) so its client can send raw broadcast DISCOVERs and
// set the lease, regardless of the chosen preset.
var DHCPImpliedCapabilities = []string{"NET_ADMIN", "NET_RAW"}

// Component names used for Deployment names, Service names, and app label values.
const (
	ComponentGateway = "gateway"
	ComponentVPN     = "vpn"
)

// LabelComponent marks the operator's own pods of a group namespace (the VPN and the gateway). Every selector of a
// system pod (Services, network policies, label sync, scheduler, node-agent) uses it and never the `app` label: `app` is
// also set on device pods from the device name, and the platform prefix keeps a tenant from setting this one.
const LabelComponent = LabelPrefix + "component"

// ReservedDeviceNames are the names of the endpoints the platform provides in every lab; the list is public (pkg/names) so that callers share it.
var ReservedDeviceNames = pubnames.ReservedDeviceNames

// ProxyL7App is the `app` label value on the L7 proxy pod that terminates
// external HTTPS and connects to exposed device Services. The web-exposure
// NetworkPolicy must admit this exact value (the proxy split renamed it away
// from the old "proxy").
const ProxyL7App = "laboratory-proxy-l7"

// DeviceAccessApp is the `app` label value on the pods of the device access service (one per lab node). The network policy of
// the L7 proxy and the one of the service itself select it.
const DeviceAccessApp = "laboratory-device-access"

// WGDemuxApp is the `app` label value on the WireGuard demux pods (namespace WGNamespace); the VPN pods admit WireGuard from them.
const WGDemuxApp = "laboratory-proxy-wg"

// RBAC resource names created per LabGroup namespace.
const (
	RoleVPNName     = "laboratory-vpn-role"
	RoleGatewayName = "laboratory-gateway-role"
	RoleAgentName   = "laboratory-agent-role"
	// RoleOperatorNamespacedName is the ClusterRole with the operator's working permissions INSIDE a namespace;
	// OperatorRoleBindingName is the RoleBinding that grants it in each LabGroup namespace.
	RoleOperatorNamespacedName = "laboratory-operator-namespaced"
	OperatorRoleBindingName    = "laboratory-operator-binding"

	// RoleProxyReportsName is the ClusterRole with the one thing the L7 proxy writes in a LabGroup namespace (its LabTrafficReports);
	// ProxyReportsBindingName is the RoleBinding that grants it there. The proxy has no such right cluster-wide.
	RoleProxyReportsName    = "laboratory-proxy-reports"
	ProxyReportsBindingName = "laboratory-proxy-reports-binding"

	// The lab checker reads one Secret of a lab, `<lab>-checks`, and nothing else: the operator makes a Role (get, that one name) and a
	// RoleBinding to the checker's ServiceAccount, both named CheckerLabRoleName(lab), for each lab with checks, owned by the Lab.
	// CheckerSecretsBindingName is the namespace-wide RoleBinding of the earlier design (a ClusterRole of the same name, now gone);
	// the operator only removes it.
	CheckerSecretsBindingName = "laboratory-checker-secrets"
	// CheckerServiceAccount is the ServiceAccount of the lab checker, in SystemNamespace.
	CheckerServiceAccount = "laboratory-checker"

	// AgentRoleBindingName is the RoleBinding created in each LabGroup namespace
	// that grants the management-agent ServiceAccount access via RoleAgentName,
	// gated by LabGroupReconciler.AgentEnabled.
	AgentRoleBindingName = "laboratory-agent-binding"
)

// Secret name patterns.
const (
	SecretVPNKeypair   = "vpn-server-keypair"
	SecretClientPrefix = "client-"
)

// IsReservedLabel reports whether a label key belongs to the platform or the system: the
// platform prefix, Kubernetes' own domains (kubernetes.io, k8s.io and their subdomains), and
// the keys the operator sets on workloads (app, pod-template-hash). Such keys are never
// exposed, searched or set through the management agent.
func IsReservedLabel(key string) bool {
	if strings.HasPrefix(key, LabelPrefix) || key == "app" || key == "pod-template-hash" || key == "controller-revision-hash" {
		return true
	}
	domain, _, ok := strings.Cut(key, "/")
	if !ok {
		return false
	}
	for _, d := range []string{"kubernetes.io", "k8s.io"} {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

// PropagatedLabels are the labels a Lab or LabGroup passes on to its Devices and pods: the
// caller's own labels and the tenant stamp.
func PropagatedLabels(in map[string]string) map[string]string {
	out := UserLabels(in)
	if t := in[LabelTenant]; t != "" {
		out[LabelTenant] = t
	}
	return out
}

// UserLabels returns the labels of an object that the management agent set on behalf of a
// caller: everything except the reserved keys (IsReservedLabel). Lab labels go to
// its Devices and from there to their pods.
func UserLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if !IsReservedLabel(k) {
			out[k] = v
		}
	}
	return out
}

// CheckerLabRoleName is the name of the Role and the RoleBinding that let the lab checker read the checks Secret of one lab.
func CheckerLabRoleName(lab string) string { return "checker-checks-" + lab }

// IsEDAIface is true for the interface name of the EDA channel in a pod: EDAIface, and for pods created before the rename
// LegacyAccessPortIface.
func IsEDAIface(name string) bool { return name == EDAIface || name == LegacyAccessPortIface }

// TerminalSpecHash is the label value (LabelTerminalSpec) of a terminal command and user: the first 32 hex characters of the SHA-256 of
// their JSON, an absent command being the empty list.
func TerminalSpecHash(command []string, user string) string {
	if command == nil {
		command = []string{}
	}
	raw, _ := json.Marshal(struct {
		C []string `json:"c"`
		U string   `json:"u"`
	}{command, user})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}
