package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DeviceSpec defines the desired state of Device.
// +kubebuilder:validation:XValidation:rule="has(self.consolePorts) == has(oldSelf.consolePorts) && (!has(self.consolePorts) || self.consolePorts == oldSelf.consolePorts)",message="the console ports of a device are immutable"
// +kubebuilder:validation:XValidation:rule="has(self.serialPorts) == has(oldSelf.serialPorts) && (!has(self.serialPorts) || self.serialPorts == oldSelf.serialPorts)",message="the serial ports of a device are immutable"
// +kubebuilder:validation:XValidation:rule="self.type == 'container' || (!has(self.consolePorts) && !has(self.serialPorts))",message="only a container device has console and serial ports"
// +kubebuilder:validation:XValidation:rule="!has(self.consolePorts) || !self.consolePorts.exists(c, has(c.kernelLog) && c.kernelLog) || (has(self.profile) && self.profile == 'microvm')",message="kernelLog is only for a microvm device: a container device shares the node's kernel, whose log is never shown"
// +kubebuilder:validation:XValidation:rule="!has(self.consolePorts) || self.consolePorts.filter(c, has(c.kernelLog) && c.kernelLog).size() <= 1",message="at most one console port of a device has kernelLog"
// +kubebuilder:validation:XValidation:rule="has(self.vm) == (has(self.profile) && self.profile == 'vm')",message="vm settings are given exactly for a vm-profile device"
// +kubebuilder:validation:XValidation:rule="!has(self.profile) || self.profile != 'vm' || (has(self.image) && size(self.image) > 0)",message="a vm-profile device needs an image: it carries the disk"
type DeviceSpec struct {
	// LabRef is the name of the parent Lab.
	// +kubebuilder:validation:Required
	LabRef string `json:"labRef"`
	// Name is the logical device name within the lab (matches DeviceTemplate.name).
	// +kubebuilder:validation:Required
	Name string `json:"name"`
	// +kubebuilder:validation:Required
	Type  DeviceType `json:"type"`
	Image string     `json:"image,omitempty"`
	// Profile is how the device runs (see DeviceTemplate.Profile); empty is container.
	// +optional
	Profile DeviceProfile `json:"profile,omitempty"`
	// VM holds the settings of a vm-profile device (see DeviceTemplate.VM).
	// +optional
	VM *DeviceVMSpec `json:"vm,omitempty"`
	// SecurityPreset names a device security profile (standard or extended); the concrete capabilities are resolved internally by the operator.
	SecurityPreset SecurityPreset `json:"securityPreset,omitempty"`
	// +kubebuilder:validation:MaxItems=48
	Interfaces []InterfaceSpec `json:"interfaces,omitempty"`
	// Access lists how the device is reached besides its network: http (a web port behind the L7 proxy), terminal, and the reserved vnc
	// and rdp. At most one entry per kind.
	// +listType=map
	// +listMapKey=kind
	// +kubebuilder:validation:MaxItems=4
	// +optional
	Access []DeviceAccess `json:"access,omitempty"`
	// ConsolePorts are the management lines of the device (console0, aux0): a program runs on each, or the device's own console is
	// bridged to it (native). At most names.MaxConsolePorts; container devices only; set once, never changed.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=4
	// +optional
	ConsolePorts []ConsolePortSpec `json:"consolePorts,omitempty"`
	// SerialPorts are the terminal lines of the device, character devices inside it (/dev/ttyCON<n>). At most names.MaxSerialPorts;
	// container devices only; set once, never changed.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	// +optional
	SerialPorts []SerialPortSpec `json:"serialPorts,omitempty"`
	// Resources sets the container resource requests/limits for this device.
	// +optional
	Resources *DeviceResources `json:"resources,omitempty"`
	// State is the optional state-persistence policy and operator controls of
	// this device. Set once when the Device is materialised: a Lab created while
	// the platform has device state persistence off never carries it.
	// +optional
	State *DeviceStateSpec `json:"state,omitempty"`
	// ImageMirror is the cache prefix (host:port, e.g. "localhost:5035") through
	// which the node pulls the device image: the operator pulls REG/repo:tag as
	// <prefix>/REG/repo:tag. Set once when the Device is materialised, only for
	// labs created while the image cache is on; empty pulls Image directly.
	// +optional
	ImageMirror string `json:"imageMirror,omitempty"`
	// ImageDigests pins the images of the device (its image and the netconfig
	// init-container image) to the digests their tags had when the lab was
	// created, keyed by the image as written. A cached pull uses the digest, so
	// every device of the lab, and of the labs created in the same wave, runs the
	// same image even if an upstream tag moves. An image that could not be
	// resolved is absent and pulled by its tag.
	// +optional
	ImageDigests map[string]string `json:"imageDigests,omitempty"`
	// Code is the short random code that makes the workload name <name>-<code>
	// unique in the group namespace; the web Service of the device carries the same
	// one. It is drawn when the Device is created and never changes. Empty on a
	// Device that predates codes: its workload keeps the name of the Device.
	// +optional
	Code string `json:"code,omitempty"`
	// WaitReadyFile: the device is Ready only once /run/ready exists inside the container (see DeviceTemplate).
	// +optional
	WaitReadyFile bool `json:"waitReadyFile,omitempty"`
	// Service is the service command of a container device (see DeviceTemplate).
	// +optional
	Service *DeviceService `json:"service,omitempty"`
	// Bootstrap says the device has a bootstrap list in the Secret <device>-bootstrap (see DeviceTemplate).
	// +optional
	Bootstrap *DeviceBootstrapSpec `json:"bootstrap,omitempty"`
	// Stopped is the Stopped of the device template, kept up to date by the Lab: the device has no pod, and one with state persistence has
	// taken its exit snapshot.
	// +optional
	Stopped bool `json:"stopped,omitempty"`
	// StartAfter is the startAfter of the device template: the devices this one waits for at the start of the lab.
	// +listType=set
	// +optional
	StartAfter []string `json:"startAfter,omitempty"`
	// Env values are NOT carried on the CR — they live only in a per-device
	// Secret (<device>-env) the agent writes, referenced by the pod via envFrom.
}

// DeviceResources sets container resource requests/limits for a device pod.
// Values are Kubernetes quantity strings (e.g. "250m", "256Mi"); empty fields
// are omitted so the scheduler treats them as best-effort. Requests are what
// capacity planning sums against node allocatable.
//
// Every value must be a positive quantity without an exponent: zero would remove the pod limit. A CPU above the
// laboratory's limits.device.maxCpu is clamped to it; a memory above limits.device.maxMemory is refused: the device does not
// start and gets Ready=False with the reason DeviceMemoryAboveMaximum (its Lab too).
type DeviceResources struct {
	// +kubebuilder:validation:MaxLength=24
	// +kubebuilder:validation:Pattern=`^([1-9][0-9]*(\.[0-9]+)?|0?\.[0-9]*[1-9][0-9]*)(m|k|[KMGTPE]i?)?$`
	CPURequest string `json:"cpuRequest,omitempty"`
	// +kubebuilder:validation:MaxLength=24
	// +kubebuilder:validation:Pattern=`^([1-9][0-9]*(\.[0-9]+)?|0?\.[0-9]*[1-9][0-9]*)(m|k|[KMGTPE]i?)?$`
	MemoryRequest string `json:"memoryRequest,omitempty"`
	// +kubebuilder:validation:MaxLength=24
	// +kubebuilder:validation:Pattern=`^([1-9][0-9]*(\.[0-9]+)?|0?\.[0-9]*[1-9][0-9]*)(m|k|[KMGTPE]i?)?$`
	CPULimit string `json:"cpuLimit,omitempty"`
	// +kubebuilder:validation:MaxLength=24
	// +kubebuilder:validation:Pattern=`^([1-9][0-9]*(\.[0-9]+)?|0?\.[0-9]*[1-9][0-9]*)(m|k|[KMGTPE]i?)?$`
	MemoryLimit string `json:"memoryLimit,omitempty"`
}

// StateEnabled reports whether the device is snapshot-backed.
func (s DeviceSpec) StateEnabled() bool { return s.State != nil && s.State.Enabled }

// DeviceStateSpec turns a device into a bare Pod whose writable layer is
// snapshotted by the node-agent into the platform snapshot registry, so an
// unplanned container restart does not lose the participant's work. The policy
// fields are copied from the operator configuration when the Device is created
// and never change afterwards; ResetToken and Rescue are operator controls.
type DeviceStateSpec struct {
	// CaptureRequest is mutable operator control, not immutable persistence policy.
	// +optional
	CaptureRequest *DeviceCaptureRequest `json:"captureRequest,omitempty"`
	// Enabled marks the device as snapshot-backed. False or absent: the device
	// runs as a Deployment exactly as without the feature.
	Enabled bool `json:"enabled,omitempty"`
	// Debounce is how long the writable layer must stay quiet after a change
	// before the node-agent takes a snapshot.
	// +optional
	Debounce metav1.Duration `json:"debounce,omitempty"`
	// ExcludePaths are absolute paths inside the container that are never
	// snapshotted (temporary and runtime directories).
	// +optional
	ExcludePaths []string `json:"excludePaths,omitempty"`
	// WriteQuotaBytes is the write quota of this device: the most of the user's
	// writes kept (the uncompressed size of all snapshot layers). Over the quota
	// the last good snapshot is kept and a warning is reported.
	// +optional
	WriteQuotaBytes int64 `json:"writeQuotaBytes,omitempty"`
	// MaxFileBytes: a regular file larger than this is left out of the snapshots
	// (the status warning names it). Zero is the platform default.
	// +optional
	MaxFileBytes int64 `json:"maxFileBytes,omitempty"`
	// MaxEntries caps the entries (files, directories, links) of one snapshot layer and of a squashed chain: the byte quota
	// counts only the bytes of regular files, so empty files need their own cap. Over it the last good snapshot is kept and a
	// warning is reported. Zero is the platform default.
	// +optional
	MaxEntries int32 `json:"maxEntries,omitempty"`
	// TenantQuotaBytes is the most the snapshots of ALL the devices of the device's tenant may take in the registry
	// together (the sizes recorded in their status). A snapshot that would pass it is refused like one over the write quota.
	// Zero means no limit.
	// +optional
	TenantQuotaBytes int64 `json:"tenantQuotaBytes,omitempty"`
	// MaxLayers is the number of snapshot layers after which the chain is
	// squashed into one.
	// +optional
	MaxLayers int32 `json:"maxLayers,omitempty"`
	// ResetToken: a new value discards the snapshots and starts the device from
	// its base image again. Set by the management agent (ResetDevice).
	// +optional
	ResetToken string `json:"resetToken,omitempty"`
	// Rescue starts the device from its snapshot with a shell instead of the
	// image entrypoint, to repair a configuration that makes it crash. Set by
	// the management agent (RescueDevice).
	// +optional
	Rescue bool `json:"rescue,omitempty"`
}

// DeviceStateStatus is the observed state of a snapshot-backed device. The
// controller owns Epoch, Incarnation, StoppedAt, CrashStreak, RestoredAt,
// ResetToken and Rescue; the node-agent owns the snapshot fields and
// ExitSnapshotPod. Each side patches only its own fields.
type DeviceStateStatus struct {
	// Capture is written only by the node-agent for explicit required capture.
	// +optional
	Capture *DeviceCaptureResult `json:"capture,omitempty"`
	// Epoch counts resets. A pod carries the epoch it was created in; the
	// node-agent ignores snapshots of pods from an older epoch.
	Epoch int32 `json:"epoch,omitempty"`
	// Incarnation numbers the pods of this device (pod name suffix).
	Incarnation int32 `json:"incarnation,omitempty"`
	// Image is the latest snapshot image (registry reference with digest). Empty
	// before the first snapshot and after a reset: the pod starts from the base
	// image.
	Image string `json:"image,omitempty"`
	// SnapshotAt is when Image was taken.
	SnapshotAt *metav1.Time `json:"snapshotAt,omitempty"`
	// SizeBytes is the uncompressed size of all snapshot layers of Image.
	SizeBytes int64 `json:"sizeBytes,omitempty"`
	// Layers is the number of snapshot layers on top of the base image.
	Layers int32 `json:"layers,omitempty"`
	// Warning is set while the last snapshot attempt failed or was refused
	// (quota exceeded); the previous good snapshot stays in Image.
	Warning string `json:"warning,omitempty"`
	// ExitSnapshotPod is the pod whose exit snapshot is finished (taken or
	// given up). The controller recreates the pod only after this marker.
	ExitSnapshotPod string `json:"exitSnapshotPod,omitempty"`
	// StoppedAt is when the controller saw the current pod end.
	StoppedAt *metav1.Time `json:"stoppedAt,omitempty"`
	// CrashStreak counts consecutive pods that ended within a short time of
	// starting; it drives the recreation back-off.
	CrashStreak int32 `json:"crashStreak,omitempty"`
	// RestoredAt is when a pod was last created from a snapshot.
	RestoredAt *metav1.Time `json:"restoredAt,omitempty"`
	// ResetToken is the last ResetToken spec value acted on.
	ResetToken string `json:"resetToken,omitempty"`
	// Rescue reports whether the current pod runs in rescue mode.
	Rescue bool `json:"rescue,omitempty"`
}

// DeviceStartOrder is the state of the start order of one device. It is cleared when the whole lab is started again.
type DeviceStartOrder struct {
	// WaitingFor are the devices of startAfter that are not ready yet.
	// +optional
	WaitingFor []string `json:"waitingFor,omitempty"`
	// Held says the pod of the device is up and waits to be let go: it takes no scheduler slot and no startup timeout runs.
	// +optional
	Held bool `json:"held,omitempty"`
	// ReleasedAt is when every dependency was ready and the device was let go. From then on a restart of the device waits for nothing.
	// +optional
	ReleasedAt *metav1.Time `json:"releasedAt,omitempty"`
}

// DeviceStatus defines the observed state of Device.
type DeviceStatus struct {
	// RuntimeInventory is controller-owned and retained through API Pod deletion.
	RuntimeInventory []OwnedRuntimeIdentity `json:"runtimeInventory,omitempty"`
	// RuntimeReports are patched only by the bound node-agent.
	RuntimeReports []OwnedRuntimeReport `json:"runtimeReports,omitempty"`
	Ready          bool                 `json:"ready,omitempty"`
	NodeName       string               `json:"nodeName,omitempty"`
	// NodeAddress is the node IP used as Geneve VTEP address.
	NodeAddress string `json:"nodeAddress,omitempty"`
	PodIP       string `json:"podIP,omitempty"`
	// PodName is the current pod backing this device. A device runs one pod
	// (Deployment, replicas=1, or a bare Pod with state persistence) whose name
	// changes on recreation, so the
	// node-agent keys the device's per-pod OVS port on this stable pointer.
	PodName string `json:"podName,omitempty"`
	// VNI is set only for unmanaged-switch and hub device types.
	VNILease *VNILease `json:"vniLease,omitempty"`
	VNI      *uint     `json:"vni,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	// State is the snapshot state of a device with spec.state.enabled.
	// +optional
	State *DeviceStateStatus `json:"state,omitempty"`
	// Scheduling is the pod's place on its way from the scheduler queue to Ready.
	// +optional
	Scheduling *PodSchedule `json:"scheduling,omitempty"`
	// StartOrder is where a device with startAfter stands in this start of its lab; absent for a device without one.
	// +optional
	StartOrder *DeviceStartOrder `json:"startOrder,omitempty"`
	// CPUThrottle is how much the CPU limit holds the device back. The node-agent of the pod's node keeps it; absent means
	// not throttled (or no data yet).
	// +optional
	CPUThrottle *DeviceCPUThrottle `json:"cpuThrottle,omitempty"`
	// Guest is what the launcher sees of the agents in a vm guest; absent for a device that is not a vm, and for a vm whose launcher has
	// not said yet. The node-agent of the pod's node keeps it.
	// +optional
	Guest *DeviceGuestStatus `json:"guest,omitempty"`
	// Bootstrap is the observed bootstrap of the device; absent for a device without one. Written by the launcher side (not yet built).
	// +optional
	Bootstrap *DeviceBootstrapStatus `json:"bootstrap,omitempty"`
	// Conditions: Ready=False with a coded reason while the operator refuses to start the device, e.g.
	// DeviceMemoryAboveMaximum (its memory is above limits.device.maxMemory; the message names both amounts).
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`
}

// DeviceGuestStatus is which agents run in a vm guest. The launcher watches the virtio ports from outside; the guest owns both ends, so
// this is for people to read (the screen page, the lab list), never a decision of the laboratory.
type DeviceGuestStatus struct {
	// ClipboardAgent: the guest has the clipboard channel open (spice-vdagent, or the SPICE agent of the Windows guest tools runs), so
	// the clipboard goes both ways between the browser and the guest. False: only text typed as key presses reaches the guest.
	ClipboardAgent bool `json:"clipboardAgent"`
	// GuestAgent: our guest agent answers on its serial port (the bootstrap and the address setup need it).
	GuestAgent bool `json:"guestAgent"`
	// ObservedAt is when the answer last changed.
	ObservedAt metav1.Time `json:"observedAt"`
}

// DeviceCPUThrottle is the share of the CFS periods in which the device container was throttled (it used up its CPU limit
// and had to wait) over the last few minutes. A device above 50 is starved: it is slow because of its limit, not its load.
type DeviceCPUThrottle struct {
	// Percent is throttled periods out of all periods of the window, 0..100, in steps of 10 (a change smaller than a step
	// is not reported).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Percent int32 `json:"percent"`
	// WindowSeconds is the time the percentage covers, at most five minutes (less right after the pod started).
	WindowSeconds int32 `json:"windowSeconds"`
	// ObservedAt is when the node-agent last wrote the value.
	ObservedAt metav1.Time `json:"observedAt"`
}

// +genclient
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// Device is the Schema for the devices API.
type Device struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   DeviceSpec   `json:"spec,omitempty"`
	Status DeviceStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// DeviceList contains a list of Device.
type DeviceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Device `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Device{}, &DeviceList{})
}
