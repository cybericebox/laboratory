package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// LabGroupNamespacePrefix starts the name of the namespace of every NEW LabGroup. A group name is chosen by a
// tenant; with a fixed prefix it can never equal a namespace that already exists (kube-system, laboratory-system,
// laboratory-tenants, another tenant's group...), so the operator never adopts or deletes a foreign namespace.
const LabGroupNamespacePrefix = "lg-"

// LabGroupNamespace returns the namespace the operator creates for a NEW LabGroup of this name:
// "lg-" + the name (shortened to 40 characters) + "-" + 12 hex digits of the SHA-256 of the whole name, at most 56
// characters: 48 bits, so two long ids that share their first 40 characters do not collide by chance (with 32 bits about one in a hundred
// does at nine thousand groups). A group made with 8 digits keeps its namespace in its status (see LabGroupNamespaceOf).
func LabGroupNamespace(groupName string) string {
	sum := sha256.Sum256([]byte(groupName))
	short := groupName
	if len(short) > 40 {
		short = short[:40]
	}
	short = strings.TrimRight(short, "-")
	return LabGroupNamespacePrefix + short + "-" + hex.EncodeToString(sum[:6])
}

// LabGroupNamespaceOf is the namespace of an existing LabGroup: the one recorded in its status (so a group that
// was created under the old naming, where the namespace was the bare group name, keeps working), else the name a
// new group gets.
func LabGroupNamespaceOf(lg *LabGroup) string {
	if lg.Status.Namespace != "" {
		return lg.Status.Namespace
	}
	return LabGroupNamespace(lg.Name)
}

// Phase is the lifecycle phase of a resource.
// +kubebuilder:validation:Enum=Pending;Queued;Provisioning;Ready;Suspended;Failed;Error
type Phase string

const (
	PhasePending      Phase = "Pending"
	PhaseQueued       Phase = "Queued"
	PhaseProvisioning Phase = "Provisioning"
	PhaseReady        Phase = "Ready"
	PhaseSuspended    Phase = "Suspended"
	PhaseFailed       Phase = "Failed"
	PhaseError        Phase = "Error"
)

// DeviceType distinguishes network device kinds.
// +kubebuilder:validation:Enum=container;unmanaged-switch;hub
type DeviceType string

const (
	DeviceTypeContainer       DeviceType = "container"
	DeviceTypeUnmanagedSwitch DeviceType = "unmanaged-switch"
	DeviceTypeHub             DeviceType = "hub"
)

// DeviceProfile is how a container device runs: the node profile it needs. Empty means container, so every spec written before
// the field keeps its meaning.
// +kubebuilder:validation:Enum=container;microvm;vm
type DeviceProfile string

const (
	// DeviceProfileContainer is a plain container (the default).
	DeviceProfileContainer DeviceProfile = "container"
	// DeviceProfileMicroVM is the same image in a microVM (Kata Containers through a RuntimeClass): its own kernel.
	DeviceProfileMicroVM DeviceProfile = "microvm"
	// DeviceProfileVM is a full VM (QEMU in the device pod) booted from the disk carried by the device image (see DeviceVMSpec).
	// The API accepts it; the agent refuses it with PROFILE_UNSUPPORTED until a laboratory offers the profile.
	DeviceProfileVM DeviceProfile = "vm"
)

// VMOS is the guest operating system family of a vm-profile device: it selects the device models and the clock of the guest.
// +kubebuilder:validation:Enum=linux;windows
type VMOS string

const (
	VMOSLinux   VMOS = "linux"
	VMOSWindows VMOS = "windows"
)

// VMFirmware is the firmware a vm-profile device boots with. Empty means bios.
// +kubebuilder:validation:Enum=bios;uefi
type VMFirmware string

const (
	VMFirmwareBIOS VMFirmware = "bios"
	VMFirmwareUEFI VMFirmware = "uefi"
)

// DeviceVMSpec is what a vm-profile device needs besides its image. The disk is not here: it ships inside the device image as an
// ordinary OCI image (the qcow2 files and the file top at the root of the image, which the pod mounts at /disk; top names the qcow2 file to boot; its backing chain lies in the image layers), so it
// is pulled by the same path, mirror and digest pinning as a container image. The guest's vCPUs and memory are the device resources.
type DeviceVMSpec struct {
	// OS is the guest operating system family.
	// +kubebuilder:validation:Required
	OS VMOS `json:"os"`
	// Firmware is bios (the default when empty) or uefi.
	// +optional
	Firmware VMFirmware `json:"firmware,omitempty"`
	// DiskSizeGi is the size in GiB of the writable layer over the image disk: how much the guest may write. Zero is the platform
	// default.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1024
	// +optional
	DiskSizeGi int32 `json:"diskSizeGi,omitempty"`
	// ClipboardAgent: "install" asks the guest to install its clipboard agent (spice-vdagent on Linux, the SPICE agent of the virtio-win guest tools
	// on Windows) at its first boot, so the clipboard of the screen works both ways. Empty (the default) leaves the guest as its image is: a task that must
	// not change the guest does not set it. It reaches the guest through cloud-init (Linux) or cloudbase-init with its user-data plugin (Windows); a
	// guest without either cannot get it. The screen page shows whether the agent is there.
	// +kubebuilder:validation:Enum=install
	// +optional
	ClipboardAgent string `json:"clipboardAgent,omitempty"`
}

// Effective is the profile with the default applied.
func (p DeviceProfile) Effective() DeviceProfile {
	if p == "" {
		return DeviceProfileContainer
	}
	return p
}

// AddrType controls how an interface gets its address.
//   - static:      fixed IP from spec; applied by the netconfig init-container.
//   - dhcp:        the image runs its own DHCP client; the device pod is granted
//     NET_ADMIN+NET_RAW so that client can lease and configure the interface.
//   - dhcp-preset: the image has no DHCP client but still needs a dynamic
//     address; the netconfig init-container leases one from the lab DHCP server
//     and applies it. The device container needs no capabilities.
//
// +kubebuilder:validation:Enum=static;dhcp;dhcp-preset
type AddrType string

const (
	AddrTypeStatic     AddrType = "static"
	AddrTypeDHCP       AddrType = "dhcp"
	AddrTypeDHCPPreset AddrType = "dhcp-preset"
)

// SecurityPreset selects a device security profile from the fixed catalog of the laboratory (internal/profiles). The
// concrete Linux capabilities behind a profile are resolved by the operator and are intentionally NOT part of the
// public spec. Empty means standard.
//   - standard: the base set plus SYS_PTRACE, IPC_LOCK, LINUX_IMMUTABLE; ping through ping_group_range. Web, API, databases,
//     SSH, privilege escalation, cracking, forensics, gdb and strace.
//   - extended: standard plus NET_RAW, NET_ADMIN and /dev/net/tun. Raw scans, sniffing, spoofing, routers, VPNs, tunnels.
//
// +kubebuilder:validation:Enum=standard;extended
type SecurityPreset string

const (
	SecurityPresetStandard SecurityPreset = "standard"
	SecurityPresetExtended SecurityPreset = "extended"
)

// EndpointSpec references a device interface in a Connection.
type EndpointSpec struct {
	// Device is the name of the Device CRD within the same Lab.
	// +kubebuilder:validation:Required
	Device string `json:"device"`
	// Interface is a declared interface on a container or a logical
	// GigabitEthernet0/1..GigabitEthernet0/48 port on a switch/hub.
	Interface string `json:"interface,omitempty"`
}

// InterfaceSpec defines a network interface on a device.
type InterfaceSpec struct {
	// Name is the interface name inside the pod: a lowercase word of at most 15
	// characters; lo, eda and accessport (the EDA interface; accessport is its name before the rename) are reserved.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MaxLength=15
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]{0,14}$`
	// +kubebuilder:validation:XValidation:rule="self != 'lo' && self != 'eda' && self != 'accessport'",message="reserved interface name"
	Name string `json:"name"`
	// Addr is optional: nil means the interface is created without an IP.
	// +optional
	Addr *AddrSpec `json:"addr,omitempty"`
	// MAC is "random" or an explicit unicast MAC address.
	// +kubebuilder:validation:MaxLength=17
	// +kubebuilder:validation:Pattern=`^(random|[0-9a-fA-F][02468aceACE](:[0-9a-fA-F]{2}){5})$`
	// +kubebuilder:validation:XValidation:rule="self != '00:00:00:00:00:00'",message="the zero MAC is not allowed"
	MAC string `json:"mac,omitempty"`
}

// AddrSpec defines static or DHCP address configuration.
type AddrSpec struct {
	// +kubebuilder:validation:Required
	Type       AddrType      `json:"type"`
	IP         string        `json:"ip,omitempty"`
	AddressRef *NetworkIPRef `json:"addressRef,omitempty"`
	Gateway    string        `json:"gateway,omitempty"`
	GatewayRef *NetworkIPRef `json:"gatewayRef,omitempty"`
	Routes     []Route       `json:"routes,omitempty"`
}

// NetworkIPRef selects a host address from the /24 of a gateway of the lab (spec.gateways).
// The lab reconciler resolves it before creating a Device.
type NetworkIPRef struct {
	// Gateway is the name of a gateway declared in spec.gateways.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=35
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
	Gateway string `json:"gateway"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=254
	Host int32 `json:"host"`
}

// NetworkSubnetRef selects the full /24 of a gateway of the lab (see NetworkIPRef).
type NetworkSubnetRef struct {
	// Gateway is the name of a gateway declared in spec.gateways.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=35
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`
	Gateway string `json:"gateway"`
}

// Route is a static route entry.
type Route struct {
	Dst    string            `json:"dst,omitempty"`
	DstRef *NetworkSubnetRef `json:"dstRef,omitempty"`
	Via    string            `json:"via,omitempty"`
	ViaRef *NetworkIPRef     `json:"viaRef,omitempty"`
}
