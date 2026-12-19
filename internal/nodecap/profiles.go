package nodecap

import (
	"fmt"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/cybericebox/laboratory/internal/limits"
	"github.com/cybericebox/laboratory/internal/names"
)

// Device profiles by name (the values of the Lab API field, laboratoryv1alpha1.DeviceProfile).
const (
	ProfileContainer = "container"
	ProfileMicroVM   = "microvm"
	ProfileVM        = "vm"
)

// ProfilePolicy says how device profiles map to nodes. The zero value is today's behaviour: only containers, no node label.
type ProfilePolicy struct {
	// Labels: a container device selects cybericebox.com/profile-container=true. Off by default, so clusters whose nodes carry no
	// profile labels keep scheduling as before.
	Labels bool
	// MicroVM: the microVM profile is offered. It always needs the profile label and the implementation label on the node.
	MicroVM bool
	// VM: the full-VM profile is offered (QEMU in an ordinary pod). It needs the profile label cybericebox.com/profile-vm on the node
	// and nothing else: no RuntimeClass, no implementation label.
	VM bool
	// ImplementationLabel is the label of the implementation that runs the microVM profile (names.LabelRuntimeKataCLH by default).
	ImplementationLabel string
	// Overhead is the RuntimeClass overhead the scheduler adds to a microVM pod.
	Overhead Amount
	// VMOverhead is what the launcher and QEMU cost on top of the guest memory and vCPUs of a vm pod: it is part of the pod's own
	// requests (no RuntimeClass), and the scheduler and the limits count it the same way as the microVM overhead.
	VMOverhead Amount
	// ScaleUp lists the profiles the autoscaler node groups can add; nil: not known.
	ScaleUp []string
}

func (p ProfilePolicy) implementationLabel() string {
	if p.ImplementationLabel != "" {
		return p.ImplementationLabel
	}
	return names.LabelRuntimeKataCLH
}

// Supported says the profile is offered by this laboratory.
func (p ProfilePolicy) Supported(profile string) bool {
	switch profile {
	case "", ProfileContainer:
		return true
	case ProfileMicroVM:
		return p.MicroVM
	case ProfileVM:
		return p.VM
	}
	return false
}

// Selector is the node selector a pod of the profile carries (nil: none).
func (p ProfilePolicy) Selector(profile string) map[string]string {
	switch profile {
	case ProfileMicroVM:
		return map[string]string{names.LabelProfileMicroVM: "true"}
	case ProfileVM:
		return map[string]string{names.LabelProfileVM: "true"}
	case "", ProfileContainer:
		if p.Labels {
			return map[string]string{names.LabelProfileContainer: "true"}
		}
	}
	return nil
}

// NodeRuns says a node with these labels can run a pod of the profile.
func (p ProfilePolicy) NodeRuns(labels map[string]string, profile string) bool {
	if !p.Supported(profile) {
		return false
	}
	for k, v := range p.Selector(profile) {
		if labels[k] != v {
			return false
		}
	}
	if profile == ProfileMicroVM && labels[p.implementationLabel()] != "true" {
		return false
	}
	return true
}

// ScaleUpKnown says the chart told which profiles the autoscaler can add.
func (p ProfilePolicy) ScaleUpKnown() bool { return p.ScaleUp != nil }

// CanScaleUp says a node group can add a node for the profile (false when not known).
func (p ProfilePolicy) CanScaleUp(profile string) bool {
	if profile == "" {
		profile = ProfileContainer
	}
	for _, s := range p.ScaleUp {
		if s == profile {
			return true
		}
	}
	return false
}

// OverheadOf is the pod overhead of the profile.
func (p ProfilePolicy) OverheadOf(profile string) Amount {
	switch profile {
	case ProfileMicroVM:
		return p.Overhead
	case ProfileVM:
		return p.VMOverhead
	}
	return Amount{}
}

// AnyNodeRuns says one of the schedulable lab nodes can run the profile now.
func (p ProfilePolicy) AnyNodeRuns(nodes []corev1.Node, selector map[string]string, tolerations []corev1.Toleration, profile string) bool {
	for i := range nodes {
		if Schedulable(&nodes[i], selector, tolerations) && p.NodeRuns(nodes[i].Labels, profile) {
			return true
		}
	}
	return false
}

// ProfileConfig is read from the environment the chart gives the operator and the agent (the same chart values, written once).
type ProfileConfig struct {
	// ProfileLabels turns on the container profile label for container devices (profileLabels.enabled).
	ProfileLabels bool `env:"PROFILE_LABELS_ENABLED" envDefault:"false"`
	// MicroVMEnabled offers the microVM profile (microvm.enabled); MicroVMRuntimeClass is the RuntimeClass of its pods.
	MicroVMEnabled      bool   `env:"MICROVM_ENABLED" envDefault:"false"`
	MicroVMRuntimeClass string `env:"MICROVM_RUNTIME_CLASS" envDefault:"cybericebox-microvm"`
	// MicroVMImplementationLabel is the node label of the implementation that runs the profile.
	MicroVMImplementationLabel string `env:"MICROVM_IMPLEMENTATION_LABEL" envDefault:"cybericebox.com/runtime-kata-clh"`
	// MicroVMOverheadCPU and MicroVMOverheadMemory are the RuntimeClass overhead.podFixed (quantities).
	MicroVMOverheadCPU    string `env:"MICROVM_OVERHEAD_CPU" envDefault:"50m"`
	MicroVMOverheadMemory string `env:"MICROVM_OVERHEAD_MEMORY" envDefault:"120Mi"`
	// VMEnabled offers the vm profile (vm.enabled). The overhead is what the launcher and QEMU cost on top of the guest; DefaultCPUs and
	// DefaultMemory are the guest size of a vm device that declares none; DefaultDiskSizeGi is the writable layer when the device names none.
	VMEnabled           bool   `env:"VM_ENABLED" envDefault:"false"`
	VMOverheadCPU       string `env:"VM_OVERHEAD_CPU" envDefault:"100m"`
	VMOverheadMemory    string `env:"VM_OVERHEAD_MEMORY" envDefault:"256Mi"`
	VMDefaultCPUs       int    `env:"VM_DEFAULT_CPUS" envDefault:"2"`
	VMDefaultMemory     string `env:"VM_DEFAULT_MEMORY" envDefault:"2Gi"`
	VMDefaultDiskSizeGi int    `env:"VM_DEFAULT_DISK_SIZE_GI" envDefault:"20"`
	// VMSnapshotMaxDepth is the most images a vm device's disk chain may have when its state is saved (a capture past it is refused and the last
	// saved state stays); VMTerminationGraceSeconds is the grace period of the pod of a vm device with saved state: the guest powers down, then the
	// last disk layer is saved, before the pod ends.
	VMSnapshotMaxDepth        int           `env:"VM_SNAPSHOT_MAX_DEPTH" envDefault:"32"`
	VMTerminationGraceSeconds int           `env:"VM_TERMINATION_GRACE_SECONDS" envDefault:"120"`
	VMExitTimeout             time.Duration `env:"VM_EXIT_TIMEOUT" envDefault:"120s"`
	// VMLauncherImage is the image of the launcher of a vm pod (the operator only); VMAllowTCG lets a guest run without KVM (tests only).
	VMLauncherImage string `env:"VM_LAUNCHER_IMAGE"`
	VMAllowTCG      bool   `env:"VM_ALLOW_TCG" envDefault:"false"`
	// ScaleUpProfiles are the profiles the autoscaler node groups can add; empty: not known.
	ScaleUpProfiles []string `env:"SCALE_UP_PROFILES" envSeparator:","`
}

// Policy parses the configuration.
func (c ProfileConfig) Policy() (ProfilePolicy, error) {
	p := ProfilePolicy{Labels: c.ProfileLabels, MicroVM: c.MicroVMEnabled, VM: c.VMEnabled, ImplementationLabel: c.MicroVMImplementationLabel}
	for _, s := range c.ScaleUpProfiles {
		switch s {
		case ProfileContainer, ProfileMicroVM, ProfileVM:
			p.ScaleUp = append(p.ScaleUp, s)
		case "":
		default:
			return p, fmt.Errorf("SCALE_UP_PROFILES: unknown profile %q", s)
		}
	}
	if c.MicroVMEnabled {
		for _, o := range []struct {
			env, val string
			cpu      bool
		}{{"MICROVM_OVERHEAD_CPU", c.MicroVMOverheadCPU, true}, {"MICROVM_OVERHEAD_MEMORY", c.MicroVMOverheadMemory, false}} {
			q, err := resource.ParseQuantity(o.val)
			if err != nil || q.Sign() < 0 {
				return p, fmt.Errorf("%s %q is not a quantity", o.env, o.val)
			}
			if o.cpu {
				p.Overhead.CPU = q.MilliValue()
			} else {
				p.Overhead.Memory = q.Value()
			}
		}
	}
	if c.VMEnabled {
		for _, o := range []struct {
			env, val string
			cpu      bool
		}{{"VM_OVERHEAD_CPU", c.VMOverheadCPU, true}, {"VM_OVERHEAD_MEMORY", c.VMOverheadMemory, false}} {
			q, err := resource.ParseQuantity(o.val)
			if err != nil || q.Sign() < 0 {
				return p, fmt.Errorf("%s %q is not a quantity", o.env, o.val)
			}
			if o.cpu {
				p.VMOverhead.CPU = q.MilliValue()
			} else {
				p.VMOverhead.Memory = q.Value()
			}
		}
		if q, err := resource.ParseQuantity(c.VMDefaultMemory); err != nil || q.Sign() <= 0 {
			return p, fmt.Errorf("VM_DEFAULT_MEMORY %q is not a positive quantity", c.VMDefaultMemory)
		}
		if c.VMDefaultCPUs < 1 || c.VMDefaultCPUs > 256 {
			return p, fmt.Errorf("VM_DEFAULT_CPUS %d is not in [1,256]", c.VMDefaultCPUs)
		}
		if c.VMDefaultDiskSizeGi < 1 || c.VMDefaultDiskSizeGi > 1024 {
			return p, fmt.Errorf("VM_DEFAULT_DISK_SIZE_GI %d is not in [1,1024]", c.VMDefaultDiskSizeGi)
		}
	}
	return p, nil
}

// ApplyTo puts the profile settings into the device defaults the operator, the agent and the scheduler count with (the overhead of
// the microVM and the vm profile, the guest size and the disk of a vm device). A profile that is off sets nothing.
func (c ProfileConfig) ApplyTo(d *limits.DeviceDefaults) {
	if c.MicroVMEnabled {
		d.MicroVMOverheadCPU, d.MicroVMOverheadMemory = c.MicroVMOverheadCPU, c.MicroVMOverheadMemory
	}
	if c.VMEnabled {
		d.VMOverheadCPU, d.VMOverheadMemory = c.VMOverheadCPU, c.VMOverheadMemory
		d.VMCPU, d.VMMemory, d.VMDiskSizeGi = strconv.Itoa(c.VMDefaultCPUs), c.VMDefaultMemory, int32(c.VMDefaultDiskSizeGi)
	}
}

// Active says the policy changes anything: a profile label is in use, the microVM profile is on, or the autoscaler groups are known.
func (p ProfilePolicy) Active() bool { return p.Labels || p.MicroVM || p.VM || p.ScaleUp != nil }
