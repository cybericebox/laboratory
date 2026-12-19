package limits

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// DeviceDefaults are the CPU and memory of a device container that declares
// none. Empty strings leave the resource unset.
type DeviceDefaults struct {
	CPU    string
	Memory string
	// MaxCPU and MaxMemory are the chart maxima of one device (limits.device.max*). A larger CPU of an existing object is
	// clamped to MaxCPU; a larger memory refuses the device (CheckDeviceMemory): it is never started at a clamped size.
	// Empty or "0" = no maximum beyond the absolute bound of the limits package.
	MaxCPU    string
	MaxMemory string
	// NoCPULimit runs a device that declares no CPU limit of its own with a CPU request only: no hard cap, so it bursts to the
	// free CPU of its node and is never throttled, while the request still gives it its share against the neighbours. A device
	// that declares a cpuLimit keeps it.
	NoCPULimit bool
	// MicroVMOverheadCPU and MicroVMOverheadMemory are the RuntimeClass overhead of a microVM pod: added to the requests of every
	// device of that profile wherever the platform sums them (scheduler, quotas, reservations). Empty: none.
	MicroVMOverheadCPU    string
	MicroVMOverheadMemory string
	// VMOverheadCPU and VMOverheadMemory are what the launcher and QEMU of a vm pod cost on top of the guest: they are part of the pod's
	// own requests and limits (ProfilePodResources) and are counted by the scheduler and the reservations (ProfileOverhead). Empty: none.
	VMOverheadCPU    string
	VMOverheadMemory string
	// VMCPU and VMMemory are the guest size (vCPUs, memory) of a vm device that declares none: they replace CPU and Memory for the vm
	// profile (For). VMDiskSizeGi is the writable layer of a vm device that names no size.
	VMCPU        string
	VMMemory     string
	VMDiskSizeGi int32
}

// For is the defaults a device of the profile is sized with: for a vm device the guest size replaces the container default; any other
// profile gets d unchanged.
func (d DeviceDefaults) For(profile laboratoryv1alpha1.DeviceProfile) DeviceDefaults {
	if profile.Effective() != laboratoryv1alpha1.DeviceProfileVM {
		return d
	}
	if d.VMCPU != "" {
		d.CPU = d.VMCPU
	}
	if d.VMMemory != "" {
		d.Memory = d.VMMemory
	}
	return d
}

// ProfileOverhead is the CPU (millicores) and memory (bytes) the profile adds to a device pod on top of its own requests.
func ProfileOverhead(profile laboratoryv1alpha1.DeviceProfile, defaults DeviceDefaults) (cpu, mem int64) {
	var c, m string
	switch profile {
	case laboratoryv1alpha1.DeviceProfileMicroVM:
		c, m = defaults.MicroVMOverheadCPU, defaults.MicroVMOverheadMemory
	case laboratoryv1alpha1.DeviceProfileVM:
		c, m = defaults.VMOverheadCPU, defaults.VMOverheadMemory
	default:
		return 0, 0
	}
	if q, err := resource.ParseQuantity(c); err == nil {
		cpu = q.MilliValue()
	}
	if q, err := resource.ParseQuantity(m); err == nil {
		mem = q.Value()
	}
	return cpu, mem
}

// ProfilePodResources is DevicePodResources for a device of the profile: sized with the defaults of the profile (For) and, for a vm
// device, with the overhead of the launcher and QEMU added to the requests and to the limits that exist (the guest gets what the
// device declares; the pod costs that and the overhead). The microVM overhead is the RuntimeClass's, not the container's.
func ProfilePodResources(profile laboratoryv1alpha1.DeviceProfile, spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) (requests, limits corev1.ResourceList) {
	requests, limits = DevicePodResources(spec, defaults.For(profile))
	if profile.Effective() != laboratoryv1alpha1.DeviceProfileVM {
		return requests, limits
	}
	oc, om := ProfileOverhead(profile.Effective(), defaults)
	if requests == nil {
		requests, limits = corev1.ResourceList{}, corev1.ResourceList{}
	}
	bump := func(list corev1.ResourceList, name corev1.ResourceName, q resource.Quantity) {
		if cur, ok := list[name]; ok {
			cur.Add(q)
			list[name] = cur
		}
	}
	if oc > 0 {
		cpu := *resource.NewMilliQuantity(oc, resource.DecimalSI)
		if _, ok := requests[corev1.ResourceCPU]; !ok {
			requests[corev1.ResourceCPU] = *resource.NewMilliQuantity(0, resource.DecimalSI)
		}
		bump(requests, corev1.ResourceCPU, cpu)
		bump(limits, corev1.ResourceCPU, cpu)
	}
	if om > 0 {
		mem := *resource.NewQuantity(om, resource.BinarySI)
		if _, ok := requests[corev1.ResourceMemory]; !ok {
			requests[corev1.ResourceMemory] = *resource.NewQuantity(0, resource.BinarySI)
			limits[corev1.ResourceMemory] = *resource.NewQuantity(0, resource.BinarySI)
		}
		bump(requests, corev1.ResourceMemory, mem)
		bump(limits, corev1.ResourceMemory, mem)
	}
	return requests, limits
}

// VMGuest is the size of the guest of a vm device: its vCPUs (the CPU limit, else the request, else the default, rounded up, at least
// one; clamped to the chart maximum) and its memory in MiB (the memory limit, else the request, else the default, rounded down).
func VMGuest(spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) (cpus, memMiB int64) {
	d := defaults.For(laboratoryv1alpha1.DeviceProfileVM)
	var cpuReq, cpuLim, memReq, memLim string
	if spec != nil {
		cpuReq, cpuLim, memReq, memLim = spec.CPURequest, spec.CPULimit, spec.MemoryRequest, spec.MemoryLimit
	}
	cpus = 1
	if q, ok := pick(true, d.MaxCPU, cpuLim, cpuReq, d.CPU); ok {
		cpus = max(1, (q.MilliValue()+999)/1000)
	}
	if q, ok := pick(false, "", memLim, memReq, d.Memory); ok {
		memMiB = q.Value() >> 20
	}
	return cpus, memMiB
}

// ReasonDeviceMemoryAboveMaximum is the coded reason of a device refused because its memory is above limits.device.maxMemory.
const ReasonDeviceMemoryAboveMaximum = "DeviceMemoryAboveMaximum"

// MemoryAboveMaximumError refuses a device whose memory (limit, else request, else the default) is above the chart maximum.
type MemoryAboveMaximumError struct {
	Device             string
	Requested, Maximum resource.Quantity
}

func (e *MemoryAboveMaximumError) Error() string {
	return fmt.Sprintf("device %q requests %s of memory, above the maximum of %s per device (limits.device.maxMemory)",
		e.Device, e.Requested.String(), e.Maximum.String())
}

// Reason is the coded reason of the refusal (the Ready condition and the event).
func (e *MemoryAboveMaximumError) Reason() string { return ReasonDeviceMemoryAboveMaximum }

// CheckDeviceMemory refuses a container device whose memory is above defaults.MaxMemory: nil, or a *MemoryAboveMaximumError
// naming the requested and the maximum amounts. No maximum (empty or "0") refuses nothing.
func CheckDeviceMemory(name string, spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) error {
	return CheckProfileDeviceMemory(laboratoryv1alpha1.DeviceProfileContainer, name, spec, defaults)
}

// CheckProfileDeviceMemory is CheckDeviceMemory for a device of the profile: a vm device that declares no memory is measured at the
// guest default (vm.defaultMemory), so a default guest above the maximum is refused like an explicit one.
func CheckProfileDeviceMemory(profile laboratoryv1alpha1.DeviceProfile, name string, spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) error {
	defaults = defaults.For(profile)
	if _, err := DeviceQuantity(defaults.MaxMemory, false); err != nil {
		return nil
	}
	maxQ, err := resource.ParseQuantity(defaults.MaxMemory)
	if err != nil {
		return nil
	}
	var memReq, memLim string
	if spec != nil {
		memReq, memLim = spec.MemoryRequest, spec.MemoryLimit
	}
	mem, ok := pick(false, "", memLim, memReq, defaults.Memory)
	if !ok || mem.Cmp(maxQ) <= 0 {
		return nil
	}
	return &MemoryAboveMaximumError{Device: name, Requested: mem, Maximum: maxQ}
}

// CheckLabDeviceMemory is CheckDeviceMemory for the container devices of a lab: the refusal of the first one above the maximum.
func CheckLabDeviceMemory(spec *laboratoryv1alpha1.LabSpec, defaults DeviceDefaults) error {
	for i := range spec.Devices {
		d := &spec.Devices[i]
		if d.Type != laboratoryv1alpha1.DeviceTypeContainer {
			continue
		}
		if err := CheckProfileDeviceMemory(d.Profile, d.Name, d.Resources, defaults); err != nil {
			return err
		}
	}
	return nil
}

// pick is the first usable candidate: a quantity that parses, is positive and within the absolute bound, clamped to the
// chart maximum maxQ ("" = not clamped). False when none is usable.
func pick(isCPU bool, maxQ string, candidates ...string) (resource.Quantity, bool) {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, err := DeviceQuantity(c, isCPU); err != nil {
			continue
		}
		q, err := resource.ParseQuantity(c)
		if err != nil {
			continue
		}
		if _, err := DeviceQuantity(maxQ, isCPU); err == nil {
			if m, _ := resource.ParseQuantity(maxQ); q.Cmp(m) > 0 {
				q = m
			}
		}
		return q, true
	}
	return resource.Quantity{}, false
}

// DevicePodResources returns the requests and the limits of a device container. Memory is one amount for both (limit,
// else request, else the default). CPU may burst: the request is cpuRequest (else cpuLimit, else the default) and the
// limit is cpuLimit (else the request, or none with defaults.NoCPULimit), never below the request. A quantity that does not parse, is zero or negative
// (it would remove the limit) or is beyond the absolute bound is skipped, so an object that predates the validation cannot run
// a pod without limits. A CPU above the chart maximum is clamped to it; memory is not (a device above limits.device.maxMemory
// is refused before any pod is built, see CheckDeviceMemory). Both nil when nothing is set.
func DevicePodResources(spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) (requests, limits corev1.ResourceList) {
	var cpuReq, cpuLim, memReq, memLim string
	if spec != nil {
		cpuReq, cpuLim, memReq, memLim = spec.CPURequest, spec.CPULimit, spec.MemoryRequest, spec.MemoryLimit
	}
	add := func(name corev1.ResourceName, req, lim resource.Quantity) {
		if requests == nil {
			requests, limits = corev1.ResourceList{}, corev1.ResourceList{}
		}
		requests[name], limits[name] = req, lim
	}
	if req, ok := pick(true, defaults.MaxCPU, cpuReq, cpuLim, defaults.CPU); ok {
		lim, ok := pick(true, defaults.MaxCPU, cpuLim)
		switch {
		case !ok && defaults.NoCPULimit:
			if requests == nil {
				requests, limits = corev1.ResourceList{}, corev1.ResourceList{}
			}
			requests[corev1.ResourceCPU] = req
		default:
			if !ok || lim.Cmp(req) < 0 {
				lim = req.DeepCopy()
			}
			add(corev1.ResourceCPU, req, lim)
		}
	}
	if mem, ok := pick(false, "", memLim, memReq, defaults.Memory); ok {
		add(corev1.ResourceMemory, mem, mem.DeepCopy())
	}
	return requests, limits
}

// DeviceRequests is what the scheduler, the quotas and the reservations count for a device container: the requests of
// DevicePodResources. The CPU limit above it is a burst that nothing plans with. Nil when nothing is set.
func DeviceRequests(spec *laboratoryv1alpha1.DeviceResources, defaults DeviceDefaults) corev1.ResourceList {
	requests, _ := DevicePodResources(spec, defaults)
	return requests
}

// LabNeed is what the pods of a lab's container devices request together, as the scheduler counts them (DeviceRequests
// per device; switches and hubs run no pod, and a device refused by CheckDeviceMemory never starts and counts nothing).
func LabNeed(spec *laboratoryv1alpha1.LabSpec, defaults DeviceDefaults) (cpu, mem int64) {
	for i := range spec.Devices {
		d := &spec.Devices[i]
		if d.Type != laboratoryv1alpha1.DeviceTypeContainer || d.Stopped || CheckProfileDeviceMemory(d.Profile, d.Name, d.Resources, defaults) != nil {
			continue
		}
		if r := DeviceRequests(d.Resources, defaults.For(d.Profile)); r != nil {
			cpu, mem = cpu+r.Cpu().MilliValue(), mem+r.Memory().Value()
		}
		oc, om := ProfileOverhead(d.Profile, defaults)
		cpu, mem = cpu+oc, mem+om
	}
	return cpu, mem
}
