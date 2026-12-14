package laboratory

import (
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/limits"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/portkeeper"
	"github.com/cybericebox/laboratory/internal/profiles"
)

// The pod of a vm-profile device (docs/internal-docs/laboratory/decisions/0002, section 6): an ordinary pod whose one container is the VM
// launcher (QEMU) of the platform, not the device image. The device image carries only the disk, and reaches the pod as a read-only image
// volume; the team's writes go to an overlay on an emptyDir, so a container restart or a guest reboot keeps them and a new pod starts
// clean. The guest owns its addresses (no netconfig init container). The VM is the wall: the pod gets NET_ADMIN (taps, tc) and the
// KVM and TUN device-plugin resources, and no user namespace.
const (
	vmContainerBinary = "/vm"
	vmDiskVolume      = "vm-disk"
	vmOverlayVolume   = "vm-overlay"
	vmRunVolume       = "vm-run"
	vmDiskDir         = "/disk"
	vmOverlayDir      = "/overlay"
	vmRunDir          = "/run/vm"
)

var (
	// vmRunSize is the memory volume of the sockets of QEMU (QMP, the guest agent channel, VNC).
	vmRunSize = resource.MustParse("16Mi")
	// vmOverlaySlack is added to the disk size of the overlay volume: the qcow2 metadata and the UEFI variables.
	vmOverlaySlack = resource.MustParse("1Gi")
)

// isVM says the device runs as a full VM.
func isVM(device *laboratoryv1alpha1.Device) bool {
	return device.Spec.Profile.Effective() == laboratoryv1alpha1.DeviceProfileVM
}

// vmDiskSizeGi is the writable layer of the device in GiB: its own setting, else the chart default.
func (r *DeviceReconciler) vmDiskSizeGi(vm *laboratoryv1alpha1.DeviceVMSpec) int32 {
	if vm != nil && vm.DiskSizeGi > 0 {
		return vm.DiskSizeGi
	}
	if r.Defaults.VMDiskSizeGi > 0 {
		return r.Defaults.VMDiskSizeGi
	}
	return 20
}

// withResourceOne adds one unit of an extended resource (a device plugin's) to the requests and the limits.
func withResourceOne(res corev1.ResourceRequirements, name string) corev1.ResourceRequirements {
	one := resource.MustParse("1")
	if res.Limits == nil {
		res.Limits = corev1.ResourceList{}
	}
	if res.Requests == nil {
		res.Requests = corev1.ResourceList{}
	}
	res.Limits[corev1.ResourceName(name)] = one
	res.Requests[corev1.ResourceName(name)] = one.DeepCopy()
	return res
}

// vmEnv is the environment of the launcher: everything it needs to build the QEMU command line. The interface names are the pod
// interfaces of the device's lab interfaces, in the order of the device (the guest's NICs follow it).
func (r *DeviceReconciler) vmEnv(device *laboratoryv1alpha1.Device) []corev1.EnvVar {
	vm := device.Spec.VM
	firmware := string(vm.Firmware)
	if firmware == "" {
		firmware = string(laboratoryv1alpha1.VMFirmwareBIOS)
	}
	cpus, memMiB := limits.VMGuest(device.Spec.Resources, r.Defaults)
	ifaces := ""
	for i, iface := range device.Spec.Interfaces {
		if i > 0 {
			ifaces += ","
		}
		ifaces += iface.Name
	}
	return []corev1.EnvVar{
		{Name: "VM_OS", Value: string(vm.OS)},
		{Name: "VM_FIRMWARE", Value: firmware},
		{Name: "VM_CPUS", Value: strconv.FormatInt(cpus, 10)},
		{Name: "VM_MEMORY_MIB", Value: strconv.FormatInt(memMiB, 10)},
		{Name: "VM_DISK_SIZE_GI", Value: strconv.Itoa(int(r.vmDiskSizeGi(vm)))},
		{Name: "VM_IFACES", Value: ifaces},
		{Name: "VM_ALLOW_TCG", Value: strconv.FormatBool(r.VMAllowTCG)},
	}
}

// withVM turns the device container of a built pod into the VM launcher with its volumes, resources and probe. It runs after the
// generic pod is made and replaces what does not apply to a VM.
func (r *DeviceReconciler) withVM(device *laboratoryv1alpha1.Device, spec *corev1.PodSpec, annotations map[string]string) {
	vm := device.Spec.VM
	c := &spec.Containers[0]
	c.Image = r.deviceImage(device, r.VMLauncherImage)
	c.Command, c.Args = []string{vmContainerBinary, "run"}, nil
	// Nothing of the device's environment reaches the launcher: the guest cannot read it, and the launcher's own variables are not the author's.
	c.EnvFrom = nil
	c.Env = r.vmEnv(device)

	requests, lims := limits.ProfilePodResources(device.Spec.Profile, device.Spec.Resources, r.Defaults)
	res := corev1.ResourceRequirements{Requests: requests, Limits: lims}
	res = withResourceOne(withResourceOne(res, profiles.KVMResource), profiles.TUNResource)
	c.Resources = res

	root := int64(0)
	c.SecurityContext = &corev1.SecurityContext{
		Capabilities:             capsOf("NET_ADMIN"),
		AllowPrivilegeEscalation: ptrBool(false),
		RunAsUser:                &root,
		RunAsGroup:               &root,
	}

	overlay := resource.MustParse(strconv.Itoa(int(r.vmDiskSizeGi(vm))) + "Gi")
	overlay.Add(vmOverlaySlack)
	spec.Volumes = append(spec.Volumes,
		corev1.Volume{Name: vmDiskVolume, VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{
			Reference:  r.deviceImage(device, device.Spec.Image),
			PullPolicy: pullPolicyFor(r.deviceImage(device, device.Spec.Image), device.Spec.ImageMirror),
		}}},
		corev1.Volume{Name: vmOverlayVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: ptrQuantity(overlay)}}},
		corev1.Volume{Name: vmRunVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
			Medium: corev1.StorageMediumMemory, SizeLimit: ptrQuantity(vmRunSize.DeepCopy()),
		}}},
	)
	c.VolumeMounts = append(c.VolumeMounts,
		corev1.VolumeMount{Name: vmDiskVolume, MountPath: vmDiskDir, ReadOnly: true},
		corev1.VolumeMount{Name: vmOverlayVolume, MountPath: vmOverlayDir},
		corev1.VolumeMount{Name: vmRunVolume, MountPath: vmRunDir},
	)

	// Ready when QEMU runs the guest (QMP query-status). Readiness only: nothing here restarts the container.
	c.ReadinessProbe = &corev1.Probe{
		ProbeHandler:     corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{vmContainerBinary, "ready"}}},
		PeriodSeconds:    readinessPeriodSeconds,
		TimeoutSeconds:   readinessTimeoutSeconds,
		SuccessThreshold: 1,
		FailureThreshold: readinessFailureThreshold,
	}

	// console0 is the guest's first serial port, served by QEMU as TCP names.VMSerialPort on the pod's loopback. The port keeper (a mode of
	// the probe program) bridges it for the device access service, so the launcher starts through the probe launcher, which starts the keeper
	// and then becomes /vm run.
	if device.Spec.HasPorts() && r.NetConfigImage != "" {
		r.ensureProbeInstall(device, spec)
		r.withPortKeeper(device, spec, annotations)
		c.Command = []string{names.ProbeBinary, "launch", "-ports", portkeeper.SpecPath, "-user", "0", "--", vmContainerBinary, "run"}
	}
}
