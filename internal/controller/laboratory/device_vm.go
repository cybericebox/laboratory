package laboratory

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/labchecks"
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
	vmContainerBinary = names.VMBinary
	vmDiskVolume      = names.VMDiskVolume
	vmOverlayVolume   = "vm-overlay"
	vmRunVolume       = "vm-run"
	vmDiskDir         = "/disk"
	vmOverlayDir      = "/overlay"
	vmRunDir          = "/run/vm"
	// The Secrets of the device (its variables and its bootstrap list) are mounted into the launcher, which puts them into the cloud-init seed of
	// the guest (internal/vm/guestcfg.go); these are its paths.
	vmSeedEnvVolume       = "vm-seed-env"
	vmSeedBootstrapVolume = "vm-seed-bootstrap"
	vmSeedEnvDir          = "/run/vm-seed/env"
	vmSeedBootstrapDir    = "/run/vm-seed/bootstrap"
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
	env := []corev1.EnvVar{
		{Name: "VM_OS", Value: string(vm.OS)},
		{Name: "VM_FIRMWARE", Value: firmware},
		{Name: "VM_CPUS", Value: strconv.FormatInt(cpus, 10)},
		{Name: "VM_MEMORY_MIB", Value: strconv.FormatInt(memMiB, 10)},
		{Name: "VM_DISK_SIZE_GI", Value: strconv.Itoa(int(r.vmDiskSizeGi(vm)))},
		{Name: "VM_IFACES", Value: ifaces},
		{Name: "VM_ALLOW_TCG", Value: strconv.FormatBool(r.VMAllowTCG)},
		// What the guest is told at boot. The host name is the name of the device in the lab; the instance id is stable for the life of the device, so a
		// guest restored from its saved state does not run its first-boot work again; the addresses are the ones a container device gets from its
		// netconfig init container (a vm has none: the guest owns its addresses, set by cloud-init or the guest agent).
		{Name: "VM_HOSTNAME", Value: device.Spec.Name},
	}
	if vm.ClipboardAgent != "" {
		env = append(env, corev1.EnvVar{Name: "VM_CLIPBOARD_AGENT", Value: vm.ClipboardAgent})
	}
	if device.UID != "" {
		env = append(env, corev1.EnvVar{Name: "VM_INSTANCE_ID", Value: string(device.UID)})
	}
	if ifaces := netconfigIfaces(device); len(ifaces) > 0 {
		if cfg, err := json.Marshal(ifaces); err == nil {
			env = append(env, corev1.EnvVar{Name: "VM_NETCONFIG", Value: string(cfg)})
		}
	}
	if deviceStateEnabled(device) {
		// The launcher saves the guest's disk for the node-state engine (internal/vm/capture.go).
		env = append(env, corev1.EnvVar{Name: "VM_SNAPSHOT", Value: "true"}, corev1.EnvVar{Name: "VM_SNAPSHOT_MAX_DEPTH", Value: strconv.Itoa(r.vmSnapshotMaxDepth())})
	}
	return env
}

const (
	defaultVMSnapshotMaxDepth = 32
	defaultVMGraceSeconds     = 120
)

func (r *DeviceReconciler) vmSnapshotMaxDepth() int {
	if r.VMSnapshotMaxDepth > 0 {
		return r.VMSnapshotMaxDepth
	}
	return defaultVMSnapshotMaxDepth
}

func (r *DeviceReconciler) vmGraceSeconds() int64 {
	if r.VMTerminationGraceSeconds > 0 {
		return r.VMTerminationGraceSeconds
	}
	return defaultVMGraceSeconds
}

// withSavedDisk makes the pod of a restored vm device boot the saved disk: the disk volume is the snapshot image (the disk image with the
// layers the previous pods saved on it), and the launcher stays the launcher. The snapshot image is digest-pinned.
func withSavedDisk(spec *corev1.PodSpec, image string) {
	for i := range spec.Volumes {
		if v := spec.Volumes[i].Image; spec.Volumes[i].Name == vmDiskVolume && v != nil {
			v.Reference, v.PullPolicy = image, corev1.PullIfNotPresent
		}
	}
}

// vmSnapshotGrace is how long the disk volume of a restored vm pod may take to mount before the pod is said to be stuck on it.
const vmSnapshotGrace = 2 * time.Minute

// vmSnapshotStuck says the pod of a restored vm device cannot start because its disk volume (the snapshot image) is not there: a failed pull of
// an image volume is not a waiting state of the container (the kubelet cannot create the container at all), so it shows only as a pod that
// stays Pending with its volumes not ready.
func vmSnapshotStuck(pod *corev1.Pod, image string, now time.Time) bool {
	if image == "" || pod.Status.Phase != corev1.PodPending || now.Sub(pod.CreationTimestamp.Time) < vmSnapshotGrace {
		return false
	}
	restored := false
	for _, v := range pod.Spec.Volumes {
		if v.Name == vmDiskVolume && v.Image != nil && v.Image.Reference == image {
			restored = true
		}
	}
	if !restored {
		return false
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReadyToStartContainers {
			return c.Status != corev1.ConditionTrue
		}
	}
	return true
}

// refuseVMRescue refuses rescue mode for a VM before anything is touched: the running pod is not recycled for a mode that cannot be started.
func (r *DeviceReconciler) refuseVMRescue(device *laboratoryv1alpha1.Device) error {
	if device.Spec.State == nil || !device.Spec.State.Rescue || !isVM(device) {
		return nil
	}
	if r.Recorder != nil {
		r.Recorder.Event(device, corev1.EventTypeWarning, "RescueRefused", errVMRescue.Error())
	}
	return errVMRescue
}

// errVMRescue is why a vm device is never started in rescue mode: that mode replaces the entrypoint of the image with a shell, and a VM has
// no entrypoint to replace (its guest is not started by a command line). Fix the guest through its console instead.
var errVMRescue = errors.New("rescue mode does not apply to a VM: it starts a shell instead of the image entrypoint, and a VM has none")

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
	// The variables of the device (optional: a device without any has no Secret) and, when it has one, its bootstrap list (not optional: a pod whose
	// list is missing waits, it never starts without its bootstrap). Both are read only by the launcher, as root.
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: vmSeedEnvVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
		SecretName: device.Name + "-env", DefaultMode: ptrInt32(0o400), Optional: ptrBool(true),
	}}})
	c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: vmSeedEnvVolume, MountPath: vmSeedEnvDir, ReadOnly: true})
	if bootstrapEnabled(device) {
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: vmSeedBootstrapVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName:  device.Name + labchecks.BootstrapSecretSuffix,
			DefaultMode: ptrInt32(0o400),
			Items:       []corev1.KeyToPath{{Key: labchecks.BootstrapKey, Path: labchecks.BootstrapKey}},
		}}})
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: vmSeedBootstrapVolume, MountPath: vmSeedBootstrapDir, ReadOnly: true})
	}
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
