package laboratory

import (
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/portkeeper"
	"github.com/cybericebox/laboratory/internal/profiles"
)

func vmReconciler() *DeviceReconciler {
	return &DeviceReconciler{
		LabNodeSelector: map[string]string{"pool": "lab"},
		Profiles:        nodecap.ProfilePolicy{VM: true},
		VMLauncherImage: "registry/laboratory-vm:1.0.0",
		NetConfigImage:  "registry/laboratory-node:1.0.0",
		Defaults:        DeviceDefaults{CPU: "100m", Memory: "256Mi", VMCPU: "2", VMMemory: "2Gi", VMOverheadCPU: "100m", VMOverheadMemory: "256Mi", VMDiskSizeGi: 20},
	}
}

func vmDevice() *laboratoryv1alpha1.Device {
	d := deviceOf(laboratoryv1alpha1.DeviceProfileVM)
	d.Spec.Image = "registry/disks/win:1"
	d.Spec.VM = &laboratoryv1alpha1.DeviceVMSpec{OS: laboratoryv1alpha1.VMOSWindows, Firmware: laboratoryv1alpha1.VMFirmwareUEFI, DiskSizeGi: 40}
	d.Spec.Resources = &laboratoryv1alpha1.DeviceResources{CPULimit: "3", MemoryLimit: "4Gi"}
	d.Spec.Interfaces = []laboratoryv1alpha1.InterfaceSpec{{Name: "eth0"}, {Name: "eth1"}}
	return d
}

func envOf(c corev1.Container) map[string]string {
	out := map[string]string{}
	for _, e := range c.Env {
		out[e.Name] = e.Value
	}
	return out
}

func TestVMDevicePod(t *testing.T) {
	r := vmReconciler()
	r.Security.UserNamespaces = true
	labels, _, ann, spec := r.workloadTemplate(vmDevice())
	if labels[names.LabelDeviceProfile] != names.LabelDeviceProfileVM {
		t.Errorf("the pod carries the profile label the admission policy reads: %v", labels)
	}
	if cl, _, _, _ := r.workloadTemplate(deviceOf("")); cl[names.LabelDeviceProfile] != "" {
		t.Errorf("a container pod does not: %v", cl)
	}

	if spec.RuntimeClassName != nil || spec.HostUsers != nil {
		t.Errorf("no RuntimeClass and no user namespace: %v %v", spec.RuntimeClassName, spec.HostUsers)
	}
	if spec.NodeSelector["pool"] != "lab" || spec.NodeSelector[names.LabelProfileVM] != "true" || len(spec.NodeSelector) != 2 {
		t.Errorf("selector: %v", spec.NodeSelector)
	}
	if len(spec.InitContainers) != 0 || len(spec.Containers) != 1 {
		t.Fatalf("one container, no init container (no netconfig): %d init, %d containers", len(spec.InitContainers), len(spec.Containers))
	}
	c := spec.Containers[0]
	if c.Name != "web" || c.Image != "registry/laboratory-vm:1.0.0" || !slices.Equal(c.Command, []string{"/vm", "run"}) || c.EnvFrom != nil {
		t.Errorf("container: %s %s %v %v", c.Name, c.Image, c.Command, c.EnvFrom)
	}
	env := envOf(c)
	for k, want := range map[string]string{"VM_OS": "windows", "VM_FIRMWARE": "uefi", "VM_CPUS": "3", "VM_MEMORY_MIB": "4096", "VM_DISK_SIZE_GI": "40", "VM_IFACES": "eth0,eth1", "VM_ALLOW_TCG": "false"} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q", k, env[k], want)
		}
	}
	// the pod costs the guest and the overhead
	if got := c.Resources.Limits.Memory().Value(); got != 4<<30+256<<20 {
		t.Errorf("memory limit %d", got)
	}
	if got := c.Resources.Limits.Cpu().MilliValue(); got != 3100 {
		t.Errorf("cpu limit %d", got)
	}
	for _, res := range []string{profiles.KVMResource, profiles.TUNResource} {
		one := resource.MustParse("1")
		if q := c.Resources.Limits[corev1.ResourceName(res)]; !q.Equal(one) {
			t.Errorf("limit %s = %v", res, q)
		}
		if q := c.Resources.Requests[corev1.ResourceName(res)]; !q.Equal(one) {
			t.Errorf("request %s = %v", res, q)
		}
	}
	if caps := c.SecurityContext.Capabilities; len(caps.Add) != 1 || caps.Add[0] != "NET_ADMIN" || caps.Drop[0] != "ALL" {
		t.Errorf("caps: %+v", caps)
	}
	if spec.SecurityContext.SeccompProfile == nil || spec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Error("the runtime default seccomp profile stays")
	}
	// volumes
	vols := map[string]corev1.Volume{}
	for _, v := range spec.Volumes {
		vols[v.Name] = v
	}
	disk := vols["vm-disk"].Image
	if disk == nil || disk.Reference != "registry/disks/win:1" || disk.PullPolicy != corev1.PullIfNotPresent {
		t.Errorf("disk volume: %+v", vols["vm-disk"])
	}
	if ov := vols["vm-overlay"].EmptyDir; ov == nil || ov.SizeLimit.Value() != 41<<30 {
		t.Errorf("overlay volume: %+v", vols["vm-overlay"])
	}
	if run := vols["vm-run"].EmptyDir; run == nil || run.Medium != corev1.StorageMediumMemory || run.SizeLimit.Value() != 16<<20 {
		t.Errorf("run volume: %+v", vols["vm-run"])
	}
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range c.VolumeMounts {
		mounts[m.Name] = m
	}
	if m := mounts["vm-disk"]; m.MountPath != "/disk" || !m.ReadOnly {
		t.Errorf("disk mount: %+v", m)
	}
	if mounts["vm-overlay"].MountPath != "/overlay" || mounts["vm-run"].MountPath != "/run/vm" {
		t.Errorf("mounts: %+v", mounts)
	}
	if c.ReadinessProbe == nil || !slices.Equal(c.ReadinessProbe.Exec.Command, []string{"/vm", "ready"}) {
		t.Errorf("readiness: %+v", c.ReadinessProbe)
	}
	if _, ok := ann[names.AnnotationPortsSpec]; ok {
		t.Error("no ports, no keeper list")
	}
}

func TestVMDevicePodDefaultsAndMirror(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	d.Spec.Resources, d.Spec.VM = nil, &laboratoryv1alpha1.DeviceVMSpec{OS: laboratoryv1alpha1.VMOSLinux}
	_, _, _, spec := r.workloadTemplate(d)
	env := envOf(spec.Containers[0])
	for k, want := range map[string]string{"VM_OS": "linux", "VM_FIRMWARE": "bios", "VM_CPUS": "2", "VM_MEMORY_MIB": "2048", "VM_DISK_SIZE_GI": "20"} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q", k, env[k], want)
		}
	}
	r.VMAllowTCG = true
	_, _, _, spec = r.workloadTemplate(d)
	if envOf(spec.Containers[0])["VM_ALLOW_TCG"] != "true" {
		t.Error("allowTCG reaches the launcher")
	}

	// through the image cache: the disk and the launcher are pulled by the same path and policy, pinned to the digest
	r = vmReconciler()
	r.MirrorRegistries = imagecache.DefaultRegistries
	r.VMLauncherImage = "ghcr.io/cybericebox/laboratory-vm:1.0.0"
	d.Spec.Image = "ghcr.io/disks/win:1"
	d.Spec.ImageMirror = "localhost:5035"
	d.Spec.ImageDigests = map[string]string{"ghcr.io/disks/win:1": "sha256:" + strings.Repeat("a", 64), "ghcr.io/cybericebox/laboratory-vm:1.0.0": "sha256:" + strings.Repeat("b", 64)}
	_, _, _, spec = r.workloadTemplate(d)
	disk := spec.Volumes[slices.IndexFunc(spec.Volumes, func(v corev1.Volume) bool { return v.Name == "vm-disk" })].Image
	if !strings.HasPrefix(disk.Reference, "localhost:5035/") || !strings.HasSuffix(disk.Reference, "@sha256:"+strings.Repeat("a", 64)) || disk.PullPolicy != corev1.PullAlways {
		t.Errorf("mirrored disk: %+v", disk)
	}
	c := spec.Containers[0]
	if !strings.HasPrefix(c.Image, "localhost:5035/") || !strings.HasSuffix(c.Image, "@sha256:"+strings.Repeat("b", 64)) || c.ImagePullPolicy != corev1.PullAlways {
		t.Errorf("mirrored launcher: %s %s", c.Image, c.ImagePullPolicy)
	}
}

func TestVMDeviceConsoleStartsTheKeeper(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	d.Spec.ConsolePorts = []laboratoryv1alpha1.ConsolePortSpec{{Name: "console0", Native: &laboratoryv1alpha1.NativeConsoleSpec{Kind: laboratoryv1alpha1.NativeConsoleVMSerial}}}
	if err := r.refuseUnbootstrappable(d); err != nil {
		t.Fatalf("a vm console needs no service command: %v", err)
	}
	_, _, ann, spec := r.workloadTemplate(d)
	if !strings.Contains(ann[names.AnnotationPortsSpec], `"native":"tcp","port":5000`) {
		t.Errorf("port list: %s", ann[names.AnnotationPortsSpec])
	}
	c := spec.Containers[0]
	want := []string{names.ProbeBinary, "launch", "-ports", portkeeper.SpecPath, "-user", "0", "--", "/vm", "run"}
	if !slices.Equal(c.Command, want) {
		t.Errorf("command %v, want %v", c.Command, want)
	}
	if len(spec.InitContainers) != 1 || spec.InitContainers[0].Name != names.ProbeInitContainer {
		t.Errorf("init containers: %+v", spec.InitContainers)
	}
	// the launcher keeps what /vm needs: NET_ADMIN only, root, the VM_* environment, the disk and the overlay, the readiness probe
	if caps := c.SecurityContext.Capabilities; len(caps.Add) != 1 || caps.Add[0] != "NET_ADMIN" || *c.SecurityContext.RunAsUser != 0 {
		t.Errorf("security context with console ports: %+v", c.SecurityContext)
	}
	if envOf(c)["VM_OS"] != "windows" || envOf(c)["VM_IFACES"] != "eth0,eth1" || c.ReadinessProbe == nil {
		t.Errorf("env and probe with console ports: %v", c.Env)
	}
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range c.VolumeMounts {
		mounts[m.Name] = m
	}
	for _, name := range []string{"vm-disk", "vm-overlay", "vm-run", names.PortsSpecVolume, names.PortsSocketVolume, names.ProbeVolume} {
		if _, ok := mounts[name]; !ok {
			t.Errorf("no mount %s: %+v", name, c.VolumeMounts)
		}
	}
	if !mounts[names.ProbeVolume].ReadOnly || mounts[names.ProbeVolume].MountPath != names.ProbeDir || mounts[names.PortsSocketVolume].MountPath != portkeeper.SocketDir {
		t.Errorf("probe and keeper mounts: %+v", mounts)
	}
	r.NetConfigImage = ""
	if err := r.refuseUnbootstrappable(d); err == nil {
		t.Error("a console with no node image to start the keeper from is refused")
	}
}

func TestVMProfileRunnable(t *testing.T) {
	r := vmReconciler()
	if !r.profileRunnable(laboratoryv1alpha1.DeviceProfileVM) || r.refuseUnrunnableProfile(vmDevice()) != nil {
		t.Fatal("a vm runs when offered and the launcher image is known")
	}
	r.VMLauncherImage = ""
	if r.profileRunnable(laboratoryv1alpha1.DeviceProfileVM) || r.refuseUnrunnableProfile(vmDevice()) == nil {
		t.Error("no launcher image, no vm: never a plain container")
	}
	r = vmReconciler()
	r.Profiles.VM = false
	if r.profileRunnable(laboratoryv1alpha1.DeviceProfileVM) {
		t.Error("vm switched off")
	}
	d := vmDevice()
	d.Spec.VM = nil
	if err := vmReconciler().refuseUnbootstrappable(d); err == nil {
		t.Error("a vm device without its settings is refused")
	}
}

// A container and a microVM pod are what they were: the vm code touches neither.
func TestVMLeavesContainerPodsAlone(t *testing.T) {
	r := vmReconciler()
	r.Profiles.MicroVM = true
	r.MicroVMRuntimeClass = "cybericebox-microvm"
	_, _, _, spec := r.workloadTemplate(deviceOf(""))
	c := spec.Containers[0]
	if c.Image != "nginx" || c.Command != nil || len(c.Env) != 0 || len(spec.Volumes) != 0 || c.Resources.Limits.Memory().Value() != 256<<20 {
		t.Errorf("container pod changed: %+v", c)
	}
	_, _, _, spec = r.workloadTemplate(deviceOf(laboratoryv1alpha1.DeviceProfileMicroVM))
	if spec.Containers[0].Resources.Limits.Memory().Value() != 256<<20 || spec.Containers[0].Image != "nginx" {
		t.Errorf("microvm pod changed: %+v", spec.Containers[0].Resources)
	}
}

func TestVMStatePodSettings(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	// without saved state nothing changes: no capture settings and the grace period of every device
	r.TerminationGraceSeconds = 30
	_, _, _, spec := r.workloadTemplate(d)
	if _, ok := envOf(spec.Containers[0])["VM_SNAPSHOT"]; ok || *spec.TerminationGracePeriodSeconds != 30 {
		t.Errorf("no state: %v %v", envOf(spec.Containers[0]), spec.TerminationGracePeriodSeconds)
	}
	d.Spec.State = &laboratoryv1alpha1.DeviceStateSpec{Enabled: true}
	_, _, _, spec = r.workloadTemplate(d)
	env := envOf(spec.Containers[0])
	if env["VM_SNAPSHOT"] != "true" || env["VM_SNAPSHOT_MAX_DEPTH"] != "32" || *spec.TerminationGracePeriodSeconds != 120 {
		t.Errorf("defaults: %v %v", env, *spec.TerminationGracePeriodSeconds)
	}
	r.VMSnapshotMaxDepth, r.VMTerminationGraceSeconds = 64, 200
	_, _, _, spec = r.workloadTemplate(d)
	if envOf(spec.Containers[0])["VM_SNAPSHOT_MAX_DEPTH"] != "64" || *spec.TerminationGracePeriodSeconds != 200 {
		t.Errorf("settings: %v %v", envOf(spec.Containers[0]), *spec.TerminationGracePeriodSeconds)
	}
}

func TestWithSavedDisk(t *testing.T) {
	r := vmReconciler()
	_, _, _, spec := r.workloadTemplate(vmDevice())
	withSavedDisk(&spec, "localhost:5035/lab/x@sha256:aa")
	for _, v := range spec.Volumes {
		if v.Name == "vm-disk" && (v.Image.Reference != "localhost:5035/lab/x@sha256:aa" || v.Image.PullPolicy != corev1.PullIfNotPresent) {
			t.Errorf("disk volume %+v", v.Image)
		}
	}
	if spec.Containers[0].Image != "registry/laboratory-vm:1.0.0" {
		t.Errorf("the launcher stays: %s", spec.Containers[0].Image)
	}
}

func TestExitTimeoutForVM(t *testing.T) {
	r := &DeviceReconciler{ExitSnapshotTimeout: 30 * time.Second}
	if got := r.exitTimeoutFor(&laboratoryv1alpha1.Device{}); got != 30*time.Second {
		t.Errorf("container: %v", got)
	}
	if got := r.exitTimeoutFor(vmDevice()); got != 150*time.Second {
		t.Errorf("vm default: %v", got)
	}
	r.VMExitTimeout = 5 * time.Minute
	if got := r.exitTimeoutFor(vmDevice()); got != 330*time.Second {
		t.Errorf("vm: %v", got)
	}
}

func TestVMSnapshotStuck(t *testing.T) {
	const img = "localhost:5035/lab/x@sha256:aa"
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	pod := func(phase corev1.PodPhase, ref string, age time.Duration, ready corev1.ConditionStatus) *corev1.Pod {
		p := &corev1.Pod{}
		p.CreationTimestamp.Time = now.Add(-age)
		p.Status.Phase = phase
		p.Spec.Volumes = []corev1.Volume{{Name: "vm-disk", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: ref}}}}
		if ready != "" {
			p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReadyToStartContainers, Status: ready}}
		}
		return p
	}
	for name, tc := range map[string]struct {
		pod  *corev1.Pod
		want bool
	}{
		"pending past the grace, volumes not ready": {pod(corev1.PodPending, img, 3*time.Minute, corev1.ConditionFalse), true},
		"pending past the grace, no condition yet":  {pod(corev1.PodPending, img, 3*time.Minute, ""), true},
		"still inside the grace":                    {pod(corev1.PodPending, img, time.Minute, corev1.ConditionFalse), false},
		"volumes ready (the guest is booting)":      {pod(corev1.PodPending, img, 3*time.Minute, corev1.ConditionTrue), false},
		"running":                                   {pod(corev1.PodRunning, img, 3*time.Minute, corev1.ConditionTrue), false},
		"a pod of the base disk":                    {pod(corev1.PodPending, "registry/disk:1", 3*time.Minute, corev1.ConditionFalse), false},
	} {
		if got := vmSnapshotStuck(tc.pod, img, now); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if vmSnapshotStuck(pod(corev1.PodPending, img, time.Hour, ""), "", now) {
		t.Error("a device with no snapshot has nothing to wait for")
	}
}

func TestVMStateQuotaDefaults(t *testing.T) {
	r := &LabReconciler{State: StatePolicy{Enabled: true, WriteQuotaBytes: 512 << 20, MaxFileBytes: 256 << 20, VMWriteQuotaBytes: 8 << 30, VMMaxFileBytes: 8 << 30}}
	tmpl := laboratoryv1alpha1.DeviceTemplate{Type: laboratoryv1alpha1.DeviceTypeContainer, Persistence: &laboratoryv1alpha1.DevicePersistence{Enabled: true}}
	if s := r.deviceStateSpec(nil, tmpl); s.WriteQuotaBytes != 512<<20 || s.MaxFileBytes != 256<<20 {
		t.Errorf("container: %+v", s)
	}
	tmpl.Profile = laboratoryv1alpha1.DeviceProfileVM
	if s := r.deviceStateSpec(nil, tmpl); s.WriteQuotaBytes != 8<<30 || s.MaxFileBytes != 8<<30 {
		t.Errorf("vm: %+v", s)
	}
	r.State.VMMaxFileBytes = 0 // the file limit is the quota when none is set
	if s := r.deviceStateSpec(nil, tmpl); s.MaxFileBytes != 8<<30 {
		t.Errorf("vm file limit: %+v", s)
	}
	r.State.VMWriteQuotaBytes = 0 // no vm setting at all: the container values
	if s := r.deviceStateSpec(nil, tmpl); s.WriteQuotaBytes != 512<<20 {
		t.Errorf("no vm values: %+v", s)
	}
}

func TestVMGuestConfigReachesTheLauncher(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	d.UID = "6f1c0b52-ae1d-4c8e-9a1c-0123456789ab"
	d.Spec.Interfaces = []laboratoryv1alpha1.InterfaceSpec{
		{Name: "eth0", Addr: &laboratoryv1alpha1.AddrSpec{Type: laboratoryv1alpha1.AddrTypeStatic, IP: "10.0.0.5/24", Gateway: "10.0.0.1",
			Routes: []laboratoryv1alpha1.Route{{Dst: "10.9.0.0/24", Via: "10.0.0.2"}}}},
		{Name: "eth1", Addr: &laboratoryv1alpha1.AddrSpec{Type: laboratoryv1alpha1.AddrTypeDHCPPreset}},
		{Name: "eth2"},
	}
	_, _, _, spec := r.workloadTemplate(d)
	c := spec.Containers[0]
	env := envOf(c)
	if env["VM_HOSTNAME"] != d.Spec.Name || env["VM_INSTANCE_ID"] != string(d.UID) {
		t.Errorf("host name and instance id: %q %q", env["VM_HOSTNAME"], env["VM_INSTANCE_ID"])
	}
	want := `[{"name":"eth0","mode":"static","ip":"10.0.0.5/24","gateway":"10.0.0.1","routes":[{"dst":"10.9.0.0/24","via":"10.0.0.2"}]},{"name":"eth1","mode":"dhcp-preset"}]`
	if env["VM_NETCONFIG"] != want {
		t.Errorf("VM_NETCONFIG = %s", env["VM_NETCONFIG"])
	}
	// still no netconfig init container: the guest owns its addresses
	if len(spec.InitContainers) != 0 {
		t.Errorf("init containers: %d", len(spec.InitContainers))
	}
	// the variables of the device: an optional Secret mounted into the launcher only
	var envVol *corev1.Volume
	for i := range spec.Volumes {
		if spec.Volumes[i].Name == vmSeedEnvVolume {
			envVol = &spec.Volumes[i]
		}
		if spec.Volumes[i].Name == vmSeedBootstrapVolume {
			t.Error("a bootstrap volume for a device without a bootstrap")
		}
	}
	if envVol == nil || envVol.Secret.SecretName != d.Name+"-env" || envVol.Secret.Optional == nil || !*envVol.Secret.Optional {
		t.Fatalf("env volume: %+v", envVol)
	}
	mounted := map[string]string{}
	for _, m := range c.VolumeMounts {
		mounted[m.Name] = m.MountPath
	}
	if mounted[vmSeedEnvVolume] != "/run/vm-seed/env" {
		t.Errorf("mounts %v", mounted)
	}
	// nothing of the device's variables is in the pod spec itself
	if c.EnvFrom != nil {
		t.Errorf("envFrom: %v", c.EnvFrom)
	}
}

func TestVMBootstrapSecretIsMountedAndRequired(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	d.Spec.VM.OS = laboratoryv1alpha1.VMOSLinux
	d.Spec.Bootstrap = &laboratoryv1alpha1.DeviceBootstrapSpec{Enabled: true}
	if err := r.refuseUnbootstrappable(d); err != nil {
		t.Fatalf("a linux vm may have a bootstrap: %v", err)
	}
	_, _, _, spec := r.workloadTemplate(d)
	var vol *corev1.Volume
	for i := range spec.Volumes {
		if spec.Volumes[i].Name == vmSeedBootstrapVolume {
			vol = &spec.Volumes[i]
		}
	}
	if vol == nil || vol.Secret.SecretName != d.Name+"-bootstrap" || vol.Secret.Optional != nil || len(vol.Secret.Items) != 1 {
		t.Fatalf("bootstrap volume: %+v", vol)
	}
	found := false
	for _, m := range spec.Containers[0].VolumeMounts {
		found = found || (m.Name == vmSeedBootstrapVolume && m.MountPath == "/run/vm-seed/bootstrap" && m.ReadOnly)
	}
	if !found {
		t.Error("the bootstrap list is not mounted")
	}
	// a bootstrap still waits for its Secret: the launcher is the only container, no init container stages it
	if len(spec.InitContainers) != 0 {
		t.Errorf("init containers: %d", len(spec.InitContainers))
	}
	d.Spec.VM.OS = laboratoryv1alpha1.VMOSWindows
	if err := r.refuseUnbootstrappable(d); err == nil || !strings.Contains(err.Error(), "linux") {
		t.Fatalf("a windows vm with a bootstrap: %v", err)
	}
}

func TestVMClipboardAgentReachesTheLauncher(t *testing.T) {
	r := vmReconciler()
	d := vmDevice()
	d.Spec.VM = &laboratoryv1alpha1.DeviceVMSpec{OS: laboratoryv1alpha1.VMOSLinux}
	_, _, _, spec := r.workloadTemplate(d)
	if v, ok := envOf(spec.Containers[0])["VM_CLIPBOARD_AGENT"]; ok {
		t.Errorf("off by default, the launcher is told nothing: %q", v)
	}
	d.Spec.VM.ClipboardAgent = "install"
	_, _, _, spec = r.workloadTemplate(d)
	if envOf(spec.Containers[0])["VM_CLIPBOARD_AGENT"] != "install" {
		t.Error("install reaches the launcher")
	}
}
