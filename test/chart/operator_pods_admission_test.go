package chart_test

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/cybericebox/laboratory/internal/names"
)

// The admission policy of the operator's pods on a real API server: a device pod needs hostUsers=false, except the pod of a vm device, which
// is told by the profile label the operator sets and by the launcher image as its first container; the exceptions (the image volume of the
// disk, the KVM resource) are for that pod only, and every other rule stays.
func TestOperatorPodsAdmissionForVMDevices(t *testing.T) {
	const operator = "system:serviceaccount:laboratory-system:laboratory-controller-manager"
	const ns = "lg-team"
	out, err := helmTemplate(t, "--set", "vm.enabled=true", "-s", "templates/operator/admission-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, names.LabelDeviceProfile) {
		t.Fatalf("the policy reads the label the operator sets (%s):\n%s", names.LabelDeviceProfile, out)
	}
	env := &envtest.Environment{BinaryAssetsDirectory: envtestDir()}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start admission API server: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	ctx := context.Background()
	admin, err := client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range strings.Split(out, "\n---\n") {
		var obj unstructured.Unstructured
		if yaml.Unmarshal([]byte(doc), &obj.Object) != nil || obj.Object == nil {
			continue
		}
		if err := admin.Create(ctx, &obj); err != nil {
			t.Fatal(err)
		}
	}
	for _, class := range []string{"laboratory-group", "laboratory-device"} {
		if err := admin.Create(ctx, &schedulingv1.PriorityClass{ObjectMeta: metav1.ObjectMeta{Name: class}, Value: 100}); err != nil {
			t.Fatal(err)
		}
	}
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: map[string]string{"laboratory.cybericebox.com/group": "team"}}}); err != nil {
		t.Fatal(err)
	}
	imp := rest.CopyConfig(cfg)
	imp.Impersonate = rest.ImpersonationConfig{UserName: operator}
	op, err := client.New(imp, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}
	grantClusterAdmin(t, admin, operator)

	falseVal := false
	pod := func(name, image string, mod func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{names.LabelDevice: name}},
			Spec: corev1.PodSpec{
				PriorityClassName: "laboratory-device",
				SecurityContext:   &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
				Containers: []corev1.Container{{Name: name, Image: image, SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_ADMIN"}},
				}}},
			},
		}
		if mod != nil {
			mod(p)
		}
		return p
	}
	vm := func(p *corev1.Pod) {
		p.Labels[names.LabelDeviceProfile] = names.LabelDeviceProfileVM
		p.Spec.Volumes = []corev1.Volume{{Name: "vm-disk", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: "localhost:5035/c/default/ghcr.io/x/disk:1"}}}}
		one := resource.MustParse("1")
		p.Spec.Containers[0].Resources = corev1.ResourceRequirements{
			Limits:   corev1.ResourceList{"devices.cybericebox.com/kvm": one, "cybericebox.com/tun": one},
			Requests: corev1.ResourceList{"devices.cybericebox.com/kvm": one, "cybericebox.com/tun": one},
		}
	}
	const launcher = "localhost:5035/c/default/docker.io/cybericebox/laboratory-vm@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	cases := []struct {
		name string
		pod  *corev1.Pod
		ok   bool
	}{
		{"a vm pod without a user namespace, with the disk and the KVM resource", pod("vm1", launcher, vm), true},
		{"a vm pod by tag", pod("vm2", "cybericebox/laboratory-vm:1.0.0", vm), true},
		{"a container pod with hostUsers=false", pod("c1", "nginx", func(p *corev1.Pod) { p.Spec.HostUsers = &falseVal }), true},
		{"a container pod without hostUsers", pod("c2", "nginx", nil), false},
		{"the vm label on another image", pod("x1", "evil.example.com/other:1", vm), false},
		{"the vm label on an image that only mentions the launcher", pod("x2", "evil.example.com/not-cybericebox/laboratory-vm-fake:1", vm), false},
		{"the launcher as the second container only", pod("x3", "nginx", func(p *corev1.Pod) {
			vm(p)
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: "l", Image: launcher, SecurityContext: p.Spec.Containers[0].SecurityContext})
		}), false},
		{"the launcher image without the vm label", pod("x4", launcher, nil), false},
		{"a container pod with the disk volume", pod("x5", "nginx", func(p *corev1.Pod) {
			p.Spec.HostUsers = &falseVal
			p.Spec.Volumes = []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: "x"}}}}
		}), false},
		{"a container pod with the KVM resource", pod("x6", "nginx", func(p *corev1.Pod) {
			p.Spec.HostUsers = &falseVal
			p.Spec.Containers[0].Resources.Limits = corev1.ResourceList{"devices.cybericebox.com/kvm": resource.MustParse("1")}
		}), false},
		{"a vm pod with another extended resource", pod("x7", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Containers[0].Resources.Limits["example.com/gpu"] = resource.MustParse("1")
		}), false},
		{"a vm pod that is privileged", pod("x8", launcher, func(p *corev1.Pod) {
			vm(p)
			yes := true
			p.Spec.Containers[0].SecurityContext.Privileged = &yes
		}), false},
		{"a vm pod with a capability outside the profiles", pod("x9", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"SYS_ADMIN"}
		}), false},
		{"a vm pod whose disk comes from a registry that is not allowed", pod("x12", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Volumes[0].Image.Reference = "evil.example.com/disks/win:1"
		}), false},
		{"a vm pod with a second image volume from a registry that is not allowed", pod("x13", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "second", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: "quay.evil.example/x:1"}}})
		}), false},
		{"a vm pod with the disk from an allowed registry", pod("vm3", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Volumes[0].Image.Reference = "ghcr.io/cybericebox/disks/win:1"
		}), true},
		// the launcher is told by the exact start of its image: every trick below uses an allowed registry, so the registry rule is not what refuses it
		{"the launcher repository after other path parts", pod("t1", "ghcr.io/evil/cybericebox/laboratory-vm:1", vm), false},
		{"the launcher repository after another docker.io path", pod("t2", "docker.io/evil/cybericebox/laboratory-vm:1", vm), false},
		{"a repository that starts like the launcher", pod("t3", "cybericebox/laboratory-vm-evil:1", vm), false},
		{"a repository that starts like the launcher, by digest", pod("t4", "cybericebox/laboratory-vmx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", vm), false},
		{"the cache path of another repository", pod("t5", "localhost:5035/c/default/ghcr.io/evil/cybericebox/laboratory-vm:1", vm), false},
		{"the cache path with an extra part before the registry", pod("t6", "localhost:5035/c/default/x/docker.io/cybericebox/laboratory-vm:1", vm), false},
		{"the cache path with no tenant segment", pod("t7", "localhost:5035/c//docker.io/cybericebox/laboratory-vm:1", vm), false},
		{"the cache path of the launcher on another registry", pod("t8", "localhost:5035/c/default/ghcr.io/cybericebox/laboratory-vm:1", vm), false},
		{"the cache prefix inside another host", pod("t9", "ghcr.io/localhost:5035/c/default/docker.io/cybericebox/laboratory-vm:1", vm), false},
		{"the launcher repository in another case", pod("t10", "docker.io/Cybericebox/laboratory-vm:1", vm), false},
		{"the launcher repository with no tag or digest", pod("t11", "cybericebox/laboratory-vm", vm), false},
		{"the launcher with its registry spelled out", pod("vm4", "docker.io/cybericebox/laboratory-vm:1.0.0", vm), true},
		{"the launcher behind the cache path of another tenant segment", pod("vm5", "localhost:5035/c/team-x/docker.io/cybericebox/laboratory-vm:1.0.0", vm), true},
		{"a vm pod on a host path", pod("x10", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "h", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/dev"}}})
		}), false},
		{"a vm pod with the host network", pod("x11", launcher, func(p *corev1.Pod) {
			vm(p)
			p.Spec.HostNetwork = true
		}), false},
	}
	// wait until the policy is enforced: a pod the policy must refuse is refused
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := op.Create(ctx, pod("probe", "nginx", nil))
		if apierrors.IsForbidden(err) {
			break
		}
		if err == nil {
			_ = admin.Delete(ctx, pod("probe", "nginx", nil))
		}
		if time.Now().After(deadline) {
			t.Fatalf("the policy is not enforced: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := op.Create(ctx, tc.pod)
			switch {
			case tc.ok && err != nil:
				t.Fatalf("must be admitted: %v", err)
			case !tc.ok && !apierrors.IsForbidden(err):
				t.Fatalf("must be forbidden: %v", err)
			}
		})
	}
}

func grantClusterAdmin(t *testing.T, admin client.Client, user string) {
	t.Helper()
	// the policy is what is tested, not RBAC
	var crb unstructured.Unstructured
	raw := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: operator-test}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: User, apiGroup: rbac.authorization.k8s.io, name: " + user + "}]\n"
	if err := yaml.Unmarshal([]byte(raw), &crb.Object); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(context.Background(), &crb); err != nil {
		t.Fatal(err)
	}
}

// With the vm profile off, the policy has no exception: a pod with the label and any image needs hostUsers=false.
func TestOperatorPodsAdmissionHasNoVMExceptionWhenOff(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/operator/admission-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "name: vmLauncher\n      expression: \"false\"") {
		t.Errorf("vm.enabled is off: the launcher variable is false:\n%s", out)
	}
}
