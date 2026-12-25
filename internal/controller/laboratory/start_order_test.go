package laboratory

import (
	"context"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

func (f *schedFixture) startAfter(lab, dev string, after ...string) {
	f.t.Helper()
	d := f.device(lab, dev)
	d.Spec.StartAfter = after
	if err := f.c.Update(context.Background(), d); err != nil {
		f.t.Fatal(err)
	}
}

func (f *schedFixture) startOrder(lab, dev string, o *laboratoryv1alpha1.DeviceStartOrder) {
	f.t.Helper()
	d := f.device(lab, dev)
	d.Status.StartOrder = o
	if err := f.c.Status().Update(context.Background(), d); err != nil {
		f.t.Fatal(err)
	}
}

// A held pod takes no slot (else a window full of waiting pods never sends what they wait for) and no startup timeout runs while it
// waits; the timeout then counts from the release.
func TestSchedulerHeldPodTakesNoSlotAndNoTimeout(t *testing.T) {
	cfg := schedCfg()
	cfg.MaxPods = 1
	f := newSchedFixture(t, cfg)
	f.addLab("a", "", nil, "app", "db")
	f.startAfter("a", "app", "db")
	f.tick()
	f.wantStates("a/app=S a/db=Q")
	f.startOrder("a", "app", &laboratoryv1alpha1.DeviceStartOrder{WaitingFor: []string{"db"}, Held: true})
	f.tick()
	f.wantStates("a/app=S a/db=S")
	f.ready("a", "db")
	f.now = f.now.Add(10 * time.Minute)
	f.tick()
	f.wantStates("a/app=S a/db=D")
	released := metav1.NewTime(f.now)
	f.startOrder("a", "app", &laboratoryv1alpha1.DeviceStartOrder{ReleasedAt: &released})
	f.now = f.now.Add(4 * time.Minute)
	f.tick()
	f.wantStates("a/app=S a/db=D")
	f.now = f.now.Add(2 * time.Minute)
	f.tick()
	f.wantStates("a/app=F a/db=D")
}

// A dependency that does not start fails its dependents, the whole chain, with the reason; they stay so when it comes up later.
func TestSchedulerFailsTheDependentsOfAFailedDevice(t *testing.T) {
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "app", "db", "web")
	f.startAfter("a", "app", "db")
	f.startAfter("a", "web", "app")
	f.tick()
	f.startOrder("a", "app", &laboratoryv1alpha1.DeviceStartOrder{WaitingFor: []string{"db"}, Held: true})
	f.startOrder("a", "web", &laboratoryv1alpha1.DeviceStartOrder{WaitingFor: []string{"app"}, Held: true})
	f.now = f.now.Add(6 * time.Minute)
	for range 3 {
		f.tick()
	}
	f.wantStates("a/app=F a/db=F a/web=F")
	for dev, dep := range map[string]string{"app": "db", "web": "app"} {
		got := f.device("a", dev).Status.Scheduling.Failure
		want := "did not start because " + dep + " did not start"
		if got == nil || got.Reason != laboratoryv1alpha1.FailureDependency || got.Dependency != dep || got.Message != want {
			t.Fatalf("%s: failure = %+v", dev, got)
		}
	}
	f.ready("a", "db")
	f.tick()
	f.wantStates("a/app=F a/db=D a/web=F")
	if !dependencyFailed(f.device("a", "app")) {
		t.Fatal("the verdict was dropped")
	}
}

// The reconciler releases a device only when every dependency is ready, marks its pod, and a later pod of it is marked at once.
func TestDeviceStartOrderReleasesAndStaysReleased(t *testing.T) {
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "app", "db")
	f.startAfter("a", "app", "db")
	r := &DeviceReconciler{Client: f.c, NetConfigImage: "node:v1"}
	ctx := context.Background()
	pod := func(name string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns-a", Labels: map[string]string{names.LabelLab: "a", names.LabelDevice: "app"}},
			Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{Name: names.StartWaitInitContainer,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}}}
		f.create(p)
		return p
	}
	reconcile := func() *laboratoryv1alpha1.DeviceStartOrder {
		if err := r.reconcileStartOrder(ctx, f.device("a", "app")); err != nil {
			t.Fatal(err)
		}
		return f.device("a", "app").Status.StartOrder
	}
	released := func(p *corev1.Pod) bool {
		var got corev1.Pod
		if err := f.c.Get(ctx, client.ObjectKeyFromObject(p), &got); err != nil {
			t.Fatal(err)
		}
		return got.Annotations[names.AnnotationStartReleased] == "true"
	}
	first := pod("app-1")
	o := reconcile()
	if o == nil || !o.Held || o.ReleasedAt != nil || !reflect.DeepEqual(o.WaitingFor, []string{"db"}) || released(first) {
		t.Fatalf("waiting: %+v", o)
	}
	f.ready("a", "db")
	o = reconcile()
	if o.ReleasedAt == nil || o.Held || len(o.WaitingFor) != 0 || !released(first) {
		t.Fatalf("released: %+v", o)
	}
	// the dependency goes down, the device restarts: it waits for nothing
	d := f.device("a", "db")
	d.Status.Ready = false
	if err := f.c.Status().Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	second := pod("app-2")
	reconcile()
	if !released(second) {
		t.Fatal("a restarted device waits again")
	}
}

// The wait is the first init container of the pod and only of a device with a start order.
func TestStartWaitInitContainer(t *testing.T) {
	r := &DeviceReconciler{NetConfigImage: "node:v1"}
	spec := corev1.PodSpec{InitContainers: []corev1.Container{{Name: "netconfig"}}}
	r.withStartWait(&laboratoryv1alpha1.Device{}, &spec)
	if len(spec.InitContainers) != 1 || len(spec.Volumes) != 0 {
		t.Fatalf("a device without startAfter changed: %+v", spec)
	}
	r.withStartWait(&laboratoryv1alpha1.Device{Spec: laboratoryv1alpha1.DeviceSpec{StartAfter: []string{"db"}}}, &spec)
	if spec.InitContainers[0].Name != names.StartWaitInitContainer || spec.InitContainers[1].Name != "netconfig" {
		t.Fatalf("init containers: %+v", spec.InitContainers)
	}
	path := spec.Volumes[0].DownwardAPI.Items[0].FieldRef.FieldPath
	if path != "metadata.annotations['"+names.AnnotationStartReleased+"']" {
		t.Fatalf("field path %q", path)
	}
}
