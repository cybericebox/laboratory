package laboratory

import (
	"context"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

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

// A dependency that does not start fails its dependents, the whole chain, with the first cause; when it comes up after all they are
// taken back and go on: a sent one waits in its pod, one that was not sent is queued again.
func TestSchedulerFailsTheDependentsOfAFailedDevice(t *testing.T) {
	cfg := schedCfg()
	cfg.MaxPods = 2
	f := newSchedFixture(t, cfg)
	f.addLab("a", "", nil, "app", "db", "web")
	f.startAfter("a", "app", "db")
	f.startAfter("a", "web", "app")
	f.tick()
	f.wantStates("a/app=S a/db=S a/web=Q")
	f.startOrder("a", "app", &laboratoryv1alpha1.DeviceStartOrder{WaitingFor: []string{"db"}, Held: true})
	f.now = f.now.Add(6 * time.Minute)
	for range 3 {
		f.tick()
	}
	f.wantStates("a/app=F a/db=F a/web=F")
	for _, dev := range []string{"app", "web"} {
		got := f.device("a", dev).Status.Scheduling.Failure
		if got == nil || got.Reason != laboratoryv1alpha1.FailureDependency || got.Dependency != "db" || got.Message != "did not start because db did not start" {
			t.Fatalf("%s: failure = %+v", dev, got)
		}
	}
	f.ready("a", "db")
	for range 3 {
		f.tick()
	}
	f.wantStates("a/app=S a/db=D a/web=S")
	if got := f.device("a", "app").Status.Scheduling.Failure; got != nil {
		t.Fatalf("the verdict stayed: %+v", got)
	}
}

// A dependency that is switched off is named at once, as a failed one is; switched on and ready, its dependents go on.
func TestSchedulerNamesASwitchedOffDependency(t *testing.T) {
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "db", "web")
	f.startAfter("a", "web", "db")
	stopped := func(on bool) {
		d := f.device("a", "db")
		d.Spec.Stopped = on
		if err := f.c.Update(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	stopped(true)
	f.ready("a", "db") // the Ready of before the stop says nothing
	f.tick()
	got := f.device("a", "web").Status.Scheduling
	if got.State != laboratoryv1alpha1.PodFailed || got.Failure.Reason != laboratoryv1alpha1.FailureDependency || got.Failure.Dependency != "db" {
		t.Fatalf("web: %+v", got)
	}
	stopped(false)
	f.tick()
	f.tick()
	if got := f.device("a", "web").Status.Scheduling; got.State != laboratoryv1alpha1.PodStarting || got.Failure != nil {
		t.Fatalf("web after db is on again: %+v", got)
	}
}

// A withdrawn gang and a suspended group start over: the release of the start before is dropped.
func TestDeviceStartOrderStartsOverAfterWithdrawalAndSuspension(t *testing.T) {
	ctx := context.Background()
	released := func() *laboratoryv1alpha1.DeviceStartOrder {
		now := metav1.Now()
		return &laboratoryv1alpha1.DeviceStartOrder{ReleasedAt: &now}
	}
	for name, startOver := range map[string]func(f *schedFixture, r *DeviceReconciler){
		"withdrawn": func(f *schedFixture, r *DeviceReconciler) {
			r.Scheduled = true
			d := f.device("a", "app")
			d.Status.Scheduling = &laboratoryv1alpha1.PodSchedule{State: laboratoryv1alpha1.PodQueued, Withdrawals: 1}
			if err := f.c.Status().Update(ctx, d); err != nil {
				t.Fatal(err)
			}
		},
		"suspended": func(f *schedFixture, _ *DeviceReconciler) {
			f.createPlain(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-a", Labels: map[string]string{names.LabelGroup: "team"}}})
			f.createPlain(&laboratoryv1alpha1.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: "team"}, Spec: laboratoryv1alpha1.LabGroupSpec{Suspended: true}})
		},
	} {
		f := newSchedFixture(t, schedCfg())
		f.addLab("a", "", nil, "app", "db")
		f.startAfter("a", "app", "db")
		f.startOrder("a", "app", released())
		r := &DeviceReconciler{Client: f.c, NetConfigImage: "node:v1"}
		if err := r.reconcileStartOrder(ctx, f.device("a", "app")); err != nil {
			t.Fatal(err)
		}
		if f.device("a", "app").Status.StartOrder.ReleasedAt == nil {
			t.Fatalf("%s: released device lost its release with nothing to start over", name)
		}
		startOver(f, r)
		if err := r.reconcileStartOrder(ctx, f.device("a", "app")); err != nil {
			t.Fatal(err)
		}
		if got := f.device("a", "app").Status.StartOrder; got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A released device that is replaced on a live lab is released again at once: the order is for the start of the whole lab.
func TestReplacedDeviceStaysReleased(t *testing.T) {
	ctx := context.Background()
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "app", "db")
	old := laboratoryv1alpha1.DeviceTemplate{Name: "app", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "one", StartAfter: []string{"db"}}
	next := old
	next.Image = "two"
	d := f.device("a", "app")
	d.Spec.StartAfter, d.Annotations = old.StartAfter, map[string]string{names.AnnotationTemplateHash: templateHash(old)}
	if err := f.c.Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	f.startOrder("a", "app", &laboratoryv1alpha1.DeviceStartOrder{ReleasedAt: &now})
	r := &LabReconciler{Client: f.c}
	var lab laboratoryv1alpha1.Lab
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "ns-a", Name: "a"}, &lab); err != nil {
		t.Fatal(err)
	}
	if err := r.rememberReleased(ctx, &lab, next, f.device("a", "app")); err != nil {
		t.Fatal(err)
	}
	// the old device is not the new one: nothing is released or forgotten yet
	if err := r.releaseReplaced(ctx, &lab, next, f.device("a", "app")); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lab.Status.StartReleased, []string{"app"}) {
		t.Fatalf("remembered %v", lab.Status.StartReleased)
	}
	made := f.device("a", "app")
	made.Annotations[names.AnnotationTemplateHash] = templateHash(next)
	if err := f.c.Update(ctx, made); err != nil {
		t.Fatal(err)
	}
	f.startOrder("a", "app", nil)
	if err := r.releaseReplaced(ctx, &lab, next, f.device("a", "app")); err != nil {
		t.Fatal(err)
	}
	if !startReleased(f.device("a", "app")) || len(lab.Status.StartReleased) != 0 {
		t.Fatalf("new device %+v, list %v", f.device("a", "app").Status.StartOrder, lab.Status.StartReleased)
	}
}

// A stale cache does not release: the release is confirmed against the API server. The events that move a waiting device reach it.
func TestDeviceStartOrderConfirmsAndIsMovedByEvents(t *testing.T) {
	ctx := context.Background()
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "app", "db")
	f.startAfter("a", "app", "db")
	live := newSchedFixture(t, schedCfg()) // the API server: db is not ready there
	live.addLab("a", "", nil, "app", "db")
	f.ready("a", "db")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app-1", Namespace: "ns-a", Labels: map[string]string{names.LabelLab: "a", names.LabelDevice: "app"}},
		Spec: corev1.PodSpec{InitContainers: []corev1.Container{{Name: names.StartWaitInitContainer}}}}
	f.create(pod)
	r := &DeviceReconciler{Client: f.c, Reader: live.c, NetConfigImage: "node:v1"}
	if err := r.reconcileStartOrder(ctx, f.device("a", "app")); err != nil {
		t.Fatal(err)
	}
	if o := f.device("a", "app").Status.StartOrder; o.ReleasedAt != nil || !reflect.DeepEqual(o.WaitingFor, []string{"db"}) {
		t.Fatalf("released on a stale Ready: %+v", o)
	}
	if got := r.devicesAfterDependency(ctx, f.device("a", "db")); len(got) != 1 || got[0].Name != "a-app" {
		t.Fatalf("dependents of db: %v", got)
	}
	up := f.device("a", "db")
	down := up.DeepCopy()
	down.Status.Ready = false
	if !dependencyMoved().Update(event.UpdateEvent{ObjectOld: down, ObjectNew: up}) || dependencyMoved().Update(event.UpdateEvent{ObjectOld: up, ObjectNew: up}) {
		t.Fatal("the predicate passes changes of up/down only")
	}
	if len(devicesForStartWaitPod(ctx, pod)) == 0 || devicesForStartWaitPod(ctx, &corev1.Pod{}) != nil {
		t.Fatal("pod mapping")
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
