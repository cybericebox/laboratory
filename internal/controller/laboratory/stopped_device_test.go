package laboratory

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// A connection to a switched-off device cannot be wired: its switch is ready without it, and waits for it again once it is on.
func TestSwitchDoesNotWaitForASwitchedOffDevice(t *testing.T) {
	ctx := context.Background()
	f := newSchedFixture(t, schedCfg())
	ends := []laboratoryv1alpha1.EndpointSpec{{Device: "pc", Interface: "eth0"}, {Device: "sw", Interface: "p1"}}
	lab := &laboratoryv1alpha1.Lab{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns-a"}, Spec: laboratoryv1alpha1.LabSpec{
		Devices: []laboratoryv1alpha1.DeviceTemplate{{Name: "pc", Type: laboratoryv1alpha1.DeviceTypeContainer, Stopped: true},
			{Name: "sw", Type: laboratoryv1alpha1.DeviceTypeUnmanagedSwitch}},
		Connections: []laboratoryv1alpha1.ConnectionTemplate{{Endpoints: ends}},
	}}
	f.createPlain(lab)
	f.createPlain(&laboratoryv1alpha1.Connection{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns-a"},
		Spec: laboratoryv1alpha1.ConnectionSpec{LabRef: "a", Endpoints: ends}})
	vni := uint(7)
	sw := &laboratoryv1alpha1.Device{Spec: laboratoryv1alpha1.DeviceSpec{LabRef: "a", Name: "sw"}, Status: laboratoryv1alpha1.DeviceStatus{VNI: &vni}}
	sw.Namespace = "ns-a"
	r := &DeviceReconciler{Client: f.c}
	ready := func() bool {
		got, err := r.switchReady(ctx, sw)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if !ready() || !cabledToSwitchedOff(lab, ends) {
		t.Fatal("the switch waits for a switched-off device")
	}
	lab.Spec.Devices[0].Stopped = false
	if err := f.c.Update(ctx, lab); err != nil {
		t.Fatal(err)
	}
	if ready() || cabledToSwitchedOff(lab, ends) {
		t.Fatal("switched on, the switch does not wait for its connection")
	}
}

// switchDevice switches a device of the fixture off or on, as the lab controller writes it: on the lab and on the Device.
func (f *schedFixture) switchDevice(lab, dev string, off bool) {
	f.t.Helper()
	ctx := context.Background()
	var l laboratoryv1alpha1.Lab
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "ns-" + lab, Name: lab}, &l); err != nil {
		f.t.Fatal(err)
	}
	for i := range l.Spec.Devices {
		if l.Spec.Devices[i].Name == dev {
			l.Spec.Devices[i].Stopped = off
		}
	}
	if err := f.c.Update(ctx, &l); err != nil {
		f.t.Fatal(err)
	}
	d := f.device(lab, dev)
	d.Spec.Stopped = off
	if err := f.c.Update(ctx, d); err != nil {
		f.t.Fatal(err)
	}
}

// A switched-off device is not sent, holds no slot, never fails for having no pod, and a group that waits for its group does not
// wait for it. Switched on it takes its turn in the queue.
func TestSchedulerLeavesASwitchedOffDeviceAlone(t *testing.T) {
	cfg := schedCfg()
	cfg.MaxPods = 1
	f := newSchedFixture(t, cfg)
	f.addLab("a", "g1", nil, "off", "on")
	f.addLab("b", "g2", []string{"g1"}, "p")
	f.switchDevice("a", "off", true)
	f.tick()
	f.wantStates("a/off=Q a/on=S b/p=Q") // the only slot went to the device that is on
	f.ready("a", "on")
	f.tick()
	f.tick()
	f.wantStates("a/off=Q a/on=D b/p=S") // g1 is complete without it
	f.now = f.now.Add(10 * time.Minute)
	f.tick()
	if got := f.device("a", "off").Status.Scheduling; got.State != laboratoryv1alpha1.PodQueued || got.Failure != nil {
		t.Fatalf("a switched-off device: %+v", got)
	}
	// b/p failed by then and freed the slot; switched on, the device is sent by the queue
	f.switchDevice("a", "off", false)
	f.tick()
	if got := f.device("a", "off").Status.Scheduling; got.State != laboratoryv1alpha1.PodStarting || got.DispatchedAt == nil {
		t.Fatalf("switched on: %+v", got)
	}
}

// A device switched off while it starts gives its slot back at once.
func TestSchedulerTakesBackADeviceSwitchedOffWhileStarting(t *testing.T) {
	cfg := schedCfg()
	cfg.MaxPods = 1
	f := newSchedFixture(t, cfg)
	f.addLab("a", "g1", nil, "first", "second")
	f.tick()
	f.wantStates("a/first=S a/second=Q")
	f.switchDevice("a", "first", true)
	f.tick()
	f.tick()
	f.wantStates("a/first=Q a/second=S")
}

// A device switched off from the start gets no workload and is recorded as queued, so switched on it waits for the scheduler.
func TestSwitchedOffDeviceWaitsForTheSchedulerWhenSwitchedOn(t *testing.T) {
	ctx := context.Background()
	f := newSchedFixture(t, schedCfg())
	f.addLab("a", "", nil, "off")
	f.switchDevice("a", "off", true)
	d := f.device("a", "off")
	d.Status.Scheduling = nil
	if err := f.c.Status().Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	r := &DeviceReconciler{Client: f.c, Scheme: f.c.Scheme(), Scheduled: true}
	reconcile := func() {
		if _, err := r.reconcileWorkload(ctx, f.device("a", "off")); err != nil {
			t.Fatal(err)
		}
	}
	workloads := func() []appsv1.Deployment {
		var list appsv1.DeploymentList
		if err := f.c.List(ctx, &list, client.InNamespace("ns-a")); err != nil {
			t.Fatal(err)
		}
		return list.Items
	}
	reconcile()
	reconcile()
	if got := f.device("a", "off").Status.Scheduling; got == nil || got.State != laboratoryv1alpha1.PodQueued || len(workloads()) != 0 {
		t.Fatalf("off: %+v, %d workloads", got, len(workloads()))
	}
	f.switchDevice("a", "off", false)
	reconcile()
	if len(workloads()) != 0 {
		t.Fatal("switched on, it started without the scheduler")
	}
	f.tick()
	reconcile()
	if w := workloads(); len(w) != 1 || *w[0].Spec.Replicas != 1 {
		t.Fatalf("after dispatch: %v", w)
	}
}
