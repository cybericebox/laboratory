//go:build linux

package nodeagent

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

func deviceReconcilerFixture(t *testing.T, conns ...*laboratoryv1alpha1.Connection) (*DevicePortReconciler, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := laboratoryv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: "l-d3", Namespace: "ns", DeletionTimestamp: &now, Finalizers: []string{names.FinalizerOVSCleanup}},
		Spec: laboratoryv1alpha1.DeviceSpec{LabRef: "l", Name: "d3"}}
	objs := []client.Object{dev}
	for _, c := range conns {
		objs = append(objs, c)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
	return &DevicePortReconciler{Client: c, NodeName: "node"}, c
}

func labConnection(name string, devs ...string) *laboratoryv1alpha1.Connection {
	eps := make([]laboratoryv1alpha1.EndpointSpec, 0, len(devs))
	for _, d := range devs {
		eps = append(eps, laboratoryv1alpha1.EndpointSpec{Device: d, Interface: "eth0"})
	}
	return &laboratoryv1alpha1.Connection{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", Labels: map[string]string{names.LabelLab: "l"}, Finalizers: []string{names.FinalizerOVSCleanup}},
		Spec:       laboratoryv1alpha1.ConnectionSpec{LabRef: "l", Endpoints: eps},
	}
}

func deviceFinalizerHeld(t *testing.T, c client.Client) bool {
	t.Helper()
	var got laboratoryv1alpha1.Device
	err := c.Get(context.Background(), types.NamespacedName{Name: "l-d3", Namespace: "ns"}, &got)
	if errors.IsNotFound(err) {
		return false // the fake client drops an object whose last finalizer is gone
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got.Finalizers {
		if f == names.FinalizerOVSCleanup {
			return true
		}
	}
	return false
}

// RemoveDevices on a running lab: the Connections of the devices that stay hold their ovs-cleanup finalizer for as long as they live, and they
// must not keep the removed device (and its pod) waiting.
func TestDeviceDeletionIgnoresLiveConnectionsOfOtherDevices(t *testing.T) {
	r, c := deviceReconcilerFixture(t, labConnection("c1", "d1", "sw"), labConnection("c2", "d2", "sw"))
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "l-d3", Namespace: "ns"}})
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("nothing to wait for: %+v %v", res, err)
	}
	if deviceFinalizerHeld(t, c) {
		t.Fatal("the finalizer must be released")
	}
}

// A Connection that names the device is still retired by the ConnectionReconciler (its ports and flows): the device waits for it.
func TestDeviceDeletionWaitsForItsOwnConnections(t *testing.T) {
	r, c := deviceReconcilerFixture(t, labConnection("c1", "d1", "sw"), labConnection("c3", "sw", "d3"))
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "l-d3", Namespace: "ns"}})
	if err != nil || res.RequeueAfter <= 0 {
		t.Fatalf("must wait for the connection of d3: %+v %v", res, err)
	}
	if !deviceFinalizerHeld(t, c) {
		t.Fatal("the finalizer must stay while a connection of the device still has its cleanup")
	}
	// the connection is retired: its finalizer is gone, the device goes
	var conn laboratoryv1alpha1.Connection
	if err := c.Get(context.Background(), types.NamespacedName{Name: "c3", Namespace: "ns"}, &conn); err != nil {
		t.Fatal(err)
	}
	conn.Finalizers = nil
	if err := c.Update(context.Background(), &conn); err != nil {
		t.Fatal(err)
	}
	if res, err = r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "l-d3", Namespace: "ns"}}); err != nil || res.RequeueAfter != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if deviceFinalizerHeld(t, c) {
		t.Fatal("the finalizer must be released once the device's connections are retired")
	}
}
