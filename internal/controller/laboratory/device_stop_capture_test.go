package laboratory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devicestate"
	"github.com/cybericebox/laboratory/internal/names"
)

type stopRig struct {
	t   *testing.T
	r   *DeviceReconciler
	rec *record.FakeRecorder
	now time.Time
	dev *laboratoryv1alpha1.Device
	pod *corev1.Pod
}

func newStopRig(t *testing.T, stopped bool) *stopRig {
	t.Helper()
	scheme := pruneScheme(t)
	_ = corev1.AddToScheme(scheme)
	dev := &laboratoryv1alpha1.Device{
		ObjectMeta: metav1.ObjectMeta{Name: "lab-web", Namespace: "ns", UID: "dev-u"},
		Spec:       laboratoryv1alpha1.DeviceSpec{Name: "web", LabRef: "lab", Stopped: stopped, State: &laboratoryv1alpha1.DeviceStateSpec{Enabled: true}},
		Status:     laboratoryv1alpha1.DeviceStatus{State: &laboratoryv1alpha1.DeviceStateStatus{Epoch: 0, Incarnation: 1}},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "ns", UID: "pod-u", Annotations: map[string]string{names.AnnotationStateEpoch: "0", names.AnnotationStateIncarnation: "1"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(dev, pod).WithStatusSubresource(&laboratoryv1alpha1.Device{}).Build()
	rig := &stopRig{t: t, rec: record.NewFakeRecorder(10), now: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), dev: dev, pod: pod}
	rig.r = &DeviceReconciler{Client: c, Scheme: scheme, Recorder: rig.rec, Now: func() time.Time { return rig.now }}
	return rig
}

func (s *stopRig) step() (bool, error) {
	s.t.Helper()
	var d laboratoryv1alpha1.Device
	if err := s.r.Get(context.Background(), client.ObjectKeyFromObject(s.dev), &d); err != nil {
		s.t.Fatal(err)
	}
	var p corev1.Pod
	if err := s.r.Get(context.Background(), client.ObjectKeyFromObject(s.pod), &p); err != nil {
		s.t.Fatal(err)
	}
	proceed, _, err := s.r.captureBeforeStop(context.Background(), &d, &p)
	return proceed, err
}

func (s *stopRig) request() *laboratoryv1alpha1.DeviceCaptureRequest {
	s.t.Helper()
	var d laboratoryv1alpha1.Device
	if err := s.r.Get(context.Background(), client.ObjectKeyFromObject(s.dev), &d); err != nil {
		s.t.Fatal(err)
	}
	return d.Spec.State.CaptureRequest
}

// nodeAgent plays the node-agent: it records the result and the guard of the capture on the device and the pod.
func (s *stopRig) nodeAgent(result string, committed bool) {
	s.t.Helper()
	ctx := context.Background()
	req := s.request()
	res := &laboratoryv1alpha1.DeviceCaptureResult{OperationID: req.OperationID, LifecycleRevision: req.LifecycleRevision, PodUID: req.PodUID, PodResourceVersion: req.PodResourceVersion,
		Epoch: req.Epoch, Incarnation: req.Incarnation, NodeAgentEpoch: "boot-a", Result: result, GuardState: "Held", Quiesced: result == "Succeeded", Committed: committed}
	if result == "Failed" {
		res.GuardState, res.Error = "Invalidated", "registry: 500"
	}
	var d laboratoryv1alpha1.Device
	if err := s.r.Get(ctx, client.ObjectKeyFromObject(s.dev), &d); err != nil {
		s.t.Fatal(err)
	}
	d.Status.State.Capture = res
	if err := s.r.Status().Update(ctx, &d); err != nil {
		s.t.Fatal(err)
	}
	var p corev1.Pod
	if err := s.r.Get(ctx, client.ObjectKeyFromObject(s.pod), &p); err != nil {
		s.t.Fatal(err)
	}
	if result == "Succeeded" {
		b, _ := json.Marshal(res)
		p.Annotations[devicestate.CaptureGuardAnnotation] = string(b)
		if err := s.r.Update(ctx, &p); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *stopRig) podGone() bool {
	var p corev1.Pod
	return errors.IsNotFound(s.r.Get(context.Background(), client.ObjectKeyFromObject(s.pod), &p))
}

func (s *stopRig) events() []string {
	var out []string
	for {
		select {
		case e := <-s.rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// The pod of a device that is switched off is deleted only after its state is captured and the capture is committed.
func TestStopCaptureSavesTheStateBeforeThePodIsDeleted(t *testing.T) {
	s := newStopRig(t, true)
	if proceed, err := s.step(); proceed || err != nil {
		t.Fatalf("first step asks for the capture: %v %v", proceed, err)
	}
	req := s.request()
	if req == nil || !strings.HasPrefix(req.OperationID, devicestate.DeviceStopOperationPrefix) || req.PodUID != "pod-u" || req.DeadlineSeconds != int32(defaultStopCaptureTimeout/time.Second) {
		t.Fatalf("request: %+v", req)
	}
	// not captured yet: the pod stays
	if proceed, _ := s.step(); proceed || s.podGone() {
		t.Fatal("the pod went before the capture")
	}
	// captured and held, not committed: the commit is asked for
	s.nodeAgent("Succeeded", false)
	if proceed, _ := s.step(); proceed || s.podGone() {
		t.Fatal("the pod went before the commit")
	}
	if got := s.request().CommitNodeAgentEpoch; got != "boot-a" {
		t.Fatalf("commit not asked for: %q", got)
	}
	// committed: the pod is deleted (the controller does not proceed to its own delete)
	s.nodeAgent("Succeeded", true)
	var p corev1.Pod
	_ = s.r.Get(context.Background(), client.ObjectKeyFromObject(s.pod), &p)
	p.Annotations[devicestate.CaptureGuardAnnotation] = strings.Replace(p.Annotations[devicestate.CaptureGuardAnnotation], `"result":`, `"committed":true,"result":`, 1)
	if err := s.r.Update(context.Background(), &p); err != nil {
		t.Fatal(err)
	}
	if proceed, err := s.step(); proceed || err != nil || !s.podGone() {
		t.Fatalf("committed capture: proceed=%v err=%v gone=%v", proceed, err, s.podGone())
	}
	if ev := s.events(); len(ev) != 0 {
		t.Fatalf("a good stop has no warning: %v", ev)
	}
	// the request is removed once the device has no pod
	var d laboratoryv1alpha1.Device
	_ = s.r.Get(context.Background(), client.ObjectKeyFromObject(s.dev), &d)
	if err := s.r.clearStopCapture(context.Background(), &d); err != nil || s.request() != nil {
		t.Fatalf("the stop request is not cleared: %v %+v", err, s.request())
	}
}

// A capture that fails (a registry that is down) does not keep the device running: it is reported and the stop goes on.
func TestStopCaptureFailureStopsTheDeviceAnyway(t *testing.T) {
	s := newStopRig(t, true)
	_, _ = s.step()
	s.nodeAgent("Failed", false)
	proceed, err := s.step()
	if !proceed || err != nil {
		t.Fatalf("a failed capture must let the stop go on: %v %v", proceed, err)
	}
	ev := s.events()
	if len(ev) != 1 || !strings.Contains(ev[0], "StopCaptureFailed") || !strings.Contains(ev[0], "registry: 500") {
		t.Fatalf("the failure is told: %v", ev)
	}
}

// A node-agent that never answers is waited for a bounded time.
func TestStopCaptureTimesOut(t *testing.T) {
	s := newStopRig(t, true)
	s.r.StopCaptureTimeout = 30 * time.Second
	_, _ = s.step()
	s.now = s.now.Add(30 * time.Second)
	if proceed, _ := s.step(); proceed {
		t.Fatal("given up before the node-agent's own deadline")
	}
	s.now = s.now.Add(stopCaptureGrace + time.Second)
	proceed, err := s.step()
	if !proceed || err != nil {
		t.Fatalf("not given up: %v %v", proceed, err)
	}
	if ev := s.events(); len(ev) != 1 || !strings.Contains(ev[0], "StopCaptureFailed") || !strings.Contains(ev[0], "not done in 30s") {
		t.Fatalf("%v", ev)
	}
}

// What does not apply passes at once: a device that keeps no state, one that is not switched off (a lab stop has its own capture), and the capture of a
// lab stop that is in progress.
func TestStopCaptureAppliesOnlyToAStoppedDeviceWithState(t *testing.T) {
	s := newStopRig(t, false)
	if proceed, err := s.step(); !proceed || err != nil || s.request() != nil {
		t.Fatalf("a running device: %v %v %+v", proceed, err, s.request())
	}
	s = newStopRig(t, true)
	var d laboratoryv1alpha1.Device
	_ = s.r.Get(context.Background(), client.ObjectKeyFromObject(s.dev), &d)
	d.Spec.State.Enabled = false
	_ = s.r.Update(context.Background(), &d)
	if proceed, _ := s.step(); !proceed || s.request() != nil {
		t.Fatal("a device without state persistence")
	}
	s = newStopRig(t, true)
	_ = s.r.Get(context.Background(), client.ObjectKeyFromObject(s.dev), &d)
	d.Spec.State.CaptureRequest = &laboratoryv1alpha1.DeviceCaptureRequest{OperationID: "lab-op", LifecycleRevision: 3, PodUID: "pod-u", PodResourceVersion: "1", DeadlineSeconds: 30}
	_ = s.r.Update(context.Background(), &d)
	if proceed, _ := s.step(); !proceed || s.request().OperationID != "lab-op" {
		t.Fatal("the capture of a lab stop is left alone")
	}
}
