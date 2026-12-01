package laboratory

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// On a real API server: the CRD keeps status.placeholders, the placeholder pod the scheduler builds is a valid pod (owned by the
// cluster-scoped Reservation) and is deleted at once with its UID as precondition.
func TestPlaceholderPodAndStatusOnAnAPIServer(t *testing.T) {
	scheme := pruneScheme(t)
	_ = corev1.AddToScheme(scheme)
	e := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true, BinaryAssetsDirectory: getFirstFoundEnvTestBinaryDir()}
	cfg, err := e.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Stop(); err != nil {
			t.Error(err)
		}
	})
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: phNS}}); err != nil {
		t.Fatal(err)
	}
	r := &lab.Reservation{ObjectMeta: metav1.ObjectMeta{Name: "r1"}, Spec: lab.ReservationSpec{Tenant: "t1", From: metav1.NewTime(time.Now()), To: metav1.NewTime(time.Now().Add(time.Hour)),
		Resources: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2"), corev1.ResourceMemory: resource.MustParse("4Gi")}}}
	if err := c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	s := &Scheduler{Client: c, Config: SchedulerConfig{Placeholders: PlaceholderConfig{Enabled: true, Namespace: phNS, Image: "registry.k8s.io/pause:3.10",
		PriorityClass: "", SchedulerName: "", BlockMemory: 1 << 30}}}
	p := s.placeholderPod(r, amount{cpu: 500, mem: 1 << 30})
	if err := c.Create(ctx, p); err != nil {
		t.Fatalf("the API server refuses the placeholder pod: %v", err)
	}
	r.Status.Placeholders = &lab.ReservationPlaceholders{Desired: 4, Bound: 1, Pending: 3}
	r.Status.Conditions = []metav1.Condition{{Type: lab.ReservationConditionPlaceholdersReady, Status: metav1.ConditionFalse, Reason: lab.ReservationReasonPlaceholdersStarting,
		LastTransitionTime: metav1.Now(), Message: "3 of 4 placeholders wait for a node"}}
	if err := c.Status().Update(ctx, r); err != nil {
		t.Fatal(err)
	}
	var got lab.Reservation
	if err := c.Get(ctx, client.ObjectKeyFromObject(r), &got); err != nil || got.Status.Placeholders == nil || got.Status.Placeholders.Pending != 3 || len(got.Status.Conditions) != 1 {
		t.Fatalf("status = %+v (%v)", got.Status, err)
	}
	if err := s.deletePlaceholder(ctx, p); err != nil {
		t.Fatal(err)
	}
	var gone corev1.Pod
	if err := c.Get(ctx, client.ObjectKeyFromObject(p), &gone); !apierrors.IsNotFound(err) && (err != nil || gone.DeletionTimestamp == nil) {
		t.Fatalf("the pod is still there: %v", err)
	}
}
