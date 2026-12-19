package laboratory

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodeagent"
)

// A device with state persistence on a node whose node-state says the feature is unavailable shows a warning, and loses it when the node is ready.
func TestDeviceWarnsWhenTheNodeCannotSaveState(t *testing.T) {
	ctx := context.Background()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-1", Annotations: map[string]string{
		names.AnnotationStatePersistence: nodeagent.Unavailable("SNAPSHOT_REGISTRY_UNREACHABLE", "the push socket is not there"),
	}}}
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: "lab-web", Namespace: "ns"}}
	dev.Status.State = &laboratoryv1alpha1.DeviceStateStatus{}
	c := fake.NewClientBuilder().WithScheme(secretScheme(t)).WithObjects(node, dev).WithStatusSubresource(&laboratoryv1alpha1.Device{}).Build()
	r := &DeviceReconciler{Client: c}
	pod := &corev1.Pod{}
	if err := r.reportNodePersistence(ctx, dev, pod); err != nil || dev.Status.State.Warning != "" {
		t.Fatalf("a pod that is not placed says nothing: %v %q", err, dev.Status.State.Warning)
	}
	pod.Spec.NodeName = "w-1"
	if err := r.reportNodePersistence(ctx, dev, pod); err != nil {
		t.Fatal(err)
	}
	w := dev.Status.State.Warning
	if !strings.HasPrefix(w, nodePersistenceWarning) || !strings.Contains(w, "w-1") || !strings.Contains(w, "the push socket is not there") {
		t.Fatalf("warning %q", w)
	}
	// Another warning (a failed snapshot) is not replaced by the node's, and a ready node clears only its own.
	node.Annotations[names.AnnotationStatePersistence] = nodeagent.PreflightReady
	if err := c.Update(ctx, node); err != nil {
		t.Fatal(err)
	}
	if err := r.reportNodePersistence(ctx, dev, pod); err != nil || dev.Status.State.Warning != "" {
		t.Fatalf("a ready node clears the warning: %v %q", err, dev.Status.State.Warning)
	}
	dev.Status.State.Warning = "snapshot failed: no space"
	if err := r.reportNodePersistence(ctx, dev, pod); err != nil || dev.Status.State.Warning != "snapshot failed: no space" {
		t.Fatalf("a foreign warning stays: %v %q", err, dev.Status.State.Warning)
	}
}
