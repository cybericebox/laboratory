package laboratory

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

func mutableFixture(t *testing.T, device *laboratoryv1alpha1.Device) (*LabReconciler, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := laboratoryv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(device).WithStatusSubresource(&laboratoryv1alpha1.Device{}).Build()
	return &LabReconciler{Client: c, Scheme: scheme}, c
}

func tmplOf(image string) laboratoryv1alpha1.DeviceTemplate {
	return laboratoryv1alpha1.DeviceTemplate{Name: "web", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: image}
}

func TestTemplateHashIgnoresStopped(t *testing.T) {
	a, b := tmplOf("nginx:1"), tmplOf("nginx:1")
	b.Stopped = true
	if templateHash(a) != templateHash(b) {
		t.Error("switching a device off or on must not replace it")
	}
	for name, mod := range map[string]func(*laboratoryv1alpha1.DeviceTemplate){
		"image":    func(d *laboratoryv1alpha1.DeviceTemplate) { d.Image = "nginx:2" },
		"revision": func(d *laboratoryv1alpha1.DeviceTemplate) { d.Revision = 1 },
		"profile":  func(d *laboratoryv1alpha1.DeviceTemplate) { d.Profile = laboratoryv1alpha1.DeviceProfileMicroVM },
		"service": func(d *laboratoryv1alpha1.DeviceTemplate) {
			d.Service = &laboratoryv1alpha1.DeviceService{Command: []string{"/x"}}
		},
	} {
		c := tmplOf("nginx:1")
		mod(&c)
		if templateHash(c) == templateHash(a) {
			t.Errorf("a changed %s must change the hash", name)
		}
	}
}

func TestReconcileTemplate(t *testing.T) {
	ctx := context.Background()
	tmpl := tmplOf("nginx:1")
	dev := func() *laboratoryv1alpha1.Device {
		return &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: "lab-web", Namespace: "ns"},
			Spec: laboratoryv1alpha1.DeviceSpec{LabRef: "lab", Name: "web", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "nginx:1"}}
	}
	get := func(c client.Client) (*laboratoryv1alpha1.Device, error) {
		var d laboratoryv1alpha1.Device
		err := c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "lab-web"}, &d)
		return &d, err
	}

	t.Run("a device made before takes the hash and is kept", func(t *testing.T) {
		r, c := mutableFixture(t, dev())
		d, _ := get(c)
		if err := r.reconcileTemplate(ctx, tmpl, d); err != nil {
			t.Fatal(err)
		}
		got, err := get(c)
		if err != nil || got.Annotations[names.AnnotationTemplateHash] != templateHash(tmpl) {
			t.Fatalf("hash not recorded: %v %v", got, err)
		}
	})
	t.Run("the same template changes nothing", func(t *testing.T) {
		d := dev()
		d.Annotations = map[string]string{names.AnnotationTemplateHash: templateHash(tmpl)}
		r, c := mutableFixture(t, d)
		cur, _ := get(c)
		before := cur.ResourceVersion
		if err := r.reconcileTemplate(ctx, tmpl, cur); err != nil {
			t.Fatal(err)
		}
		after, _ := get(c)
		if after.ResourceVersion != before {
			t.Error("an unchanged device must not be written")
		}
	})
	t.Run("a changed template deletes the device", func(t *testing.T) {
		d := dev()
		d.Annotations = map[string]string{names.AnnotationTemplateHash: templateHash(tmpl)}
		r, c := mutableFixture(t, d)
		cur, _ := get(c)
		next := tmplOf("nginx:2")
		if err := r.reconcileTemplate(ctx, next, cur); err != nil {
			t.Fatal(err)
		}
		if _, err := get(c); err == nil {
			t.Error("the device of the old template must be deleted")
		}
	})
	t.Run("stopped is copied both ways and never replaces", func(t *testing.T) {
		d := dev()
		d.Annotations = map[string]string{names.AnnotationTemplateHash: templateHash(tmpl)}
		r, c := mutableFixture(t, d)
		off := tmpl
		off.Stopped = true
		cur, _ := get(c)
		if err := r.reconcileTemplate(ctx, off, cur); err != nil {
			t.Fatal(err)
		}
		if got, err := get(c); err != nil || !got.Spec.Stopped {
			t.Fatalf("stopped not copied: %v %v", got, err)
		}
		cur, _ = get(c)
		if err := r.reconcileTemplate(ctx, tmpl, cur); err != nil {
			t.Fatal(err)
		}
		if got, err := get(c); err != nil || got.Spec.Stopped {
			t.Fatalf("started again: %v %v", got, err)
		}
	})
	t.Run("a device going away is left alone", func(t *testing.T) {
		d := dev()
		now := metav1.Now()
		d.DeletionTimestamp, d.Finalizers = &now, []string{"x"}
		r, c := mutableFixture(t, d)
		cur, _ := get(c)
		if err := r.reconcileTemplate(ctx, tmplOf("nginx:2"), cur); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDeviceSuspendedByItsOwnStop(t *testing.T) {
	r := &DeviceReconciler{}
	d := deviceOf("")
	d.Spec.Stopped = true
	if ok, err := r.deviceSuspended(context.Background(), d); err != nil || !ok {
		t.Fatalf("a stopped device is suspended: %v %v", ok, err)
	}
}
