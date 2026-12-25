package laboratory

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

// The config of a client routes the whole lab range, whatever the access rules and the labs are: it never has to be taken again when
// a lab starts or a rule changes. A client that no rule admits gets the same range; the VPN pod is what refuses it.
func TestClientConfigRoutesTheWholeRange(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, laboratoryv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "g", Labels: map[string]string{names.LabelGroup: "team"}}}
	group := &laboratoryv1alpha1.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: "team"}}
	group.Status.VPN.PublicKey, group.Status.VPN.Endpoint = "server-key", "vpn.example:51820"
	alice := &laboratoryv1alpha1.LabGroupClient{ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: "g"}, Spec: laboratoryv1alpha1.LabGroupClientSpec{PublicKey: "alice-key"}}
	alice.Status.AssignedIP = "10.128.0.2/32"
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(alice).WithObjects(ns, group, alice).Build()
	// the base is not on its own boundary: the config carries the range it really is
	r := &LabGroupClientReconciler{Client: c, Scheme: scheme, Recorder: record.NewFakeRecorder(10), LabBaseNetwork: "10.130.0.0/9"}
	key := types.NamespacedName{Namespace: "g", Name: "alice"}
	config := func() string {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		var got laboratoryv1alpha1.LabGroupClient
		if err := c.Get(context.Background(), key, &got); err != nil {
			t.Fatal(err)
		}
		return got.Status.Config
	}
	before := config()
	if !strings.Contains(before, "\nAllowedIPs = 10.128.0.0/9\n") {
		t.Fatalf("config of a client without a rule:\n%s", before)
	}
	lab := &laboratoryv1alpha1.Lab{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "g"}}
	lab.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{{Name: "vpn", Kind: laboratoryv1alpha1.GatewayKindVPN}}
	lab.Status.Gateways = []laboratoryv1alpha1.GatewayStatus{{Name: "vpn", Kind: laboratoryv1alpha1.GatewayKindVPN, CIDR: "10.128.2.0/24"}}
	policy := &laboratoryv1alpha1.LabGroupAccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: names.LabGroupAccessPolicyName, Namespace: "g"},
		Spec: laboratoryv1alpha1.LabGroupAccessPolicySpec{Rules: []laboratoryv1alpha1.LabGroupAccessRule{
			{Action: laboratoryv1alpha1.LabGroupAccessAllow, ClientNames: []string{"alice"}, LabNames: []string{"web"}, GatewayNames: []string{"vpn"}},
		}}}
	for _, err := range []error{c.Create(context.Background(), lab), c.Create(context.Background(), policy)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if after := config(); after != before {
		t.Fatalf("the config changed with a lab and a rule:\n%s\n%s", before, after)
	}
}
