package laboratory

import (
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// labGroupReconciles is how many reconciles the LabGroup controller has run so far (the controller-runtime counter).
func labGroupReconciles() float64 {
	families, err := metrics.Registry.Gather()
	Expect(err).NotTo(HaveOccurred())
	total := 0.0
	for _, f := range families {
		if f.GetName() != "controller_runtime_reconcile_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "controller" && l.GetValue() == "labgroup" {
					total += m.GetCounter().GetValue()
				}
			}
		}
	}
	return total
}

var _ = Describe("LabGroup workers", func() {
	// Several workers run at once: groups that name the same keypair Secret race for one routing key, and exactly one keeps it.
	It("gives one routing key to exactly one of the groups that share it", func() {
		const key = "shared-routing-key"
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "shared-keypair", Namespace: "default"},
			Data: map[string][]byte{"publicKey": []byte(key), "privateKey": []byte("x")}})).To(Succeed())
		const n = 6
		for i := 0; i < n; i++ {
			g := &laboratoryv1alpha1.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("dupkey-%d", i)}}
			g.Spec.VPN.KeypairSecretRef = &corev1.SecretReference{Name: "shared-keypair", Namespace: "default"}
			Expect(k8sClient.Create(ctx, g)).To(Succeed())
		}
		holders := func() (held, failed int) {
			for i := 0; i < n; i++ {
				var lg laboratoryv1alpha1.LabGroup
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fmt.Sprintf("dupkey-%d", i)}, &lg)).To(Succeed())
				switch {
				case lg.Status.VPN.PublicKey == key:
					held++
				case lg.Status.Phase == laboratoryv1alpha1.PhaseFailed:
					failed++
				}
			}
			return
		}
		Eventually(func() int { h, f := holders(); return h + f }, 30*time.Second, 250*time.Millisecond).Should(Equal(n))
		Consistently(func() int { h, _ := holders(); return h }, 3*time.Second, 250*time.Millisecond).Should(Equal(1))
	})

	// How many reconciles a new group costs (printed; compare before and after a change of the watch).
	It("reports the reconciles of new groups", func() {
		const n = 8
		before := labGroupReconciles()
		for i := 0; i < n; i++ {
			Expect(k8sClient.Create(ctx, &laboratoryv1alpha1.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("count-%d", i)}})).To(Succeed())
		}
		Eventually(func(g Gomega) {
			for i := 0; i < n; i++ {
				var lg laboratoryv1alpha1.LabGroup
				g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: fmt.Sprintf("count-%d", i)}, &lg)).To(Succeed())
				g.Expect(lg.Status.Phase).To(Equal(laboratoryv1alpha1.PhaseReady))
			}
		}, 30*time.Second, 250*time.Millisecond).Should(Succeed())
		time.Sleep(3 * time.Second)
		fmt.Printf("MEASURE labgroup reconciles for %d new groups: %.0f\n", n, labGroupReconciles()-before)
	})
})
