package laboratory

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

func pubKeyGroup(name, published string, age time.Duration) *api.LabGroup {
	g := &api.LabGroup{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name),
		CreationTimestamp: metav1.NewTime(time.Unix(1_700_000_000, 0).Add(-age))}}
	g.Status.VPN.PublicKey = published
	return g
}

func pubKeyReconciler(t *testing.T, indexed bool, groups ...*api.LabGroup) *LabGroupReconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = api.AddToScheme(scheme)
	b := fake.NewClientBuilder().WithScheme(scheme)
	if indexed {
		b = b.WithIndex(&api.LabGroup{}, indexLabGroupPubKey, labGroupPubKeyIndex)
	}
	for _, g := range groups {
		b = b.WithObjects(g)
	}
	return &LabGroupReconciler{Client: b.Build(), pubKeyIndexed: indexed}
}

// Workers that reconcile different groups with the same key at the same time: exactly one of them gets the key.
func TestClaimPubKeyParallelExactlyOneWins(t *testing.T) {
	const n = 32
	var groups []*api.LabGroup
	for i := 0; i < n; i++ {
		groups = append(groups, pubKeyGroup(fmt.Sprintf("g%02d", i), "", 0))
	}
	r := pubKeyReconciler(t, true, groups...)
	var wg sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	start := make(chan struct{})
	for _, g := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			dup, err := r.claimPubKey(context.Background(), g, "same-key")
			if err != nil {
				t.Error(err)
				return
			}
			if dup == "" {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners != 1 {
		t.Fatalf("%d groups got the same routing key, want exactly 1", winners)
	}
}

// The winner asking again keeps the key; a group that published the key before this process started holds it against a newcomer.
func TestClaimPubKeyIdempotentAndPublishedWins(t *testing.T) {
	a, b := pubKeyGroup("a", "", 0), pubKeyGroup("b", "", 0)
	r := pubKeyReconciler(t, true, a, b)
	for i := 0; i < 3; i++ {
		if dup, err := r.claimPubKey(context.Background(), a, "k"); err != nil || dup != "" {
			t.Fatalf("the holder must keep its key: %q %v", dup, err)
		}
	}
	if dup, _ := r.claimPubKey(context.Background(), b, "k"); dup != "a" {
		t.Fatalf("b must be refused for a's key, got %q", dup)
	}
	pub := pubKeyGroup("pub", "old", 0)
	r2 := pubKeyReconciler(t, true, pub, pubKeyGroup("new", "", 0))
	if dup, _ := r2.claimPubKey(context.Background(), pubKeyGroup("new", "", 0), "old"); dup != "pub" {
		t.Fatalf("a published key is held by its group, got %q", dup)
	}
}

// Two groups that both already publish a key (an older race): the older one keeps it, whichever is looked at first.
func TestClaimPubKeyBothPublishedOlderWins(t *testing.T) {
	older, newer := pubKeyGroup("z-older", "k", time.Hour), pubKeyGroup("a-newer", "k", time.Minute)
	for _, first := range []string{"older", "newer"} {
		r := pubKeyReconciler(t, true, older.DeepCopy(), newer.DeepCopy())
		got := map[string]string{}
		order := []*api.LabGroup{older, newer}
		if first == "newer" {
			order = []*api.LabGroup{newer, older}
		}
		for _, g := range order {
			got[g.Name], _ = r.claimPubKey(context.Background(), g, "k")
		}
		if got["z-older"] != "" || got["a-newer"] != "z-older" {
			t.Fatalf("order %s: %+v", first, got)
		}
	}
}

// A released key can be taken again; a claim of a group that vanished does not block the key; without the index the answer is the same.
func TestClaimPubKeyReleaseAndStale(t *testing.T) {
	for _, indexed := range []bool{true, false} {
		a, b := pubKeyGroup("a", "", 0), pubKeyGroup("b", "", 0)
		r := pubKeyReconciler(t, indexed, a, b)
		if dup, _ := r.claimPubKey(context.Background(), a, "k"); dup != "" {
			t.Fatal("a must win")
		}
		r.releasePubKey("a")
		if dup, _ := r.claimPubKey(context.Background(), b, "k"); dup != "" {
			t.Fatalf("a released: b must win, got %q", dup)
		}
		// b vanishes without a release
		if err := r.Delete(context.Background(), b); err != nil {
			t.Fatal(err)
		}
		// b's claim is held by a group that no longer exists (a different object with the same name would not hold it either)
		a2 := pubKeyGroup("b", "", 0)
		a2.UID = "other-uid"
		if err := r.Create(context.Background(), a2); client.IgnoreAlreadyExists(err) != nil {
			t.Fatal(err)
		}
		if dup, err := r.claimPubKey(context.Background(), a, "k"); err != nil || dup != "" {
			t.Fatalf("stale claim of a vanished group blocks the key: %q %v", dup, err)
		}
	}
}
