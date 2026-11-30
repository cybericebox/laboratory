package laboratory

import (
	"context"
	"net/netip"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	allocationv1alpha1 "github.com/cybericebox/laboratory/api/allocation/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	poolpkg "github.com/cybericebox/laboratory/pkg/api/pool"
)

func TestClientPoolSizeAndOffsetPerPrefix(t *testing.T) {
	for prefix, want := range map[int]struct{ size, offset uint }{24: {254, 1}, 23: {510, 2}, 22: {1022, 4}} {
		if clientPoolSize(prefix) != want.size || labSubnetOffset(prefix) != want.offset {
			t.Errorf("/%d: size %d offset %d; want %v", prefix, clientPoolSize(prefix), labSubnetOffset(prefix), want)
		}
		if got, ok := clientPrefixFromPoolSize(want.size); !ok || got != prefix {
			t.Errorf("size %d gives /%d, %v", want.size, got, ok)
		}
	}
	if _, ok := clientPrefixFromPoolSize(100); ok {
		t.Error("a size that is no client subnet must not be guessed")
	}
}

// The clients of a /23 take the addresses .2 to .510 (10.8.1.254) of the subnet and never the gateway or the broadcast address; the index
// of an address is read back to the same number.
func TestVPNClientIPRoundTripsOverTheWholeSubnet(t *testing.T) {
	r := &LabGroupClientReconciler{LabBaseNetwork: "10.8.0.0/10"}
	first := netip.MustParseAddr("10.8.0.0")
	for idx, want := range map[uint]string{1: "10.8.0.2/32", 253: "10.8.0.254/32", 254: "10.8.0.255/32", 255: "10.8.1.0/32", 509: "10.8.1.254/32"} {
		got, err := r.vpnClientIP(idx, 23)
		if err != nil || got != want {
			t.Errorf("idx %d: %q, %v; want %s", idx, got, err, want)
			continue
		}
		if back, err := ipToIndex(got, first); err != nil || back != idx {
			t.Errorf("%s reads back as %d, %v; want %d", got, back, err, idx)
		}
	}
	if got, err := r.vpnClientIP(253, 24); err != nil || got != "10.8.0.254/32" {
		t.Errorf("a /24 keeps its last client: %q, %v", got, err)
	}
	if _, err := r.vpnClientIP(254, 24); err == nil {
		t.Error("a /24 has no address for slot 254")
	}
	if _, err := r.vpnClientIP(510, 23); err == nil {
		t.Error("a /23 has no address for slot 510")
	}
	if _, err := ipToIndex("10.8.0.0/32", first); err == nil {
		t.Error("the subnet address is no client")
	}
	if _, err := ipToIndex("10.8.0.2/24", first); err == nil {
		t.Error("only a /32 is a client")
	}
}

func clientPoolFixture(t *testing.T, size uint) *LabGroupReconciler {
	t.Helper()
	s := runtime.NewScheme()
	if err := allocationv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&allocationv1alpha1.Pool{}).Build()
	if size != 0 {
		p := &allocationv1alpha1.Pool{ObjectMeta: metav1.ObjectMeta{Name: names.PoolVPNClients + "-0", Namespace: "g"}, Spec: allocationv1alpha1.PoolSpec{Size: size}}
		if err := c.Create(context.Background(), p); err != nil {
			t.Fatal(err)
		}
	}
	return &LabGroupReconciler{Client: c}
}

// A group keeps the client subnet it was made with: a pool of 254 is a /24 whatever the operator is configured with now, and a group
// without a pool takes the configured one.
func TestGroupClientPrefixIsTheOneOfTheGroupsPool(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		poolSize   uint
		configured int
		want       int
	}{
		"a group made before the setting": {254, 23, 24},
		"a /23 group":                     {510, 24, 23},
		"a new group, default":            {0, 0, 23},
		"a new group, configured":         {0, 22, 22},
	} {
		got, err := groupClientPrefix(ctx, clientPoolFixture(t, tc.poolSize).Client, "g", tc.configured)
		if err != nil || got != tc.want {
			t.Errorf("%s: /%d, %v; want /%d", name, got, err, tc.want)
		}
	}
	if _, err := groupClientPrefix(ctx, clientPoolFixture(t, 77).Client, "g", 23); err == nil {
		t.Error("a pool of an unknown size must be refused, not guessed")
	}
}

// ensurePool of a running /24 group (pools of 254 numbers, lab subnets from 1) leaves them as they are when the operator is /23 now.
func TestEnsurePoolsOfAnExistingGroupKeepThePoolsOfItsClientSubnet(t *testing.T) {
	ctx := context.Background()
	r := clientPoolFixture(t, 254)
	size, err := labSubnetPoolSize("10.128.0.0/9", 24)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ensurePool(ctx, "g", names.PoolLabSubnets, poolpkg.PoolTypeLabSubnets, labSubnetOffset(24), size); err != nil {
		t.Fatal(err)
	}
	prefix, err := groupClientPrefix(ctx, r.Client, "g", 23)
	if err != nil || prefix != 24 {
		t.Fatalf("prefix /%d, %v", prefix, err)
	}
	var p allocationv1alpha1.Pool
	if err := r.Get(ctx, client.ObjectKey{Namespace: "g", Name: names.PoolLabSubnets + "-0"}, &p); err != nil || p.Spec.Offset != 1 || p.Spec.Size != 32767 {
		t.Fatalf("lab-subnets pool %+v %v", p.Spec, err)
	}
}
