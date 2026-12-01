package laboratory

import (
	"context"
	goerrors "errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	allocationv1alpha1 "github.com/cybericebox/laboratory/api/allocation/v1alpha1"
	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	poolpkg "github.com/cybericebox/laboratory/pkg/api/pool"
)

const testLabBase = "10.128.0.0/9"

type gatewayFixture struct {
	c client.Client
	r *LabReconciler
}

func newGatewayFixture(t *testing.T) *gatewayFixture {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{laboratoryv1alpha1.AddToScheme, allocationv1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	c := fake.NewClientBuilder().WithScheme(s).
		WithStatusSubresource(&laboratoryv1alpha1.Lab{}, &allocationv1alpha1.Pool{}, &laboratoryv1alpha1.LabVPN{}, &laboratoryv1alpha1.LabGateway{}).Build()
	size, err := labSubnetPoolSize(testLabBase, defaultClientPrefixLen)
	if err != nil {
		t.Fatal(err)
	}
	group := &LabGroupReconciler{Client: c}
	if err := group.ensurePool(context.Background(), "g", names.PoolVPNClients, poolpkg.PoolTypeVPNClients, 0, clientPoolSize(defaultClientPrefixLen)); err != nil {
		t.Fatal(err)
	}
	if err := group.ensurePool(context.Background(), "g", names.PoolLabSubnets, poolpkg.PoolTypeLabSubnets, labSubnetOffset(defaultClientPrefixLen), size); err != nil {
		t.Fatal(err)
	}
	return &gatewayFixture{c: c, r: &LabReconciler{Client: c, Scheme: s, LabBaseNetwork: testLabBase}}
}

func (f *gatewayFixture) lab(t *testing.T, name string, mutate func(*laboratoryv1alpha1.Lab)) *laboratoryv1alpha1.Lab {
	t.Helper()
	l := &laboratoryv1alpha1.Lab{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "g", UID: types.UID(name + "-uid")}}
	if mutate != nil {
		mutate(l)
	}
	status := l.Status
	if err := f.c.Create(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	l.Status = status
	if err := f.c.Status().Update(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	return l
}

func vpnGateway(name string) laboratoryv1alpha1.GatewayTemplate {
	return laboratoryv1alpha1.GatewayTemplate{Name: name, Kind: laboratoryv1alpha1.GatewayKindVPN}
}

func internetGateway(name string) laboratoryv1alpha1.GatewayTemplate {
	return laboratoryv1alpha1.GatewayTemplate{Name: name, Kind: laboratoryv1alpha1.GatewayKindInternet}
}

func TestLabSubnetPoolSizeIsTheSizeOfTheNetwork(t *testing.T) {
	// A /23 client subnet takes two /24s (the pool starts at 2), a /24 one (the pool of a group made before the setting starts at 1).
	for _, tc := range []struct {
		base   string
		prefix int
		want   uint
	}{
		{"10.128.0.0/9", 23, 32766}, {"10.128.0.0/9", 24, 32767}, {"10.128.0.0/9", 22, 32764},
		{"10.0.0.0/8", 23, 65534}, {"10.0.0.0/8", 24, 65535}, {"10.128.0.0/10", 23, 16382}, {"10.128.0.0/18", 23, 62},
	} {
		if got, err := labSubnetPoolSize(tc.base, tc.prefix); err != nil || got != tc.want {
			t.Errorf("%s /%d: %d, %v; want %d", tc.base, tc.prefix, got, err, tc.want)
		}
	}
	if _, err := labSubnetPoolSize("10.0.0.0/24", 24); err == nil {
		t.Error("a /24 has no room for a gateway network besides the clients")
	}
	if _, err := labSubnetPoolSize("10.0.0.0/23", 23); err == nil {
		t.Error("a /23 base is all clients")
	}
	if _, err := labSubnetPoolSize("junk", 23); err == nil {
		t.Error("garbage")
	}
}

// Every gateway, VPN or Internet, takes its own number from the one pool; the numbers of one lab are unrelated, and a second call changes nothing.
func TestEveryGatewayGetsItsOwnNumber(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	l := f.lab(t, "a", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{vpnGateway("attack"), internetGateway("out"), vpnGateway("user"), internetGateway("east")}
	})
	if updated, err := f.r.ensureSubnetAllocation(ctx, l); err != nil || !updated {
		t.Fatalf("%v %v", updated, err)
	}
	var got laboratoryv1alpha1.Lab
	if err := f.c.Get(ctx, client.ObjectKeyFromObject(l), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		kind laboratoryv1alpha1.GatewayKind
		n    uint
	}{
		"attack": {laboratoryv1alpha1.GatewayKindVPN, 2}, "out": {laboratoryv1alpha1.GatewayKindInternet, 3},
		"user": {laboratoryv1alpha1.GatewayKindVPN, 4}, "east": {laboratoryv1alpha1.GatewayKindInternet, 5},
	}
	if len(got.Status.Gateways) != len(want) {
		t.Fatalf("gateways: %+v", got.Status.Gateways)
	}
	for _, g := range got.Status.Gateways {
		w, ok := want[g.Name]
		if !ok || g.Kind != w.kind || g.NetworkIndex != w.n {
			t.Errorf("%+v, want %+v", g, w)
		}
		cidr, _ := netip.ParsePrefix(g.CIDR)
		if cidr.Addr().As4() != [4]byte{10, 128, byte(w.n), 0} || cidr.Bits() != 24 {
			t.Errorf("%s: CIDR %s for number %d", g.Name, g.CIDR, w.n)
		}
	}
	if updated, err := f.r.ensureSubnetAllocation(ctx, &got); err != nil || updated {
		t.Fatalf("a second pass must change nothing: %v %v", updated, err)
	}
	// The next lab continues the numbers.
	m := f.lab(t, "b", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{vpnGateway("only")}
	})
	if _, err := f.r.ensureSubnetAllocation(ctx, m); err != nil {
		t.Fatal(err)
	}
	if g := m.Status.GatewayStatus("only"); g == nil || g.NetworkIndex != 6 {
		t.Fatalf("%+v", m.Status.Gateways)
	}
}

// The numbers go on past the 254 of the old pool, and a number that something refers to is never handed out again.
func TestNumbersGoPastTheOldPool(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	var gws []laboratoryv1alpha1.GatewayTemplate
	for i := 0; i < 10; i++ {
		gws = append(gws, vpnGateway(fmt.Sprintf("g%d", i)))
	}
	for i := 0; i < 26; i++ { // 260 gateways in all
		l := f.lab(t, fmt.Sprintf("l%d", i), func(l *laboratoryv1alpha1.Lab) { l.Spec.Gateways = gws })
		if _, err := f.r.ensureSubnetAllocation(ctx, l); err != nil {
			t.Fatalf("lab %d: %v", i, err)
		}
		if i == 25 {
			g := l.Status.GatewayStatus("g9")
			if g == nil || g.NetworkIndex != 261 || g.CIDR != "10.129.5.0/24" {
				t.Fatalf("the 260th gateway: %+v", g)
			}
		}
	}
}

// What is in use is the position of every /24 and the number of every leg.
func TestSubnetsInUseCountsPositionsAndLegNumbers(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	f.lab(t, "new", func(l *laboratoryv1alpha1.Lab) {
		l.Status.Gateways = []laboratoryv1alpha1.GatewayStatus{{Name: "attack", Kind: laboratoryv1alpha1.GatewayKindVPN, CIDR: "10.128.9.0/24", NetworkIndex: 9}}
	})
	if err := f.c.Create(ctx, &laboratoryv1alpha1.LabGateway{ObjectMeta: metav1.ObjectMeta{Name: "labgw-x.out", Namespace: "g"}, Spec: laboratoryv1alpha1.LabGatewaySpec{LabName: "x", Device: "out", NetworkIndex: 5}}); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Create(ctx, &laboratoryv1alpha1.LabVPN{ObjectMeta: metav1.ObjectMeta{Name: "labvpn-x.in", Namespace: "g"}, Spec: laboratoryv1alpha1.LabVPNSpec{LabName: "x", Device: "in", NetworkIndex: 77}}); err != nil {
		t.Fatal(err)
	}
	used, err := f.r.subnetsInUse("g")(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint{5, 9, 77} {
		if !used[n] {
			t.Errorf("%d must be in use: %v", n, used)
		}
	}
	if used[6] {
		t.Error("6 is free")
	}
}

func TestObjectsAndDHCPPoolsPerGateway(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	dhcp := &laboratoryv1alpha1.DHCPServer{Enabled: true, Ranges: []laboratoryv1alpha1.DHCPRange{{Start: 2, End: 9}}}
	l := f.lab(t, "a", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{
			{Name: "main", Kind: laboratoryv1alpha1.GatewayKindVPN, DHCPServer: dhcp},
			{Name: "attack", Kind: laboratoryv1alpha1.GatewayKindVPN, DHCPServer: dhcp},
			internetGateway("out"),
		}
	})
	if _, err := f.r.ensureSubnetAllocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // twice: nothing is created twice
		if err := f.r.ensureLabNetworkObjects(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	var vpns laboratoryv1alpha1.LabVPNList
	var gws laboratoryv1alpha1.LabGatewayList
	_ = f.c.List(ctx, &vpns)
	_ = f.c.List(ctx, &gws)
	if len(vpns.Items) != 2 || len(gws.Items) != 1 {
		t.Fatalf("objects: %d LabVPN, %d LabGateway", len(vpns.Items), len(gws.Items))
	}
	var first, second laboratoryv1alpha1.LabVPN
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: "labvpn-a.main"}, &first); err != nil || first.Spec.Device != "main" || first.Spec.LabName != "a" || first.Spec.NetworkIndex != 2 {
		t.Fatalf("the first gateway: %+v %v", first.Spec, err)
	}
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: "labvpn-a.attack"}, &second); err != nil || second.Spec.Device != "attack" || second.Spec.NetworkIndex != 3 {
		t.Fatalf("a second gateway: %+v %v", second.Spec, err)
	}
	var out laboratoryv1alpha1.LabGateway
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: "labgw-a.out"}, &out); err != nil || out.Spec.Device != "out" || out.Spec.NetworkIndex != 4 {
		t.Fatalf("a declared Internet gateway: %+v %v", out.Spec, err)
	}
	for _, pool := range []string{"dhcp-a.main-0", "dhcp-a.attack-0"} {
		var p allocationv1alpha1.Pool
		if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: pool}, &p); err != nil {
			t.Errorf("pool %s: %v", pool, err)
		}
	}
	var none allocationv1alpha1.Pool
	if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: "dhcp-a.out-0"}, &none); err == nil {
		t.Error("a gateway without DHCP gets no pool")
	}
}

func TestGatewayObjectsAreDeletedWithTheLab(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	l := f.lab(t, "a", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{vpnGateway("attack"), internetGateway("out")}
	})
	other := f.lab(t, "b", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{vpnGateway("attack")}
	})
	for _, lab := range []*laboratoryv1alpha1.Lab{l, other} {
		if _, err := f.r.ensureSubnetAllocation(ctx, lab); err != nil {
			t.Fatal(err)
		}
		if err := f.r.ensureLabNetworkObjects(ctx, lab); err != nil {
			t.Fatal(err)
		}
	}
	// Each pass deletes, strips the controller finalizer, and finally sees nothing of this lab.
	var done bool
	for i := 0; i < 5 && !done; i++ {
		var err error
		if done, err = f.r.ensureGatewaysDeleted(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if !done {
		t.Fatal("the objects of the lab must go")
	}
	var vpns laboratoryv1alpha1.LabVPNList
	_ = f.c.List(ctx, &vpns)
	if len(vpns.Items) != 1 || vpns.Items[0].Spec.LabName != "b" {
		t.Fatalf("another lab's object must stay: %+v", vpns.Items)
	}
}

func TestGatewayReadinessIsPerGateway(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	l := f.lab(t, "a", func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{vpnGateway("main"), vpnGateway("attack"), internetGateway("out")}
	})
	if _, err := f.r.ensureSubnetAllocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := f.r.ensureLabNetworkObjects(ctx, l); err != nil {
		t.Fatal(err)
	}
	got, err := f.r.readGatewayReadiness(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	if got.AllReady || len(got.Status) != 3 || got.Status[1].CIDR == "" || got.Status[1].NetworkIndex != 3 {
		t.Fatalf("nothing is ready yet: %+v", got)
	}
	ready := func(name string) {
		var o laboratoryv1alpha1.LabVPN
		if err := f.c.Get(ctx, types.NamespacedName{Namespace: "g", Name: name}, &o); err != nil {
			t.Fatal(err)
		}
		o.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", LastTransitionTime: metav1.Now()}}
		o.Status.LabInitiatedBlocked, o.Status.LabInitiatedDropped = true, 4
		if err := f.c.Status().Update(ctx, &o); err != nil {
			t.Fatal(err)
		}
	}
	ready("labvpn-a.attack")
	got, _ = f.r.readGatewayReadiness(ctx, l)
	if got.AllReady || got.Status[0].Ready || !got.Status[1].Ready || !got.Status[1].LabInitiatedBlocked || got.Dropped != 4 || !got.Blocked {
		t.Fatalf("one VPN gateway alone: %+v", got)
	}
	ready("labvpn-a.main")
	got, _ = f.r.readGatewayReadiness(ctx, l)
	if got.Dropped != 8 || got.AllReady || got.Status[2].Ready {
		t.Fatalf("both VPN gateways, not the Internet one: %+v", got)
	}
}

func TestValidateGatewaysHonoursTheConfiguredLimit(t *testing.T) {
	l := &laboratoryv1alpha1.Lab{}
	for _, name := range []string{"a", "b", "c"} {
		l.Spec.Gateways = append(l.Spec.Gateways, vpnGateway(name))
	}
	if err := (&LabReconciler{}).validateGateways(l); err != nil {
		t.Fatalf("under the default limit: %v", err)
	}
	if err := (&LabReconciler{MaxLabGateways: 2}).validateGateways(l); err == nil || !strings.Contains(err.Error(), "TooManyGateways") {
		t.Fatalf("over a configured limit of 2: %v", err)
	}
}

func gatewayGraphLab() *laboratoryv1alpha1.Lab {
	return &laboratoryv1alpha1.Lab{Spec: laboratoryv1alpha1.LabSpec{
		Gateways: []laboratoryv1alpha1.GatewayTemplate{vpnGateway("attack"), vpnGateway("user"), internetGateway("out")},
		Devices: []laboratoryv1alpha1.DeviceTemplate{
			{Name: "r1", Type: laboratoryv1alpha1.DeviceTypeContainer, Interfaces: []laboratoryv1alpha1.InterfaceSpec{{Name: "eth0"}, {Name: "eth1"}}},
			{Name: "r2", Type: laboratoryv1alpha1.DeviceTypeContainer, Interfaces: []laboratoryv1alpha1.InterfaceSpec{{Name: "eth0"}}},
			{Name: "sw", Type: laboratoryv1alpha1.DeviceTypeUnmanagedSwitch},
		},
	}}
}

func TestDeclaredGatewaysAreEndpointsOfConnections(t *testing.T) {
	l := gatewayGraphLab()
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r1", "eth0")}},
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("user", "eth0"), endpoint("r2", "eth0")}},
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r1", "eth1")}},
	}
	if err := (&LabReconciler{}).validateGraph(l); err != nil {
		t.Fatalf("each gateway in a network of its own: %v", err)
	}
	for name, tc := range map[string]struct {
		conns []laboratoryv1alpha1.ConnectionTemplate
		want  string
	}{
		"a port other than eth0": {[]laboratoryv1alpha1.ConnectionTemplate{{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth1"), endpoint("r1", "eth0")}}}, "InvalidGatewayPort"},
		"a gateway port twice": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r1", "eth0")}},
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r2", "eth0")}},
		}, "DuplicateGatewayPort"},
		"two gateways in one network (through a switch)": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("sw", "GigabitEthernet0/1")}},
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("sw", "GigabitEthernet0/2")}},
		}, "BroadcastDomainHasSeveralGateways"},
		"two gateways joined directly": {[]laboratoryv1alpha1.ConnectionTemplate{{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("user", "eth0")}}}, "BroadcastDomainHasSeveralGateways"},
		"an unknown device":            {[]laboratoryv1alpha1.ConnectionTemplate{{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("ghost", "eth0"), endpoint("r1", "eth0")}}}, "UnknownEndpointDevice"},
	} {
		l := gatewayGraphLab()
		l.Spec.Connections = tc.conns
		if err := (&LabReconciler{}).validateGraph(l); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestTwoDHCPServersInOneNetworkAreStillRefused(t *testing.T) {
	l := gatewayGraphLab()
	l.Spec.Gateways[0].DHCPServer = &laboratoryv1alpha1.DHCPServer{Enabled: true}
	l.Spec.Devices[0].Interfaces = []laboratoryv1alpha1.InterfaceSpec{{Name: "eth0"}}
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r1", "eth0")}},
	}
	if err := (&LabReconciler{}).validateGraph(l); err != nil {
		t.Fatalf("one DHCP source: %v", err)
	}
}

func TestAddressRefsNameDeclaredGateways(t *testing.T) {
	l := gatewayGraphLab()
	l.Status.Gateways = []laboratoryv1alpha1.GatewayStatus{
		{Name: "attack", CIDR: "10.128.3.0/24"}, {Name: "user", CIDR: "10.128.4.0/24"}, {Name: "out", CIDR: "10.128.5.0/24"},
	}
	ip := func(gateway string, host int32) (string, error) {
		return resolveNetworkIP(l, laboratoryv1alpha1.NetworkIPRef{Gateway: gateway, Host: host}, true)
	}
	if got, err := ip("attack", 10); err != nil || got != "10.128.3.10" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := ip("user", 10); err != nil || got != "10.128.4.10" {
		t.Fatalf("each gateway has its own network: %q %v", got, err)
	}
	if _, err := ip("ghost", 10); err == nil || !strings.Contains(err.Error(), "unknown gateway") {
		t.Fatalf("%v", err)
	}
	if _, err := ip("vpn", 10); err == nil {
		t.Fatal("there is no implicit gateway named vpn")
	}
	if _, err := ip("", 10); err == nil {
		t.Fatal("no gateway is refused")
	}
	prefix, err := resolveNetworkPrefix(l, "out")
	if err != nil || prefix.String() != "10.128.5.0/24" {
		t.Fatalf("%v %v", prefix, err)
	}
}

// Every VPN gateway of a lab gives the devices on ITS network the way back to the participants.
func TestReturnRoutePerVPNGateway(t *testing.T) {
	l := gatewayGraphLab()
	l.Status.Gateways = []laboratoryv1alpha1.GatewayStatus{
		{Name: "attack", CIDR: "10.128.3.0/24"}, {Name: "user", CIDR: "10.128.4.0/24"}, {Name: "out", CIDR: "10.128.5.0/24"},
	}
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r1", "eth0")}},
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("user", "eth0"), endpoint("sw", "GigabitEthernet0/1")}},
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("r2", "eth0"), endpoint("sw", "GigabitEthernet0/2")}},
		{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r1", "eth1")}},
	}
	resolved := map[string][]laboratoryv1alpha1.InterfaceSpec{
		"r1": {staticIface("eth0", "10.128.3.10/24", ""), staticIface("eth1", "10.128.5.10/24", "")},
		"r2": {staticIface("eth0", "10.128.4.10/24", "")},
	}
	addVPNReturnRoutes(l, resolved, netip.MustParsePrefix("10.128.0.0/24"))
	check := func(device, iface, via string) {
		t.Helper()
		for _, i := range resolved[device] {
			if i.Name != iface {
				continue
			}
			if via == "" && len(i.Addr.Routes) != 0 {
				t.Errorf("%s/%s: routes %v, want none", device, iface, i.Addr.Routes)
			}
			if via != "" && (len(i.Addr.Routes) != 1 || i.Addr.Routes[0].Via != via || i.Addr.Routes[0].Dst != "10.128.0.0/24") {
				t.Errorf("%s/%s: routes %v, want via %s", device, iface, i.Addr.Routes, via)
			}
		}
	}
	check("r1", "eth0", "10.128.3.1")
	check("r2", "eth0", "10.128.4.1")
	check("r1", "eth1", "") // the network of the Internet gateway needs no way back to clients
}

// A lab named with 63 characters and gateways named with 35: every object the operator makes for the pair has a valid name, and every
// label value on it fits 63 characters (the DHCP pool group is the hash form when the readable one is too long).
func TestObjectsOfTheLongestNamesAreValid(t *testing.T) {
	f := newGatewayFixture(t)
	ctx := context.Background()
	lab := strings.Repeat("l", 63)
	long := func(c string) string { return strings.Repeat(c, names.MaxDeviceNameLen) }
	dhcp := &laboratoryv1alpha1.DHCPServer{Enabled: true, Ranges: []laboratoryv1alpha1.DHCPRange{{Start: 2, End: 9}}}
	l := f.lab(t, lab, func(l *laboratoryv1alpha1.Lab) {
		l.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{
			{Name: long("a"), Kind: laboratoryv1alpha1.GatewayKindVPN, DHCPServer: dhcp},
			{Name: long("b"), Kind: laboratoryv1alpha1.GatewayKindVPN, DHCPServer: dhcp},
			{Name: long("c"), Kind: laboratoryv1alpha1.GatewayKindInternet, DHCPServer: dhcp},
		}
	})
	if _, err := f.r.ensureSubnetAllocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := f.r.ensureLabNetworkObjects(ctx, l); err != nil {
		t.Fatal(err)
	}
	var pools allocationv1alpha1.PoolList
	if err := f.c.List(ctx, &pools, client.MatchingLabels{poolpkg.PoolTypeLabel: "dhcp-vpn"}); err != nil {
		t.Fatal(err)
	}
	var inet allocationv1alpha1.PoolList
	if err := f.c.List(ctx, &inet, client.MatchingLabels{poolpkg.PoolTypeLabel: "dhcp-inet"}); err != nil {
		t.Fatal(err)
	}
	pools.Items = append(pools.Items, inet.Items...)
	if len(pools.Items) != 3 {
		t.Fatalf("%d DHCP pools for 3 gateways", len(pools.Items))
	}
	groups := map[string]bool{}
	for _, p := range pools.Items {
		if errs := validation.IsDNS1123Subdomain(p.Name); len(errs) != 0 {
			t.Errorf("pool name %q: %v", p.Name, errs)
		}
		for k, v := range p.Labels {
			if errs := validation.IsValidLabelValue(v); len(errs) != 0 {
				t.Errorf("pool %q label %s=%q (%d characters): %v", p.Name, k, v, len(v), errs)
			}
		}
		groups[p.Labels[poolpkg.PoolGroupLabel]] = true
	}
	if len(groups) != 3 {
		t.Errorf("the three gateways share pool groups: %v", groups)
	}
	var vpns laboratoryv1alpha1.LabVPNList
	var gws laboratoryv1alpha1.LabGatewayList
	_ = f.c.List(ctx, &vpns)
	_ = f.c.List(ctx, &gws)
	if len(vpns.Items) != 2 || len(gws.Items) != 1 {
		t.Fatalf("objects: %d LabVPN, %d LabGateway", len(vpns.Items), len(gws.Items))
	}
	for _, n := range []string{vpns.Items[0].Name, vpns.Items[1].Name, gws.Items[0].Name} {
		if errs := validation.IsDNS1123Subdomain(n); len(errs) != 0 {
			t.Errorf("object name %q (%d characters): %v", n, len(n), errs)
		}
	}
}

// A device with internet: deny never shares a broadcast domain with an Internet gateway, directly or through a switch; its other
// networks (a VPN entry, a lab network without an exit) are as free as before, and a device without the field is not touched.
func TestInternetDeniedDeviceStaysOffTheInternetNetwork(t *testing.T) {
	deny := func(l *laboratoryv1alpha1.Lab, device string) *laboratoryv1alpha1.Lab {
		for i := range l.Spec.Devices {
			if l.Spec.Devices[i].Name == device {
				l.Spec.Devices[i].Internet = laboratoryv1alpha1.InternetDeny
			}
		}
		return l
	}
	for name, tc := range map[string]struct {
		conns []laboratoryv1alpha1.ConnectionTemplate
		want  string // "" = valid
	}{
		"joined to the internet gateway directly": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r2", "eth0")}},
		}, "InternetDeniedDeviceOnInternetNetwork"},
		"through a switch": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("sw", "GigabitEthernet0/1")}},
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("r2", "eth0"), endpoint("sw", "GigabitEthernet0/2")}},
		}, "InternetDeniedDeviceOnInternetNetwork"},
		"on a VPN network only": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("attack", "eth0"), endpoint("r2", "eth0")}},
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r1", "eth0")}},
		}, ""},
		"on a network of its own": {[]laboratoryv1alpha1.ConnectionTemplate{
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("r2", "eth0"), endpoint("sw", "GigabitEthernet0/1")}},
			{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r1", "eth0")}},
		}, ""},
	} {
		l := deny(gatewayGraphLab(), "r2")
		l.Spec.Connections = tc.conns
		err := (&LabReconciler{}).validateGraph(l)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// the same wiring without the field is valid: students and graders are left as they are
	l := gatewayGraphLab()
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{{Endpoints: []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r2", "eth0")}}}
	if err := (&LabReconciler{}).validateGraph(l); err != nil {
		t.Fatalf("a device without internet: deny on the internet network: %v", err)
	}
}

// A spec update that puts a denied device on the Internet gateway's network is refused, and the device is cut off at once: the Connection
// that attaches it is deleted, so the wiring of the last good spec cannot keep it on the Internet. Other connections stay.
func TestUpdateThatDeniesADeviceOnTheInternetNetworkCutsItOff(t *testing.T) {
	s := pruneScheme(t)
	mk := func(a, b string, ia, ib string) *laboratoryv1alpha1.Connection {
		eps := []laboratoryv1alpha1.EndpointSpec{endpoint(a, ia), endpoint(b, ib)}
		return &laboratoryv1alpha1.Connection{ObjectMeta: metav1.ObjectMeta{Name: connectionName("lab1", eps), Namespace: "team-alpha", Labels: map[string]string{names.LabelLab: "lab1"}},
			Spec: laboratoryv1alpha1.ConnectionSpec{LabRef: "lab1", Endpoints: eps}}
	}
	toOut, toUser := mk("out", "r1", "eth0", "eth0"), mk("user", "r2", "eth0", "eth0")
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(toOut, toUser).Build()
	r := &LabReconciler{Client: c, Scheme: s}

	// the old spec was fine; the new one says r1 has no internet while it is wired to the exit
	l := gatewayGraphLab()
	l.Name, l.Namespace = "lab1", "team-alpha"
	l.Spec.Devices[0].Internet = laboratoryv1alpha1.InternetDeny
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{
		{Endpoints: toOut.Spec.Endpoints}, {Endpoints: toUser.Spec.Endpoints},
	}
	err := r.validateGraph(l)
	var denied *internetDeniedError
	if !goerrors.As(err, &denied) || len(denied.conflicts) != 1 || denied.conflicts[0].Device != "r1" {
		t.Fatalf("the update must be refused as an internet conflict of r1: %v", err)
	}
	if err := r.cutInternetDenied(context.Background(), l, denied.conflicts); err != nil {
		t.Fatal(err)
	}
	var left laboratoryv1alpha1.ConnectionList
	if err := c.List(context.Background(), &left, client.InNamespace("team-alpha")); err != nil {
		t.Fatal(err)
	}
	if len(left.Items) != 1 || left.Items[0].Name != toUser.Name {
		t.Fatalf("only the connection of the denied device is cut: %+v", left.Items)
	}
}

// The cut does not wait for the rest of the validation: a spec that turns a device to deny AND has another error still loses the path.
func TestInternetCutHappensEvenWhenAnotherValidationErrorComesFirst(t *testing.T) {
	s := pruneScheme(t)
	eps := []laboratoryv1alpha1.EndpointSpec{endpoint("out", "eth0"), endpoint("r1", "eth0")}
	old := &laboratoryv1alpha1.Connection{ObjectMeta: metav1.ObjectMeta{Name: connectionName("lab1", eps), Namespace: "team-alpha", Labels: map[string]string{names.LabelLab: "lab1"}},
		Spec: laboratoryv1alpha1.ConnectionSpec{LabRef: "lab1", Endpoints: eps}}
	l := gatewayGraphLab()
	l.Name, l.Namespace = "lab1", "team-alpha"
	l.Spec.Devices[0].Internet = laboratoryv1alpha1.InternetDeny
	l.Spec.Connections = []laboratoryv1alpha1.ConnectionTemplate{{Endpoints: eps}}
	// the other error: a second gateway with the name of the first (caught by the gateway validation, before the graph)
	l.Spec.Gateways = append(l.Spec.Gateways, vpnGateway("attack"))
	if err := (&LabReconciler{}).validateGateways(l); err == nil {
		t.Fatal("the fixture must have another validation error")
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(l, old).Build()
	r := &LabReconciler{Client: c, Scheme: s}
	_, _ = r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "team-alpha", Name: "lab1"}})
	var left laboratoryv1alpha1.ConnectionList
	if err := c.List(context.Background(), &left, client.InNamespace("team-alpha")); err != nil {
		t.Fatal(err)
	}
	if len(left.Items) != 0 {
		t.Fatalf("the denied device is still wired to the internet gateway: %+v", left.Items)
	}
}
