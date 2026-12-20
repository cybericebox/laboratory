package grpc

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

func TestLabToProtoIncludesConfiguredResourceBounds(t *testing.T) {
	lab := &laboratoryv1alpha1.Lab{
		Spec: laboratoryv1alpha1.LabSpec{Devices: []laboratoryv1alpha1.DeviceTemplate{{
			Name:      "web",
			Resources: &laboratoryv1alpha1.DeviceResources{CPURequest: "250m", MemoryRequest: "64Mi", CPULimit: "1", MemoryLimit: "128Mi"},
		}}},
		Status: laboratoryv1alpha1.LabStatus{Devices: []laboratoryv1alpha1.DeviceRef{{Name: "web"}}},
	}

	got := labToProto(lab).GetStatus().GetDevices()[0]
	if got.GetCpuRequestMillicores() != 250 || got.GetMemoryRequestBytes() != 64*1024*1024 || got.GetCpuLimitMillicores() != 1000 || got.GetMemoryLimitBytes() != 128*1024*1024 {
		t.Fatalf("resource bounds = %+v", got)
	}
}

func TestLabToProtoStatus(t *testing.T) {
	lab := &laboratoryv1alpha1.Lab{}
	lab.Name = "ctf1"
	lab.Namespace = "team-alpha"
	lab.Status.Phase = laboratoryv1alpha1.PhaseReady
	lab.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{
		{Name: "attack", Kind: laboratoryv1alpha1.GatewayKindVPN},
		{Name: "out", Kind: laboratoryv1alpha1.GatewayKindInternet},
		{Name: "user", Kind: laboratoryv1alpha1.GatewayKindVPN, ReverseConnections: true},
	}
	lab.Status.Gateways = []laboratoryv1alpha1.GatewayStatus{
		{Name: "attack", Kind: laboratoryv1alpha1.GatewayKindVPN, CIDR: "10.128.1.0/24", Ready: true, LabInitiatedBlocked: true},
		{Name: "out", Kind: laboratoryv1alpha1.GatewayKindInternet, CIDR: "10.128.2.0/24", Ready: true},
		{Name: "user", Kind: laboratoryv1alpha1.GatewayKindVPN, CIDR: "10.128.3.0/24", LabInitiatedBlocked: true},
	}
	lab.Status.Devices = []laboratoryv1alpha1.DeviceRef{
		{Name: "attacker", Ready: true},
		{Name: "victim", Ready: false},
	}
	lab.Status.Connections = []laboratoryv1alpha1.ConnectionRef{
		{Name: "link-0", Ready: true},
	}
	lab.Status.Access = []laboratoryv1alpha1.AccessEntry{
		{Device: "web", Port: 80, Protocol: "http", URL: "https://web.lab.test"},
	}

	p := labToProto(lab)
	if p.Name != "ctf1" || p.Namespace != "team-alpha" {
		t.Errorf("name/ns wrong: %+v", p)
	}
	if p.Status.Phase != "Ready" {
		t.Errorf("status wrong: %+v", p.Status)
	}
	gws := p.Status.Gateways
	if len(gws) != 3 || gws[0].Name != "attack" || gws[0].Kind != "vpn" || gws[0].Cidr != "10.128.1.0/24" || !gws[0].Ready || !gws[0].LabInitiatedBlocked ||
		gws[1].Name != "out" || gws[1].Kind != "internet" || !gws[1].Ready || gws[1].LabInitiatedBlocked ||
		gws[2].Name != "user" || gws[2].Ready || gws[2].LabInitiatedBlocked {
		t.Errorf("gateways wrong (a switch that is on reports no block): %+v", gws)
	}
	if len(p.Status.Devices) != 2 || p.Status.Devices[0].Name != "attacker" || !p.Status.Devices[0].Ready || p.Status.Devices[1].Ready {
		t.Errorf("devices wrong: %+v", p.Status.Devices)
	}
	if len(p.Status.Connections) != 1 || p.Status.Connections[0].Name != "link-0" || !p.Status.Connections[0].Ready {
		t.Errorf("connections wrong: %+v", p.Status.Connections)
	}
	if len(p.Status.Access) != 1 || p.Status.Access[0].Device != "web" || p.Status.Access[0].Port != 80 || p.Status.Access[0].Url != "https://web.lab.test" {
		t.Errorf("access wrong: %+v", p.Status.Access)
	}
	if len(p.Status.AccessUrls) != 1 || p.Status.AccessUrls[0] != "https://web.lab.test" {
		t.Errorf("access_urls wrong: %+v", p.Status.AccessUrls)
	}
}

func TestLabToProtoCarriesSpecJSON(t *testing.T) {
	in := &laboratoryv1alpha1.Lab{}
	in.Name = "ctf1"
	in.Namespace = "team-alpha"
	in.Spec.Gateways = []laboratoryv1alpha1.GatewayTemplate{{Name: "vpn", Kind: laboratoryv1alpha1.GatewayKindVPN}}

	out, err := parseLabSpec(labToProto(in).SpecJson, false)
	if err != nil {
		t.Fatalf("parseLabSpec: %v", err)
	}
	if len(out.Gateways) != 1 || out.Gateways[0].Name != "vpn" {
		t.Errorf("lost data: %+v", out)
	}
}

func TestLabGroupToProto(t *testing.T) {
	g := &laboratoryv1alpha1.LabGroup{}
	g.Name = "group1"
	g.Status.Phase = laboratoryv1alpha1.PhaseReady
	g.Status.Namespace = "team-alpha"
	g.Status.VPN.Registered = true

	p := labGroupToProto(g)
	if p.Name != "group1" {
		t.Errorf("name wrong: %+v", p)
	}
	if p.Status.Phase != "Ready" || p.Status.Namespace != "team-alpha" || !p.Status.VpnRegistered {
		t.Errorf("status wrong: %+v", p.Status)
	}
}

func TestClientToProto(t *testing.T) {
	c := &laboratoryv1alpha1.LabGroupClient{}
	c.Name = "client1"
	c.Namespace = "team-alpha"
	c.Spec.PublicKey = "pubkey123"
	c.Status.AssignedIP = "10.8.0.5/32"
	c.Status.Config = "wireguard-config"
	c.Status.Statistics = laboratoryv1alpha1.LabGroupClientStatistics{
		LastHandshake: metav1.Unix(1700000000, 0),
		RxBytes:       4096,
		TxBytes:       8192,
	}

	p := clientToProto(c)
	if p.Name != "client1" || p.Namespace != "team-alpha" || p.PublicKey != "pubkey123" {
		t.Errorf("client fields wrong: %+v", p)
	}
	if p.Status.AssignedIp != "10.8.0.5/32" {
		t.Errorf("status wrong: %+v", p.Status)
	}
	if !p.Status.Ready {
		t.Errorf("expected ready true when AssignedIP set: %+v", p.Status)
	}
	if p.Status.Config != "wireguard-config" {
		t.Errorf("config wrong: %+v", p.Status)
	}
	if p.Status.Statistics == nil {
		t.Fatalf("expected statistics, got nil")
	}
	if p.Status.Statistics.RxBytes != 4096 || p.Status.Statistics.TxBytes != 8192 {
		t.Errorf("stats bytes wrong: %+v", p.Status.Statistics)
	}
	if p.Status.Statistics.LastHandshakeUnix != 1700000000 {
		t.Errorf("last handshake wrong: %+v", p.Status.Statistics)
	}
}

// A never-connected client must report a zero handshake (not a negative/garbage
// unix stamp from a zero metav1.Time).
func TestClientToProtoZeroHandshake(t *testing.T) {
	c := &laboratoryv1alpha1.LabGroupClient{}
	c.Name = "fresh"
	c.Namespace = "team-alpha"

	p := clientToProto(c)
	if p.Status.Statistics == nil {
		t.Fatalf("expected statistics, got nil")
	}
	if p.Status.Statistics.LastHandshakeUnix != 0 {
		t.Errorf("expected 0 handshake for fresh client, got %d", p.Status.Statistics.LastHandshakeUnix)
	}
	if p.Status.Statistics.RxBytes != 0 || p.Status.Statistics.TxBytes != 0 {
		t.Errorf("expected zero bytes, got %+v", p.Status.Statistics)
	}
}

func TestSchedulingToProto(t *testing.T) {
	lab := &laboratoryv1alpha1.Lab{}
	if labToProto(lab).GetStatus().GetScheduling() != nil {
		t.Fatal("a lab without scheduling status has no scheduling message")
	}
	lab.Annotations = map[string]string{names.AnnotationDeployGroup: "Intro Group"}
	lab.Status.Scheduling = &laboratoryv1alpha1.SchedulingStatus{
		Group: "hencoded", Position: 7, Length: 42, Reason: laboratoryv1alpha1.WaitInFlightLimit, Message: "m", Pods: 3, Pending: 2,
	}
	q := labToProto(lab).GetStatus().GetScheduling()
	if q.GetPosition() != 7 || q.GetLength() != 42 || q.GetReason() != "InFlightLimit" || q.GetGroup() != "Intro Group" || q.GetPods() != 3 || q.GetPending() != 2 || q.GetMessage() != "m" {
		t.Fatalf("scheduling = %+v", q)
	}
	if got := labMonitoringToProto(lab, "g").GetStatus().GetScheduling(); got.GetPosition() != 7 {
		t.Fatalf("monitoring must carry the scheduling, got %+v", got)
	}
	// Without an annotation the status group is returned.
	lab.Annotations = nil
	if g := labToProto(lab).GetStatus().GetScheduling().GetGroup(); g != "hencoded" {
		t.Fatal(g)
	}
}

func TestPodSchedulingToProto(t *testing.T) {
	at := metav1.NewTime(time.UnixMilli(1_700_000_000_000))
	p := podScheduleToProto(&laboratoryv1alpha1.PodSchedule{
		State: laboratoryv1alpha1.PodFailed, QueuedAt: &at, Failure: &laboratoryv1alpha1.PodFailure{Reason: laboratoryv1alpha1.FailureImagePull, Message: "denied", RestartCount: 2, At: &at},
	})
	if p.State != protobuf.PodState_POD_STATE_FAILED || p.QueuedUnixMs != 1_700_000_000_000 || p.DispatchedUnixMs != 0 ||
		p.Failure.Reason != "ImagePull" || p.Failure.Message != "denied" || p.Failure.RestartCount != 2 || p.Failure.AtUnixMs != 1_700_000_000_000 {
		t.Fatalf("%+v", p)
	}
	w := podScheduleToProto(&laboratoryv1alpha1.PodSchedule{State: laboratoryv1alpha1.PodQueued, Withdrawals: 2, RetryAfter: &at})
	if w.Withdrawals != 2 || w.RetryAfterUnixMs != 1_700_000_000_000 {
		t.Fatalf("withdrawn: %+v", w)
	}
	if podScheduleToProto(nil) != nil || podScheduleToProto(&laboratoryv1alpha1.PodSchedule{}) != nil {
		t.Fatal("untracked pods have no message")
	}
	g := labGroupToProto(&laboratoryv1alpha1.LabGroup{Status: laboratoryv1alpha1.LabGroupStatus{
		Pods: []laboratoryv1alpha1.NamedPodSchedule{{Name: "vpn", PodSchedule: laboratoryv1alpha1.PodSchedule{State: laboratoryv1alpha1.PodStarting}}},
	}})
	if len(g.Status.Pods) != 1 || g.Status.Pods[0].Name != "vpn" || g.Status.Pods[0].Scheduling.State != protobuf.PodState_POD_STATE_STARTING {
		t.Fatalf("%+v", g.Status.Pods)
	}
	// Devices: from the Device objects.
	lab := &protobuf.Lab{Status: &protobuf.LabStatus{Devices: []*protobuf.LabDeviceStatus{{Name: "web"}, {Name: "db"}}}}
	fillDeviceScheduling(lab, map[usageKey]*laboratoryv1alpha1.PodSchedule{{lab: "cr", device: "web"}: {State: laboratoryv1alpha1.PodQueued}}, "cr")
	if lab.Status.Devices[0].Scheduling.State != protobuf.PodState_POD_STATE_QUEUED || lab.Status.Devices[1].Scheduling != nil {
		t.Fatalf("%+v", lab.Status.Devices)
	}
}

// The CPU throttling of a device reaches the platform in the device status of the lab.
func TestLabToProtoCarriesCPUThrottle(t *testing.T) {
	lab := &laboratoryv1alpha1.Lab{Status: laboratoryv1alpha1.LabStatus{Devices: []laboratoryv1alpha1.DeviceRef{
		{Name: "slow", CPUThrottle: &laboratoryv1alpha1.DeviceCPUThrottle{Percent: 70, WindowSeconds: 240}},
		{Name: "fine"},
	}}}
	devices := labToProto(lab).GetStatus().GetDevices()
	if devices[0].GetCpuThrottledPercent() != 70 || devices[0].GetCpuThrottleWindowSeconds() != 240 {
		t.Fatalf("throttled device: %+v", devices[0])
	}
	if devices[1].GetCpuThrottledPercent() != 0 || devices[1].GetCpuThrottleWindowSeconds() != 0 {
		t.Fatalf("device without throttling: %+v", devices[1])
	}
}

// The agents a vm guest runs reach the platform in the device status of the lab (contract 2.10); a device with no answer has none.
func TestLabToProtoCarriesGuestAgents(t *testing.T) {
	at := metav1.NewTime(time.UnixMilli(1_700_000_000_000))
	lab := &laboratoryv1alpha1.Lab{Status: laboratoryv1alpha1.LabStatus{Devices: []laboratoryv1alpha1.DeviceRef{
		{Name: "win", Guest: &laboratoryv1alpha1.DeviceGuestStatus{ClipboardAgent: true, GuestAgent: false, ObservedAt: at}},
		{Name: "container"},
	}}}
	devices := labToProto(lab).GetStatus().GetDevices()
	g := devices[0].GetGuest()
	if g == nil || !g.GetClipboardAgent() || g.GetGuestAgent() || g.GetObservedUnixMs() != 1_700_000_000_000 {
		t.Fatalf("vm device: %+v", g)
	}
	if devices[1].GetGuest() != nil {
		t.Fatalf("device without an answer: %+v", devices[1].GetGuest())
	}
}
