package deviceplugin

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pluginapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// shortDir is a short temporary directory: unix socket paths are limited to about 100 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "dp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// fakeKubelet is a registration server that records what registers with it.
type fakeKubelet struct {
	pluginapi.UnimplementedRegistrationServer
	got chan *pluginapi.RegisterRequest
}

func (f *fakeKubelet) Register(_ context.Context, r *pluginapi.RegisterRequest) (*pluginapi.Empty, error) {
	f.got <- r
	return &pluginapi.Empty{}, nil
}

func startKubelet(t *testing.T, dir string) *fakeKubelet {
	t.Helper()
	lis, err := net.Listen("unix", filepath.Join(dir, "kubelet.sock"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeKubelet{got: make(chan *pluginapi.RegisterRequest, 4)}
	srv := grpc.NewServer()
	pluginapi.RegisterRegistrationServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return f
}

// A "char device" stand-in: /dev/null is a character device on every unix.
func newPlugin(dir string) *Plugin {
	return &Plugin{Resource: "cybericebox.com/tun", Dir: dir, Slots: 3, HostPath: "/dev/null", Interval: 50 * time.Millisecond}
}

func TestAllocatePassesOnlyTheTunDevice(t *testing.T) {
	p := newPlugin(shortDir(t))
	resp, err := p.Allocate(context.Background(), &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{DevicesIds: []string{"tun-0"}}, {DevicesIds: []string{"tun-1"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ContainerResponses) != 2 {
		t.Fatalf("responses = %d", len(resp.ContainerResponses))
	}
	for _, c := range resp.ContainerResponses {
		if len(c.Devices) != 1 || c.Devices[0].ContainerPath != "/dev/net/tun" || c.Devices[0].HostPath != "/dev/null" || len(c.Mounts) != 0 || len(c.Envs) != 0 {
			t.Fatalf("a container gets only the tun device: %+v", c)
		}
	}
	// without the device on the host nothing is allocated
	p.SetHostPath(filepath.Join(shortDir(t), "absent"))
	if _, err := p.Allocate(context.Background(), &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{}}}); err == nil {
		t.Fatal("a missing device must fail the allocation")
	}
}

func TestRegistersAndAdvertisesTheSlots(t *testing.T) {
	dir := shortDir(t)
	kubelet := startKubelet(t, dir)
	p := newPlugin(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx) }()

	select {
	case r := <-kubelet.got:
		if r.ResourceName != "cybericebox.com/tun" || r.Version != pluginapi.Version || r.Endpoint != "cybericebox-tun.sock" {
			t.Fatalf("registration: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the plugin did not register")
	}

	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "cybericebox-tun.sock"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := pluginapi.NewDevicePluginClient(conn).ListAndWatch(ctx, &pluginapi.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil || len(first.Devices) != 3 || first.Devices[0].Health != pluginapi.Healthy {
		t.Fatalf("devices: %+v %v", first, err)
	}
}

// When the host device appears or goes, the advertised health follows.
func TestHealthFollowsTheHostDevice(t *testing.T) {
	dir := shortDir(t)
	p := newPlugin(dir)
	p.SetHostPath(filepath.Join(dir, "absent")) // not a char device: unhealthy
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "cybericebox-tun.sock")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn, _ := grpc.NewClient("unix://"+filepath.Join(dir, "cybericebox-tun.sock"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	defer conn.Close()
	stream, err := pluginapi.NewDevicePluginClient(conn).ListAndWatch(ctx, &pluginapi.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil || first.Devices[0].Health != pluginapi.Unhealthy {
		t.Fatalf("without the device the slots are unhealthy: %+v %v", first, err)
	}
	p.SetHostPath("/dev/null") // the device appears
	next, err := stream.Recv()
	if err != nil || next.Devices[0].Health != pluginapi.Healthy {
		t.Fatalf("after it appears the slots are healthy: %+v %v", next, err)
	}
}

// The plugin runs in a container whose own /dev has no tun: it checks the host's sysfs entry of the tun device (CheckPath, a regular
// file there), while the container is still given the host's device path.
func TestHealthLooksAtTheCheckPathNotTheContainerDev(t *testing.T) {
	p := &Plugin{Resource: "cybericebox.com/tun", Dir: shortDir(t), Slots: 2, HostPath: "/dev/net/tun-absent-in-this-container", CheckPath: sysfsEntry(t), Interval: 50 * time.Millisecond}
	if !p.present() {
		t.Fatal("the device exists on the host (the check path), whatever this container's /dev holds")
	}
	resp, err := p.Allocate(context.Background(), &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{}}})
	if err != nil || resp.ContainerResponses[0].Devices[0].HostPath != "/dev/net/tun-absent-in-this-container" {
		t.Fatalf("the kubelet is given the host path: %+v %v", resp, err)
	}
	p.SetCheckPath(filepath.Join(shortDir(t), "absent"))
	if p.present() {
		t.Fatal("without the device at the check path the slots are unhealthy")
	}
}

// A missing kubelet directory is an error the caller logs and retries, never a panic or a hang.
func TestServeWithoutAKubeletDirectoryFailsQuickly(t *testing.T) {
	p := &Plugin{Resource: "cybericebox.com/tun", Dir: filepath.Join(shortDir(t), "no", "such", "dir"), Slots: 1}
	done := make(chan error, 1)
	go func() { done <- p.Serve(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("an error is expected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve must not hang without the directory")
	}
}

// Without the kubelet socket the plugin waits and logs; it registers when the kubelet appears.
func TestRegistersWhenTheKubeletAppearsLater(t *testing.T) {
	dir := shortDir(t)
	p := newPlugin(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx) }()
	time.Sleep(200 * time.Millisecond) // no kubelet yet
	kubelet := startKubelet(t, dir)
	select {
	case <-kubelet.got:
	case <-time.After(5 * time.Second):
		t.Fatal("the plugin did not register once the kubelet appeared")
	}
}

// restartKubelet simulates a kubelet restart: its socket and every other file in the directory go.
func restartKubelet(t *testing.T, dir string, stop func()) *fakeKubelet {
	t.Helper()
	stop()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
	return startKubelet(t, dir)
}

func waitRegister(t *testing.T, k *fakeKubelet, what string) {
	t.Helper()
	select {
	case r := <-k.got:
		if r.ResourceName != "cybericebox.com/tun" {
			t.Fatalf("%s: resource %q", what, r.ResourceName)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the plugin did not register", what)
	}
}

// dialPlugin checks that the plugin answers on its socket.
func dialPlugin(t *testing.T, dir string) {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "cybericebox-tun.sock"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := pluginapi.NewDevicePluginClient(conn).GetDevicePluginOptions(ctx, &pluginapi.Empty{}); err != nil {
		t.Fatalf("the plugin does not answer on its socket: %v", err)
	}
}

// A kubelet restart empties the directory (the plugin socket too) and creates a new kubelet.sock: the plugin must serve again and register again.
func TestReregistersAfterTheKubeletRestarts(t *testing.T) {
	dir := shortDir(t)
	p := newPlugin(dir)
	p.Interval = time.Hour // only the directory watch can notice
	var stopFirst func()
	lis, err := net.Listen("unix", filepath.Join(dir, "kubelet.sock"))
	if err != nil {
		t.Fatal(err)
	}
	first := &fakeKubelet{got: make(chan *pluginapi.RegisterRequest, 4)}
	srv := grpc.NewServer()
	pluginapi.RegisterRegistrationServer(srv, first)
	go func() { _ = srv.Serve(lis) }()
	stopFirst = srv.Stop
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx) }()
	waitRegister(t, first, "first registration")

	second := restartKubelet(t, dir, stopFirst)
	waitRegister(t, second, "after the kubelet restart")
	dialPlugin(t, dir)

	third := restartKubelet(t, dir, func() {})
	_ = third
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after the cancel")
	}
}

// Removing only the plugin socket makes the plugin listen again (the kubelet would fail to dial it otherwise).
func TestServesAgainWhenItsOwnSocketIsRemoved(t *testing.T) {
	dir := shortDir(t)
	kubelet := startKubelet(t, dir)
	p := newPlugin(dir) // the poll (50ms) also covers platforms whose file watch cannot see a socket file removed (kqueue)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx) }()
	waitRegister(t, kubelet, "first registration")
	if err := os.Remove(filepath.Join(dir, "cybericebox-tun.sock")); err != nil {
		t.Fatal(err)
	}
	waitRegister(t, kubelet, "after the plugin socket was removed")
	dialPlugin(t, dir)
}

// sysfsEntry is a regular file standing for /sys/class/misc/tun/dev.
func sysfsEntry(t *testing.T) string {
	t.Helper()
	f := filepath.Join(shortDir(t), "dev")
	if err := os.WriteFile(f, []byte("10:200\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	return f
}

// The kvm plugin hands out /dev/kvm (read-write, no mknod) and nothing else, under its own socket and device IDs.
func TestKVMPluginPassesOnlyKVM(t *testing.T) {
	p := &Plugin{Resource: "devices.cybericebox.com/kvm", Dir: shortDir(t), Slots: 2, Kind: "kvm", HostPath: "/dev/null", ContainerPath: KVMDevice, Permissions: "rw"}
	if p.socketName() != "cybericebox-kvm.sock" {
		t.Fatalf("socket %q", p.socketName())
	}
	if d := p.devices(true); len(d) != 2 || d[0].ID != "kvm-0" || d[1].ID != "kvm-1" {
		t.Fatalf("devices %v", d)
	}
	resp, err := p.Allocate(context.Background(), &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{}}})
	if err != nil {
		t.Fatal(err)
	}
	d := resp.ContainerResponses[0].Devices
	if len(d) != 1 || d[0].ContainerPath != "/dev/kvm" || d[0].HostPath != "/dev/null" || d[0].Permissions != "rw" {
		t.Fatalf("only /dev/kvm, rw: %+v", d)
	}
	p.SetHostPath(filepath.Join(shortDir(t), "absent"))
	if _, err := p.Allocate(context.Background(), &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{}}}); err == nil {
		t.Fatal("a missing kvm device must fail the allocation")
	}
}
