//go:build linux

package nodeagentd

import (
	"github.com/cybericebox/laboratory/internal/errorlog"
	_ "github.com/cybericebox/laboratory/pkg/runtime"
	"github.com/go-logr/logr"

	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/deviceplugin"
	"github.com/cybericebox/laboratory/internal/health"
	"github.com/cybericebox/laboratory/internal/imagepull"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodeagent"
	"github.com/cybericebox/laboratory/internal/profiles"
	"github.com/cybericebox/laboratory/internal/vniledger"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(laboratoryv1alpha1.AddToScheme(scheme))
}

func Run() {
	journalLog, journal := errorlog.Setup("node-agent", errorlog.Instance(), zap.New())
	ctrl.SetLogger(journalLog)
	log := ctrl.Log.WithName("node-agent")

	cfg, err := nodeagent.LoadConfig()
	if err != nil {
		log.Error(err, "load config")
		os.Exit(1)
	}

	ovs, err := nodeagent.NewOVSManager(cfg.Bridge, cfg.OVSSock)
	if err != nil {
		log.Error(err, "init OVS manager")
		os.Exit(1)
	}
	defer ovs.Close()
	ovs.SetPolicing(cfg.PortPolicingKbps)

	ovsRunDir := filepath.Dir(cfg.OVSSock)
	flows, err := nodeagent.NewFlowManager(ovsRunDir, cfg.Bridge)
	if err != nil {
		log.Error(err, "init flow manager")
		os.Exit(1)
	}
	ledger := attachVNILedger(flows, cfg, log)

	pingOVS := func(ctx context.Context) error {
		if err := ovs.Ping(ctx); err != nil {
			return fmt.Errorf("OVSDB: %w", err)
		}
		if err := flows.Ping(); err != nil {
			return fmt.Errorf("OpenFlow: %w", err)
		}
		return nil
	}

	// OVS is the node's datapath: when either channel to it is lost, exit so that the kubelet restarts the node-agent and the bridge is
	// programmed again (the channels do not reconnect).
	go nodeagent.Watchdog(context.Background(), cfg.OVSWatchInterval, cfg.OVSWatchFailures, pingOVS,
		func(err error) {
			log.Error(err, "lost OVS: exiting to be restarted")
			os.Exit(1)
		})

	grpcSrv := nodeagent.NewNodeAgentServer(ovs, flows)
	gs, err := nodeagent.StartGRPCServer(cfg.GRPCSock, grpcSrv)
	if err != nil {
		log.Error(err, "start gRPC server")
		os.Exit(1)
	}
	defer gs.GracefulStop()

	nodeAddr, err := nodeAddress()
	if err != nil {
		log.Error(err, "determine node address")
		os.Exit(1)
	}

	// The runtime reporter reads through the uncached API reader and patches every
	// device on the node each interval; the default client-side rate limit (5 QPS,
	// burst 10) lets the reports go stale on a node with tens of labs.
	restCfg := ctrl.GetConfigOrDie()
	restCfg.QPS = 100
	restCfg.Burst = 200
	mgr, err := ctrl.NewManager(
		restCfg, ctrl.Options{
			Scheme: scheme,
			// No metrics endpoint unless METRICS_ADDR (chart nodeAgent.metrics) asks for one: the node-agent is on the host network, so
			// it is open on the node's address, in plain HTTP.
			Metrics: metricsserver.Options{BindAddress: cfg.MetricsAddr},
			// Probes: liveness is "OVS answers" (a node-agent whose channels to it hang is restarted, not left dark), readiness adds
			// "the caches have synced" (the controllers can read what they wire).
			HealthProbeBindAddress: cfg.HealthAddr,
		},
	)
	if err != nil {
		log.Error(err, "create manager")
		os.Exit(1)
	}
	// Local periodic scans use this index; keep the shared Pod cache global
	// because connection endpoints may live on another node.
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &corev1.Pod{}, "spec.nodeName", func(obj client.Object) []string {
		return []string{obj.(*corev1.Pod).Spec.NodeName}
	}); err != nil {
		log.Error(err, "index pods by node")
		os.Exit(1)
	}
	grpcSrv.SetK8sClient(mgr.GetClient())
	grpcSrv.SetK8sReader(mgr.GetAPIReader())
	okOVS := health.Func("Open vSwitch does not answer", func(ctx context.Context) bool { return pingOVS(ctx) == nil })
	for _, c := range []struct {
		name  string
		check healthz.Checker
		ready bool
	}{{"ovs", okOVS, false}, {"ovs", okOVS, true}, {"caches", health.CacheSynced(mgr.GetCache()), true}} {
		add := mgr.AddHealthzCheck
		if c.ready {
			add = mgr.AddReadyzCheck
		}
		if err := add(c.name, c.check); err != nil {
			log.Error(err, "add health check", "name", c.name)
			os.Exit(1)
		}
	}

	if err := (&nodeagent.DevicePortReconciler{
		Client:      mgr.GetClient(),
		NodeName:    cfg.NodeName,
		NodeAddress: nodeAddr,
	}).SetupWithManager(mgr); err != nil {
		log.Error(err, "setup DevicePortReconciler")
		os.Exit(1)
	}

	// Geneve (UDP 6081) is accepted only from the nodes of the cluster.
	if err := mgr.Add(&nodeagent.GeneveSourceSync{Reader: mgr.GetAPIReader(), Flows: flows}); err != nil {
		log.Error(err, "setup GeneveSourceSync")
		os.Exit(1)
	}

	setupBandwidth(mgr, cfg, flows)

	setupVNIOrphans(mgr, cfg, ovs, flows, ledger, log)

	if err := (&nodeagent.ConnectionReconciler{
		Client:      mgr.GetClient(),
		NodeName:    cfg.NodeName,
		NodeAddress: nodeAddr,
		OVS:         ovs,
		Flows:       flows,
		Recorder:    mgr.GetEventRecorderFor("node-agent-connection"),
	}).SetupWithManager(mgr); err != nil {
		log.Error(err, "setup ConnectionReconciler")
		os.Exit(1)
	}

	networkAttach := &nodeagent.NetworkAttachReconciler{
		Client:   mgr.GetClient(),
		NodeName: cfg.NodeName,
		OVS:      ovs,
		Flows:    flows,
		CRISock:  cfg.CRISock,
	}
	pre := preflightNode(cfg, log)
	if cfg.RuntimeObservation {
		if err := nodeagent.SetupRuntimeObservation(mgr, cfg, networkAttach); err != nil {
			log.Error(err, "setup native runtime observation")
			os.Exit(1)
		}
	}
	if err := networkAttach.SetupWithManager(mgr); err != nil {
		log.Error(err, "setup NetworkAttachReconciler")
		os.Exit(1)
	}

	if err := mgr.Add(&nodeagent.EDAChecker{
		Client:   mgr.GetClient(),
		NodeName: cfg.NodeName,
		CRISock:  cfg.CRISock,
		Recorder: mgr.GetEventRecorderFor("node-agent-eda"),
	}); err != nil {
		log.Error(err, "setup EDAChecker")
		os.Exit(1)
	}

	puller, err := imagepull.NewCRIPuller(cfg.CRISock)
	if err != nil {
		log.Error(err, "connect to the container runtime")
		os.Exit(1)
	}
	defer func() { _ = puller.Close() }()
	if err := (&nodeagent.ImagePullReconciler{
		Client:      mgr.GetClient(),
		NodeName:    cfg.NodeName,
		Puller:      puller,
		Concurrency: cfg.ImagePullConcurrency,
		Timeout:     cfg.ImagePullTimeout,
	}).SetupWithManager(mgr); err != nil {
		log.Error(err, "setup ImagePullReconciler")
		os.Exit(1)
	}

	// The registry relay only: the snapshot engine and the CPU throttle monitor are the node-state DaemonSet's (/node node-state).
	if err := nodeagent.SetupRegistryForwarder(mgr, cfg); err != nil {
		log.Error(err, "setup the registry forwarder")
		os.Exit(1)
	}

	labeler := nodeagent.NewNodeLabeler(mgr, cfg, pre)
	setupConsoleCables(mgr, cfg, labeler, log)

	// Last: once everything above is set up, the node is marked ready for lab pods (and unmarked when this process stops).
	if err := nodeagent.SetupNodeReadiness(mgr, cfg, labeler); err != nil {
		log.Error(err, "setup node readiness")
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// The device plugin that lets `extended` device pods have /dev/net/tun (resource cybericebox.com/tun).
	// It is optional: this process is also the CNI, so a failure here (no kubelet directory, no socket) is only logged and retried;
	// it never stops the node-agent. Without the plugin only the tun device of the `extended` profile is missing.
	tun := &deviceplugin.Plugin{Resource: profiles.TUNResource, Dir: cfg.DevicePluginDir, Slots: cfg.TunSlots, CheckPath: cfg.TunCheckPath, Log: log.WithName("device-plugin")}
	go serveDevicePlugin(ctx, tun, log, "extended devices will not get /dev/net/tun")
	if cfg.VMEnabled {
		// The same for /dev/kvm (resource devices.cybericebox.com/kvm), only when the chart turned vm on: without it no vm device runs here.
		kvm := &deviceplugin.Plugin{
			Resource: profiles.KVMResource, Dir: cfg.DevicePluginDir, Slots: cfg.KVMSlots, CheckPath: cfg.KVMCheckPath, Log: log.WithName("device-plugin-kvm"),
			Kind: "kvm", HostPath: deviceplugin.KVMDevice, ContainerPath: deviceplugin.KVMDevice, Permissions: "rw",
		}
		go serveDevicePlugin(ctx, kvm, log, "vm devices will not get /dev/kvm")
	}

	log.Info("starting node-agent", "node", cfg.NodeName, "bridge", cfg.Bridge)
	errorlog.Start(ctx, journal, ctrl.GetConfigOrDie(), errorlog.Namespace("laboratory-system"), ctrl.Log.WithName("error-journal"))
	if err := mgr.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "manager error: %v\n", err)
		os.Exit(1)
	}
}

// serveDevicePlugin runs a device plugin until ctx ends, starting it again 30 seconds after it stops.
func serveDevicePlugin(ctx context.Context, p *deviceplugin.Plugin, log logr.Logger, effect string) {
	for ctx.Err() == nil {
		if err := p.Serve(ctx); err != nil {
			log.Error(err, "device plugin stopped; "+effect+" until it runs (retry in 30s)", "resource", p.Resource)
		}
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
}

// containerIfacePrefixes lists interface name prefixes created by container runtimes and overlay
// networks. These must not be used as the Geneve VTEP address.
var containerIfacePrefixes = []string{"docker", "cni", "flannel", "weave", "veth", "br-", "ovs"}

// nodeAddress returns the first non-loopback, non-container-bridge IPv4 of this host (Geneve VTEP).
// Can be overridden with NODE_ADDRESS env var.
// setupVNIOrphans runs, at start and then every two minutes, the pass that removes the flows of a VNI no lease holds (a node that was away
// while its labs were deleted, a release that never ran). Whatever a lease holds, and whatever cannot be judged, is left alone.
func setupVNIOrphans(mgr ctrl.Manager, cfg *nodeagent.Config, ovs *nodeagent.OVSManager, flows *nodeagent.FlowManager, ledger *vniledger.Ledger, log logr.Logger) {
	if err := mgr.Add(&nodeagent.VNIOrphanReconciler{
		Reader:   mgr.GetAPIReader(),
		OVS:      ovs,
		Flows:    flows,
		Ledger:   ledger,
		Recorder: mgr.GetEventRecorderFor("node-agent-vni-orphans"),
		NodeName: cfg.NodeName,
	}); err != nil {
		log.Error(err, "setup VNIOrphanReconciler")
		os.Exit(1)
	}
}

// attachVNILedger gives the flow manager the ledger of the VNIs this node carries flows of (the operator keeps a VNI from the pool while it
// is in any node's ledger). It is attached before anything can program a flow; a flow is installed only after its VNI is recorded.
func attachVNILedger(flows *nodeagent.FlowManager, cfg *nodeagent.Config, log logr.Logger) *vniledger.Ledger {
	c, err := client.New(ctrl.GetConfigOrDie(), client.Options{Scheme: scheme})
	if err != nil {
		log.Error(err, "create the client of the VNI ledger")
		os.Exit(1)
	}
	ledger := &vniledger.Ledger{Client: c, Reader: c, Namespace: names.SystemNamespace, Node: cfg.NodeName}
	flows.Ledger = ledger
	return ledger
}

func nodeAddress() (string, error) {
	if addr := os.Getenv("NODE_ADDRESS"); addr != "" {
		return addr, nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		skip := false
		for _, prefix := range containerIfacePrefixes {
			if strings.HasPrefix(iface.Name, prefix) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ip, _, _ := net.ParseCIDR(addr.String())
			if ip != nil && ip.To4() != nil {
				return ip.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 address found; set NODE_ADDRESS env")
}

// setupBandwidth holds the Geneve traffic of this node to its class with OVS meters (package bandwidth); off by default. The ceilings
// are the operator's, read from the key of this node in the mounted ConfigMap.
func setupBandwidth(mgr ctrl.Manager, cfg *nodeagent.Config, flows *nodeagent.FlowManager) {
	if !cfg.Bandwidth.Enabled {
		return
	}
	if err := mgr.Add(&nodeagent.BandwidthWatcher{NodeName: cfg.NodeName, Flows: flows}); err != nil {
		ctrl.Log.WithName("node-agent").Error(err, "setup BandwidthWatcher")
		os.Exit(1)
	}
}

// preflightNode checks what the node can do for the lifecycle of a lab. A feature that cannot work here is switched off in this process
// and published on the Node (and told in an Event): the node-agent goes on serving pod networking, it never hangs or exits for it.
func preflightNode(cfg *nodeagent.Config, log logr.Logger) nodeagent.PreflightResult {
	// State persistence is checked by the node-state DaemonSet, which owns the snapshot engine and the node annotation of it.
	in := cfg.PreflightInput()
	in.Persistence = false
	pre := nodeagent.Preflight(context.Background(), in)
	for _, f := range pre.Failures() {
		log.Info("WARNING: not available on this node, switched off", "reason", f)
	}
	cfg.Apply(pre)
	return pre
}

// setupConsoleCables drives the console lines of this node (consoleCables.enabled) and keeps the annotation of the relay on the node: the
// answer of the device access service of the node on cable.sock. The labeler asserts the value with its other annotations; a change is also
// put on the node at once. With the switch off nothing is started and nothing is written: the node stays as it was.
func setupConsoleCables(mgr ctrl.Manager, cfg *nodeagent.Config, labeler *nodeagent.NodeLabeler, log logr.Logger) {
	if !cfg.ConsoleCables {
		return
	}
	labeler.SetAnnotation(names.AnnotationConsoleRelay, nodeagent.Unavailable(nodeagent.CodeRelayUnreachable, "not asked yet"))
	labeler.SetAnnotation(names.AnnotationConsoleKernelLog, nodeagent.Unavailable(nodeagent.CodeRelayUnreachable, "not asked yet"))
	var last string
	relay := func(v string) {
		if v == last {
			return
		}
		last = v
		labeler.SetAnnotation(names.AnnotationConsoleRelay, v)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := nodeagent.PatchNodeAnnotation(ctx, mgr.GetClient(), cfg.NodeName, names.AnnotationConsoleRelay, v); err != nil {
			log.Error(err, "cannot put the console relay annotation on the node; the labeler asserts it later")
		}
	}
	var lastKey string
	relayKey := func(v string) {
		if v == lastKey {
			return
		}
		lastKey = v
		labeler.SetAnnotation(names.AnnotationConsoleRelayKey, v)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := nodeagent.PatchNodeAnnotation(ctx, mgr.GetClient(), cfg.NodeName, names.AnnotationConsoleRelayKey, v); err != nil {
			log.Error(err, "cannot put the console relay key on the node; the labeler asserts it later")
		}
	}
	var lastKernelLog string
	kernelLog := func(v string) {
		if v == lastKernelLog {
			return
		}
		labeler.SetAnnotation(names.AnnotationConsoleKernelLog, v)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := nodeagent.PatchNodeAnnotation(ctx, mgr.GetClient(), cfg.NodeName, names.AnnotationConsoleKernelLog, v); err != nil {
			log.Error(err, "cannot put the console kernel log annotation on the node; tried again on the next pass")
			return
		}
		// remembered only once it is on the node, so a failed patch is tried again on the next pass
		lastKernelLog = v
	}
	if err := mgr.Add(&nodeagent.ConsoleCableSync{
		Client: mgr.GetClient(), NodeName: cfg.NodeName, Cable: nodeagent.NewCableClient(cfg.CableSocket),
		DeviceAccessNamespace: cfg.DeviceAccessNamespace, CablePort: cfg.ConsoleCablePort, Relay: relay, RelayKey: relayKey, KernelLog: kernelLog,
	}); err != nil {
		log.Error(err, "setup ConsoleCableSync")
		os.Exit(1)
	}
}
