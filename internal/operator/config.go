package operator

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/cybericebox/laboratory/internal/bandwidth"
	"github.com/cybericebox/laboratory/internal/grouppods"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/switches"
	"github.com/cybericebox/laboratory/pkg/config"
)

// MaxReconcileWorkers is the most workers one controller may be given: more than that only queues behind the client rate limit.
const MaxReconcileWorkers = 64

// MaxAPIQPS is the largest client rate limit the operator may be given: the API server and etcd are shared with the node-agents.
const MaxAPIQPS = 2000

type Config struct {
	// Bandwidth are the chart's bandwidth values (BANDWIDTH_*): with it on, the operator writes the bandwidth ceilings onto the
	// gateway, demux and L7 proxy pods (see package bandwidth).
	Bandwidth bandwidth.Settings
	// BandwidthEntryNamespaces are the namespaces of the WireGuard demux and the L7 proxy: each gets the ConfigMap with the entry
	// limits of every node (BANDWIDTH_ENTRY_NAMESPACES, comma separated).
	BandwidthEntryNamespaces []string `env:"BANDWIDTH_ENTRY_NAMESPACES" envSeparator:","`
	// DeviceAccessNamespace is the namespace of the device access service (DEVICE_ACCESS_NAMESPACE): the operator mirrors the tenants'
	// access public keys into the ConfigMap names.AccessKeysConfigMap there, which the service verifies console grants with. Empty: no
	// mirror (the console is off).
	DeviceAccessNamespace string `env:"DEVICE_ACCESS_NAMESPACE"`
	RuntimeObservation    bool   `env:"RUNTIME_OBSERVATION_ENABLED" envDefault:"false"`
	// ChecksEnabled and TerminalEnabled are the chart's checks.enabled and terminal.enabled (the same two the management agent reads):
	// the options of lab checks and the browser terminal. Nothing in the operator acts on them yet; the checker and the terminal
	// components will.
	ChecksEnabled bool `env:"CHECKS_ENABLED" envDefault:"false"`
	// ActivityReports is the chart's activityReports.enabled: the VPN and gateway pods made from now on keep the raw activity facts (the
	// operator itself reads the same variable for the egress facts).
	ActivityReports bool `env:"ACTIVITY_REPORTS" envDefault:"false"`
	TerminalEnabled bool `env:"TERMINAL_ENABLED" envDefault:"false"`
	// ConsoleCablesEnabled is the chart's consoleCables.enabled (off by default): devices may declare console and serial ports and a lab
	// may have console cables; a lab with them is refused while it is off (CONSOLE_CABLES_UNAVAILABLE).
	ConsoleCablesEnabled bool `env:"CONSOLE_CABLES_ENABLED" envDefault:"false"`
	// The feature switches of the laboratory (chart vpn.enabled, inetGateway.enabled, proxy.enabled with proxy.rdp.enabled and
	// proxy.vnc.enabled): what a Lab may ask for. The VPN and the internet are on by default, RDP and VNC are not (nothing serves them).
	VPNEnabled      bool `env:"VPN_ENABLED" envDefault:"true"`
	InternetEnabled bool `env:"INTERNET_ENABLED" envDefault:"true"`
	ProxyL7Enabled  bool `env:"PROXY_L7_ENABLED" envDefault:"true"`
	// AllowedRegistries are the registries lab images may come from (chart registry.allowedRegistries plus those of the platform's own
	// images); "*" allows every registry. A Lab with an image from another registry is Failed with REGISTRY_NOT_ALLOWED.
	AllowedRegistries []string `env:"ALLOWED_REGISTRIES" envSeparator:"," envDefault:"docker.io,ghcr.io,quay.io,registry.k8s.io"`
	ProxyRDPEnabled   bool     `env:"PROXY_RDP_ENABLED" envDefault:"false"`
	ProxyVNCEnabled   bool     `env:"PROXY_VNC_ENABLED" envDefault:"false"`
	// GatewayMaxConnectionsPerLab and GatewayNewConnectionsPerSecondPerLab: the limits of a lab's connections to the outside, for the
	// gateway pods created from now on (chart inetGateway.limits).
	GatewayMaxConnectionsPerLab          int `env:"GATEWAY_MAX_CONNECTIONS_PER_LAB" envDefault:"0"`
	GatewayNewConnectionsPerSecondPerLab int `env:"GATEWAY_NEW_CONNECTIONS_PER_SECOND_PER_LAB" envDefault:"0"`
	// VPNFirewall: "iptables" (the relation chains with connection tracking) or "nft" (nftables sets, no connection tracking) for the
	// VPN pods created from now on (VPN_FIREWALL, chart vpn.firewall).
	VPNFirewall string `env:"VPN_FIREWALL" envDefault:"iptables"`
	// VNIQuarantine is how long a retired VNI is not given out again (VNI_QUARANTINE), VNISweepInterval how often the sweep
	// retires leases that lost their owner and returns the VNIs that passed the quarantine (VNI_SWEEP_INTERVAL), VNIRetireFlush how
	// often the VNIs queued for retirement are written to the pool (VNI_RETIRE_FLUSH).
	VNIQuarantine    time.Duration `env:"VNI_QUARANTINE" envDefault:"10m"`
	VNISweepInterval time.Duration `env:"VNI_SWEEP_INTERVAL" envDefault:"5m"`
	VNIRetireFlush   time.Duration `env:"VNI_RETIRE_FLUSH" envDefault:"2s"`

	// LabWorkers, GroupWorkers, DeviceWorkers and ConnectionWorkers are how many objects of that kind are reconciled at the same time
	// (LAB_RECONCILE_WORKERS, GROUP_RECONCILE_WORKERS, DEVICE_RECONCILE_WORKERS, CONNECTION_RECONCILE_WORKERS; chart operator.workers).
	// One object is never worked on twice at once. The routing key of a LabGroup is claimed under a lock, so groups may be reconciled in parallel.
	LabWorkers        int `env:"LAB_RECONCILE_WORKERS" envDefault:"8"`
	GroupWorkers      int `env:"GROUP_RECONCILE_WORKERS" envDefault:"4"`
	DeviceWorkers     int `env:"DEVICE_RECONCILE_WORKERS" envDefault:"16"`
	ConnectionWorkers int `env:"CONNECTION_RECONCILE_WORKERS" envDefault:"8"`

	// APIQPS and APIBurst are the client-side rate limit of the operator's Kubernetes API client, shared by every controller and the
	// scheduler (API_QPS, API_BURST; chart operator.api). The client-go default of 20 and 30 would make the workers wait for one
	// another.
	APIQPS   float32 `env:"API_QPS" envDefault:"200"`
	APIBurst int     `env:"API_BURST" envDefault:"400"`

	// The egress monitor reads the per-minute summaries that the gateways write to their LabEgressReports (EGRESS_MONITOR_ENABLED),
	// keeps the connection log in the operator log and, with EGRESS_LOG_DIR, in daily files for EGRESS_LOG_RETENTION, and flags a lab when
	// EGRESS_SIGNAL_HOST_LABS labs hit one host name or it sat at its caps for EGRESS_SIGNAL_CAP_MINUTES minutes of ten.
	// The egress settings a NEW gateway pod gets (empty = the default of the gateway): EGRESS_DNS_UPSTREAMS (comma separated),
	// EGRESS_DNS_QUERIES_PER_SECOND, EGRESS_HOST_NEW_PER_SECOND, EGRESS_HOST_GATEWAY_NEW_PER_SECOND, EGRESS_MAX_CONN_SECONDS, EGRESS_TUNNEL_SUFFIXES ("-" = none),
	// EGRESS_ICMP_PER_SECOND (chart internetEgress).
	EgressDNSUpstreams            string        `env:"EGRESS_DNS_UPSTREAMS"`
	EgressDNSQueriesPerSecond     string        `env:"EGRESS_DNS_QUERIES_PER_SECOND"`
	EgressHostNewPerSecond        string        `env:"EGRESS_HOST_NEW_PER_SECOND"`
	EgressHostGatewayNewPerSecond string        `env:"EGRESS_HOST_GATEWAY_NEW_PER_SECOND"`
	EgressMaxConnSeconds          string        `env:"EGRESS_MAX_CONN_SECONDS"`
	EgressTunnelSuffixes          string        `env:"EGRESS_TUNNEL_SUFFIXES"`
	EgressICMPPerSecond           string        `env:"EGRESS_ICMP_PER_SECOND"`
	EgressMonitorEnabled          bool          `env:"EGRESS_MONITOR_ENABLED" envDefault:"true"`
	EgressLogDir                  string        `env:"EGRESS_LOG_DIR"`
	EgressLogRetention            time.Duration `env:"EGRESS_LOG_RETENTION" envDefault:"720h"`
	EgressSignalHostLabs          int           `env:"EGRESS_SIGNAL_HOST_LABS" envDefault:"20"`
	EgressSignalCapMinutes        int           `env:"EGRESS_SIGNAL_CAP_MINUTES" envDefault:"3"`
	// Acceptance gate stays false until final native proof; advertising remains false.
	RequiredSnapshotAvailable bool `env:"REQUIRED_SNAPSHOT_AVAILABLE" envDefault:"false"`
	// PublicVPNEndpoint is the host:port advertised to WireGuard clients (demux public address); a host alone gets the default port.
	// Required, no default: the domain comes only from configuration.
	PublicVPNEndpoint string `env:"PUBLIC_VPN_ENDPOINT,notEmpty"`
	// BaseDomain is the cluster ingress base domain used for device exposure URLs.
	// Required, no default.
	BaseDomain string `env:"BASE_DOMAIN,notEmpty"`
	// ProxySourceCIDRs is an optional list of CIDR blocks whose traffic the proxy sends when
	// using hostNetwork (e.g. in Kind, the proxy runs as a hostNetwork pod and its source IP is
	// the node IP, not a pod IP, so namespace/label selectors in NetworkPolicy don't apply).
	// Each CIDR is added as an ipBlock peer in the generated web-exposure NetworkPolicy.
	// Format: comma-separated CIDR strings, e.g. "172.18.0.4/32".
	ProxySourceCIDRs []string `env:"PROXY_SOURCE_CIDRS" envSeparator:","`
	// WGDemuxMode is the mode of the WireGuard demux (userspace, tc or xdp; the chart value proxy.wg.mode). In tc and xdp the demux runs on the
	// host network, so its packets reach the VPN pods with a node address, and the VPN pods' policy admits the nodes on the WireGuard port.
	WGDemuxMode string `env:"WG_DEMUX_MODE" envDefault:"userspace"`
	// LabBaseNetwork is the one address space of the lab networks (LAB_BASE_NETWORK, default 10.128.0.0/9): the first block of the VPN client
	// subnet (VPNClientPrefixLength, a /23 by default) is the VPN clients, every /24 after it goes to a gateway of a lab, VPN or Internet,
	// first free number.
	LabBaseNetwork string `env:"LAB_BASE_NETWORK"`
	// VPNClientPrefixLength is the prefix length of the VPN client subnet of a NEW group (VPN_CLIENT_PREFIX_LENGTH, chart vpn.clientPrefixLength,
	// 22 to 24, default 23): the first block of that size of LabBaseNetwork. A group that exists keeps the one it was made with.
	VPNClientPrefixLength int `env:"VPN_CLIENT_PREFIX_LENGTH" envDefault:"23"`
	// MaxLabGateways is the most gateways (VPN entries and Internet exits together) one lab may have
	// (MAX_LAB_GATEWAYS, chart operator.maxLabGateways). The agent refuses a lab with more when it is created; the operator checks again.
	MaxLabGateways int `env:"MAX_LAB_GATEWAYS" envDefault:"10"`
	// VPNImage is the container image for per-LabGroup VPN pods. Required, no default: the chart passes
	// repository:tag (the tag is the release tag: image.tag, else the chart appVersion).
	VPNImage string `env:"VPN_IMAGE,notEmpty"`
	// GatewayImage is the container image for per-LabGroup gateway pods. The VPN and the gateway are one image (laboratory-lab, two
	// commands): empty means VPNImage.
	GatewayImage string `env:"GATEWAY_IMAGE"`
	// GroupPods are the resources of the VPN and gateway pods of a new LabGroup (requests = limits).
	GroupPods grouppods.Config
	// GroupPriorityClass and DevicePriorityClass are the PriorityClasses of the VPN and gateway pods and of the device pods
	// (the chart creates them, values priorityClasses). Empty = no class (tests, a development stand).
	GroupPriorityClass  string `env:"PRIORITY_CLASS_GROUP"`
	DevicePriorityClass string `env:"PRIORITY_CLASS_DEVICE"`
	// LabSchedulerName is the kube-scheduler profile that places the pods of labs (devices, VPN, gateway): a bin-packing one, so
	// the nodes fill up one after another and no hole is left that a big device cannot use. Empty = the default scheduler (the
	// chart sets it when labScheduler.enabled). System pods never use it.
	LabSchedulerName string `env:"LAB_SCHEDULER_NAME"`
	// LabPodTerminationGraceSeconds is the terminationGracePeriodSeconds of every pod of a lab (devices, VPN, gateway). They need no
	// graceful drain, and the default 30 s makes a deleted lab's namespace live that long. 0 = the Kubernetes default.
	LabPodTerminationGraceSeconds int64 `env:"LAB_POD_TERMINATION_GRACE_SECONDS" envDefault:"5"`
	// NetConfigImage is the image for the optional device init-container that
	// assigns static IP/routes. Needs iproute2 + sh; node-agent image has both.
	// Required, no default.
	NetConfigImage string `env:"NETCONFIG_IMAGE,notEmpty"`
	// LabNodeSelectorJSON is a JSON-encoded map[string]string of nodeSelector labels
	// applied to all runtime lab pods (VPN, gateway, device).
	LabNodeSelectorJSON string `env:"LAB_NODE_SELECTOR" envDefault:"{}"`
	// LabTolerationsJSON is a JSON-encoded []corev1.Toleration applied to all runtime lab pods.
	LabTolerationsJSON string `env:"LAB_TOLERATIONS" envDefault:"[]"`
	// AgentEnabled gates creation of the management-agent RoleBinding in each LabGroup namespace. On by default, as in the chart: a
	// binding to an agent that does not run grants nothing.
	AgentEnabled bool `env:"AGENT_ENABLED" envDefault:"true"`
	// AgentServiceAccount and AgentServiceNamespace are the management agent's identity bound by that RoleBinding (empty =
	// names.AgentServiceAccount in names.AgentNamespace, the chart's defaults).
	AgentServiceAccount   string `env:"AGENT_SERVICE_ACCOUNT"`
	AgentServiceNamespace string `env:"AGENT_SERVICE_NAMESPACE"`
	// OperatorServiceAccount and OperatorNamespace are the operator's own identity: in every LabGroup namespace it binds that
	// ServiceAccount to the ClusterRole of its working permissions (it has no cluster-wide write access). Empty =
	// names.OperatorServiceAccount in names.SystemNamespace.
	OperatorServiceAccount string `env:"OPERATOR_SERVICE_ACCOUNT"`
	OperatorNamespace      string `env:"OPERATOR_NAMESPACE"`
	// ProxyEnabled gates the RoleBinding that lets the L7 proxy write its traffic reports in each group namespace. On by default,
	// as in the chart.
	ProxyEnabled bool `env:"PROXY_ENABLED" envDefault:"true"`
	// NetworkPolicyEnabled gates creation of the default-deny NetworkPolicy
	// baseline in each LabGroup namespace.
	NetworkPolicyEnabled bool `env:"NETWORK_POLICY_ENABLED" envDefault:"true"`
	// VPNStatsInterval is how often the VPN pod of a NEW group samples traffic statistics (env STATS_INTERVAL of the pod).
	VPNStatsInterval time.Duration `env:"VPN_STATS_INTERVAL" envDefault:"30s"`
	// ImagePullSecrets lists registry Secrets (kubernetes.io/dockerconfigjson) in the
	// operator namespace, created outside the chart. The operator copies them into
	// every group namespace and sets them on the VPN, gateway and device pods, so a
	// private registry works for lab workloads. Empty means public images only.
	ImagePullSecrets []string `env:"IMAGE_PULL_SECRETS" envSeparator:","`
	// SupportEmail is the contact address shown to participants on the VPN
	// probe page. Passed to every per-LabGroup VPN pod as SUPPORT_EMAIL.
	// Required and not empty: the deploy always passes it.
	SupportEmail string `env:"SUPPORT_EMAIL,notEmpty"`

	// TenantEnrollmentTTL is how long an unused tenant enrollment token works.
	TenantEnrollmentTTL time.Duration `env:"TENANT_ENROLLMENT_TTL" envDefault:"24h"`

	// Scheduler: pods start through a conveyor so that a burst of labs does not
	// overload the cluster. See DEPLOY.md, "Scheduler".

	// SchedulerEnabled turns the queue on. Off: every pod starts as soon as its
	// object is created.
	SchedulerEnabled bool `env:"SCHEDULER_ENABLED" envDefault:"true"`
	// SchedulerMaxPods is the largest number of pods starting at once. A pod holds
	// its slot from dispatch until it is Ready or declared failed. 0 sets no limit
	// (prepull and the resource check still apply).
	SchedulerMaxPods int `env:"SCHEDULER_MAX_PODS" envDefault:"20"`
	// SchedulerStartupTimeout is how long a dispatched pod may take to become Ready
	// before it is declared failed and its slot is freed.
	SchedulerStartupTimeout time.Duration `env:"SCHEDULER_STARTUP_TIMEOUT" envDefault:"5m"`
	// SchedulerRestartThreshold is the number of restarts after which a pod that is
	// not Ready is declared failed before the timeout.
	SchedulerRestartThreshold int `env:"SCHEDULER_RESTART_THRESHOLD" envDefault:"5"`
	// SchedulerPlatformReservePercent is the platform reserve: the share of the schedulable CPU and memory
	// (allocatable, so after the kubelet's own reserve, and counted after DaemonSet and proxy requests) that user
	// labs can never consume. SchedulerPlatformReserveCPU and SchedulerPlatformReserveMemory are an extra
	// absolute reserve on EVERY schedulable node (quantities, "0" = none).
	SchedulerPlatformReservePercent int    `env:"SCHEDULER_PLATFORM_RESERVE_PERCENT" envDefault:"10"`
	SchedulerPlatformReserveCPU     string `env:"SCHEDULER_PLATFORM_RESERVE_CPU" envDefault:"0"`
	SchedulerPlatformReserveMemory  string `env:"SCHEDULER_PLATFORM_RESERVE_MEMORY" envDefault:"0"`
	// SchedulerPackingReservePercent is the hidden packing reserve taken per node from what is free there after the non-lab
	// pods. SchedulerPackingReserveCPU and SchedulerPackingReserveMemory, when not "0", replace the percent for that
	// resource. The agent reads the same values, so both report the same room.
	SchedulerPackingReservePercent int    `env:"SCHEDULER_PACKING_RESERVE_PERCENT" envDefault:"15"`
	SchedulerPackingReserveCPU     string `env:"SCHEDULER_PACKING_RESERVE_CPU" envDefault:"0"`
	SchedulerPackingReserveMemory  string `env:"SCHEDULER_PACKING_RESERVE_MEMORY" envDefault:"0"`
	// SchedulerResourceCheck holds a pod back while no node has room for its requests.
	SchedulerResourceCheck bool `env:"SCHEDULER_RESOURCE_CHECK" envDefault:"true"`
	// SchedulerPrepull pulls the images of a group onto the nodes before its first pod starts.
	SchedulerPrepull bool `env:"SCHEDULER_PREPULL" envDefault:"true"`
	// SchedulerPrepullTimeout bounds the wait for the image prepull; dispatch goes on after it.
	SchedulerPrepullTimeout time.Duration `env:"SCHEDULER_PREPULL_TIMEOUT" envDefault:"5m"`
	// SchedulerAgingSeconds is how long a gang waits before the room it needs is kept for it (the oldest such gang only), so a
	// stream of small gangs cannot keep a big one out; 0: no aging. Off by default: the kept room is held against every tenant
	// with no time limit, so enable it once the reservation scopes the aged room.
	SchedulerAgingSeconds int `env:"SCHEDULER_AGING_SECONDS" envDefault:"0"`

	// Capacity (DEPLOY.md, "Maximum capacity and node autoscaling"). CapacityBudgetCPU and CapacityBudgetMemory are the room
	// for labs the autoscaled lab nodes (label cybericebox.com/node-group) may give at most (both, or neither: no budget, the
	// maximum is the current capacity). The agent reads the same values. CapacityNodeTimeout is how long every dispatched pod of
	// a group has to get a node before the whole group is withdrawn and queued again (the gang commit, always on).
	CapacityBudgetCPU    string        `env:"CAPACITY_BUDGET_CPU"`
	CapacityBudgetMemory string        `env:"CAPACITY_BUDGET_MEMORY"`
	CapacityNodeTimeout  time.Duration `env:"CAPACITY_NODE_TIMEOUT" envDefault:"15m"`

	// PlaceholdersEnabled makes the operator hold the room of a Reservation with placeholder pods from PlaceholdersLead before its
	// window (chart capacity.placeholders). PlaceholdersLead is the time a node needs to join the cluster. PlaceholdersBlockMemory is the
	// memory of one placeholder (its CPU follows the cpu:memory ratio of the reservation). PlaceholdersImage is the pause image the nodes
	// pull directly. PriorityClassReservation is the class of the pods.
	PlaceholdersEnabled      bool          `env:"PLACEHOLDERS_ENABLED" envDefault:"false"`
	PlaceholdersLead         time.Duration `env:"PLACEHOLDERS_LEAD" envDefault:"10m"`
	PlaceholdersBlockMemory  string        `env:"PLACEHOLDERS_BLOCK_MEMORY" envDefault:"256Mi"`
	PlaceholdersImage        string        `env:"PLACEHOLDERS_IMAGE"`
	PriorityClassReservation string        `env:"PRIORITY_CLASS_RESERVATION"`

	// ReservationEndingNoticeSeconds is how long before the end of a Reservation its Ending condition is set (and how long a
	// reservation whose tenant is gone still lives); at the end its groups are deleted. 0: no notice.
	ReservationEndingNoticeSeconds int `env:"RESERVATION_ENDING_NOTICE_SECONDS" envDefault:"300"`

	// RequireAdmissionPolicy makes the operator check at start that the chart's admission policies are enforced on it and
	// exit if they are not (the chart sets it with operator.admissionPolicy.enabled). On by default, as in the chart: an operator that
	// is not confined must be asked for by name (OPERATOR_REQUIRE_ADMISSION_POLICY=false: a developer's machine, where it is not the
	// ServiceAccount the policies are about, or a deploy without the chart).
	RequireAdmissionPolicy bool `env:"OPERATOR_REQUIRE_ADMISSION_POLICY" envDefault:"true"`
	// AdmissionPolicyTimeout is how long the operator waits at start for the policies to be enforced.
	AdmissionPolicyTimeout time.Duration `env:"OPERATOR_ADMISSION_POLICY_TIMEOUT" envDefault:"90s"`

	// DeviceDefaultCPU and DeviceDefaultMemory are the requests and limits of a
	// device container that declares neither (requests always equal limits, so
	// the pod is Guaranteed). Empty leaves such a device without resources.
	DeviceDefaultCPU    string `env:"DEVICE_DEFAULT_CPU" envDefault:"100m"`
	DeviceDefaultMemory string `env:"DEVICE_DEFAULT_MEMORY" envDefault:"256Mi"`
	// DeviceMaxCPU and DeviceMaxMemory are the chart maxima of one device (limits.device.maxCpu / maxMemory). A device object
	// that asks for more (it predates the agent's check, or was made by hand) gets its CPU clamped to DeviceMaxCPU; a memory above
	// DeviceMaxMemory refuses it (Ready=False, reason DeviceMemoryAboveMaximum), it is never clamped.
	DeviceMaxCPU    string `env:"DEVICE_MAX_CPU" envDefault:"2000m"`
	DeviceMaxMemory string `env:"DEVICE_MAX_MEMORY" envDefault:"4Gi"`
	// DeviceNoCPULimit runs devices that declare no cpuLimit with a CPU request only (limits.device.noCpuLimit).
	DeviceNoCPULimit bool `env:"DEVICE_NO_CPU_LIMIT" envDefault:"false"`

	// Profiles are the device profiles this cluster offers and how they map to nodes (chart microvm.*, profileLabels.*).
	Profiles nodecap.ProfileConfig

	// DeviceUserNamespaces runs device pods with hostUsers: false (default on; a hidden setting, not shown in any UI).
	// DeviceEphemeralStorage limits the writable layer, logs and emptyDirs of a device ("" or "0" = no limit).
	DeviceUserNamespaces   bool   `env:"DEVICE_USER_NAMESPACES" envDefault:"true"`
	DeviceEphemeralStorage string `env:"DEVICE_EPHEMERAL_STORAGE" envDefault:"2Gi"`

	// State is the device state persistence configuration (snapshot registry
	// and snapshot policy). Every field is optional; Enabled=false is today's
	// behaviour.
	State StateConfig

	// Cache is the image cache: lab images are pulled through the platform's
	// pull-through cache (zot with on-demand sync) instead of straight from the
	// upstream registries. Independent of State.
	Cache CacheConfig
}

// CacheConfig configures the image cache rewrite of lab image references.
type CacheConfig struct {
	Enabled bool `env:"IMAGE_CACHE_ENABLED" envDefault:"false"`
	// Prefix is host:port of the cache as the nodes see it (the node-agent's localhost forwarder); empty = names.RegistryNodePrefix.
	Prefix string `env:"IMAGE_CACHE_PREFIX"`
	// Registries are the upstream registries the cache serves; with the cache on a reference to
	// any other registry is refused, never pulled directly.
	// PinTTL is how long a resolved image digest is remembered, so labs created in
	// the same wave run the same image even when the upstream tag moves.
	PinTTL time.Duration `env:"IMAGE_CACHE_PIN_TTL" envDefault:"30m"`
	// PinConcurrency is how many image tags are resolved at once, in the background, for new labs (IMAGE_CACHE_PIN_CONCURRENCY).
	PinConcurrency int `env:"IMAGE_CACHE_PIN_CONCURRENCY" envDefault:"8"`
	// RequireDigest (IMAGE_CACHE_REQUIRE_DIGEST, the chart's registry.cache.requireDigest, like GATE_REQUIRE_DIGEST of the gate; on by
	// default): a tag that cannot be resolved to a digest fails the creation of the lab. Off, it is pulled by its tag.
	RequireDigest bool     `env:"IMAGE_CACHE_REQUIRE_DIGEST" envDefault:"true"`
	Registries    []string `env:"IMAGE_CACHE_REGISTRIES" envSeparator:"," envDefault:"docker.io,ghcr.io,quay.io,registry.k8s.io"`
	// PlainHTTPRegistries are the served registries the chart lists with an http:// url (IMAGE_CACHE_PLAIN_HTTP_REGISTRIES): the tag resolver
	// asks them over plain http, as the registry gate does.
	PlainHTTPRegistries []string `env:"IMAGE_CACHE_PLAIN_HTTP_REGISTRIES" envSeparator:","`
}

// Rewriter returns the image reference rewriter; the zero one (no rewrite)
// when the cache is off.
func (c CacheConfig) Rewriter() imagecache.Rewriter {
	if !c.Enabled {
		return imagecache.Rewriter{}
	}
	return imagecache.Rewriter{Prefix: c.Prefix, Registries: c.Registries}
}

// StateConfig configures device state persistence: devices of new labs run as
// bare Pods whose writable layer the node-agent snapshots into the platform
// snapshot registry.
type StateConfig struct {
	Enabled bool `env:"STATE_PERSISTENCE_ENABLED" envDefault:"false"`
	// RegistryAddr is host:port of the registry gate's TLS port, used by the operator to drop snapshots (device reset, retention);
	// empty = names.RegistryGateAddr. The operator is known to the gate by its own projected ServiceAccount token (RegistryTokenFile,
	// audience laboratory-registry-gate) and trusts the certificate authority in RegistryCAFile (the chart mounts the ConfigMap
	// laboratory-registry-ca); it has no registry account. Without a CA file the operator speaks plain http (a development setup).
	RegistryAddr      string `env:"STATE_REGISTRY_ADDR"`
	RegistryCAFile    string `env:"STATE_REGISTRY_CA_FILE"`
	RegistryTokenFile string `env:"STATE_REGISTRY_TOKEN_FILE" envDefault:"/var/run/secrets/registry-gate/token"`
	// RegistryInsecureDev (STATE_REGISTRY_INSECURE_DEV): plain http and no token, for development. Without a CA file and without it the
	// operator refuses to talk to the registry: its token never travels in the clear.
	RegistryInsecureDev bool `env:"STATE_REGISTRY_INSECURE_DEV" envDefault:"false"`
	// Debounce is how long a device's writable layer must stay quiet before a snapshot.
	Debounce time.Duration `env:"STATE_DEBOUNCE" envDefault:"5s"`
	// ExcludePaths are never snapshotted (comma-separated absolute paths).
	ExcludePaths []string `env:"STATE_EXCLUDE_PATHS" envSeparator:"," envDefault:"/tmp,/var/tmp,/run"`
	// WriteQuota is the quota per device, a Kubernetes quantity ("512Mi").
	WriteQuota string `env:"STATE_WRITE_QUOTA" envDefault:"512Mi"`
	// MaxFileSize: a regular file larger than this is left out of a snapshot (a Kubernetes quantity).
	MaxFileSize string `env:"STATE_MAX_FILE_SIZE" envDefault:"256Mi"`
	// VMWriteQuota and VMMaxFileSize are WriteQuota and MaxFileSize of a vm device (a Kubernetes quantity each): a qcow2 layer of a busy guest is
	// large, and a layer over the file size limit is refused, not skipped. An empty VMMaxFileSize is the quota.
	VMWriteQuota  string `env:"STATE_VM_WRITE_QUOTA" envDefault:"8Gi"`
	VMMaxFileSize string `env:"STATE_VM_MAX_FILE_SIZE"`
	// MaxEntries caps the entries of one snapshot layer (the byte quota does not count empty files).
	MaxEntries int `env:"STATE_MAX_ENTRIES" envDefault:"100000"`
	// TenantQuota is what the snapshots of all of one tenant's devices may take in the registry together (a Kubernetes
	// quantity; "0" = no limit); a tenant may be given less (Tenant.spec.persistence.registryQuota).
	TenantQuota string `env:"STATE_TENANT_QUOTA" envDefault:"10Gi"`
	// MaxLayers is the snapshot layer count after which the chain is squashed.
	MaxLayers int32 `env:"STATE_MAX_LAYERS" envDefault:"10"`
	// Retention is how long the snapshots of a deleted lab are kept.
	Retention time.Duration `env:"STATE_RETENTION" envDefault:"168h"`
	// NodeLossForceDeleteAfter: a snapshot-backed device pod that stays Terminating this long on a NotReady or missing node is
	// force-deleted and the device recreated from its last snapshot ("0" = never).
	NodeLossForceDeleteAfter time.Duration `env:"STATE_NODE_LOSS_FORCE_DELETE_AFTER" envDefault:"5m"`
	// RetentionInterval is how often the retention sweep runs.
	RetentionInterval time.Duration `env:"STATE_RETENTION_INTERVAL" envDefault:"10m"`
}

// WriteQuotaBytes parses WriteQuota.
func (c StateConfig) WriteQuotaBytes() (int64, error) {
	q, err := resource.ParseQuantity(c.WriteQuota)
	if err != nil {
		return 0, fmt.Errorf("STATE_WRITE_QUOTA %q: %w", c.WriteQuota, err)
	}
	return q.Value(), nil
}

// TenantQuotaBytes parses TenantQuota.
func (c StateConfig) TenantQuotaBytes() (int64, error) {
	q, err := resource.ParseQuantity(c.TenantQuota)
	if err != nil || q.Sign() < 0 {
		return 0, fmt.Errorf("STATE_TENANT_QUOTA %q is not a non-negative quantity", c.TenantQuota)
	}
	return q.Value(), nil
}

// VMWriteQuotaBytes parses VMWriteQuota.
func (c StateConfig) VMWriteQuotaBytes() (int64, error) {
	if c.VMWriteQuota == "" {
		return 0, nil // no setting of its own: the vm device has the container values
	}
	q, err := resource.ParseQuantity(c.VMWriteQuota)
	if err != nil || q.Sign() <= 0 {
		return 0, fmt.Errorf("STATE_VM_WRITE_QUOTA %q is not a positive quantity", c.VMWriteQuota)
	}
	return q.Value(), nil
}

// VMMaxFileBytes parses VMMaxFileSize; empty is the VM write quota.
func (c StateConfig) VMMaxFileBytes() (int64, error) {
	if c.VMMaxFileSize == "" {
		return c.VMWriteQuotaBytes()
	}
	q, err := resource.ParseQuantity(c.VMMaxFileSize)
	if err != nil || q.Sign() <= 0 {
		return 0, fmt.Errorf("STATE_VM_MAX_FILE_SIZE %q is not a positive quantity", c.VMMaxFileSize)
	}
	return q.Value(), nil
}

// MaxFileBytes parses MaxFileSize.
func (c StateConfig) MaxFileBytes() (int64, error) {
	q, err := resource.ParseQuantity(c.MaxFileSize)
	if err != nil {
		return 0, fmt.Errorf("STATE_MAX_FILE_SIZE %q: %w", c.MaxFileSize, err)
	}
	return q.Value(), nil
}

// applyDefaults fills what is left empty with the platform's own values: the chart's identities, the registry addresses, the
// default WireGuard port, the gateway image (one image with the VPN, two commands).
func (cfg *Config) applyDefaults() {
	cfg.PublicVPNEndpoint = names.WithPublicVPNPort(cfg.PublicVPNEndpoint)
	if cfg.GatewayImage == "" {
		cfg.GatewayImage = cfg.VPNImage
	}
	for dst, def := range map[*string]string{
		&cfg.AgentServiceAccount:    names.AgentServiceAccount,
		&cfg.AgentServiceNamespace:  names.AgentNamespace,
		&cfg.OperatorServiceAccount: names.OperatorServiceAccount,
		&cfg.OperatorNamespace:      names.SystemNamespace,
		&cfg.Cache.Prefix:           names.RegistryNodePrefix,
		&cfg.State.RegistryAddr:     names.RegistryGateAddr,
	} {
		if *dst == "" {
			*dst = def
		}
	}
}

// validateQuantities checks that the quotas of the state persistence settings are quantities.
func (c StateConfig) validateQuantities() error {
	if _, err := c.TenantQuotaBytes(); err != nil {
		return err
	}
	if _, err := c.WriteQuotaBytes(); err != nil {
		return err
	}
	_, err := c.MaxFileBytes()
	return err
}

// resolveLabNetwork settles the one lab base network and checks the limit of gateways per lab.
func (cfg *Config) resolveLabNetwork() error {
	base, err := ResolveLabBaseNetwork(cfg.LabBaseNetwork)
	if err != nil {
		return err
	}
	cfg.LabBaseNetwork = base
	if err := CheckVPNClientPrefix(base, cfg.VPNClientPrefixLength); err != nil {
		return err
	}
	if cfg.MaxLabGateways < 1 || cfg.MaxLabGateways > 64 {
		return fmt.Errorf("MAX_LAB_GATEWAYS must be between 1 and 64")
	}
	return nil
}

func LoadConfig() (*Config, error) {
	cfg := &Config{}
	if err := config.Load(cfg); err != nil {
		return nil, err
	}
	if address, err := mail.ParseAddress(cfg.SupportEmail); err != nil || address.Address != cfg.SupportEmail {
		return nil, fmt.Errorf("SUPPORT_EMAIL %q is not a plain email address", cfg.SupportEmail)
	}
	if !names.ValidDemuxMode(cfg.WGDemuxMode) {
		return nil, fmt.Errorf("WG_DEMUX_MODE %q is not userspace, tc or xdp", cfg.WGDemuxMode)
	}
	cfg.applyDefaults()
	if err := cfg.resolveLabNetwork(); err != nil {
		return nil, err
	}
	for name, image := range exactImages(cfg) {
		if err := checkExactImage(image); err != nil {
			return nil, fmt.Errorf("%s %q: %w", name, image, err)
		}
	}
	if err := validateThroughput(cfg); err != nil {
		return nil, err
	}
	if cfg.SchedulerMaxPods < 0 {
		return nil, fmt.Errorf("SCHEDULER_MAX_PODS must not be negative")
	}
	if cfg.SchedulerPlatformReservePercent < 0 || cfg.SchedulerPlatformReservePercent >= 100 {
		return nil, fmt.Errorf("SCHEDULER_PLATFORM_RESERVE_PERCENT must be in [0,100)")
	}
	for name, v := range map[string]string{"SCHEDULER_PLATFORM_RESERVE_CPU": cfg.SchedulerPlatformReserveCPU, "SCHEDULER_PLATFORM_RESERVE_MEMORY": cfg.SchedulerPlatformReserveMemory} {
		if q, err := resource.ParseQuantity(v); err != nil || q.Sign() < 0 {
			return nil, fmt.Errorf("%s %q is not a non-negative quantity", name, v)
		}
	}
	if err := validateRoom(cfg); err != nil {
		return nil, err
	}
	if err := validatePlaceholders(cfg); err != nil {
		return nil, err
	}
	if cfg.SchedulerStartupTimeout <= 0 {
		return nil, fmt.Errorf("SCHEDULER_STARTUP_TIMEOUT must be positive")
	}
	if cfg.SchedulerRestartThreshold < 1 {
		return nil, fmt.Errorf("SCHEDULER_RESTART_THRESHOLD must be at least 1")
	}
	if cfg.SchedulerAgingSeconds < 0 {
		return nil, fmt.Errorf("SCHEDULER_AGING_SECONDS must not be negative (0 turns aging off)")
	}
	if cfg.ReservationEndingNoticeSeconds < 0 {
		return nil, fmt.Errorf("RESERVATION_ENDING_NOTICE_SECONDS must not be negative")
	}
	for name, v := range map[string]string{"DEVICE_DEFAULT_CPU": cfg.DeviceDefaultCPU, "DEVICE_DEFAULT_MEMORY": cfg.DeviceDefaultMemory} {
		if v == "" {
			continue
		}
		if _, err := resource.ParseQuantity(v); err != nil {
			return nil, fmt.Errorf("%s %q: %w", name, v, err)
		}
	}
	if v := cfg.DeviceEphemeralStorage; v != "" && v != "0" {
		if q, err := resource.ParseQuantity(v); err != nil || q.Sign() < 0 {
			return nil, fmt.Errorf("DEVICE_EPHEMERAL_STORAGE %q is not a quantity", v)
		}
	} else {
		cfg.DeviceEphemeralStorage = ""
	}
	if cfg.State.MaxEntries <= 0 {
		return nil, fmt.Errorf("STATE_MAX_ENTRIES must be positive")
	}
	if err := cfg.State.validateQuantities(); err != nil {
		return nil, err
	}
	if err := cfg.GroupPods.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// checkExactImage refuses an image reference that moves: no tag (the container runtime reads that as latest) or the tag latest. A
// digest is exact. Production runs exact versions, so a node never has an old image under the same name as a new one.
func checkExactImage(image string) error {
	if strings.Contains(image, "@") {
		return nil
	}
	name := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndex(name, ":")
	if i < 0 || name[i+1:] == "" {
		return fmt.Errorf("has no tag: use an exact version tag")
	}
	if name[i+1:] == "latest" {
		return fmt.Errorf("has the tag latest: use an exact version tag")
	}
	return nil
}

// ParseLabScheduling deserialises the JSON-encoded nodeSelector and tolerations
// from the operator config into typed values ready for pod specs.
func ParseLabScheduling(cfg *Config) (nodeSelector map[string]string, tolerations []corev1.Toleration, err error) {
	if err = json.Unmarshal([]byte(cfg.LabNodeSelectorJSON), &nodeSelector); err != nil {
		return nil, nil, fmt.Errorf("parse LAB_NODE_SELECTOR: %w", err)
	}
	if err = json.Unmarshal([]byte(cfg.LabTolerationsJSON), &tolerations); err != nil {
		return nil, nil, fmt.Errorf("parse LAB_TOLERATIONS: %w", err)
	}
	return nodeSelector, tolerations, nil
}

// ParseCapacity is the static maximum capacity of the lab nodes (nodecap.Maximum): none without a budget.
func ParseCapacity(cfg *Config) (nodecap.Maximum, error) {
	return nodecap.ParseMaximum(cfg.CapacityBudgetCPU, cfg.CapacityBudgetMemory)
}

// PlaceholderBlockBytes is PlaceholdersBlockMemory in bytes.
func (cfg *Config) PlaceholderBlockBytes() int64 {
	q, err := resource.ParseQuantity(cfg.PlaceholdersBlockMemory)
	if err != nil {
		return 0
	}
	return q.Value()
}

// validatePlaceholders checks the placeholder settings (only when they are on: a chart that has them off renders none).
func validatePlaceholders(cfg *Config) error {
	if !cfg.PlaceholdersEnabled {
		return nil
	}
	if !cfg.SchedulerEnabled || !cfg.SchedulerResourceCheck {
		return fmt.Errorf("PLACEHOLDERS_ENABLED needs SCHEDULER_ENABLED and SCHEDULER_RESOURCE_CHECK: the placeholders hold room per node")
	}
	if cfg.PlaceholdersLead <= 0 || cfg.PlaceholdersLead > 24*time.Hour {
		return fmt.Errorf("PLACEHOLDERS_LEAD must be positive and at most 24h")
	}
	if b := cfg.PlaceholderBlockBytes(); b < 1<<20 {
		return fmt.Errorf("PLACEHOLDERS_BLOCK_MEMORY %q is not a quantity of at least 1Mi", cfg.PlaceholdersBlockMemory)
	}
	if cfg.PriorityClassReservation == "" {
		return fmt.Errorf("PRIORITY_CLASS_RESERVATION is required with PLACEHOLDERS_ENABLED")
	}
	if err := checkExactImage(cfg.PlaceholdersImage); err != nil {
		return fmt.Errorf("PLACEHOLDERS_IMAGE %q: %w", cfg.PlaceholdersImage, err)
	}
	return nil
}

// validateCapacity checks the budget and the node timeout.
func validateCapacity(cfg *Config) error {
	if _, err := ParseCapacity(cfg); err != nil {
		return err
	}
	if cfg.CapacityNodeTimeout <= 0 {
		return fmt.Errorf("CAPACITY_NODE_TIMEOUT must be positive")
	}
	return nil
}

// validateRoom checks what decides the room of the lab nodes: the static maximum, the node timeout and the packing reserve.
func validateRoom(cfg *Config) error {
	if err := validateCapacity(cfg); err != nil {
		return err
	}
	if cfg.SchedulerPackingReservePercent < 0 || cfg.SchedulerPackingReservePercent >= 50 {
		return fmt.Errorf("SCHEDULER_PACKING_RESERVE_PERCENT must be in [0,50)")
	}
	for name, v := range map[string]string{"SCHEDULER_PACKING_RESERVE_CPU": cfg.SchedulerPackingReserveCPU, "SCHEDULER_PACKING_RESERVE_MEMORY": cfg.SchedulerPackingReserveMemory} {
		if q, err := resource.ParseQuantity(v); err != nil || q.Sign() < 0 {
			return fmt.Errorf("%s %q is not a non-negative quantity", name, v)
		}
	}
	return nil
}

// validateThroughput checks the settings that set how much the operator does at once: the reconcile workers, the client rate limit
// and the background digest resolutions.
func validateThroughput(cfg *Config) error {
	for name, v := range map[string]int{"LAB_RECONCILE_WORKERS": cfg.LabWorkers, "GROUP_RECONCILE_WORKERS": cfg.GroupWorkers, "DEVICE_RECONCILE_WORKERS": cfg.DeviceWorkers, "CONNECTION_RECONCILE_WORKERS": cfg.ConnectionWorkers} {
		if v < 1 || v > MaxReconcileWorkers {
			return fmt.Errorf("%s must be between 1 and %d (got %d)", name, MaxReconcileWorkers, v)
		}
	}
	if cfg.APIQPS < 1 || cfg.APIQPS > MaxAPIQPS || cfg.APIBurst < int(cfg.APIQPS) || cfg.APIBurst > 2*MaxAPIQPS {
		return fmt.Errorf("API_QPS must be between 1 and %d and API_BURST between API_QPS and %d (got %v and %d)", MaxAPIQPS, 2*MaxAPIQPS, cfg.APIQPS, cfg.APIBurst)
	}
	if cfg.Cache.PinConcurrency < 1 || cfg.Cache.PinConcurrency > 64 {
		return fmt.Errorf("IMAGE_CACHE_PIN_CONCURRENCY must be between 1 and 64 (got %d)", cfg.Cache.PinConcurrency)
	}
	return nil
}

// Switches is what the laboratory serves, from the chart: the rule that says what a Lab may ask for (package switches).
func (c *Config) Switches() switches.Cluster {
	return switches.Cluster{VPN: c.VPNEnabled, Internet: c.InternetEnabled, L7: c.ProxyL7Enabled, Terminal: c.TerminalEnabled, RDP: c.ProxyRDPEnabled, VNC: c.ProxyVNCEnabled, Checks: c.ChecksEnabled, ConsoleCables: c.ConsoleCablesEnabled}
}

// exactImages are the images the operator puts in pods, by the variable that names them: each must carry an exact tag. The vm launcher
// is one of them when the vm profile is offered.
func exactImages(cfg *Config) map[string]string {
	images := map[string]string{"VPN_IMAGE": cfg.VPNImage, "GATEWAY_IMAGE": cfg.GatewayImage, "NETCONFIG_IMAGE": cfg.NetConfigImage}
	if cfg.Profiles.VMEnabled {
		images["VM_LAUNCHER_IMAGE"] = cfg.Profiles.VMLauncherImage
	}
	return images
}
