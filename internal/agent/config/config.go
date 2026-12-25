package config

import (
	"fmt"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/cybericebox/laboratory/internal/grouppods"
	"github.com/cybericebox/laboratory/internal/limits"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/switches"
)

// ServerTLSConfig is the agent's own TLS identity — a key pair only, no CA. TLS is always on; the files are where the chart mounts the
// certificate of the agent (cert-manager Secret laboratory-agent-server-tls).
type ServerTLSConfig struct {
	CertFile string `env:"AGENT_TLS_CERT" envDefault:"/tls/tls.crt"`
	KeyFile  string `env:"AGENT_TLS_KEY" envDefault:"/tls/tls.key"`
}

// ServerLimits bound what a caller can cost the agent (see grpc.Server).
type ServerLimits struct {
	// MaxConcurrentStreams per connection, MaxConnectionAge (a connection is replaced after it, which also re-reads the client
	// certificate), and the keepalive ping rate the server tolerates.
	MaxConcurrentStreams  int           `env:"AGENT_MAX_CONCURRENT_STREAMS" envDefault:"64"`
	MaxConnectionAge      time.Duration `env:"AGENT_MAX_CONNECTION_AGE" envDefault:"1h"`
	MaxConnectionAgeGrace time.Duration `env:"AGENT_MAX_CONNECTION_AGE_GRACE" envDefault:"1m"`
	KeepaliveMinTime      time.Duration `env:"AGENT_KEEPALIVE_MIN_TIME" envDefault:"10s"`
	// StreamRecheck is how often a running stream (Monitoring, snapshot export) is authorized again.
	StreamRecheck time.Duration `env:"AGENT_STREAM_RECHECK" envDefault:"30s"`
	// The Enroll server, open to callers without a client certificate: the largest message, calls per second (all callers
	// together), and what all of them together may hold open. There is no per-address limit: behind the gateway every caller has the
	// same source address.
	EnrollMaxMessage  int           `env:"AGENT_ENROLL_MAX_MESSAGE_BYTES" envDefault:"65536"`
	EnrollRate        float64       `env:"AGENT_ENROLL_RATE" envDefault:"5"`
	EnrollBurst       int           `env:"AGENT_ENROLL_BURST" envDefault:"10"`
	HandshakeTimeout  time.Duration `env:"AGENT_HANDSHAKE_TIMEOUT" envDefault:"10s"`
	MaxHandshakes     int           `env:"AGENT_MAX_HANDSHAKES" envDefault:"64"`
	MaxAnonymousConns int           `env:"AGENT_MAX_ANONYMOUS_CONNS" envDefault:"256"`
	// ShutdownGrace is how long the agent lets running calls finish after SIGTERM (a CreateLabGroupClients that has made its key must be able
	// to answer with it) before it closes what is left, long-lived streams included. Keep terminationGracePeriodSeconds above it.
	ShutdownGrace time.Duration `env:"AGENT_SHUTDOWN_GRACE" envDefault:"30s"`
	// RenewMinInterval is how often one tenant may renew its client certificate.
	RenewMinInterval time.Duration `env:"AGENT_RENEW_MIN_INTERVAL" envDefault:"10s"`
}

// MTLSConfig verifies CLIENT certificates against a separate client CA (mTLS is on unless Config.AllowInsecure). The files are where the
// chart mounts the client CA (cert-manager Secret laboratory-agent-ca).
type MTLSConfig struct {
	ClientCAFile string `env:"AGENT_MTLS_CLIENT_CA" envDefault:"/ca/tls.crt"`
	// ClientCAKeyFile is the private key of that CA: the agent signs the client certificates of
	// enrolled tenants with it (Enroll, RenewCertificate).
	ClientCAKeyFile string `env:"AGENT_MTLS_CLIENT_CA_KEY" envDefault:"/ca/tls.key"`
	// ClientCertTTL is how long an issued client certificate is valid.
	ClientCertTTL time.Duration `env:"AGENT_CLIENT_CERT_TTL" envDefault:"720h"`
}

type Config struct {
	// Acceptance and advertisement are explicit owner-qualified native gates.
	RuntimeObservation         bool   `env:"RUNTIME_OBSERVATION_ENABLED" envDefault:"false"`
	PerLabStopAvailable        bool   `env:"LIFECYCLE_PER_LAB_STOP_AVAILABLE" envDefault:"false"`
	ConfirmedRuntimeAvailable  bool   `env:"LIFECYCLE_CONFIRMED_RUNTIME_AVAILABLE" envDefault:"false"`
	RetainedRestartAvailable   bool   `env:"LIFECYCLE_RETAINED_RESTART_AVAILABLE" envDefault:"false"`
	FullGroupStopAvailable     bool   `env:"LIFECYCLE_FULL_GROUP_STOP_AVAILABLE" envDefault:"false"`
	RequiredSnapshotAdvertised bool   `env:"LIFECYCLE_REQUIRED_SNAPSHOT_AVAILABLE" envDefault:"false"`
	RequiredSnapshotAvailable  bool   `env:"REQUIRED_SNAPSHOT_AVAILABLE" envDefault:"false"`
	GRPCPort                   string `env:"AGENT_GRPC_PORT" envDefault:"5454"`
	// MetricsAddr is where the Prometheus endpoint (/metrics, plain HTTP) is served; empty: none (chart agent.metrics).
	MetricsAddr string `env:"AGENT_METRICS_ADDR"`
	// AgentID is a stable, deployment-scoped identity used to make monitoring
	// observations idempotent at the platform boundary.
	AgentID   string `env:"AGENT_ID" envDefault:"laboratory-agent"`
	ServerTLS ServerTLSConfig
	MTLS      MTLSConfig
	// AllowInsecure is the one switch that turns the client-certificate check off: every caller is then the default tenant. It is for
	// local development only and has to be asked for by name (the chart sets it from agent.allowInsecure). TLS itself stays on.
	AllowInsecure bool `env:"AGENT_ALLOW_INSECURE" envDefault:"false"`
	// Server holds the limits of the gRPC front.
	Server ServerLimits
	// Monitoring bounds the shared journal behind the Monitoring stream.
	Monitoring MonitoringConfig
	// ReleaseNamespace is where the operator, node-agents and proxy publish their error events (the chart's release namespace);
	// empty = names.SystemNamespace.
	ReleaseNamespace string `env:"AGENT_RELEASE_NAMESPACE"`
	// LabNodeSelector and LabTolerations (JSON) describe the nodes lab pods run on: they decide
	// which platform of an image is warmed and what a percentage tenant quota is a percentage of.
	// The names are the operator's (LAB_NODE_SELECTOR, LAB_TOLERATIONS): one chart value, one name.
	LabNodeSelector string `env:"LAB_NODE_SELECTOR" envDefault:"{}"`
	LabTolerations  string `env:"LAB_TOLERATIONS" envDefault:"[]"`
	// PlatformReservePercent, PlatformReserveCPU and PlatformReserveMemory are the operator's scheduler reserve (the same chart
	// values, scheduler.platformReserve*): the agent applies them to the per-node room it reports.
	PlatformReservePercent int `env:"SCHEDULER_PLATFORM_RESERVE_PERCENT" envDefault:"10"`
	// ReservationEndingNoticeSeconds is the operator's ending notice of reservations (the same chart value,
	// reservations.endingNoticeSeconds): the agent reports it and computes from it when an ending reservation's groups go.
	ReservationEndingNoticeSeconds int    `env:"RESERVATION_ENDING_NOTICE_SECONDS" envDefault:"300"`
	PlatformReserveCPU             string `env:"SCHEDULER_PLATFORM_RESERVE_CPU" envDefault:"0"`
	PlatformReserveMemory          string `env:"SCHEDULER_PLATFORM_RESERVE_MEMORY" envDefault:"0"`
	// PackingReservePercent is the hidden packing reserve (chart scheduler.packingReservePercent): the capacity reported to the
	// tenant is net of it. Tenants never see it.
	// PackingReserveCPU and PackingReserveMemory, when not "0", replace the percent for that resource. The operator reads the same
	// values (laboratory.sharedEnv), so both report the same room.
	PackingReservePercent int    `env:"SCHEDULER_PACKING_RESERVE_PERCENT" envDefault:"15"`
	PackingReserveCPU     string `env:"SCHEDULER_PACKING_RESERVE_CPU" envDefault:"0"`
	PackingReserveMemory  string `env:"SCHEDULER_PACKING_RESERVE_MEMORY" envDefault:"0"`
	// CapacityBudgetCPU and CapacityBudgetMemory are the static maximum of the autoscaled lab nodes (chart capacity.budget, the
	// operator's values): the capacity reported counts the room the budget still allows. Empty: the current nodes.
	CapacityBudgetCPU    string `env:"CAPACITY_BUDGET_CPU"`
	CapacityBudgetMemory string `env:"CAPACITY_BUDGET_MEMORY"`
	// TenantStatusInterval is how often the status (reserved, used) of every Tenant is refreshed.
	TenantStatusInterval time.Duration `env:"AGENT_TENANT_STATUS_INTERVAL" envDefault:"30s"`
	// GroupPods are the resources of the VPN and gateway pods of a group (the same values as the operator's):
	// their sum is the service overhead GetCapacity reports.
	GroupPods grouppods.Config
	// GroupSizing is how the pods of a group are sized (the chart's vpn.sizing and inetGateway.sizing): reported in GetFeatures, and the
	// maximum of the sizes CreateLabGroups accepts.
	GroupSizing grouppods.Sizing
	// GroupLimits are the chart's groupLimits (the most a group may be made for, and the defaults).
	GroupLimits grouppods.Limits
	// StatePersistence is the platform switch for device state persistence: a topology
	// with devices[].persistence.enabled is refused when it is off.
	StatePersistence bool `env:"STATE_PERSISTENCE_ENABLED" envDefault:"false"`
	// MaxLabGateways is the most gateways (VPN entries and Internet exits together, the shorthand spec.vpn and spec.internet counted) one lab
	// may have: a lab with more is refused when it is created (the chart's operator.maxLabGateways, which the operator checks again).
	MaxLabGateways int `env:"MAX_LAB_GATEWAYS" envDefault:"10"`
	// ChecksEnabled and TerminalEnabled are the chart's checks.enabled and terminal.enabled: two independent options, both off by
	// default. A lab with checks (or a terminal device) is refused while the matching option is off; GetFeatures reports them.
	ChecksEnabled bool `env:"CHECKS_ENABLED" envDefault:"false"`
	// ActivityReports is the chart's activityReports.enabled (off by default): raw activity facts for the platform, see GetLabGroupActivity.
	ActivityReports bool `env:"ACTIVITY_REPORTS" envDefault:"false"`
	TerminalEnabled bool `env:"TERMINAL_ENABLED" envDefault:"false"`
	// ConsoleCablesEnabled is the chart's consoleCables.enabled (off by default): devices may declare console and serial ports and a lab
	// may have console cables; a lab with them is refused while it is off (CONSOLE_CABLES_UNAVAILABLE).
	ConsoleCablesEnabled bool `env:"CONSOLE_CABLES_ENABLED" envDefault:"false"`
	// The feature switches of the laboratory (chart vpn.enabled, inetGateway.enabled, proxy.enabled with proxy.rdp.enabled and
	// proxy.vnc.enabled), the same variables the operator reads: what a Lab may ask for, reported in GetFeatures.
	VPNEnabled      bool `env:"VPN_ENABLED" envDefault:"true"`
	InternetEnabled bool `env:"INTERNET_ENABLED" envDefault:"true"`
	ProxyL7Enabled  bool `env:"PROXY_L7_ENABLED" envDefault:"true"`
	ProxyRDPEnabled bool `env:"PROXY_RDP_ENABLED" envDefault:"false"`
	ProxyVNCEnabled bool `env:"PROXY_VNC_ENABLED" envDefault:"false"`
	// TerminalMaxLifetime is the chart's terminal.limits.maxLifetime and VPNFirewall its vpn.firewall: the agent reports them in the activity
	// feature (the longest console session).
	TerminalMaxLifetime time.Duration `env:"TERMINAL_MAX_LIFETIME" envDefault:"8h"`
	VPNFirewall         string        `env:"VPN_FIREWALL" envDefault:"iptables"`
	// TerminalServed says the device access service and the proxy's console route are deployed (the chart renders both with terminal.enabled).
	TerminalServed bool `env:"TERMINAL_SERVED" envDefault:"false"`
	// ChecksMaxTimeLimit is the ceiling of the time limit of one check run in seconds, ChecksManualCooldown the least time between two manual
	// runs of one lab (the chart's checks.maxTimeLimitSeconds and checks.manualCooldown).
	ChecksMaxTimeLimit   int           `env:"CHECKS_MAX_TIME_LIMIT_SECONDS" envDefault:"120"`
	ChecksManualCooldown time.Duration `env:"CHECKS_MANUAL_COOLDOWN" envDefault:"10s"`
	// AdmissionStaleAfter is how long a pending child admission of another lab that wrote nothing blocks its group before the
	// next claim clears it (ADMISSION_STALE_AFTER).
	AdmissionStaleAfter time.Duration `env:"ADMISSION_STALE_AFTER" envDefault:"10m"`
	// State are the cluster values of state persistence (the chart's devices.statePersistence, the same as the
	// operator's): GetFeatures reports them, a tenant's own limits are capped by them.
	State StateConfig
	// Scheduler and Endpoints are reported by GetFeatures (the same chart values as the operator's).
	Scheduler SchedulerConfig
	// ProxyGrantMaxTTL and TerminalGrantMaxTTL are the longest exp - iat of an access grant that the L7 proxy
	// (chart proxy.l7.grantMaxTTL) and device-access (chart terminal.grantMaxTTL) accept. GetFeatures reports the
	// smaller one, so a grant the backend signs is accepted by both. They are read under the same names as the
	// services' own variables (the same chart values), not as a second copy.
	ProxyGrantMaxTTL    time.Duration `env:"GRANT_MAX_TTL" envDefault:"8h"`
	TerminalGrantMaxTTL time.Duration `env:"TERMINAL_GRANT_MAX_TTL" envDefault:"8h"`
	// DeviceProfiles are the catalog profile IDs this cluster offers (internal/profiles). The agent reports them in
	// GetFeatures and refuses a lab whose device asks for another.
	DeviceProfiles []string `env:"AGENT_DEVICE_PROFILES" envSeparator:"," envDefault:"standard,extended"`
	// Profiles are the device profiles this cluster offers and how they map to nodes (chart microvm.*, profileLabels.*).
	Profiles nodecap.ProfileConfig
	// Limits are the caps on devices, labs and tenants the agent enforces on CreateLabs and reports.
	Limits limits.Config
	// BaseDomain is the domain of the lab web endpoints; PublicVPNEndpoint is host:port of WireGuard. The operator's names and the
	// operator's values (operator.baseDomain, operator.publicVPNEndpoint): the chart passes one value to both.
	BaseDomain        string `env:"BASE_DOMAIN"`
	PublicVPNEndpoint string `env:"PUBLIC_VPN_ENDPOINT"`
	// LabBaseNetwork is the address range of the lab networks, the operator's value (chart operator.labBaseNetwork): GetFeatures reports
	// it. Empty is the default, as for the operator.
	LabBaseNetwork string `env:"LAB_BASE_NETWORK"`
	// RegistryAddr is host:port of the registry gate's TLS port as the agent reaches it: snapshot export reads the device snapshots from
	// it (the same gate that PrewarmImages warms the cache through, Cache.GateAddr). Empty = names.RegistryGateAddr.
	RegistryAddr string `env:"AGENT_REGISTRY_ADDR"`
	// RegistryEnabled is false when the chart installs no platform registry (no image cache, no state persistence, no platform images):
	// the agent has no registry address, a snapshot export is refused and PrewarmImages is off. Default true.
	RegistryEnabled bool `env:"AGENT_REGISTRY_ENABLED" envDefault:"true"`
	// RegistryTokenFile is the projected ServiceAccount token (audience laboratory-registry-gate) the agent presents to the registry gate,
	// for the snapshot export and the prewarm. The agent has no registry account.
	RegistryTokenFile string `env:"AGENT_REGISTRY_TOKEN_FILE" envDefault:"/var/run/secrets/registry-gate/token"`
	// RegistryInsecureDev (AGENT_REGISTRY_INSECURE_DEV): plain http and no token, for development. Without a CA file
	// (AGENT_PREWARM_GATE_CA_FILE) and without it the agent refuses to talk to the gate: its token never travels in the clear.
	RegistryInsecureDev bool `env:"AGENT_REGISTRY_INSECURE_DEV" envDefault:"false"`
	// Cache lets the agent prewarm the platform image cache.
	Cache CacheConfig
	// ExecEnabled turns ExecDevice on (the chart's agent.exec.enabled): the agent runs a command in a device of its tenant through the pods/exec
	// subresource, which the chart then lets it use in the group namespaces. Off by default.
	ExecEnabled bool `env:"AGENT_EXEC_ENABLED" envDefault:"false"`
	// ImageDeny are "registry/repository-prefix" entries no tenant may use (the platform's
	// private repositories); a tenant's own allow list narrows the rest.
	ImageDeny []string `env:"AGENT_IMAGE_DENY" envSeparator:","`
	// AllowedRegistries are the registries lab images may come from (the chart's registry.allowedRegistries, with the registries of
	// the platform's own images added); an image from another registry is refused with REGISTRY_NOT_ALLOWED. "*" allows every registry.
	AllowedRegistries []string `env:"ALLOWED_REGISTRIES" envSeparator:"," envDefault:"docker.io,ghcr.io,quay.io,registry.k8s.io"`
}

// StateConfig is the state persistence values of the operator, under the operator's names (STATE_*): one chart value, one name.
type StateConfig struct {
	Debounce     time.Duration `env:"STATE_DEBOUNCE" envDefault:"5s"`
	ExcludePaths []string      `env:"STATE_EXCLUDE_PATHS" envSeparator:"," envDefault:"/tmp,/var/tmp,/run"`
	// WriteQuota and MaxFileSize are Kubernetes quantities.
	WriteQuota  string `env:"STATE_WRITE_QUOTA" envDefault:"512Mi"`
	MaxFileSize string `env:"STATE_MAX_FILE_SIZE" envDefault:"256Mi"`
	// VMWriteQuota and VMMaxFileSize are the same two limits of a device of the vm profile (empty VMMaxFileSize: the quota).
	VMWriteQuota  string `env:"STATE_VM_WRITE_QUOTA" envDefault:"8Gi"`
	VMMaxFileSize string `env:"STATE_VM_MAX_FILE_SIZE"`
	// TenantQuota is what all of one tenant's snapshots may take in the registry together; MaxEntries caps one layer.
	TenantQuota string `env:"STATE_TENANT_QUOTA" envDefault:"10Gi"`
	MaxEntries  int    `env:"STATE_MAX_ENTRIES" envDefault:"100000"`
}

// SchedulerConfig is the operator's scheduler switch and width, under the operator's names (SCHEDULER_*).
type SchedulerConfig struct {
	Enabled bool `env:"SCHEDULER_ENABLED" envDefault:"true"`
	MaxPods int  `env:"SCHEDULER_MAX_PODS" envDefault:"20"`
	// NodeTimeout is the gang commit's node timeout (the operator's CAPACITY_NODE_TIMEOUT).
	NodeTimeout time.Duration `env:"CAPACITY_NODE_TIMEOUT" envDefault:"15m"`
}

// CacheConfig configures PrewarmImages. Without Enabled the RPC fails with FailedPrecondition. The names are the operator's
// (IMAGE_CACHE_*): one chart value, one name.
type CacheConfig struct {
	Enabled bool `env:"IMAGE_CACHE_ENABLED" envDefault:"false"`
	// NodePrefix is host:port of the cache as the nodes see it (the node-agent's localhost forwarder); a tenant image that names it
	// is refused. Empty = names.RegistryNodePrefix.
	NodePrefix string `env:"IMAGE_CACHE_PREFIX"`
	// Registries are the upstream registries the cache serves.
	Registries []string `env:"IMAGE_CACHE_REGISTRIES" envSeparator:"," envDefault:"docker.io,ghcr.io,quay.io,registry.k8s.io"`
	// PlainHTTPRegistries: the served registries listed with an http:// url (the tag resolver asks them over plain http, as the gate does).
	PlainHTTPRegistries []string `env:"IMAGE_CACHE_PLAIN_HTTP_REGISTRIES" envSeparator:","`
	// GateAddr is host:port of the registry gate's TLS port, where the cache path is served: PrewarmImages warms images through it, with the
	// credentials of the call. Empty = names.RegistryGateAddr. GateCAFile is the authority the agent trusts there (the chart gives it the CA
	// of the gate's certificate only); without it the agent speaks plain http, which only a development setup does.
	GateAddr   string `env:"AGENT_PREWARM_GATE_ADDR"`
	GateCAFile string `env:"AGENT_PREWARM_GATE_CA_FILE"`
	// PinTTL is how long a resolved digest is remembered (the tag is looked up again after it).
	PinTTL      time.Duration `env:"IMAGE_CACHE_PIN_TTL" envDefault:"30m"`
	Concurrency int           `env:"AGENT_PREWARM_CONCURRENCY" envDefault:"4"`
	Timeout     time.Duration `env:"AGENT_PREWARM_TIMEOUT" envDefault:"10m"`
}

// MonitoringConfig sizes the Monitoring stream's shared poller and journal. A
// subscriber that lags more than SubscriberBuffer updates is dropped (it reconnects
// and resumes); a resume older than JournalSize updates or JournalAge gets a snapshot.
type MonitoringConfig struct {
	JournalSize int           `env:"AGENT_MONITORING_JOURNAL_SIZE" envDefault:"10000"`
	JournalAge  time.Duration `env:"AGENT_MONITORING_JOURNAL_AGE" envDefault:"15m"`
	// PollInterval: a poll reads informer caches (no API call), so one second is cheap; the caches hold the objects of all
	// tenants (raise the agent resources with the number of labs).
	PollInterval     time.Duration `env:"AGENT_MONITORING_POLL_INTERVAL" envDefault:"1s"`
	SubscriberBuffer int           `env:"AGENT_MONITORING_SUBSCRIBER_BUFFER" envDefault:"256"`
	// MaxStreamsPerTenant caps the Monitoring streams one tenant may hold open (0 = unlimited).
	MaxStreamsPerTenant int `env:"AGENT_MONITORING_MAX_STREAMS_PER_TENANT" envDefault:"8"`
}

// MTLSEnabled is whether callers must present a client certificate: always, but for the development switch AllowInsecure.
func (c *Config) MTLSEnabled() bool { return !c.AllowInsecure }

func Load() (*Config, error) {
	c := &Config{}
	if err := env.Parse(c); err != nil {
		return nil, err
	}
	if !c.RegistryEnabled {
		if c.Cache.Enabled {
			return nil, fmt.Errorf("IMAGE_CACHE_ENABLED needs the platform registry, but AGENT_REGISTRY_ENABLED is false")
		}
		c.RegistryAddr = ""
	} else if c.RegistryAddr == "" {
		c.RegistryAddr = names.RegistryGateAddr
	}
	c.PublicVPNEndpoint = names.WithPublicVPNPort(c.PublicVPNEndpoint)
	if c.ReleaseNamespace == "" {
		c.ReleaseNamespace = names.SystemNamespace
	}
	if c.Cache.GateAddr == "" {
		c.Cache.GateAddr = names.RegistryGateAddr
	}
	if c.Cache.NodePrefix == "" {
		c.Cache.NodePrefix = names.RegistryNodePrefix
	}
	if err := c.ValidateLifecycle(); err != nil {
		return nil, err
	}
	if c.ReservationEndingNoticeSeconds < 0 {
		return nil, fmt.Errorf("RESERVATION_ENDING_NOTICE_SECONDS must not be negative")
	}
	return c, nil
}

// ValidateLifecycle refuses unsupported gate combinations; evidence remains an
// owner qualification step, never inferred from source code or an SDK snapshot.
func (c *Config) ValidateLifecycle() error {
	if (c.PerLabStopAvailable || c.ConfirmedRuntimeAvailable || c.RetainedRestartAvailable || c.FullGroupStopAvailable || c.RequiredSnapshotAvailable || c.RequiredSnapshotAdvertised) && !c.RuntimeObservation {
		return fmt.Errorf("lifecycle capabilities require native runtime observation")
	}
	if (c.RetainedRestartAvailable || c.RequiredSnapshotAvailable || c.RequiredSnapshotAdvertised) && !c.StatePersistence {
		return fmt.Errorf("snapshot lifecycle capabilities require persistence")
	}
	if (c.PerLabStopAvailable || c.RetainedRestartAvailable || c.FullGroupStopAvailable || c.RequiredSnapshotAdvertised) && !c.ConfirmedRuntimeAvailable {
		return fmt.Errorf("lifecycle capability requires confirmed runtime")
	}
	if (c.FullGroupStopAvailable || c.RequiredSnapshotAdvertised) && !c.PerLabStopAvailable {
		return fmt.Errorf("group/snapshot lifecycle capability requires per-Lab stop")
	}
	if c.RequiredSnapshotAdvertised && !c.RequiredSnapshotAvailable {
		return fmt.Errorf("required snapshot advertisement requires qualified acceptance")
	}
	return nil
}

// Switches is what the laboratory serves, from the chart (package switches).
func (c *Config) Switches() switches.Cluster {
	return switches.Cluster{VPN: c.VPNEnabled, Internet: c.InternetEnabled, L7: c.ProxyL7Enabled, Terminal: c.TerminalEnabled, RDP: c.ProxyRDPEnabled, VNC: c.ProxyVNCEnabled, Checks: c.ChecksEnabled, ConsoleCables: c.ConsoleCablesEnabled}
}
