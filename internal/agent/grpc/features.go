package grpc

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/gatewayspec"
	"github.com/cybericebox/laboratory/internal/grouppods"
	"github.com/cybericebox/laboratory/internal/imagepolicy"
	"github.com/cybericebox/laboratory/internal/limits"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/profiles"
	"github.com/cybericebox/laboratory/internal/startorder"
	"github.com/cybericebox/laboratory/internal/switches"
	"github.com/cybericebox/laboratory/internal/tenant"
	"github.com/cybericebox/laboratory/internal/vpn"
	"github.com/cybericebox/laboratory/pkg/agent/client"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// Features are the platform's choices the backend needs to know, set once from the chart.
// grantMaxTTL is the longest grant lifetime the whole entry accepts: the smaller of the configured limits of the L7 proxy
// and of device-access (a grant for a console is checked by both). Zero when neither is configured.
func (f Features) grantMaxTTL() time.Duration {
	var out time.Duration
	for _, d := range []time.Duration{f.ProxyGrantMaxTTL, f.TerminalGrantMaxTTL} {
		if d > 0 && (out == 0 || d < out) {
			out = d
		}
	}
	return out
}

type Features struct {
	Lifecycle *protobuf.LifecycleFeature
	// StatePersistence is the cluster switch; Debounce, ExcludePaths, WriteQuota and MaxFileSize are its cluster values
	// (bytes), the ceilings of a tenant's own limits.
	StatePersistence bool
	Debounce         time.Duration
	ExcludePaths     []string
	WriteQuota       int64
	MaxFileSize      int64
	// VMWriteQuota and VMMaxFileSize are the same two ceilings for the devices of the vm profile.
	VMWriteQuota  int64
	VMMaxFileSize int64
	TenantQuota   int64
	MaxEntries    int
	// CacheEnabled and CacheRegistries describe the image cache.
	CacheEnabled    bool
	CacheRegistries []string
	// SchedulerEnabled and SchedulerMaxPods describe the pod queue.
	SchedulerEnabled bool
	SchedulerMaxPods int32
	// NodeTimeoutSeconds is the node timeout of the gang commit (chart capacity.nodeTimeoutSeconds).
	NodeTimeoutSeconds int32
	// LabsDomain and VPNEndpoint are the public hosts of lab endpoints and of WireGuard.
	LabsDomain  string
	VPNEndpoint string
	// LabBaseNetwork is the address range the lab networks take (chart operator.labBaseNetwork, the operator's value). Empty: not reported.
	LabBaseNetwork string
	// ProxyGrantMaxTTL and TerminalGrantMaxTTL are the longest exp - iat of an access grant the L7 proxy and device-access
	// accept. GetFeatures reports the smaller one (grantMaxTTL); zero means "not configured" and is skipped.
	ProxyGrantMaxTTL    time.Duration
	TerminalGrantMaxTTL time.Duration
	// DeviceProfiles are the enabled catalog profile IDs (internal/profiles).
	DeviceProfiles []string
	// Limits are the caps CreateLabs enforces.
	Limits limits.Limits
	// DeviceDefaults are the operator's device defaults and maxima (the same chart values): a lab's need against its
	// reservation is counted with them as the scheduler counts it.
	DeviceDefaults limits.DeviceDefaults
	// Profiles says which device profiles are offered and how they map to nodes (the chart's microvm and profileLabels values).
	Profiles nodecap.ProfilePolicy
	// GroupPods is how a group's own pods are sized (the maximum CreateLabGroups accepts) and the default size without one.
	GroupPods GroupPodsFeature
	// GroupLimits are the most users and labs a group may be made for and the counts it gets by default.
	GroupLimits grouppods.Limits
	// ChecksEnabled and TerminalEnabled are the chart's two independent options (checks.enabled, terminal.enabled): a lab with
	// checks, or with a terminal device, is refused while the matching one is off.
	ChecksEnabled   bool
	TerminalEnabled bool
	// TerminalServed: the component that serves terminals exists in this installation. features.access.terminal is true only with both
	// this and the option (a lab with a terminal device is refused by the option alone).
	TerminalServed bool
	// CheckMaxTimeLimit is the ceiling of the time limit of one check run in seconds (0: the contract's); ManualCooldown is the least time
	// between two manual runs of one lab (0: none). Both are chart values (checks.maxTimeLimitSeconds, checks.manualCooldown).
	CheckMaxTimeLimit int32
	ManualCooldown    time.Duration
	// MaxLabGateways is the most gateways one lab may have (0: gatewayspec.DefaultMax); CreateLabs refuses a lab with more.
	MaxLabGateways int
	// CheckerRequired: checks count as available only while the checker DaemonSet exists (production sets it with ChecksEnabled).
	CheckerRequired bool
	// ActivityReports is the chart's activityReports.enabled: the cluster keeps raw activity facts and GetLabGroupActivity answers.
	ActivityReports bool
	// TerminalMaxLifetime is the longest console session (chart terminal.limits.maxLifetime); VPNFirewall is the chart's vpn.firewall (both
	// forwardings give the devices-touched events).
	TerminalMaxLifetime time.Duration
	VPNFirewall         string
	// Switches is what the laboratory serves (chart vpn.enabled, inetGateway.enabled, proxy.enabled and its accesses, checks.enabled).
	// Nil: every switch is on (an installation, or a test, that does not say). A lab, a client or a group switch that asks for what is off is
	// refused with a reason (VPN_UNAVAILABLE, INTERNET_UNAVAILABLE, ACCESS_UNAVAILABLE, CHECKS_UNAVAILABLE).
	Switches *switches.Cluster
}

// GroupPodsFeature is grouppods.Sizings plus the chart's default sizes.
type GroupPodsFeature struct {
	Sizing                     grouppods.Sizings
	DefaultVPN, DefaultGateway grouppods.Overhead
}

type featuresCache struct {
	mu        sync.Mutex
	m         map[string]featuresEntry
	refreshes tenantRefreshGate
}

type featuresEntry struct {
	at   time.Time
	feat *protobuf.FeaturesResponse
}

// SetFeatures sets the platform features the agent reports (GetFeatures, Monitoring).
func (h *Handler) SetFeatures(f Features) {
	h.features = f
	h.capabilitiesEnforced = true
	h.statePersistence = f.StatePersistence
}

// GetFeatures is the caller's tenant view of what the laboratory offers.
func (h *Handler) GetFeatures(ctx context.Context, _ *protobuf.Empty) (*protobuf.FeaturesResponse, error) {
	return h.tenantFeatures(ctx)
}

func (h *Handler) tenantFeatures(ctx context.Context) (*protobuf.FeaturesResponse, error) {
	name := tenantOf(ctx)
	h.featCache.mu.Lock()
	e, ok := h.featCache.m[name]
	h.featCache.mu.Unlock()
	var base *protobuf.FeaturesResponse
	if ok && time.Since(e.at) < capacityTTL {
		base = e.feat
	} else {
		release, err := h.featCache.refreshes.acquire(ctx, name)
		if err != nil {
			return nil, err
		}
		defer release()
		h.featCache.mu.Lock()
		e, ok = h.featCache.m[name]
		h.featCache.mu.Unlock()
		if ok && time.Since(e.at) < capacityTTL {
			base = e.feat
		} else {
			ten, err := h.tenantObject(ctx, name)
			if err != nil {
				return nil, err
			}
			f := h.features
			quota, err := h.tenantQuota(ctx, ten)
			if err != nil {
				return nil, err
			}
			p := tenant.EffectivePersistence(ten, f.StatePersistence, f.WriteQuota, f.MaxFileSize, f.TenantQuota)
			vmQuota, vmMaxFile := f.VMWriteQuota, f.VMMaxFileSize
			if vmQuota <= 0 { // not configured: a vm device has the container values
				vmQuota, vmMaxFile = f.WriteQuota, f.MaxFileSize
			}
			pvm := tenant.EffectivePersistence(ten, f.StatePersistence, vmQuota, vmMaxFile, f.TenantQuota)
			base = &protobuf.FeaturesResponse{
				Tenant:            name,
				ContractVersion:   client.ContractVersion,
				LabBaseNetwork:    f.LabBaseNetwork,
				StartOrder:        &protobuf.StartOrderFeature{Enabled: true, MaxDependencies: startorder.MaxDependencies},
				GroupLimits:       &protobuf.GroupLimitsFeature{MaxUsers: int32(f.GroupLimits.MaxUsers), MaxLabs: int32(f.GroupLimits.MaxLabs), DefaultUsers: int32(f.GroupLimits.DefaultUsers), DefaultLabs: int32(f.GroupLimits.DefaultLabs)},
				Lifecycle:         cloneLifecycleFeature(f.Lifecycle),
				Checks:            h.checksFeature(),
				Access:            h.accessFeature(),
				Internet:          &protobuf.InternetFeature{Enabled: h.cluster().Internet},
				AllowedRegistries: h.allowedRegistriesFeature(),
				Bootstrap:         bootstrapFeature(),
				Vpn:               h.vpnFeature(),
				Activity:          h.activityFeature(),
				StatePersistence: &protobuf.StatePersistenceFeature{
					Available:          p.Allowed,
					DefaultDebounceMs:  f.Debounce.Milliseconds(),
					WriteQuotaBytes:    p.WriteQuota,
					MaxFileSizeBytes:   p.MaxFileSize,
					VmWriteQuotaBytes:  pvm.WriteQuota,
					VmMaxFileSizeBytes: pvm.MaxFileSize,
					RegistryQuotaBytes: p.RegistryQuota,
					MaxEntries:         int32(f.MaxEntries),
					ExcludedPaths:      append([]string(nil), f.ExcludePaths...),
				},
				ImageCache:     &protobuf.ImageCacheFeature{Enabled: f.CacheEnabled, Registries: append([]string(nil), f.CacheRegistries...)},
				Scheduler:      &protobuf.SchedulerFeature{Enabled: f.SchedulerEnabled, MaxPods: f.SchedulerMaxPods, NodeTimeoutSeconds: f.NodeTimeoutSeconds},
				Endpoints:      &protobuf.EndpointsFeature{LabsDomain: f.LabsDomain, VpnEndpoint: f.VPNEndpoint},
				DeviceProfiles: append([]string(nil), f.DeviceProfiles...),
				Limits: &protobuf.LimitsFeature{
					Device: &protobuf.DeviceLimits{
						MaxCpuMillicores: f.Limits.DeviceMaxCPU, MaxMemoryBytes: f.Limits.DeviceMaxMemory,
						DefaultCpuMillicores: f.Limits.DeviceDefaultCPU, DefaultMemoryBytes: f.Limits.DeviceDefaultMemory,
					},
					Lab:    &protobuf.LabLimits{MaxDevices: int32(f.Limits.LabMaxDevices)},
					Group:  &protobuf.GroupLimits{MaxLabs: int32(f.Limits.GroupMaxLabs), MaxCpuMillicores: f.Limits.GroupMaxCPU, MaxMemoryBytes: f.Limits.GroupMaxMemory},
					Tenant: &protobuf.TenantLimits{MaxLabs: int32(f.Limits.TenantMaxLabs)},
				},
				GroupPods: &protobuf.GroupPodsFeature{
					SizingV2:       &protobuf.GroupPodsSizingV2{Profiles: []*protobuf.GroupPodsSizingProfile{grouppods.TestedPoint()}},
					Vpn:            podSizingProto(f.GroupPods.Sizing.VPN),
					Gateway:        podSizingProto(f.GroupPods.Sizing.Gateway),
					DefaultVpn:     &protobuf.PodSize{CpuMillicores: f.GroupPods.DefaultVPN.CPU, MemoryBytes: f.GroupPods.DefaultVPN.Memory},
					DefaultGateway: &protobuf.PodSize{CpuMillicores: f.GroupPods.DefaultGateway.CPU, MemoryBytes: f.GroupPods.DefaultGateway.Memory},
				},
				Constants: &protobuf.DeviceConstants{
					MaxInterfacesPerContainer: names.MaxContainerInterfaces, MaxPortsPerSwitchOrHub: names.MaxSwitchPorts, HardMaxDevicesPerLab: names.MaxLabDevices,
					MaxConsolePorts: names.MaxConsolePorts, MaxSerialPorts: names.MaxSerialPorts,
				},
				ConsoleCables: h.consoleCablesFeature(),
				TenantQuota: &protobuf.TenantQuotaFeature{
					HasCpuQuota: quota.HasCPU, CpuQuotaMillicores: quota.CPU, HasMemoryQuota: quota.HasMemory, MemoryQuotaBytes: quota.Memory,
				},
				// Every LabGroup and Lab runs under a reservation: there is no way around it on this agent (decision 17).
				Reservations: &protobuf.ReservationsFeature{Required: true, EndingNoticeSeconds: int32(h.reservationNotice() / time.Second)},
				Proxy: &protobuf.ProxyFeature{
					GrantMaxTtlSeconds: int64(f.grantMaxTTL().Seconds()),
				},
			}
			// the chart says what is configured; the nodes say what they can do
			verdict, err := h.nodeVerdict(ctx, f.StatePersistence, lifecycleConfigured(f.Lifecycle), h.cluster().ConsoleCables)
			if err != nil {
				return nil, err
			}
			// the kernel log of a console port needs the lines, a microVM to run it on, and the nodes to support it (applyNodeSupport)
			base.ConsoleCables.KernelLog = base.ConsoleCables.GetEnabled() && f.Profiles.MicroVM
			applyNodeSupport(base, verdict)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			h.featCache.mu.Lock()
			if h.featCache.m == nil {
				h.featCache.m = map[string]featuresEntry{}
			}
			h.featCache.m[name] = featuresEntry{at: time.Now(), feat: base}
			h.featCache.mu.Unlock()
		}
	}
	// The certificate belongs to the connection, so it is added to a copy.
	out := proto.Clone(base).(*protobuf.FeaturesResponse)
	ttl := h.certTTL
	if ttl <= 0 {
		ttl = DefaultClientCertTTL
	}
	out.Certificate = &protobuf.CertificateFeature{NotAfterUnix: callerCertNotAfter(ctx), IssuedTtlSeconds: int64(ttl.Seconds())}
	return out, nil
}

// callerCertNotAfter is the expiry of the client certificate the call came with; 0 without one.
func callerCertNotAfter(ctx context.Context) int64 {
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.PeerCertificates) > 0 {
			return info.State.PeerCertificates[0].NotAfter.Unix()
		}
	}
	return 0
}

// checkProfiles refuses a device whose security profile is not in the catalog or not enabled on this cluster. The
// empty name means standard. Without a configured list nothing is checked.
func (h *Handler) checkProfiles(spec *laboratoryv1alpha1.LabSpec) error {
	enabled := h.features.DeviceProfiles
	if len(enabled) == 0 {
		return nil
	}
	for i := range spec.Devices {
		d := &spec.Devices[i]
		if d.Type != laboratoryv1alpha1.DeviceTypeContainer {
			continue
		}
		name := string(d.SecurityPreset)
		if id, ok := profiles.Resolve(name); !ok {
			return fmt.Errorf("device %q: unknown security profile %q", d.Name, name)
		} else if !profiles.IsEnabled(name, enabled) {
			return fmt.Errorf("device %q: the security profile %q is not enabled on this cluster (enabled: %s)", d.Name, id, strings.Join(enabled, ", "))
		}
	}
	return nil
}

func podSizingProto(p grouppods.PodSizing) *protobuf.PodSizing {
	return &protobuf.PodSizing{
		BaseCpuMillicores: p.BaseCPU, BaseMemoryBytes: p.BaseMemory,
		PerUnitCpuMillicores: p.PerUnitCPU, PerUnitMemoryBytes: p.PerUnitMemory, MaxUnits: int32(p.MaxUnits),
	}
}

func cloneLifecycleFeature(f *protobuf.LifecycleFeature) *protobuf.LifecycleFeature {
	if f == nil {
		return &protobuf.LifecycleFeature{}
	}
	return proto.Clone(f).(*protobuf.LifecycleFeature)
}

// vpnFeature reports whether the VPN gates enforce the block of connections started by a lab towards a client. The answer comes from the
// code that generates the rules (vpn.LabInitiatedBlockEnforced), so it cannot say true for a gate that does not install them.
func (h *Handler) vpnFeature() *protobuf.VPNFeature {
	enabled := h.cluster().VPN
	return &protobuf.VPNFeature{ReverseConnections: vpn.LabInitiatedBlockEnforced(), MaxGateways: int32(h.maxLabGateways()), Enabled: &enabled}
}

// consoleCablesFeature is whether devices may have console and serial ports and labs console cables (chart consoleCables.enabled), with
// the limits the laboratory enforces. GetFeatures then holds it back unless every lab node confirms its relay (applyNodeSupport).
func (h *Handler) consoleCablesFeature() *protobuf.ConsoleCablesFeature {
	return &protobuf.ConsoleCablesFeature{
		Enabled:           h.cluster().ConsoleCables,
		MaxCablesPerLab:   names.MaxConsoleCablesPerLab,
		MaxBytesPerSecond: names.ConsoleLineMaxBytesPerSecond,
	}
}

// cluster is what the laboratory serves: the configured switches, or everything on when none were given.
func (h *Handler) cluster() switches.Cluster {
	if h.features.Switches != nil {
		return *h.features.Switches
	}
	return switches.Everything()
}

// accessFeature is which accesses of a device the laboratory serves: http while the L7 proxy runs, the others also by their own switch.
func (h *Handler) accessFeature() *protobuf.AccessFeature {
	c, f := h.cluster(), h.features
	return &protobuf.AccessFeature{Http: c.L7, Terminal: c.L7 && f.TerminalEnabled && f.TerminalServed, Rdp: c.L7 && c.RDP, Vnc: c.L7 && c.VNC && f.TerminalEnabled && f.TerminalServed}
}

// clusterRefusal is the refusal of a lab spec that asks for what a switch of the laboratory has turned off, as an error with a stable
// reason; nil when it is fine. Terminal and checks have their own earlier refusals, which say the same.
func (h *Handler) clusterRefusal(spec *laboratoryv1alpha1.LabSpec) error {
	if r := h.cluster().Refuse(spec); r != nil {
		return refusal(r.Reason, "%s", r.Text)
	}
	return nil
}

// maxLabGateways is the most gateways one lab may have: the configured limit, or the default.
func (h *Handler) maxLabGateways() int {
	if h.features.MaxLabGateways > 0 {
		return h.features.MaxLabGateways
	}
	return gatewayspec.DefaultMax
}

// allowedRegistriesFeature is the list of registries lab images may come from, as GetFeatures reports it: canonical hosts, or any.
func (h *Handler) allowedRegistriesFeature() *protobuf.AllowedRegistriesFeature {
	out := &protobuf.AllowedRegistriesFeature{}
	if len(h.allowedRegistries) == 0 {
		out.Any = true
		return out
	}
	for _, r := range h.allowedRegistries {
		if r = strings.TrimSpace(r); r == imagepolicy.AnyRegistry {
			return &protobuf.AllowedRegistriesFeature{Any: true}
		} else if r != "" {
			out.Registries = append(out.Registries, imagepolicy.CanonicalRegistry(r))
		}
	}
	return out
}
