package operator

import (
	"testing"
	"time"
)

func TestLoadConfigRequiresLabDomains(t *testing.T) {
	set := func(vpn, base string) {
		t.Setenv("PUBLIC_VPN_ENDPOINT", vpn)
		t.Setenv("BASE_DOMAIN", base)
		setRequiredEnv(t)
	}
	set("vpn.example.com:51820", "labs.example.com")
	if _, err := LoadConfig(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"no vpn endpoint": {"", "labs.example.com"},
		"no base domain":  {"vpn.example.com:51820", ""},
	} {
		set(c[0], c[1])
		if _, err := LoadConfig(); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestLoadConfigImagePullSecrets(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || len(cfg.ImagePullSecrets) != 0 {
		t.Fatalf("default: %v %v", cfg, err)
	}
	t.Setenv("IMAGE_PULL_SECRETS", "regcred,other")
	cfg, err = LoadConfig()
	if err != nil || len(cfg.ImagePullSecrets) != 2 || cfg.ImagePullSecrets[1] != "other" {
		t.Fatalf("parsed: %v %v", cfg, err)
	}
}

func TestLoadConfigSchedulerDefaultsAndValidation(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SchedulerEnabled || cfg.SchedulerMaxPods != 20 || cfg.SchedulerStartupTimeout.String() != "5m0s" ||
		cfg.SchedulerRestartThreshold != 5 || cfg.SchedulerPlatformReservePercent != 10 || cfg.SchedulerPlatformReserveCPU != "0" || cfg.SchedulerPlatformReserveMemory != "0" ||
		!cfg.SchedulerResourceCheck || !cfg.SchedulerPrepull || cfg.SchedulerPrepullTimeout.String() != "5m0s" || cfg.SchedulerAgingSeconds != 0 || cfg.ReservationEndingNoticeSeconds != 300 ||
		cfg.DeviceDefaultCPU != "100m" || cfg.DeviceDefaultMemory != "256Mi" {
		t.Fatalf("defaults: %+v", cfg)
	}

	for name, kv := range map[string][2]string{
		"negative max pods":    {"SCHEDULER_MAX_PODS", "-1"},
		"platform reserve 100": {"SCHEDULER_PLATFORM_RESERVE_PERCENT", "100"},
		"reserve cpu -1":       {"SCHEDULER_PLATFORM_RESERVE_CPU", "-1"},
		"bad cpu default":      {"DEVICE_DEFAULT_CPU", "lots"},
		"bad startup timeout":  {"SCHEDULER_STARTUP_TIMEOUT", "soon"},
		"zero timeout":         {"SCHEDULER_STARTUP_TIMEOUT", "0s"},
		"zero threshold":       {"SCHEDULER_RESTART_THRESHOLD", "0"},
		"negative aging":       {"SCHEDULER_AGING_SECONDS", "-1"},
		"negative notice":      {"RESERVATION_ENDING_NOTICE_SECONDS", "-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("%s=%s must be refused", kv[0], kv[1])
			}
		})
	}
}

// A moving image reference stops the operator: no tag, the tag latest. An exact tag and a digest start it.
func TestLoadConfigRefusesMovingImages(t *testing.T) {
	for image, ok := range map[string]bool{
		"registry.example.com/lab:v1.2.3":           true,
		"registry.example.com:5000/lab:0.1.0":       true,
		"registry.example.com/lab@sha256:abcdef":    true,
		"registry.example.com/lab:v1@sha256:abcdef": true,
		"registry.example.com/lab:latest":           false,
		"registry.example.com/lab":                  false,
		"registry.example.com:5000/lab":             false,
		"registry.example.com/lab:":                 false,
	} {
		for _, key := range []string{"VPN_IMAGE", "GATEWAY_IMAGE", "NETCONFIG_IMAGE"} {
			t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
			t.Setenv("BASE_DOMAIN", "labs.example.com")
			setRequiredEnv(t)
			t.Setenv(key, image)
			if _, err := LoadConfig(); (err == nil) != ok {
				t.Errorf("%s=%s: err %v, want ok=%v", key, image, err, ok)
			}
		}
	}
}

// setRequiredEnv sets what the chart always passes and the operator refuses to start without.
func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SUPPORT_EMAIL", "support@example.com")
	t.Setenv("VPN_IMAGE", "registry.example.com/lab:v1")
	t.Setenv("GATEWAY_IMAGE", "registry.example.com/lab:v1")
	t.Setenv("NETCONFIG_IMAGE", "registry.example.com/node:v1")
}

// There is no default for the images and the support address: an empty value stops the operator. The gateway is the VPN image
// (one image, two commands), so GATEWAY_IMAGE may be left out.
func TestLoadConfigRefusesEmptyImagesAndSupportEmail(t *testing.T) {
	for _, key := range []string{"VPN_IMAGE", "NETCONFIG_IMAGE", "SUPPORT_EMAIL"} {
		t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
		t.Setenv("BASE_DOMAIN", "labs.example.com")
		setRequiredEnv(t)
		if _, err := LoadConfig(); err != nil {
			t.Fatalf("all set: %v", err)
		}
		t.Setenv(key, "")
		if _, err := LoadConfig(); err == nil {
			t.Errorf("an empty %s must be refused", key)
		}
	}
}

func TestDeviceSecurityDefaults(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DeviceUserNamespaces || cfg.DeviceEphemeralStorage != "2Gi" {
		t.Fatalf("%v %q", cfg.DeviceUserNamespaces, cfg.DeviceEphemeralStorage)
	}
	t.Setenv("DEVICE_EPHEMERAL_STORAGE", "0")
	if cfg, err = LoadConfig(); err != nil || cfg.DeviceEphemeralStorage != "" {
		t.Fatalf("0 means no limit: %q %v", cfg.DeviceEphemeralStorage, err)
	}
	t.Setenv("DEVICE_EPHEMERAL_STORAGE", "lots")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("a bad quantity must be refused")
	}
}

func TestLoadConfigGatewayImageDefaultsToTheVPNImage(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	t.Setenv("GATEWAY_IMAGE", "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GatewayImage != cfg.VPNImage {
		t.Errorf("GatewayImage %q, want the VPN image %q", cfg.GatewayImage, cfg.VPNImage)
	}
}

// The binary defaults are the safe ones the chart also has: confined, with the agent and proxy bindings, and the registry derived.
func TestLoadConfigSafeDefaults(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RequireAdmissionPolicy || !cfg.AgentEnabled || !cfg.ProxyEnabled {
		t.Errorf("RequireAdmissionPolicy %v AgentEnabled %v ProxyEnabled %v: all must default to true", cfg.RequireAdmissionPolicy, cfg.AgentEnabled, cfg.ProxyEnabled)
	}
	if cfg.State.RegistryAddr != "laboratory-registry.laboratory-system.svc:5443" || cfg.Cache.Prefix != "localhost:5035" {
		t.Errorf("registry addresses: %q %q", cfg.State.RegistryAddr, cfg.Cache.Prefix)
	}
}

// The tuning knobs are optional environment variables with fixed defaults: nothing is required, any can be overridden without a rebuild.
func TestLoadConfigTuningKnobs(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VPNStatsInterval != 30*time.Second || cfg.AdmissionPolicyTimeout != 90*time.Second {
		t.Errorf("VPN_STATS_INTERVAL %v, OPERATOR_ADMISSION_POLICY_TIMEOUT %v", cfg.VPNStatsInterval, cfg.AdmissionPolicyTimeout)
	}
	if cfg.AgentServiceAccount != "laboratory-agent" || cfg.AgentServiceNamespace != "laboratory-agent" ||
		cfg.OperatorServiceAccount != "laboratory-controller-manager" || cfg.OperatorNamespace != "laboratory-system" {
		t.Errorf("identities: %+v", cfg)
	}
	if cfg.PublicVPNEndpoint != "vpn.example.com:51820" {
		t.Errorf("a host without a port is advertised with the default port: %q", cfg.PublicVPNEndpoint)
	}

	t.Setenv("VPN_STATS_INTERVAL", "7s")
	t.Setenv("OPERATOR_ADMISSION_POLICY_TIMEOUT", "5s")
	t.Setenv("AGENT_SERVICE_ACCOUNT", "agent-sa")
	t.Setenv("AGENT_SERVICE_NAMESPACE", "agent-ns")
	t.Setenv("OPERATOR_SERVICE_ACCOUNT", "op-sa")
	t.Setenv("OPERATOR_NAMESPACE", "op-ns")
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:443")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VPNStatsInterval != 7*time.Second || cfg.AdmissionPolicyTimeout != 5*time.Second || cfg.AgentServiceAccount != "agent-sa" ||
		cfg.AgentServiceNamespace != "agent-ns" || cfg.OperatorServiceAccount != "op-sa" || cfg.OperatorNamespace != "op-ns" {
		t.Errorf("overrides are not read: %+v", cfg)
	}
	if cfg.PublicVPNEndpoint != "vpn.example.com:443" {
		t.Errorf("an endpoint with a port is advertised as it is: %q", cfg.PublicVPNEndpoint)
	}
}

func TestLoadConfigWGDemuxMode(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || cfg.WGDemuxMode != "userspace" {
		t.Fatalf("default: %v %v", cfg, err)
	}
	for _, mode := range []string{"userspace", "tc", "xdp"} {
		t.Setenv("WG_DEMUX_MODE", mode)
		if _, err := LoadConfig(); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
	t.Setenv("WG_DEMUX_MODE", "tcc")
	if _, err := LoadConfig(); err == nil {
		t.Error("a typo in WG_DEMUX_MODE must be refused")
	}
}

func TestParseCapacityDefaultIsCurrent(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseCapacity(cfg)
	if err != nil || m.Set() || cfg.CapacityNodeTimeout != 15*time.Minute {
		t.Fatalf("default capacity = %+v, timeout %s, %v", m, cfg.CapacityNodeTimeout, err)
	}
	t.Setenv("CAPACITY_BUDGET_CPU", "47040m")
	t.Setenv("CAPACITY_BUDGET_MEMORY", "180Gi")
	t.Setenv("CAPACITY_NODE_TIMEOUT", "900s")
	if cfg, err = LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if m, err = ParseCapacity(cfg); err != nil || m.Budget.CPU != 47040 || m.Budget.Memory != 180<<30 {
		t.Fatalf("capacity = %+v %v", m, err)
	}
}

func TestParseCapacityRejectsHalfABudget(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	t.Setenv("CAPACITY_BUDGET_CPU", "48")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("a budget without memory must be refused")
	}
}

func TestParseCapacityRejectsNegative(t *testing.T) {
	for _, kv := range [][2]string{{"CAPACITY_BUDGET_CPU", "-1"}, {"CAPACITY_NODE_TIMEOUT", "0s"}, {"CAPACITY_NODE_TIMEOUT", "-1m"}} {
		t.Run(kv[0]+"="+kv[1], func(t *testing.T) {
			t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
			t.Setenv("BASE_DOMAIN", "labs.example.com")
			setRequiredEnv(t)
			t.Setenv(kv[0], kv[1])
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("%s=%s must be refused", kv[0], kv[1])
			}
		})
	}
}

// The lab address space is one network, a /9 unless set.
func TestLoadConfigLabNetwork(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || cfg.LabBaseNetwork != "10.128.0.0/9" || cfg.MaxLabGateways != 10 {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	t.Setenv("LAB_BASE_NETWORK", "10.0.0.0/8")
	if cfg, err = LoadConfig(); err != nil || cfg.LabBaseNetwork != "10.0.0.0/8" {
		t.Fatalf("set: %+v %v", cfg, err)
	}
	t.Setenv("LAB_BASE_NETWORK", "10.0.0.0/24")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("a network too small for gateways must stop the start")
	}
	t.Setenv("LAB_BASE_NETWORK", "")
	if cfg, err = LoadConfig(); err != nil || cfg.VPNClientPrefixLength != 23 {
		t.Fatalf("the client prefix defaults to /23: %+v %v", cfg, err)
	}
	for _, bad := range []string{"21", "25", "0"} {
		t.Setenv("VPN_CLIENT_PREFIX_LENGTH", bad)
		if _, err = LoadConfig(); err == nil {
			t.Errorf("VPN_CLIENT_PREFIX_LENGTH=%s must be refused", bad)
		}
	}
	t.Setenv("VPN_CLIENT_PREFIX_LENGTH", "22")
	if cfg, err = LoadConfig(); err != nil || cfg.VPNClientPrefixLength != 22 {
		t.Fatalf("a /22 client subnet: %+v %v", cfg, err)
	}
	t.Setenv("VPN_CLIENT_PREFIX_LENGTH", "")
	for _, bad := range []string{"0", "65", "-1"} {
		t.Setenv("MAX_LAB_GATEWAYS", bad)
		if _, err = LoadConfig(); err == nil {
			t.Errorf("MAX_LAB_GATEWAYS=%s must be refused", bad)
		}
	}
	t.Setenv("MAX_LAB_GATEWAYS", "12")
	if cfg, err = LoadConfig(); err != nil || cfg.MaxLabGateways != 12 {
		t.Fatalf("raised: %+v %v", cfg, err)
	}
}

func TestLoadConfigReconcileWorkers(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LabWorkers != 8 || cfg.GroupWorkers != 4 || cfg.DeviceWorkers != 16 || cfg.ConnectionWorkers != 8 {
		t.Fatalf("defaults: %d %d %d", cfg.LabWorkers, cfg.DeviceWorkers, cfg.ConnectionWorkers)
	}
	t.Setenv("LAB_RECONCILE_WORKERS", "1")
	t.Setenv("DEVICE_RECONCILE_WORKERS", "64")
	if cfg, err = LoadConfig(); err != nil || cfg.LabWorkers != 1 || cfg.DeviceWorkers != 64 {
		t.Fatalf("bounds are allowed: %+v %v", cfg, err)
	}
	for _, kv := range [][2]string{{"LAB_RECONCILE_WORKERS", "0"}, {"GROUP_RECONCILE_WORKERS", "65"}, {"DEVICE_RECONCILE_WORKERS", "65"}, {"CONNECTION_RECONCILE_WORKERS", "-1"}} {
		t.Run(kv[0]+"="+kv[1], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("%s=%s must be refused", kv[0], kv[1])
			}
		})
	}
}

func TestLoadConfigAPIRate(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || cfg.APIQPS != 200 || cfg.APIBurst != 400 {
		t.Fatalf("defaults: %v %v", cfg, err)
	}
	for _, kv := range [][2]string{{"API_QPS", "0"}, {"API_QPS", "2001"}, {"API_BURST", "199"}, {"API_BURST", "4001"}} {
		t.Run(kv[0]+"="+kv[1], func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("%s=%s must be refused", kv[0], kv[1])
			}
		})
	}
}

// A tag that cannot be pinned fails the lab unless the operator says otherwise (the gate refuses a pull by tag by default as well).
func TestLoadConfigRequireDigestIsOnByDefault(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || !cfg.Cache.RequireDigest {
		t.Fatalf("default: %v %v", cfg.Cache.RequireDigest, err)
	}
	t.Setenv("IMAGE_CACHE_REQUIRE_DIGEST", "false")
	if cfg, err = LoadConfig(); err != nil || cfg.Cache.RequireDigest {
		t.Fatalf("false: %v %v", cfg.Cache.RequireDigest, err)
	}
}

func TestLoadConfigPinConcurrency(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || cfg.Cache.PinConcurrency != 8 {
		t.Fatalf("default: %v %v", cfg, err)
	}
	for _, v := range []string{"0", "65"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("IMAGE_CACHE_PIN_CONCURRENCY", v)
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("IMAGE_CACHE_PIN_CONCURRENCY=%s must be refused", v)
			}
		})
	}
}

func TestLoadConfigPlaceholders(t *testing.T) {
	t.Setenv("PUBLIC_VPN_ENDPOINT", "vpn.example.com:51820")
	t.Setenv("BASE_DOMAIN", "labs.example.com")
	setRequiredEnv(t)
	cfg, err := LoadConfig()
	if err != nil || cfg.PlaceholdersEnabled {
		t.Fatalf("default: placeholders must be off: %+v %v", cfg.PlaceholdersEnabled, err)
	}
	t.Setenv("PLACEHOLDERS_ENABLED", "true")
	t.Setenv("PLACEHOLDERS_IMAGE", "registry.k8s.io/pause:3.10")
	t.Setenv("PRIORITY_CLASS_RESERVATION", "laboratory-reservation")
	cfg, err = LoadConfig()
	if err != nil || cfg.PlaceholdersLead != 10*time.Minute || cfg.PlaceholderBlockBytes() != 256<<20 {
		t.Fatalf("on: lead %v block %d: %v", cfg.PlaceholdersLead, cfg.PlaceholderBlockBytes(), err)
	}
	for name, kv := range map[string][2]string{
		"zero lead":         {"PLACEHOLDERS_LEAD", "0s"},
		"lead over a day":   {"PLACEHOLDERS_LEAD", "25h"},
		"block too small":   {"PLACEHOLDERS_BLOCK_MEMORY", "10Ki"},
		"block not a size":  {"PLACEHOLDERS_BLOCK_MEMORY", "big"},
		"no class":          {"PRIORITY_CLASS_RESERVATION", ""},
		"moving image":      {"PLACEHOLDERS_IMAGE", "registry.k8s.io/pause:latest"},
		"no resource check": {"SCHEDULER_RESOURCE_CHECK", "false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if _, err := LoadConfig(); err == nil {
				t.Fatal("must be refused")
			}
		})
	}
}
