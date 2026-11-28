package chart_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"
)

// The proxy runs two replicas by default, never two on one node (required anti-affinity), with a budget that keeps
// one up during a drain, and both containers are Guaranteed with the measured limits.
func TestProxyRunsTwoReplicasWithABudgetAndMeasuredLimits(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/proxy/deployment.yaml", "-s", "templates/proxy/pdb.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"replicas: 2",
		"kind: PodDisruptionBudget",
		"minAvailable: 1",
		"requiredDuringSchedulingIgnoredDuringExecution",
		"topologyKey: kubernetes.io/hostname",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// requests = limits for l7 (500m/512Mi); the demux is its own DaemonSet now (wg_test.go)
	for _, want := range []string{"cpu: 500m", "memory: 512Mi"} {
		if strings.Count(out, want) < 2 {
			t.Errorf("%q should appear as a request and a limit", want)
		}
	}
}

// A budget on a single replica would block every drain: it is rendered only with more than one replica.
func TestProxyBudgetNeedsMoreThanOneReplica(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/proxy/pdb.yaml", "--set", "proxy.replicas=1")
	if err == nil && strings.Contains(out, "PodDisruptionBudget") {
		t.Fatalf("one replica must not get a budget:\n%s", out)
	}
	out, err = helmTemplate(t, "-s", "templates/proxy/pdb.yaml", "--set", "proxy.podDisruptionBudget.enabled=false")
	if err == nil && strings.Contains(out, "PodDisruptionBudget") {
		t.Fatalf("a disabled budget must not render:\n%s", out)
	}
}

// daemonset mode: one pod on every node of the lab pool, same pod as the Deployment's, no replicas, no budget.
func TestProxyDaemonSetMode(t *testing.T) {
	out, err := helmTemplate(t, "--set", "proxy.mode=daemonset", "--set", "pools.lab.tolerations[0].operator=Exists",
		"-s", "templates/proxy/daemonset.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"kind: DaemonSet", "name: laboratory-proxy", "app: laboratory-proxy-l7", "nodeSelector:", "tolerations:", "operator: Exists", "node-restriction.kubernetes.io/cib-pool: lab", "name: l7"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "podAntiAffinity") {
		t.Errorf("a DaemonSet needs no anti-affinity")
	}
	if strings.Contains(out, "wg-demux") {
		t.Errorf("the demux is not in the l7 pod")
	}
	for _, tpl := range []string{"templates/proxy/deployment.yaml", "templates/proxy/pdb.yaml"} {
		if o, err := helmTemplate(t, "--set", "proxy.mode=daemonset", "-s", tpl); err == nil && strings.Contains(o, "kind:") {
			t.Errorf("%s must not render in daemonset mode:\n%s", tpl, o)
		}
	}
}

func TestProxyDeploymentModeHasNoDaemonSet(t *testing.T) {
	if o, err := helmTemplate(t, "-s", "templates/proxy/daemonset.yaml"); err == nil && strings.Contains(o, "kind:") {
		t.Fatalf("deployment mode renders no DaemonSet:\n%s", o)
	}
}

func TestProxyModeIsValidated(t *testing.T) {
	out, err := helmTemplate(t, "--set", "proxy.mode=deployment", "-s", "templates/proxy/deployment.yaml")
	if err == nil || !strings.Contains(out, "proxy.mode") {
		t.Fatalf("an unknown mode must be refused: %v\n%s", err, out)
	}
}

// A device web host is opened with a grant: the proxy gets its lifetime limit and the origins that may post one, and no secret of its own.
func TestProxyGrantValuesReachTheProxy(t *testing.T) {
	out, err := helmTemplate(t, "--set", "proxy.l7.grantMaxTTL=2h", "--set", "proxy.l7.platformOrigins={https://app.example.com,https://*.example.org}",
		"-s", "templates/proxy/deployment.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, val := range map[string]string{"GRANT_MAX_TTL": "2h", "PLATFORM_ORIGINS": "https://app.example.com,https://*.example.org"} {
		if !regexp.MustCompile(`name: ` + name + `\s+value: "` + regexp.QuoteMeta(val) + `"`).MatchString(out) {
			t.Errorf("%s = %s missing:\n%s", name, val, out)
		}
	}
	if strings.Contains(out, "secretKeyRef") {
		t.Errorf("the proxy holds no secret:\n%s", out)
	}
}

// With required anti-affinity a surge pod cannot be scheduled next to the old one, so the Deployment replaces
// pods one at a time (found when a one-node stand hung in the upgrade).
// The client CA bundle is optional: by default no mount, no variable, no ConfigMap; set, the bundle is a ConfigMap mounted into the l7 pod.
func TestProxyClientCAIsOptional(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/proxy/deployment.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, not := range []string{"TLS_CLIENT_CA_PATH", "client-ca", "proxy-client-ca"} {
		if strings.Contains(out, not) {
			t.Errorf("%q must not be rendered by default", not)
		}
	}
	if cm, err := helmTemplate(t, "-s", "templates/proxy/client-ca.yaml"); err == nil && strings.Contains(cm, "ConfigMap") {
		t.Errorf("no ConfigMap by default:\n%s", cm)
	}

	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
	for _, tpl := range []string{"deployment", "daemonset"} {
		args := []string{"--set-string", "proxy.l7.clientCA=" + pem, "-s", "templates/proxy/" + tpl + ".yaml"}
		if tpl == "daemonset" {
			args = append(args, "--set", "proxy.mode=daemonset", "--set", "pools.lab.tolerations[0].operator=Exists")
		}
		out, err := helmTemplate(t, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", tpl, err, out)
		}
		for _, want := range []string{"name: TLS_CLIENT_CA_PATH", "value: /etc/proxy/client-ca/ca.crt", "mountPath: /etc/proxy/client-ca", "name: proxy-client-ca"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q", tpl, want)
			}
		}
	}
	cm, err := helmTemplate(t, "--set-string", "proxy.l7.clientCA="+pem, "-s", "templates/proxy/client-ca.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, cm)
	}
	for _, want := range []string{"kind: ConfigMap", "name: proxy-client-ca", "BEGIN CERTIFICATE", "namespace: laboratory-proxy"} {
		if !strings.Contains(cm, want) {
			t.Errorf("ConfigMap: missing %q\n%s", want, cm)
		}
	}
}

func TestProxyUpdateDoesNotSurge(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/proxy/deployment.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"maxSurge: 0", "maxUnavailable: 1", "requiredDuringSchedulingIgnoredDuringExecution"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestProxyServerLimitsAreValues(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/proxy/deployment.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, val := range map[string]string{"READ_HEADER_TIMEOUT": "10s", "READ_TIMEOUT": "5m", "IDLE_TIMEOUT": "2m", "MAX_HEADER_BYTES": "65536", "GRANT_MAX_TTL": "8h"} {
		if !regexp.MustCompile(`name: ` + name + `\s+value: "` + val + `"`).MatchString(out) {
			t.Errorf("%s = %s missing", name, val)
		}
	}
}

func TestDemuxLimitsAreValues(t *testing.T) {
	out, err := helmTemplate(t, "-s", "templates/wg/daemonset.yaml", "--set", "proxy.wg.limits.partialTTL=7s", "--set", "proxy.wg.limits.roamInterval=9s")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, val := range map[string]string{"DEMUX_MAX_ENTRIES": "100000", "DEMUX_PARTIAL_TTL": "7s",
		"DEMUX_MISS_RATE": "2000", "DEMUX_MISS_BURST": "4000", "DEMUX_ROAM_INTERVAL": "9s", "DEMUX_GLOBAL_HANDSHAKE_RATE": "2000"} {
		if !regexp.MustCompile(`name: ` + name + `\s+value: "` + val + `"`).MatchString(out) {
			t.Errorf("%s = %s missing", name, val)
		}
	}
	// D-1: no limit per source address is configurable any more.
	for _, gone := range []string{"DEMUX_MAX_ENTRIES_PER_SOURCE", "DEMUX_HANDSHAKE_RATE", "DEMUX_HANDSHAKE_BURST", "DEMUX_MAX_SOURCES", "DEMUX_OWNER_RATE", "DEMUX_OWNER_BURST"} {
		if strings.Contains(out, gone+"\n") || strings.Contains(out, "name: "+gone) {
			t.Errorf("%s must be gone: the source address is shared (NAT)", gone)
		}
	}
}

// D-8: maxConnections follows the memory limit: the measured cost of a connection with a request in flight (about 105 KiB, see
// TestL7MemoryPerConnection), with 25% headroom, plus the caches, stays under the 80% the Go runtime is allowed to use.
func TestL7MaxConnectionsFitTheMemoryLimit(t *testing.T) {
	data, err := os.ReadFile("../../charts/laboratory/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Proxy struct {
			L7 struct {
				MaxConnections int `json:"maxConnections"`
				LiveTotal      int `json:"liveTotal"`
				Resources      struct {
					Limits struct {
						Memory string `json:"memory"`
					} `json:"limits"`
				} `json:"resources"`
			} `json:"l7"`
		} `json:"proxy"`
	}
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	limit := resource.MustParse(v.Proxy.L7.Resources.Limits.Memory)
	const perConn, caches = 105 * 1024, 64 << 20
	need := float64(v.Proxy.L7.MaxConnections)*perConn*1.25 + caches
	if budget := float64(limit.Value()) * 0.8; need > budget {
		t.Errorf("%d connections need about %.0f MiB with headroom, the runtime may use %.0f MiB of the %s limit", v.Proxy.L7.MaxConnections, need/(1<<20), budget/(1<<20), v.Proxy.L7.Resources.Limits.Memory)
	}
	if v.Proxy.L7.LiveTotal > v.Proxy.L7.MaxConnections {
		t.Errorf("liveTotal %d above maxConnections %d has no effect: a request in flight holds a connection", v.Proxy.L7.LiveTotal, v.Proxy.L7.MaxConnections)
	}
}

// The entries are NodePort Services that keep the client's address: the L7 proxy, the VPN (in every demux mode) and, with exposure=open, the
// agent (TestAgentServiceFollowsExposure has its other modes). A fixed node port and annotations are values; nothing names a shared address any more.
func TestEntryServicesAreNodePortsWithLocalTraffic(t *testing.T) {
	for _, c := range []struct {
		tpl, name, ns string
		set           []string
		portKey       string
	}{
		{"templates/proxy/service.yaml", "laboratory-proxy-l7", "laboratory-proxy", []string{"--set", "proxy.l7.service.nodePort=30443", "--set", "proxy.l7.service.annotations.lb\\.example\\.com/pool=edge"}, "proxy.l7"},
		{"templates/wg/service.yaml", "laboratory-proxy-wg", "laboratory-wg", []string{"--set", "proxy.wg.nodePort=30820", "--set", "proxy.wg.service.annotations.lb\\.example\\.com/pool=edge"}, "proxy.wg"},
		{"templates/agent/service.yaml", "laboratory-agent", "laboratory-agent", []string{"--set", "agent.enabled=true", "--set", "exposure=open", "--set", "agent.networkPolicy.ingressFrom.fromCIDR[0]=198.51.100.0/24", "--set", "agent.service.nodePort=30454", "--set", "agent.service.annotations.lb\\.example\\.com/pool=edge"}, "agent"},
	} {
		for _, mode := range []string{"userspace", "tc", "xdp"} {
			var svc corev1.Service
			render(t, c.tpl, &svc, append(append([]string{}, c.set...), "--set", "proxy.wg.mode="+mode)...)
			if svc.Name != c.name || svc.Namespace != c.ns {
				t.Errorf("%s: %s/%s", c.tpl, svc.Namespace, svc.Name)
			}
			if svc.Spec.Type != corev1.ServiceTypeNodePort || svc.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
				t.Errorf("%s (%s): type %s, externalTrafficPolicy %s: want NodePort and Local", c.tpl, mode, svc.Spec.Type, svc.Spec.ExternalTrafficPolicy)
			}
			if svc.Annotations["lb.example.com/pool"] != "edge" {
				t.Errorf("%s: annotations %v", c.tpl, svc.Annotations)
			}
			if len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].NodePort == 0 {
				t.Errorf("%s: ports %+v: want one port with the fixed node port", c.tpl, svc.Spec.Ports)
			}
			for k := range svc.Annotations {
				if strings.HasPrefix(k, "lbipam.cilium.io/") {
					t.Errorf("%s: %s: there is no shared address any more", c.tpl, k)
				}
			}
		}
	}
	// without a fixed node port Kubernetes picks one
	var svc corev1.Service
	render(t, "templates/proxy/service.yaml", &svc)
	if svc.Spec.Ports[0].NodePort != 0 || svc.Spec.Ports[0].Port != 443 {
		t.Errorf("default port %+v", svc.Spec.Ports[0])
	}
}
