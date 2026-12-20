package chart_test

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

var hostNet = []string{"--set", "registry.gate.address=10.10.0.6:5443", "--set", "registry.gate.hostNetwork.enabled=true"}

// Off by default: the pod keeps its own network, the Service is a NodePort and the policy is rendered.
func TestRegistryGateHostNetworkIsOffByDefault(t *testing.T) {
	spec := registryPod(t)
	if spec.HostNetwork {
		t.Error("the registry pod is on the node's network without the opt-in")
	}
	vars := envOf(*containerNamed(spec, "gate"))
	if vars["GATE_TLS_LISTEN"].Value != ":5443" || vars["GATE_HEALTH_LISTEN"].Value != ":5002" || vars["GATE_ZOT_ADDR"].Value != "127.0.0.1:5001" {
		t.Errorf("default ports changed: %q %q %q", vars["GATE_TLS_LISTEN"].Value, vars["GATE_HEALTH_LISTEN"].Value, vars["GATE_ZOT_ADDR"].Value)
	}
	if out, err := helmTemplate(t, "-s", "templates/netpol/registry.yaml"); err != nil || !strings.Contains(out, "CiliumNetworkPolicy") {
		t.Errorf("the policy of the registry is rendered by default: %v\n%s", err, out)
	}
}

// registry.gate.hostNetwork: the gate's TLS port is a port of the node, health and zot stay on the loopback of the node, the Service is a ClusterIP.
func TestRegistryGateHostNetwork(t *testing.T) {
	spec := registryPod(t, hostNet...)
	if !spec.HostNetwork || spec.DNSPolicy != corev1.DNSClusterFirstWithHostNet {
		t.Errorf("hostNetwork %v, dnsPolicy %s", spec.HostNetwork, spec.DNSPolicy)
	}
	gate := containerNamed(spec, "gate")
	vars := envOf(*gate)
	if vars["GATE_TLS_LISTEN"].Value != ":5443" || vars["GATE_HEALTH_LISTEN"].Value != "127.0.0.1:5002" || vars["GATE_ZOT_ADDR"].Value != "127.0.0.1:15001" {
		t.Errorf("listeners: %q %q %q", vars["GATE_TLS_LISTEN"].Value, vars["GATE_HEALTH_LISTEN"].Value, vars["GATE_ZOT_ADDR"].Value)
	}
	if strings.Contains(vars["GATE_HEALTH_LISTEN"].Value, "0.0.0.0") || strings.HasPrefix(vars["GATE_HEALTH_LISTEN"].Value, ":") {
		t.Error("the health port of a node-network pod must not listen on every address")
	}
	if gate.ReadinessProbe.HTTPGet.Host != "127.0.0.1" || gate.LivenessProbe.HTTPGet.Host != "127.0.0.1" {
		t.Errorf("the kubelet probes the loopback of the node: %+v %+v", gate.ReadinessProbe.HTTPGet, gate.LivenessProbe.HTTPGet)
	}
	for _, p := range gate.Ports {
		if p.Name == "registry-tls" && p.ContainerPort != 5443 {
			t.Errorf("registry-tls port %d", p.ContainerPort)
		}
	}
	if len(containerNamed(spec, "zot").Ports) != 0 {
		t.Error("zot declares no port")
	}
	// zot listens on the loopback of the node, on the port the gate dials
	var cm corev1.ConfigMap
	render(t, "templates/registry/configmap.yaml", &cm, append([]string{"--set", statePath + "enabled=true"}, hostNet...)...)
	if c := cm.Data["config.json"]; !strings.Contains(c, `"address": "127.0.0.1"`) || !strings.Contains(c, `"port": "15001"`) {
		t.Errorf("zot config: %s", c)
	}
	var svc corev1.Service
	render(t, "templates/registry/service.yaml", &svc, append([]string{"--set", statePath + "enabled=true"}, hostNet...)...)
	if svc.Spec.Type != corev1.ServiceTypeClusterIP || svc.Spec.ExternalTrafficPolicy != "" || svc.Spec.Ports[0].Port != 5443 || svc.Spec.Ports[0].NodePort != 0 {
		t.Errorf("the Service of a node-network pod is a ClusterIP: %+v", svc.Spec)
	}
	// a pod on the node's network is not covered by a pod policy: none is rendered (the provider's firewall is the rule)
	out, err := helmTemplate(t, append(hostNet, "-s", "templates/netpol/registry.yaml")...)
	if err == nil && strings.Contains(out, "kind: CiliumNetworkPolicy") {
		t.Errorf("a policy that would not apply:\n%s", out)
	}
	// another port: the load balancer forwards it as it is
	spec = registryPod(t, "--set", "registry.gate.address=10.10.0.6:6443", "--set", "registry.gate.hostNetwork.enabled=true", "--set", "registry.gate.hostNetwork.port=6443")
	if got := envOf(*containerNamed(spec, "gate"))["GATE_TLS_LISTEN"].Value; got != ":6443" {
		t.Errorf("port: %q", got)
	}
}

// The certificate carries the address of the load balancer as an IP name, and the Service names for the operator and the agent.
func TestRegistryGateHostNetworkCertificate(t *testing.T) {
	out, err := helmTemplate(t, append(hostNet, "--set", "agent.enabled=true", "-s", "templates/registry/tls-secret.yaml")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var sec corev1.Secret
	for _, d := range docs(t, out) {
		if d["kind"] == "Secret" {
			raw, _ := yaml.Marshal(d)
			if err := yaml.Unmarshal(raw, &sec); err != nil {
				t.Fatal(err)
			}
		}
	}
	block, _ := pem.Decode([]byte(sec.StringData["tls.crt"]))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var ips []string
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	if !has(ips, "10.10.0.6") || !has(cert.DNSNames, "laboratory-registry.laboratory-system.svc") {
		t.Errorf("SANs: %v %v", ips, cert.DNSNames)
	}
}

func TestRegistryGateHostNetworkRefusals(t *testing.T) {
	for name, extra := range map[string][]string{
		"a node port":       {"--set", "registry.gate.service.nodePort=30543"},
		"another port":      {"--set", "registry.gate.hostNetwork.port=6443"},
		"a privileged port": {"--set", "registry.gate.hostNetwork.healthPort=443"},
		"equal ports":       {"--set", "registry.gate.hostNetwork.zotPort=5443"},
	} {
		if out, err := helmTemplate(t, append(append([]string{}, hostNet...), extra...)...); err == nil {
			t.Errorf("%s was accepted:\n%s", name, out)
		}
	}
}

// The operator and the agent reach the gate on the node's address in this mode: their egress policies name the node entities (host for the node the caller
// is on, remote-node for the others) on the gate's port, and no longer the registry pod, which is no endpoint when it is on the node's network.
func TestRegistryGateHostNetworkEgressOfTheCallers(t *testing.T) {
	type egress struct {
		ToEntities  []string `json:"toEntities"`
		ToEndpoints []struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"toEndpoints"`
		ToPorts []struct {
			Ports []struct{ Port string } `json:"ports"`
		} `json:"toPorts"`
	}
	policy := func(template, kind string, extra ...string) []egress {
		t.Helper()
		out, err := helmTemplate(t, append([]string{"--set", "agent.enabled=true", "--set", "operator.networkPolicy.enabled=true", "-s", template}, extra...)...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		var pol struct {
			Spec struct {
				Egress []egress `json:"egress"`
			} `json:"spec"`
		}
		for _, d := range strings.Split(out, "\n---\n") {
			if strings.Contains(d, "kind: "+kind) {
				if err := yaml.Unmarshal([]byte(d), &pol); err != nil {
					t.Fatal(err)
				}
			}
		}
		return pol.Spec.Egress
	}
	gateRules := func(rules []egress, port string) (nodes, pod int) {
		for _, r := range rules {
			for _, p := range r.ToPorts {
				for _, pp := range p.Ports {
					if pp.Port != port {
						continue
					}
					if strings.Join(r.ToEntities, ",") == "host,remote-node" {
						nodes++
					}
					for _, e := range r.ToEndpoints {
						if e.MatchLabels["app"] == "laboratory-registry" || strings.Contains(strings.Join(mapValues(e.MatchLabels), ","), "registry") {
							pod++
						}
					}
				}
			}
		}
		return
	}
	for _, tc := range []struct{ name, template string }{{"operator", "templates/netpol/controller.yaml"}, {"agent", "templates/netpol/agent.yaml"}} {
		off := policy(tc.template, "CiliumNetworkPolicy")
		if nodes, pod := gateRules(off, "5443"); nodes != 0 || pod != 1 {
			t.Errorf("%s, default: the registry pod is the one peer of the gate port (nodes %d, pod %d)", tc.name, nodes, pod)
		}
		on := policy(tc.template, "CiliumNetworkPolicy", hostNet...)
		if nodes, pod := gateRules(on, "5443"); nodes != 1 || pod != 0 {
			t.Errorf("%s, hostNetwork: the gate port is open to the node entities and to no pod (nodes %d, pod %d): %+v", tc.name, nodes, pod, on)
		}
		for _, r := range on {
			for _, p := range r.ToPorts {
				for _, pp := range p.Ports {
					if strings.Join(r.ToEntities, ",") == "host,remote-node" && pp.Port != "5443" {
						t.Errorf("%s: the node entities are open on %s, the gate's port only", tc.name, pp.Port)
					}
				}
			}
		}
	}
	// another port of the node: the rule follows it
	other := append(append([]string{}, "--set", "registry.gate.address=10.10.0.6:6443", "--set", "registry.gate.hostNetwork.enabled=true"), "--set", "registry.gate.hostNetwork.port=6443")
	if nodes, _ := gateRules(policy("templates/netpol/controller.yaml", "CiliumNetworkPolicy", other...), "6443"); nodes != 1 {
		t.Errorf("the operator's rule follows registry.gate.hostNetwork.port")
	}
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
