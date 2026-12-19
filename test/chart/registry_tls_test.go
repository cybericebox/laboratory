package chart_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// gateSecret renders the TLS Secret of the registry gate. existing, when set, stands for the Secret the cluster already holds (the chart reads
// it back with lookup, which a helm template has no cluster for).
func gateSecret(t *testing.T, addr string, existing map[string]any) corev1.Secret {
	t.Helper()
	args := []string{"--set", statePath + "enabled=true", "--set", "registry.gate.address=" + addr}
	if existing != nil {
		raw, _ := json.Marshal(existing)
		args = append(args, "--set-json", "_registryTLSSecret="+string(raw))
	}
	var sec corev1.Secret
	render(t, "templates/registry/tls-secret.yaml", &sec, args...)
	return sec
}

func asExisting(sec corev1.Secret, annotated bool) map[string]any {
	data := map[string]any{}
	for k, v := range sec.StringData {
		data[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	ex := map[string]any{"data": data, "metadata": map[string]any{"annotations": map[string]any{}}}
	if annotated {
		ex["metadata"] = map[string]any{"annotations": map[string]any{"laboratory.cybericebox.com/tls-sans": sec.Annotations["laboratory.cybericebox.com/tls-sans"]}}
	}
	return ex
}

func certOf(t *testing.T, sec corev1.Secret) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(sec.StringData["tls.crt"]))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// The certificate of the gate is kept across upgrades while it covers registry.gate.address, and made again, with a new authority, when the
// address changes (a Secret made before the names were recorded is made again too): a stale certificate would fail every node's TLS.
func TestGateCertificateFollowsTheGateAddress(t *testing.T) {
	first := gateSecret(t, "10.1.2.3:5443", nil)
	if first.Annotations["laboratory.cybericebox.com/tls-sans"] == "" {
		t.Fatal("the Secret records the names its certificate covers")
	}
	if !certOf(t, first).IPAddresses[0].Equal(net.ParseIP("10.1.2.3")) {
		t.Fatalf("the certificate covers the address: %v", certOf(t, first).IPAddresses)
	}

	kept := gateSecret(t, "10.1.2.3:5443", asExisting(first, true))
	if kept.StringData["tls.crt"] != first.StringData["tls.crt"] || kept.StringData["ca.crt"] != first.StringData["ca.crt"] {
		t.Error("with the same address the certificate and the authority are kept")
	}
	if kept.Annotations["laboratory.cybericebox.com/tls-sans"] != first.Annotations["laboratory.cybericebox.com/tls-sans"] {
		t.Error("the recorded names stay")
	}

	// the port is not a name of the certificate
	if again := gateSecret(t, "10.1.2.3:6443", asExisting(first, true)); again.StringData["tls.crt"] != first.StringData["tls.crt"] {
		t.Error("a new port needs no new certificate")
	}

	moved := gateSecret(t, "10.9.9.9:5443", asExisting(first, true))
	if moved.StringData["tls.crt"] == first.StringData["tls.crt"] || moved.StringData["ca.crt"] == first.StringData["ca.crt"] {
		t.Fatal("a new address needs a new certificate (and the authority is new with it: its key is kept nowhere)")
	}
	cert := certOf(t, moved)
	if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP("10.9.9.9")) {
		t.Errorf("the new certificate covers the new address: %v", cert.IPAddresses)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(moved.StringData["ca.crt"]))
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "laboratory-registry.laboratory-system.svc"}); err != nil {
		t.Errorf("signed by the new authority: %v", err)
	}

	// a name instead of an address, and back
	named := gateSecret(t, "reg.example.com:5443", asExisting(first, true))
	if !has(certOf(t, named).DNSNames, "reg.example.com") {
		t.Errorf("the certificate covers the name: %v", certOf(t, named).DNSNames)
	}

	// a Secret from before the names were recorded cannot be checked: it is made again
	old := gateSecret(t, "10.1.2.3:5443", asExisting(first, false))
	if old.StringData["tls.crt"] == first.StringData["tls.crt"] {
		t.Error("a Secret without the recorded names is made again")
	}
}

// Every pod that mounts the authority (or the certificate) carries a checksum of it, so a new one rolls the pod.
func TestPodsThatMountTheRegistryAuthorityRollWithIt(t *testing.T) {
	sum := func(set ...string) map[string]string {
		got := map[string]string{}
		for _, c := range []struct{ key, tpl string }{{"registry", "templates/registry/deployment.yaml"}, {"operator", "templates/operator/deployment.yaml"},
			{"agent", "templates/agent/deployment.yaml"}} {
			var dep appsv1.Deployment
			render(t, c.tpl, &dep, append(append([]string{"--set", statePath + "enabled=true"}, agentSet...), set...)...)
			for k, v := range dep.Spec.Template.Annotations {
				if strings.HasPrefix(k, "checksum/") && k != "checksum/config" {
					got[c.key+" "+k] = v
				}
			}
		}
		var ds appsv1.DaemonSet
		render(t, "templates/node-agent/daemonset.yaml", &ds, append([]string{"--set", statePath + "enabled=true"}, set...)...)
		got["node-agent"] = ds.Spec.Template.Annotations["checksum/registry-ca"]
		return got
	}
	first := sum()
	for _, k := range []string{"registry checksum/tls", "operator checksum/registry-ca", "agent checksum/registry-ca", "node-agent"} {
		if first[k] == "" {
			t.Errorf("%s: no checksum of the registry authority on the pod", k)
		}
	}
	// the ConfigMap and the checksum come from the same authority: render it once with the Secret fixed, then with another address
	sec := gateSecret(t, "10.1.2.3:5443", nil)
	ex := asExisting(sec, true)
	raw, _ := json.Marshal(ex)
	fixed := sum("--set", "registry.gate.address=10.1.2.3:5443", "--set-json", "_registryTLSSecret="+string(raw))
	same := sum("--set", "registry.gate.address=10.1.2.3:5443", "--set-json", "_registryTLSSecret="+string(raw))
	moved := sum("--set", "registry.gate.address=10.9.9.9:5443", "--set-json", "_registryTLSSecret="+string(raw))
	for k, v := range fixed {
		if same[k] != v {
			t.Errorf("%s: the checksum changes without a new authority", k)
		}
		if moved[k] == v {
			t.Errorf("%s: a new authority must change the checksum", k)
		}
	}
}
