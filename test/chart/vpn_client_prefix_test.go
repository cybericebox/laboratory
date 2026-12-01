package chart_test

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// The client prefix of a NEW group is a chart value that reaches the operator, a /23 unless set, and only 22 to 24 is accepted.
func TestVPNClientPrefixReachesTheOperator(t *testing.T) {
	var cm corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &cm)
	if got := cm.Data["VPN_CLIENT_PREFIX_LENGTH"]; got != "23" {
		t.Fatalf("default VPN_CLIENT_PREFIX_LENGTH = %q, want 23", got)
	}
	var set corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &set, "--set", "vpn.clientPrefixLength=22")
	if got := set.Data["VPN_CLIENT_PREFIX_LENGTH"]; got != "22" {
		t.Fatalf("VPN_CLIENT_PREFIX_LENGTH = %q, want 22", got)
	}
}

func TestVPNClientPrefixIsValidated(t *testing.T) {
	for _, bad := range []string{"21", "25", "0", "abc"} {
		out, err := helmTemplate(t, "--set", "vpn.clientPrefixLength="+bad, "-s", "templates/operator/configmap.yaml")
		if err == nil || !strings.Contains(out, "vpn.clientPrefixLength") {
			t.Errorf("vpn.clientPrefixLength=%s must fail the render with its name: %v\n%s", bad, err, out)
		}
	}
}
