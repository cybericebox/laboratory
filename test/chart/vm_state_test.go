package chart_test

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// The settings of a vm device's saved state reach the operator and the node-state engine, and a depth the launcher cannot follow is refused.
func TestVMStatePersistenceSettings(t *testing.T) {
	var cm corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &cm, "--set", "vm.enabled=true", "--set", "vm.statePersistence.maxDepth=40", "--set", "vm.statePersistence.exitTimeout=3m",
		"--set", "vm.statePersistence.terminationGraceSeconds=200", "--set", "vm.statePersistence.writeQuota=4Gi", "--set", "devices.statePersistence.enabled=true")
	for k, want := range map[string]string{"VM_SNAPSHOT_MAX_DEPTH": "40", "VM_EXIT_TIMEOUT": "3m", "VM_TERMINATION_GRACE_SECONDS": "200",
		"STATE_VM_WRITE_QUOTA": "4Gi", "STATE_VM_MAX_FILE_SIZE": "4Gi", "STATE_WRITE_QUOTA": "512Mi", "STATE_MAX_FILE_SIZE": "256Mi"} {
		if cm.Data[k] != want {
			t.Errorf("%s = %q, want %q", k, cm.Data[k], want)
		}
	}
	render(t, "templates/operator/configmap.yaml", &cm, "--set", "vm.statePersistence.maxFileBytes=1Gi", "--set", "devices.statePersistence.enabled=true")
	if cm.Data["STATE_VM_WRITE_QUOTA"] != "8Gi" || cm.Data["STATE_VM_MAX_FILE_SIZE"] != "1Gi" {
		t.Errorf("vm quota defaults: %q %q", cm.Data["STATE_VM_WRITE_QUOTA"], cm.Data["STATE_VM_MAX_FILE_SIZE"])
	}
	ds := nodeState(t, "--set", "devices.statePersistence.enabled=true", "--set", "vm.statePersistence.exitTimeout=3m", "--set", "vm.statePersistence.minInterval=30m")
	env := envOf(ds.Spec.Template.Spec.Containers[0])
	if env["STATE_VM_EXIT_TIMEOUT"].Value != "3m" || env["STATE_VM_MIN_INTERVAL"].Value != "30m" {
		t.Errorf("node-state: %q %q", env["STATE_VM_EXIT_TIMEOUT"].Value, env["STATE_VM_MIN_INTERVAL"].Value)
	}
	if out, err := helmTemplate(t, "--set", "vm.enabled=true", "--set", "vm.statePersistence.maxDepth=1"); err == nil || !strings.Contains(out, "vm.statePersistence.maxDepth") {
		t.Errorf("a depth of 1 is refused: %v %s", err, out)
	}
	if out, err := helmTemplate(t, "--set", "vm.enabled=true", "--set", "vm.statePersistence.maxDepth=200"); err == nil || !strings.Contains(out, "vm.statePersistence.maxDepth") {
		t.Errorf("a depth of 200 is refused: %v %s", err, out)
	}
}
