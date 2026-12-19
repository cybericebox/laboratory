package chart_test

import "testing"

// ExecDevice needs pods/exec; the chart gives it only when agent.exec.enabled is on, and only in the namespaced role that is bound in the
// group namespaces, never in the cluster-wide one.
func TestAgentExecRight(t *testing.T) {
	execRule := func(rules []rule) bool {
		for _, r := range rules {
			if has(r.Resources, "pods/exec") {
				if !has(r.Verbs, "create") || len(r.Verbs) != 1 || !has(r.APIGroups, "") {
					t.Errorf("pods/exec must be create only: %+v", r)
				}
				return true
			}
		}
		return false
	}
	roles := func(extra ...string) map[string][]rule {
		out, err := helmTemplate(t, append(append([]string{}, agentSet...), append(extra, "-s", "templates/agent/clusterrole.yaml")...)...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		res := map[string][]rule{}
		for _, d := range docs(t, out) {
			meta, _ := d["metadata"].(map[string]any)
			res[meta["name"].(string)] = rulesOf(t, d)
		}
		return res
	}
	off := roles()
	if execRule(off["laboratory-agent-role"]) || execRule(off["laboratory-agent-cluster"]) {
		t.Fatal("pods/exec must not be granted by default")
	}
	on := roles("--set", "agent.exec.enabled=true")
	if !execRule(on["laboratory-agent-role"]) {
		t.Fatal("agent.exec.enabled must grant pods/exec in laboratory-agent-role")
	}
	if execRule(on["laboratory-agent-cluster"]) {
		t.Fatal("the cluster-wide role must never hold pods/exec")
	}

	if agentEnv(t)["AGENT_EXEC_ENABLED"] != "" {
		t.Error("AGENT_EXEC_ENABLED must not be set by default")
	}
	if got := agentEnv(t, "--set", "agent.exec.enabled=true")["AGENT_EXEC_ENABLED"]; got != "true" {
		t.Errorf("AGENT_EXEC_ENABLED = %q, want true", got)
	}
}
