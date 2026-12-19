package chart_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/cybericebox/laboratory/internal/nodeagent"
)

// nodeStateFixture is a node as node-state's check sees it: a containerd root with a snapshotter, the CRI socket and the push socket of the
// node-agent's relay (a server that answers like the gate through it: 404 for a manifest that is not there).
type nodeStateFixture struct{ root, cri, push string }

func newNodeStateFixture(t *testing.T) nodeStateFixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "nsf") // a short path: a unix socket path is limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := nodeStateFixture{root: filepath.Join(dir, "containerd"), cri: filepath.Join(dir, "cri.sock"), push: filepath.Join(dir, "push.sock")}
	if err := os.MkdirAll(filepath.Join(f.root, "io.containerd.snapshotter.v1.overlayfs"), 0o755); err != nil {
		t.Fatal(err)
	}
	cri, err := net.Listen("unix", f.cri)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cri.Close() })
	relay, err := net.Listen("unix", f.push)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })}
	go func() { _ = srv.Serve(relay) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

// chartEnv is the environment the node-state container is given by the chart with persistence on, the values that name a path on the node
// replaced by the paths of the fixture (the pod's own values are for the node, not for the test).
func nodeStateChartEnv(t *testing.T, f nodeStateFixture) map[string]string {
	t.Helper()
	ds := nodeState(t, "--set", "devices.statePersistence.enabled=true")
	env := map[string]string{"NODE_NAME": "n1"} // the downward API
	for _, c := range ds.Spec.Template.Spec.Containers {
		if c.Name != "node-state" {
			continue
		}
		for name, e := range envOf(c) {
			if e.ValueFrom == nil {
				env[name] = e.Value
			}
		}
	}
	if env["STATE_PERSISTENCE_ENABLED"] != "true" || env["CONTAINERD_ROOT"] == "" || env["STATE_PUSH_SOCKET"] == "" {
		t.Fatalf("the chart does not turn persistence on for node-state: %v", env)
	}
	env["CONTAINERD_ROOT"], env["CRI_SOCK"], env["STATE_PUSH_SOCKET"] = f.root, f.cri, f.push
	return env
}

// node-state starts with state persistence on, holds no registry credential, and its start-up check must pass on a good node: it asks what it
// uses (the containerd root, the CRI socket and the push relay), not the registry's certificate authority or token the chart does not give it.
// (It once switched persistence off on every node with "no certificate authority for the registry".) The linux build of this test goes through
// the real configuration loader (nodestate_preflight_linux_test.go).
func TestNodeStateCheckPassesWithTheEnvironmentOfTheChart(t *testing.T) {
	f := newNodeStateFixture(t)
	env := nodeStateChartEnv(t, f)
	in := nodeagent.PreflightInput{
		Persistence:    env["STATE_PERSISTENCE_ENABLED"] == "true",
		ContainerdRoot: env["CONTAINERD_ROOT"], CRISock: env["CRI_SOCK"],
		RegistryAddr: env["STATE_REGISTRY_ADDR"], RegistryCAFile: env["STATE_REGISTRY_CA_FILE"], RegistryTokenFile: env["REGISTRY_TOKEN_FILE"],
	}.ForNodeState(env["STATE_PUSH_SOCKET"])
	if r := nodeagent.Preflight(context.Background(), in); r.StatePersistence != nodeagent.PreflightReady {
		t.Fatalf("the check of node-state on a good node, with the chart's environment: %q", r.StatePersistence)
	}
}

// node-state pushes through the socket the node-agent's relay serves. The relay makes it when STATE_PUSH_SOCKET is named (the node-agent has no
// flag of persistence), so the chart names it for the node-agent with persistence on, the same path as node-state's. Before, the directory
// stayed empty and the check of node-state never passed.
func TestNodeAgentServesThePushSocketOfNodeState(t *testing.T) {
	agentEnv := func(extra ...string) map[string]corev1.EnvVar {
		for _, c := range nodeAgent(t, extra...).Spec.Template.Spec.Containers {
			if c.Name == "node-agent" {
				return envOf(c)
			}
		}
		t.Fatal("no node-agent container")
		return nil
	}
	on := agentEnv("--set", "devices.statePersistence.enabled=true")
	var nsSocket string
	for _, c := range nodeState(t, "--set", "devices.statePersistence.enabled=true").Spec.Template.Spec.Containers {
		if c.Name == "node-state" {
			nsSocket = envOf(c)["STATE_PUSH_SOCKET"].Value
		}
	}
	if nsSocket == "" || on["STATE_PUSH_SOCKET"].Value != nsSocket {
		t.Fatalf("node-state pushes to %q, the node-agent serves %q", nsSocket, on["STATE_PUSH_SOCKET"].Value)
	}
	if _, set := on["STATE_PERSISTENCE_ENABLED"]; set {
		t.Fatal("the node-agent carries no flag of persistence")
	}
	if _, set := agentEnv()["STATE_PUSH_SOCKET"]; set {
		t.Fatal("with persistence off the node-agent serves no push socket")
	}
}
