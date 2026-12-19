//go:build linux

package chart_test

import (
	"context"
	"testing"

	"github.com/cybericebox/laboratory/internal/nodeagent"
)

// The same check through the real configuration loader of node-state: the environment of the chart is what the process reads.
func TestNodeStateConfigFromTheChartPassesItsCheck(t *testing.T) {
	f := newNodeStateFixture(t)
	for name, value := range nodeStateChartEnv(t, f) {
		t.Setenv(name, value)
	}
	cfg, err := nodeagent.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.StatePersistence {
		t.Fatal("persistence is asked for")
	}
	pre := nodeagent.Preflight(context.Background(), cfg.NodeStatePreflightInput())
	if pre.StatePersistence != nodeagent.PreflightReady {
		t.Fatalf("the check of node-state, with the configuration the chart gives it: %q", pre.StatePersistence)
	}
}
