package agent

import (
	"testing"

	"github.com/cybericebox/laboratory/internal/agent/config"
)

// The agent reports the range the operator takes: the default when unset, in canonical form when set, and no start on a wrong one.
func TestFeaturesLabBaseNetwork(t *testing.T) {
	for env, want := range map[string]string{"": "10.128.0.0/9", "10.64.0.0/10": "10.64.0.0/10", "10.130.0.0/9": "10.128.0.0/9"} {
		t.Setenv("LAB_BASE_NETWORK", env)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		f, err := features(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if f.LabBaseNetwork != want {
			t.Errorf("LAB_BASE_NETWORK=%q reports %q, want %q", env, f.LabBaseNetwork, want)
		}
	}
	t.Setenv("LAB_BASE_NETWORK", "10.0.0.0/24")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := features(cfg); err == nil {
		t.Error("a range the operator refuses must stop the agent")
	}
}
