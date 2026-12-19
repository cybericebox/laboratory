//go:build linux

package nodeagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/cybericebox/laboratory/internal/devicestate"
)

// The relay serves the push socket of node-state when it is named (the chart names it with state persistence on), and no socket otherwise.
func TestRegistryRelayServesThePushSocketOnlyWhenItIsNamed(t *testing.T) {
	for _, named := range []bool{true, false} {
		dir, err := os.MkdirTemp("", "relay")
		if err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "push.sock")
		cfg := &Config{StatePushSocketUID: -1, RegistryInsecureDev: true}
		if named {
			cfg.StatePushSocket = sock
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = devicestate.Forward(ctx, "127.0.0.1:0", "127.0.0.1:1", logr.Discard(), registryForwardOptions(cfg)...)
			close(done)
		}()
		deadline := time.Now().Add(2 * time.Second)
		var found bool
		for time.Now().Before(deadline) {
			if fi, err := os.Stat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
				found = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if found != named {
			t.Errorf("socket named %v: push socket present %v", named, found)
		}
		cancel()
		<-done
		_ = os.RemoveAll(dir)
	}
}
