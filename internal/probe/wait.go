package probe

import (
	"context"
	"os"
	"strings"
	"time"
)

// CommandWaitFile is the command of the probe that waits for the release of a device with a start order.
const CommandWaitFile = "wait-file"

// WaitFile returns once the file holds "true": the operator sets the annotation of the pod that the downward API writes there.
func WaitFile(ctx context.Context, path string, every time.Duration) error {
	for {
		if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) == "true" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}
