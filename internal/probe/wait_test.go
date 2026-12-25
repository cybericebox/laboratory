package probe

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWaitFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "released")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WaitFile(ctx, path, time.Millisecond); err == nil {
		t.Fatal("an empty file released the device")
	}
	if err := os.WriteFile(path, []byte("true"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WaitFile(context.Background(), path, time.Millisecond); err != nil {
		t.Fatal(err)
	}
}
