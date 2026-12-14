package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVMCapable(t *testing.T) {
	present := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(present, []byte("10:232\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "none")
	for _, tc := range []struct {
		name, path, arch string
		want             bool
	}{
		{"kvm on amd64", present, "amd64", true},
		{"no kvm", absent, "amd64", false},
		{"kvm on arm64", present, "arm64", false},
	} {
		if got := vmCapable(tc.path, tc.arch); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
