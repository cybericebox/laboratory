//go:build linux

package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devicestate"
	"github.com/cybericebox/laboratory/internal/vm"
)

func TestNextGuestStatus(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	st := vm.GuestState{ClipboardAgent: true, GuestAgent: false, ObservedAt: at}

	got, change := nextGuestStatus(nil, st, true)
	if !change || got == nil || !got.ClipboardAgent || got.GuestAgent || !got.ObservedAt.Time.Equal(at) {
		t.Fatalf("first answer: %+v %v", got, change)
	}
	// only the time moved: nothing to write
	later := st
	later.ObservedAt = at.Add(time.Minute)
	if _, change := nextGuestStatus(got, later, true); change {
		t.Fatal("a refreshed time alone must not be written")
	}
	// an answer changed
	gone := vm.GuestState{ObservedAt: at.Add(time.Hour)}
	got2, change := nextGuestStatus(got, gone, true)
	if !change || got2.ClipboardAgent {
		t.Fatalf("agent went away: %+v %v", got2, change)
	}
	// no file: cleared, once
	if got3, change := nextGuestStatus(got2, vm.GuestState{}, false); !change || got3 != nil {
		t.Fatalf("no file: %+v %v", got3, change)
	}
	if _, change := nextGuestStatus(nil, vm.GuestState{}, false); change {
		t.Fatal("nothing to clear")
	}
	_ = metav1.Time{}
	_ = lab.DeviceGuestStatus{}
}

func TestReadVMGuestStateFromTheLayer(t *testing.T) {
	upper := t.TempDir()
	if _, ok := devicestate.ReadVMGuestState(upper); ok {
		t.Fatal("no file yet")
	}
	file := filepath.Join(upper, vm.GuestStateFile)
	if err := vm.WriteGuestState(file, vm.GuestState{ClipboardAgent: true, GuestAgent: true}); err != nil {
		t.Fatal(err)
	}
	st, ok := devicestate.ReadVMGuestState(upper)
	if !ok || !st.ClipboardAgent || !st.GuestAgent {
		t.Fatalf("%+v %v", st, ok)
	}
	// a link in the layer cannot lead out of it
	outside := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(outside, []byte(`{"clipboardAgent":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, file); err != nil {
		t.Fatal(err)
	}
	if _, ok := devicestate.ReadVMGuestState(upper); ok {
		t.Fatal("followed a link out of the layer")
	}
}
