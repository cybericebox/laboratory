package vm

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The recipes of hack/vm-images build the OCI image of a disk. The node mounts that image as a volume at /disk of the pod, so the files the launcher reads
// (/disk/top and the qcow2 it names) must be at the ROOT of the image: a recipe that puts them under /disk/ makes a pod that cannot start
// ("/disk/top is not a regular file"). These tests read the recipes the way the launcher reads the pod.
func TestDiskRecipesPutTheDiskAtTheRootOfTheImage(t *testing.T) {
	copyRE := regexp.MustCompile(`(?m)^COPY\s+(?:--\S+\s+)*(.+?)\s+(\S+)\s*$`)
	for name, want := range map[string][]string{
		"Dockerfile.disk":   {"disk.qcow2", "top"},
		"ubuntu/Dockerfile": {"/out/"},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "hack", "vm-images", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		// the last stage is the image
		last := text[strings.LastIndex(text, "\nFROM ")+1:]
		m := copyRE.FindAllStringSubmatch(last, -1)
		if len(m) != 1 {
			t.Fatalf("%s: the image stage has %d COPY lines, want 1", name, len(m))
		}
		if dest := m[0][2]; dest != "/" {
			t.Errorf("%s: the disk is copied to %q: it must go to the root of the image, which the pod sees as %s", name, dest, DiskDir)
		}
		for _, src := range want {
			if !strings.Contains(m[0][1], src) {
				t.Errorf("%s: the image stage does not copy %s: %s", name, src, m[0][1])
			}
		}
	}
}

// The file top of a recipe names the qcow2 the same recipe makes, and the launcher accepts exactly that layout when the image is mounted at /disk.
func TestDiskRecipeNamesAgreeWithTheLauncher(t *testing.T) {
	for _, name := range []string{"ubuntu/Dockerfile", "windows/build.sh"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "hack", "vm-images", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "disk.qcow2\\n' > ") || !strings.Contains(string(raw), "/disk.qcow2") {
			t.Errorf("%s: it does not write a top file that names disk.qcow2", name)
		}
	}
	// the layout of such an image as the pod mounts it: top and disk.qcow2 side by side
	d, _, _ := diskRig(t, map[string][]byte{"disk.qcow2": qcow2(qcow2Opts{})}, "disk.qcow2")
	if chain, err := d.Prepare(t.Context(), Config{DiskSizeGi: 1}); err != nil || len(chain) != 1 {
		t.Fatalf("the layout of the recipes is not accepted: %v", err)
	}
	// the layout the recipes used to make (everything under disk/) is not
	d, _, _ = diskRig(t, map[string][]byte{"disk/disk.qcow2": qcow2(qcow2Opts{})}, "disk.qcow2")
	if _, err := d.Prepare(t.Context(), Config{DiskSizeGi: 1}); err == nil {
		t.Fatal("a disk under disk/ was accepted")
	}
}
