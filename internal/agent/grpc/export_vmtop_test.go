package grpc

import (
	"archive/tar"
	"bytes"
	"io"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

func layerOf(t *testing.T, files map[string]string) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: 0o644, Size: int64(len(c))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

// The file that names the newest disk layer is top at the root of the image (the /disk/top of the pod); a layer made before that kept it as
// disk/top, and is still read.
func TestTopInLayerReadsTheRootAndTheOldLayout(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"root":   {"snap-0001.qcow2": "x", "top": "snap-0001.qcow2\n"},
		"legacy": {"disk/snap-0001.qcow2": "x", "disk/top": "snap-0001.qcow2\n"},
	} {
		raw := layerOf(t, files).Bytes()
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil })
		if err != nil {
			t.Fatal(err)
		}
		if top, found, err := topInLayer(l); err != nil || !found || top != "snap-0001.qcow2" {
			t.Errorf("%s: %q %v %v", name, top, found, err)
		}
	}
	raw := layerOf(t, map[string]string{"sub/top": "x", "etc/top": "y"}).Bytes()
	l, _ := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil })
	if _, found, _ := topInLayer(l); found {
		t.Error("a top that is not at the root was taken")
	}
}
