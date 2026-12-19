package snapshot

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Promoted returns the image a snapshot becomes when it is written out as an image of its own: the base layers of the snapshot image and ONE
// layer that holds everything its snapshot layers changed (squashed, deletions kept as whiteouts), with the config of the base. The layers
// carry no snapshot annotation: the result is an ordinary image, which a device can run or a later snapshot can grow. workDir holds the
// squashed tar and must outlive the use of the image. maxEntries bounds the entries of the squashed layer (zero: no bound). ErrNoChange when
// the snapshot holds no layer.
func Promoted(img v1.Image, workDir string, maxEntries int) (out v1.Image, st Stats, err error) {
	chain, err := ChainOf(img)
	if err != nil {
		return nil, Stats{}, err
	}
	if chain.Layers() == 0 {
		return nil, Stats{}, ErrNoChange
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, Stats{}, err
	}
	var openers []Opener
	for _, l := range layers[chain.Base:] {
		openers = append(openers, func() (io.ReadCloser, error) { return l.Uncompressed() })
	}
	merged := filepath.Join(workDir, "promoted.tar")
	f, err := os.Create(merged)
	if err != nil {
		return nil, Stats{}, err
	}
	var args []int
	if maxEntries > 0 {
		args = append(args, maxEntries)
	}
	st, err = MergeLayers(openers, f, args...)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, Stats{}, fmt.Errorf("squash: %w", err)
	}
	layerType, err := snapshotLayerType(img)
	if err != nil {
		return nil, Stats{}, err
	}
	state, err := tarball.LayerFromFile(merged, tarball.WithMediaType(layerType), tarball.WithCompressedCaching)
	if err != nil {
		return nil, Stats{}, err
	}
	base, err := truncate(img, chain.Base)
	if err != nil {
		return nil, Stats{}, err
	}
	out, err = mutate.Append(base, mutate.Addendum{
		Layer:   state,
		History: v1.History{Created: v1.Time{Time: time.Now().UTC()}, CreatedBy: "cybericebox promoted snapshot", Comment: "state of a device"},
	})
	if err != nil {
		return nil, Stats{}, err
	}
	return out, st, nil
}
