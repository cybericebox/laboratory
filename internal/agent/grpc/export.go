package grpc

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/snapshot"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// exportChunkSize is the size of the data chunks of an export.
const exportChunkSize = 1 << 20

const exportFormat = "tar+gzip; OCI layer: whiteouts as .wh.<name>, opaque directories as .wh..wh..opq"

// exportFormatVM says what the archive of a vm device holds (SnapshotMeta.format).
const exportFormatVM = exportFormat + "; files at the root of the disk image (the /disk of the pod): qcow2 layers snap-NNNN.qcow2 (relative backing names), top = the newest layer, OVMF_VARS.fd"

// SetRegistryAddr tells the agent where the registry gate is, as it reaches it (host:port). Snapshot export reads the snapshots from there.
func (h *Handler) SetRegistryAddr(addr string) { h.registryAddr = addr }

// SetRegistryTransport makes the agent speak TLS to the registry gate, trusting only what tlsConf holds (nil: plain http, a development
// setup and the tests), and present its own projected ServiceAccount token on every request (nil: none). The agent has no registry
// account: the gate knows it by the token and lets it read the snapshots.
func (h *Handler) SetRegistryTransport(tlsConf *tls.Config, token *imagecache.TokenFile) {
	h.registryTLS, h.registryToken = tlsConf, token
}

// registryOptions are the options of a registry read: the context and the transport (TLS and the agent's token).
func (h *Handler) registryOptions(ctx context.Context) []remote.Option {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if h.registryTLS != nil {
		tr.TLSClientConfig = h.registryTLS
	}
	var rt http.RoundTripper = tr
	if h.registryToken != nil {
		rt = h.registryToken.RoundTripper(tr)
	}
	return []remote.Option{remote.WithContext(ctx), remote.WithTransport(rt)}
}

// deviceSnapshot is the latest snapshot of a device as the registry holds it.
type deviceSnapshot struct {
	dev    *laboratoryv1alpha1.Device
	img    v1.Image
	digest string
	ref    *protobuf.ItemRef
}

// latestSnapshot finds the device of the caller's tenant and opens its latest snapshot image from the registry. The errors are gRPC statuses:
// NotFound for a device that is not the tenant's, FailedPrecondition for a device without state or snapshot or a missing registry.
func (h *Handler) latestSnapshot(ctx context.Context, ref *protobuf.ItemRef, what string) (*deviceSnapshot, error) {
	if ref.GetLabGroup() == "" || ref.GetLab() == "" || ref.GetName() == "" {
		return nil, invalid("ref: lab_group, lab and name (the device) are required")
	}
	ns, err := h.newResolver(ctx).namespace(ctx, ref.GetLabGroup())
	if err != nil {
		return nil, apiErrorToStatus(err)
	}
	dev, err := h.getDevice(ctx, ns, crName(ref.GetLab()), ref.GetName())
	if err != nil {
		return nil, apiErrorToStatus(err)
	}
	if err := rejectTerminating(kindDevice, dev); err != nil {
		return nil, err
	}
	if !dev.Spec.StateEnabled() {
		return nil, status.Errorf(codes.FailedPrecondition, "device %s of lab %s has no state persistence: there is no snapshot to %s", ref.GetName(), ref.GetLab(), what)
	}
	st := dev.Status.State
	if st == nil || st.Image == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "device %s of lab %s has no snapshot yet (nothing differs from its base image, or the first snapshot is not taken)", ref.GetName(), ref.GetLab())
	}
	if h.registryAddr == "" {
		return nil, status.Error(codes.FailedPrecondition, "the snapshot registry is not configured on the agent")
	}
	repo, digest, err := splitSnapshotRef(st.Image)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "snapshot reference %q: %v", st.Image, err)
	}
	var nameOpts []name.Option
	if h.registryTLS == nil {
		nameOpts = append(nameOpts, name.Insecure)
	}
	imgRef, err := name.NewDigest(fmt.Sprintf("%s/%s@%s", h.registryAddr, repo, digest), nameOpts...)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "snapshot reference: %v", err)
	}
	img, err := remote.Image(imgRef, h.registryOptions(ctx)...)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read the snapshot %s from the registry: %v", imgRef.Name(), err)
	}
	return &deviceSnapshot{dev: dev, img: img, digest: digest, ref: ref}, nil
}

// profileName is how a device runs, as the proto says it.
func profileName(dev *laboratoryv1alpha1.Device) string {
	if dev.Spec.Profile.Effective() == laboratoryv1alpha1.DeviceProfileVM {
		return "vm"
	}
	return "container"
}

// ExportDeviceSnapshot streams the latest state of a snapshot-backed device as one
// archive: the squashed difference to its base image. See the proto for the format.
func (h *Handler) ExportDeviceSnapshot(in *protobuf.DeviceSnapshotRequest, stream protobuf.LabManager_ExportDeviceSnapshotServer) error {
	ctx := stream.Context()
	snap, err := h.latestSnapshot(ctx, in.GetRef(), "export")
	if err != nil {
		return err
	}
	dev, st := snap.dev, snap.dev.Status.State
	meta := &protobuf.SnapshotMeta{
		Ref:             in.GetRef(),
		BaseImage:       dev.Spec.Image,
		BaseImageDigest: dev.Spec.ImageDigests[dev.Spec.Image],
		SnapshotDigest:  snap.digest,
		Profile:         profileName(dev),
	}
	if st.SnapshotAt != nil {
		meta.SnapshotUnixMs = st.SnapshotAt.UnixMilli()
	}
	if meta.Profile == "vm" {
		top, err := diskTopOf(snap.img)
		if err != nil {
			return status.Errorf(codes.FailedPrecondition, "the snapshot of the VM %s has no disk layers: %v", in.GetRef().GetName(), err)
		}
		meta.DiskTop = top
	}
	return exportImage(ctx, snap.img, meta, exportChunkSize, stream.Send)
}

// diskTopOf is the content of the file top (the /disk/top of the pod) of the newest snapshot layer that has one: the name of the newest qcow2
// layer of a vm device's state. A layer made before the disk was at the root of the image kept it as disk/top, which is read too.
func diskTopOf(img v1.Image) (string, error) {
	chain, err := snapshot.ChainOf(img)
	if err != nil {
		return "", err
	}
	layers, err := img.Layers()
	if err != nil {
		return "", err
	}
	for i := len(layers) - 1; i >= chain.Base; i-- {
		top, found, err := topInLayer(layers[i])
		if err != nil {
			return "", err
		}
		if found {
			return top, nil
		}
	}
	return "", fmt.Errorf("no layer names the newest disk file (top)")
}

func topInLayer(l v1.Layer) (string, bool, error) {
	rc, err := l.Uncompressed()
	if err != nil {
		return "", false, err
	}
	defer func() { _ = rc.Close() }()
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		if n := path.Clean(h.Name); (n == "top" || n == "disk/top") && h.Typeflag == tar.TypeReg && h.Size <= 256 {
			b, err := io.ReadAll(io.LimitReader(tr, 257))
			return strings.TrimSpace(string(b)), err == nil, err
		}
	}
}

// splitSnapshotRef splits "<host>/<repo>@<digest>" into the repository path and the digest.
func splitSnapshotRef(ref string) (repo, digest string, err error) {
	at := strings.LastIndex(ref, "@")
	if at < 0 {
		return "", "", fmt.Errorf("not a digest reference")
	}
	slash := strings.Index(ref, "/")
	if slash < 0 || slash > at {
		return "", "", fmt.Errorf("no repository")
	}
	return ref[slash+1 : at], ref[at+1:], nil
}

// exportImage squashes the snapshot layers of a snapshot image into one tar, compresses it and
// sends meta, the data chunks and the trailer. It is the registry-independent core of the export.
func exportImage(ctx context.Context, img v1.Image, meta *protobuf.SnapshotMeta, chunkSize int, send func(*protobuf.SnapshotChunk) error) error {
	chain, err := snapshot.ChainOf(img)
	if err != nil {
		return status.Errorf(codes.Internal, "read the snapshot chain: %v", err)
	}
	if chain.Layers() == 0 {
		return status.Error(codes.FailedPrecondition, "the snapshot holds no changes to the base image")
	}
	layers, err := img.Layers()
	if err != nil {
		return status.Errorf(codes.Internal, "read the snapshot layers: %v", err)
	}
	if meta.SnapshotDigest == "" {
		if d, err := img.Digest(); err == nil {
			meta.SnapshotDigest = d.String()
		}
	}
	for _, l := range layers[:chain.Base] {
		d, err := l.Digest()
		if err != nil {
			return status.Errorf(codes.Internal, "base layer digest: %v", err)
		}
		meta.BaseLayerDigests = append(meta.BaseLayerDigests, d.String())
	}
	meta.SquashedLayers = int32(chain.Layers())
	meta.LayersSizeBytes = chain.Bytes()
	meta.Format = exportFormat
	if meta.Profile == "vm" {
		meta.Format = exportFormatVM
	}
	meta.ChunkSize = int32(chunkSize)
	if err := send(&protobuf.SnapshotChunk{Content: &protobuf.SnapshotChunk_Meta{Meta: meta}}); err != nil {
		return err
	}

	var openers []snapshot.Opener
	for _, l := range layers[chain.Base:] {

		openers = append(openers, func() (io.ReadCloser, error) { return l.Uncompressed() })
	}
	out := &chunkWriter{ctx: ctx, size: chunkSize, send: send, sum: sha256.New()}
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err := snapshot.MergeLayers(openers, gz); err != nil {
		return status.Errorf(codes.Unavailable, "squash the snapshot layers: %v", err)
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := out.flush(); err != nil {
		return err
	}
	return send(&protobuf.SnapshotChunk{Content: &protobuf.SnapshotChunk_Trailer{Trailer: &protobuf.SnapshotTrailer{
		CompressedBytes: out.total, Sha256: hex.EncodeToString(out.sum.Sum(nil)),
	}}})
}

// chunkWriter cuts what is written into chunks of a fixed size and sends them.
type chunkWriter struct {
	ctx   context.Context
	size  int
	send  func(*protobuf.SnapshotChunk) error
	buf   []byte
	total int64
	sum   interface {
		io.Writer
		Sum([]byte) []byte
	}
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if err := w.ctx.Err(); err != nil {
			return 0, err
		}
		room := w.size - len(w.buf)
		take := len(p)
		if take > room {
			take = room
		}
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		if len(w.buf) == w.size {
			if err := w.flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (w *chunkWriter) flush() error {
	if len(w.buf) == 0 {
		return nil
	}
	data := w.buf
	w.buf = make([]byte, 0, w.size)
	w.total += int64(len(data))
	_, _ = w.sum.Write(data)
	return w.send(&protobuf.SnapshotChunk{Content: &protobuf.SnapshotChunk_Data{Data: data}})
}
