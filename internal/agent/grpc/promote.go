package grpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/imagepolicy"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/snapshot"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// maxPromoteEntries bounds the entries of the squashed layer of a promoted snapshot.
const maxPromoteEntries = 1_000_000

// SetPushTransport replaces the transport of pushes to a tenant's registry (nil: the default one, which trusts the system's certificate
// authorities). Tests use it; the agent's registry token never goes through it.
func (h *Handler) SetPushTransport(rt http.RoundTripper) { h.pushTransport = rt }

// PromoteSnapshot writes the latest snapshot of a device as an image to a registry the tenant names, with the tenant's own push secret.
// The image is the base image of the device plus one layer with everything the snapshot chain changed; for a vm device that layer is its
// disk layout (the qcow2 layers and /disk/top), so the image boots the state. See the proto.
func (h *Handler) PromoteSnapshot(ctx context.Context, in *protobuf.PromoteSnapshotRequest) (*protobuf.PromoteSnapshotResponse, error) {
	target, err := parsePushTarget(in.GetRepository())
	if err != nil {
		return nil, invalid("%v", err)
	}
	snap, err := h.latestSnapshot(ctx, in.GetRef(), "promote")
	if err != nil {
		return nil, err
	}
	ten, err := h.tenantObject(ctx, tenantOf(ctx))
	if err != nil {
		return nil, apiErrorToStatus(err)
	}
	push := laboratoryv1alpha1.TenantPush{}
	if ten != nil {
		push = ten.Spec.Images.Push
	}
	if len(push.Allow) == 0 || push.Secret == "" {
		return nil, status.Error(codes.FailedPrecondition, "the tenant has no push policy: set Tenant.spec.images.push.allow and push.secret to promote a snapshot")
	}
	// The deny list of the platform applies to a push as to a pull: a registry that is inside the cluster or its network is never a target.
	if err := (imagepolicy.Policy{Deny: h.imageDeny, CachePrefixes: h.imageCache, Allow: push.Allow}).Check(target.Name()); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "the repository is not allowed for this tenant: %v", err)
	}
	auth, err := h.pushAuth(ctx, push.Secret, target.Context().RegistryStr())
	if err != nil {
		return nil, err
	}

	work, err := os.MkdirTemp("", "promote-")
	if err != nil {
		return nil, status.Errorf(codes.Internal, "work directory: %v", err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	img, st, err := snapshot.Promoted(snap.img, work, maxPromoteEntries)
	if errors.Is(err, snapshot.ErrNoChange) {
		return nil, status.Error(codes.FailedPrecondition, "the snapshot holds no changes to the base image")
	}
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "build the image of the snapshot: %v", err)
	}
	if err := remote.Write(target, img, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithTransport(h.pushRoundTripper())); err != nil {
		return nil, status.Errorf(codes.Unavailable, "push to %s: %s", target.Context().RegistryStr(), pushError(err))
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "digest of the pushed image: %v", err)
	}
	layers, _ := img.Layers()
	out := &protobuf.PromoteSnapshotResponse{
		Image:           target.Context().Name() + "@" + digest.String(),
		Digest:          digest.String(),
		Profile:         profileName(snap.dev),
		Layers:          int32(len(layers)),
		StateLayerBytes: st.Bytes,
		SnapshotDigest:  snap.digest,
	}
	if s := snap.dev.Status.State; s != nil && s.SnapshotAt != nil {
		out.SnapshotUnixMs = s.SnapshotAt.UnixMilli()
	}
	return out, nil
}

// parsePushTarget reads "host/path[:tag]" ("latest" without a tag); a digest is not a place to write to.
func parsePushTarget(repository string) (name.Tag, error) {
	if repository == "" {
		return name.Tag{}, errors.New("repository is required")
	}
	if strings.Contains(repository, "@") {
		return name.Tag{}, errors.New("repository must not carry a digest")
	}
	var opts []name.Option
	if loopback(repository) {
		opts = append(opts, name.Insecure)
	}
	tag, err := name.NewTag(repository, opts...)
	if err != nil {
		return name.Tag{}, fmt.Errorf("repository %q: %v", repository, err)
	}
	if !strings.Contains(repository, ".") && !strings.Contains(strings.SplitN(repository, "/", 2)[0], ":") && !strings.HasPrefix(repository, "localhost") {
		return name.Tag{}, errors.New("repository must name the registry: host/path[:tag]")
	}
	return tag, nil
}

func loopback(repository string) bool {
	host := strings.SplitN(repository, "/", 2)[0]
	return strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "[::1]")
}

func (h *Handler) pushRoundTripper() http.RoundTripper {
	if h.pushTransport != nil {
		return h.pushTransport
	}
	return http.DefaultTransport.(*http.Transport).Clone()
}

// pushAuth reads the tenant's push secret (a dockerconfigjson Secret of the tenants namespace) and returns the credentials for the registry.
// The error never carries a credential.
func (h *Handler) pushAuth(ctx context.Context, secret, registry string) (authn.Authenticator, error) {
	if strings.HasPrefix(secret, "tenant-") && strings.HasSuffix(secret, "-enrollment") {
		// the enrollment tokens live in the same namespace and are never a registry credential
		return nil, status.Error(codes.FailedPrecondition, "the push secret of the tenant is not a registry secret")
	}
	if h.k8s == nil {
		return nil, status.Error(codes.FailedPrecondition, "the agent cannot read the tenant's push secret")
	}
	s, err := h.k8s.CoreV1().Secrets(names.TenantsNamespace).Get(ctx, secret, metav1.GetOptions{})
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "the push secret %q of the tenant cannot be read", secret)
	}
	if s.Type != corev1.SecretTypeDockerConfigJson {
		return nil, status.Errorf(codes.FailedPrecondition, "the push secret %q is not of type %s", secret, corev1.SecretTypeDockerConfigJson)
	}
	cfg, err := authFromDockerConfig(s.Data[corev1.DockerConfigJsonKey], registry)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "the push secret %q has no credentials for %s", secret, registry)
	}
	return authn.FromConfig(cfg), nil
}

// authFromDockerConfig finds the credentials of a registry in the content of a .dockerconfigjson.
func authFromDockerConfig(raw []byte, registry string) (authn.AuthConfig, error) {
	var cfg struct {
		Auths map[string]struct {
			Username      string `json:"username"`
			Password      string `json:"password"`
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
			RegistryToken string `json:"registrytoken"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return authn.AuthConfig{}, errors.New("not a docker config")
	}
	for host, e := range cfg.Auths {
		if !sameRegistry(host, registry) {
			continue
		}
		out := authn.AuthConfig{Username: e.Username, Password: e.Password, Auth: e.Auth, IdentityToken: e.IdentityToken, RegistryToken: e.RegistryToken}
		if out.Username == "" && out.Auth != "" {
			dec, err := base64.StdEncoding.DecodeString(out.Auth)
			if err != nil {
				return authn.AuthConfig{}, errors.New("bad auth")
			}
			u, p, ok := strings.Cut(string(dec), ":")
			if !ok {
				return authn.AuthConfig{}, errors.New("bad auth")
			}
			out.Username, out.Password, out.Auth = u, p, ""
		}
		return out, nil
	}
	return authn.AuthConfig{}, errors.New("no entry")
}

// sameRegistry compares a key of a docker config ("https://index.docker.io/v1/", "ghcr.io") with a registry host.
func sameRegistry(key, registry string) bool {
	norm := func(s string) string {
		s = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "https://"), "http://")
		s, _, _ = strings.Cut(s, "/")
		switch s {
		case "docker.io", "registry-1.docker.io":
			return "index.docker.io"
		}
		return s
	}
	return norm(key) == norm(registry)
}

// pushError is the text of a registry error without anything a credential could hide in.
func pushError(err error) string {
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}
