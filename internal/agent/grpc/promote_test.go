package grpc

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// tenantRegistry is the registry of a tenant: it asks for basic auth, notes who came, and is reached through a transport that maps
// https://reg.example.com to it.
type tenantRegistry struct {
	srv   *httptest.Server
	mu    sync.Mutex
	users []string
	paths []string
}

func newTenantRegistry(t *testing.T) *tenantRegistry {
	t.Helper()
	tr := &tenantRegistry{}
	inner := registry.New()
	tr.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		tr.mu.Lock()
		tr.users = append(tr.users, u+":"+p)
		tr.paths = append(tr.paths, r.Method+" "+r.URL.Path)
		tr.mu.Unlock()
		if !ok || u != "bob" || p != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(&locationWriter{ResponseWriter: w, from: "http://" + r.Host, to: "https://reg.example.com"}, r)
	}))
	t.Cleanup(tr.srv.Close)
	return tr
}

// locationWriter makes the upload URLs of the test registry name the registry the agent thinks it talks to (the client sends its credentials
// only to the host it was given).
type locationWriter struct {
	http.ResponseWriter
	from, to string
}

func (w *locationWriter) WriteHeader(code int) {
	if loc := w.Header().Get("Location"); strings.HasPrefix(loc, w.from) {
		w.Header().Set("Location", w.to+strings.TrimPrefix(loc, w.from))
	}
	w.ResponseWriter.WriteHeader(code)
}

// transport sends every request of the agent for reg.example.com to the test registry over plain http.
func (r *tenantRegistry) transport() http.RoundTripper {
	u, _ := url.Parse(r.srv.URL)
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		orig := req
		req = req.Clone(req.Context())
		req.URL.Scheme, req.URL.Host = u.Scheme, u.Host
		resp, err := http.DefaultTransport.RoundTrip(req)
		if resp != nil {
			resp.Request = orig // relative URLs of the answers resolve against the registry the client thinks it uses
		}
		return resp, err
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func dockerConfig(host, user, pass string) []byte {
	b, _ := json.Marshal(map[string]any{"auths": map[string]any{host: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))}}})
	return b
}

// promoteRig is an export rig whose tenant may push to reg.example.com/team/ with a push secret.
func promoteRig(t *testing.T, profile laboratoryv1alpha1.DeviceProfile, runs ...[]tent) (*exportRig, *tenantRegistry) {
	t.Helper()
	rig := newExportRig(t, true, snapshotChain(t, runs...))
	ctx := context.Background()
	if profile != "" {
		d, err := rig.h.cs.LaboratoryV1alpha1().Devices("ns-grp").Get(ctx, crName("lab1")+"-web", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		d.Spec.Profile = profile
		if _, err := rig.h.cs.LaboratoryV1alpha1().Devices("ns-grp").Update(ctx, d, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rig.h.cs.LaboratoryV1alpha1().Tenants().Create(ctx, &laboratoryv1alpha1.Tenant{
		ObjectMeta: metav1.ObjectMeta{Name: names.DefaultTenant},
		Spec:       laboratoryv1alpha1.TenantSpec{Images: laboratoryv1alpha1.TenantImages{Push: laboratoryv1alpha1.TenantPush{Secret: "push", Allow: []string{"reg.example.com/team/"}}}},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "push", Namespace: names.PushSecretsNamespace}, Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{corev1.DockerConfigJsonKey: dockerConfig("reg.example.com", "bob", "s3cret")},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	reg := newTenantRegistry(t)
	rig.h.SetPushTransport(reg.transport())
	return rig, reg
}

func pushedFiles(t *testing.T, reg *tenantRegistry, repo, digest string) (layers int, last map[string]string) {
	t.Helper()
	ref, err := name.NewDigest(strings.TrimPrefix(reg.srv.URL, "http://")+"/"+repo+"@"+digest, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(ref, remote.WithAuth(&authn.Basic{Username: "bob", Password: "s3cret"}))
	if err != nil {
		t.Fatal(err)
	}
	ls, _ := img.Layers()
	rc, err := ls[len(ls)-1].Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	last = map[string]string{}
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return len(ls), last
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		last[h.Name] = string(b)
	}
}

func TestPromoteSnapshotPushesBaseAndOneStateLayer(t *testing.T) {
	rig, reg := promoteRig(t, "",
		[]tent{{name: "home/user/notes.txt", body: "first"}, {name: "data/gone", body: "x"}},
		[]tent{{name: "home/user/notes.txt", body: "second"}, {name: "data/.wh.gone"}},
	)
	res, err := rig.h.PromoteSnapshot(context.Background(), &protobuf.PromoteSnapshotRequest{Ref: webRef, Repository: "reg.example.com/team/web:v1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Profile != "container" || !strings.HasPrefix(res.Image, "reg.example.com/team/web@sha256:") || res.Layers != 3 || res.Digest == "" || res.SnapshotDigest == "" {
		t.Fatalf("%+v", res)
	}
	layers, files := pushedFiles(t, reg, "team/web", res.Digest)
	if layers != 3 || files["home/user/notes.txt"] != "second" {
		t.Fatalf("layers %d files %v", layers, files)
	}
	if _, ok := files["data/.wh.gone"]; !ok {
		t.Fatalf("the deletion stays a whiteout: %v", files)
	}
	sawTenant := false
	for _, u := range reg.users {
		switch u {
		case "bob:s3cret":
			sawTenant = true
		case ":": // the first probe of the registry, before the challenge
		default:
			t.Fatalf("only the tenant's own credentials are used, got %q", u)
		}
	}
	if !sawTenant {
		t.Fatal("the tenant's credentials were never used")
	}
}

func TestPromoteSnapshotOfAVMWritesTheDiskLayout(t *testing.T) {
	rig, reg := promoteRig(t, laboratoryv1alpha1.DeviceProfileVM,
		[]tent{{name: "disk/snap-0001.qcow2", body: "layer1"}, {name: "disk/top", body: "snap-0001.qcow2\n"}},
		[]tent{{name: "disk/snap-0002.qcow2", body: "layer2"}, {name: "disk/top", body: "snap-0002.qcow2\n"}, {name: "disk/OVMF_VARS.fd", body: "vars"}},
	)
	res, err := rig.h.PromoteSnapshot(context.Background(), &protobuf.PromoteSnapshotRequest{Ref: webRef, Repository: "reg.example.com/team/win"})
	if err != nil {
		t.Fatal(err)
	}
	_, files := pushedFiles(t, reg, "team/win", res.Digest)
	if res.Profile != "vm" || files["disk/snap-0001.qcow2"] != "layer1" || files["disk/snap-0002.qcow2"] != "layer2" || files["disk/top"] != "snap-0002.qcow2\n" || files["disk/OVMF_VARS.fd"] != "vars" {
		t.Fatalf("%+v %v", res, files)
	}
	// the export of the same device says what it holds
	e, err := rig.export(webRef)
	if err != nil {
		t.Fatal(err)
	}
	if e.meta.Profile != "vm" || e.meta.DiskTop != "snap-0002.qcow2" || !strings.Contains(e.meta.Format, "qcow2") {
		t.Fatalf("meta %+v", e.meta)
	}
}

func TestPromoteSnapshotRefusals(t *testing.T) {
	ctx := context.Background()
	call := func(rig *exportRig, repo string) error {
		_, err := rig.h.PromoteSnapshot(ctx, &protobuf.PromoteSnapshotRequest{Ref: webRef, Repository: repo})
		return err
	}
	rig, reg := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	for repo, want := range map[string]codes.Code{
		"":                                   codes.InvalidArgument,
		"web":                                codes.InvalidArgument,
		"reg.example.com/team/web@sha256:aa": codes.InvalidArgument,
		"reg.example.com/other/web":          codes.PermissionDenied, // outside the tenant's push policy
		"evil.example.org/team/web":          codes.PermissionDenied,
		"10.0.0.5/team/web":                  codes.PermissionDenied,
	} {
		if err := call(rig, repo); status.Code(err) != want {
			t.Errorf("%q: %v, want %v", repo, err, want)
		}
	}
	if len(reg.paths) != 0 {
		t.Fatalf("a refused push touches no registry: %v", reg.paths)
	}

	// no push policy at all
	none := newExportRig(t, true, snapshotChain(t, []tent{{name: "f", body: "x"}}))
	if err := call(none, "reg.example.com/team/web"); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "push policy") {
		t.Fatalf("no policy: %v", err)
	}
	// the secret has no credentials for the registry, is not a registry secret, or does not exist
	for secretData, label := range map[string]string{
		string(dockerConfig("other.example.com", "a", "b")): "wrong registry",
		"not json": "not a docker config",
	} {
		rg, _ := promoteRig(t, "", []tent{{name: "f", body: "x"}})
		s, _ := rg.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Get(ctx, "push", metav1.GetOptions{})
		s.Data[corev1.DockerConfigJsonKey] = []byte(secretData)
		_, _ = rg.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Update(ctx, s, metav1.UpdateOptions{})
		if err := call(rg, "reg.example.com/team/web"); status.Code(err) != codes.FailedPrecondition || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", label, err)
		}
	}
	gone, _ := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	_ = gone.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Delete(ctx, "push", metav1.DeleteOptions{})
	if err := call(gone, "reg.example.com/team/web"); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("missing secret: %v", err)
	}
	// the agent looks in the push secrets namespace only: a Secret of the tenants namespace (an enrollment token, pull credentials) is not found
	enr, _ := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	tn, _ := enr.h.cs.LaboratoryV1alpha1().Tenants().Get(ctx, names.DefaultTenant, metav1.GetOptions{})
	tn.Spec.Images.Push.Secret = names.EnrollmentSecret(names.DefaultTenant)
	_, _ = enr.h.cs.LaboratoryV1alpha1().Tenants().Update(ctx, tn, metav1.UpdateOptions{})
	_, _ = enr.h.k8s.CoreV1().Secrets(names.TenantsNamespace).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: names.EnrollmentSecret(names.DefaultTenant), Namespace: names.TenantsNamespace}, Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{corev1.DockerConfigJsonKey: dockerConfig("reg.example.com", "bob", "s3cret")},
	}, metav1.CreateOptions{})
	if err := call(enr, "reg.example.com/team/web"); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("a secret of the tenants namespace: %v", err)
	}
	// the registry refuses the credentials: Unavailable, naming the registry and no credential
	bad, badReg := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	s, _ := bad.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Get(ctx, "push", metav1.GetOptions{})
	s.Data[corev1.DockerConfigJsonKey] = dockerConfig("reg.example.com", "bob", "wrong")
	_, _ = bad.h.k8s.CoreV1().Secrets(names.PushSecretsNamespace).Update(ctx, s, metav1.UpdateOptions{})
	err := call(bad, "reg.example.com/team/web")
	if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "wrong") || !strings.Contains(err.Error(), "reg.example.com") {
		t.Errorf("bad credentials: %v", err)
	}
	_ = badReg
	// no snapshot, no state persistence, no registry
	if err := call(newExportRig(t, true, nil), "reg.example.com/team/web"); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("no snapshot: %v", err)
	}
}

func TestPromoteSnapshotIsScopedToTheTenant(t *testing.T) {
	rig, _ := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	_, err := rig.h.PromoteSnapshot(asClient("other"), &protobuf.PromoteSnapshotRequest{Ref: webRef, Repository: "reg.example.com/team/web"})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("another tenant's device: %v", err)
	}
}

func TestAuthFromDockerConfig(t *testing.T) {
	cfg, err := authFromDockerConfig(dockerConfig("https://index.docker.io/v1/", "u", "p"), "index.docker.io")
	if err != nil || cfg.Username != "u" || cfg.Password != "p" {
		t.Fatalf("%+v %v", cfg, err)
	}
	if _, err := authFromDockerConfig(dockerConfig("ghcr.io", "u", "p"), "reg.example.com"); err == nil {
		t.Fatal("another registry's credentials are never used")
	}
	for _, repo := range []string{"reg.example.com/a", "reg.example.com/a:tag", "localhost:5000/x"} {
		if _, err := parsePushTarget(repo); err != nil {
			t.Errorf("%s: %v", repo, err)
		}
	}
}
