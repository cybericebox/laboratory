package laboratory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/reconcileutil"
)

func cachedLabReconciler(t *testing.T, cache bool, objs ...client.Object) *LabReconciler {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(secretScheme(t)).WithObjects(objs...).
		WithStatusSubresource(&laboratoryv1alpha1.Lab{}).Build()
	r := &LabReconciler{Client: c}
	if cache {
		r.Mirror = imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	}
	return r
}

func TestImageCacheModeIsFixedAtCreation(t *testing.T) {
	ctx := context.Background()
	lab := newLab("new")
	r := cachedLabReconciler(t, true, lab)
	if updated, err := r.ensureModes(ctx, lab); err != nil || !updated {
		t.Fatalf("first reconcile must stamp the lab: %v %v", updated, err)
	}
	if lab.Status.ImageCache == nil || !*lab.Status.ImageCache {
		t.Fatal("a lab created with the cache on uses it")
	}
	if got := r.deviceMirror(lab, laboratoryv1alpha1.DeviceTypeContainer); got != "localhost:5035" {
		t.Fatalf("device mirror %q", got)
	}
	if r.deviceMirror(lab, laboratoryv1alpha1.DeviceTypeHub) != "" {
		t.Fatal("a switch pulls no image")
	}
	r.Mirror = imagecache.Rewriter{}
	if _, err := r.ensureModes(ctx, lab); err != nil || !*lab.Status.ImageCache {
		t.Fatal("switching the cache off must not change a stamped lab")
	}

	off := newLab("off")
	r2 := cachedLabReconciler(t, false, off)
	if _, err := r2.ensureModes(ctx, off); err != nil {
		t.Fatal(err)
	}
	r2.Mirror = imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	if _, err := r2.ensureModes(ctx, off); err != nil || *off.Status.ImageCache || r2.deviceMirror(off, laboratoryv1alpha1.DeviceTypeContainer) != "" {
		t.Fatal("a lab created with the cache off stays off after it is switched on")
	}
}

func TestImageCacheLabWithDevicesIsNotSwitched(t *testing.T) {
	legacy := newLab("legacy")
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{
		Name: "legacy-web", Namespace: "ns", Labels: map[string]string{names.LabelLab: "legacy"},
	}}
	r := cachedLabReconciler(t, true, legacy, dev)
	if _, err := r.ensureModes(context.Background(), legacy); err != nil {
		t.Fatal(err)
	}
	if *legacy.Status.ImageCache {
		t.Fatal("a lab that predates the switches keeps pulling directly")
	}
}

func TestClassImagesFollowTheLabMode(t *testing.T) {
	mk := func(cached bool) *laboratoryv1alpha1.Lab {
		l := &laboratoryv1alpha1.Lab{Spec: laboratoryv1alpha1.LabSpec{Devices: []laboratoryv1alpha1.DeviceTemplate{
			{Name: "web", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "nginx:1"},
		}}}
		l.Status.ImageCache = &cached
		return l
	}
	rw := imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	got := classImages([]*laboratoryv1alpha1.Lab{mk(true), mk(false)}, rw)
	want := []string{"localhost:5035/c/default/docker.io/library/nginx:1", "nginx:1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

var _ = Describe("Image cache: device image rewrite", func() {
	ctx := context.Background()
	mk := func(ns, name, mirror string) (*DeviceReconciler, reconcile.Request) {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		dev := &laboratoryv1alpha1.Device{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: laboratoryv1alpha1.DeviceSpec{
				Type: laboratoryv1alpha1.DeviceTypeContainer, Name: "web", LabRef: "lab", Image: "nginx:1.25", ImageMirror: mirror,
				Interfaces: []laboratoryv1alpha1.InterfaceSpec{{Name: "eth1", Addr: &laboratoryv1alpha1.AddrSpec{
					Type: laboratoryv1alpha1.AddrTypeStatic, IP: "10.0.0.5/24"}}},
			},
		}
		Expect(k8sClient.Create(ctx, dev)).To(Succeed())
		r := &DeviceReconciler{
			Reader: standaloneRunningLabReader{k8sClient}, Client: k8sClient, Scheme: k8sClient.Scheme(), NetConfigImage: "ghcr.io/cybericebox/laboratory-node:v1",
			MirrorRegistries: imagecache.DefaultRegistries,
		}
		return r, reconcile.Request{NamespacedName: types.NamespacedName{Name: name, Namespace: ns}}
	}

	It("pulls device and netconfig images through the cache when the device was created for it", func() {
		r, req := mk("cache-on", "lab-web", "localhost:5035")
		_, err := r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		var dep appsv1.Deployment
		Expect(k8sClient.Get(ctx, req.NamespacedName, &dep)).To(Succeed())
		spec := dep.Spec.Template.Spec
		Expect(spec.Containers[0].Image).To(Equal("localhost:5035/c/default/docker.io/library/nginx:1.25"))
		Expect(spec.InitContainers).To(HaveLen(1))
		Expect(spec.InitContainers[0].Image).To(Equal("localhost:5035/c/default/ghcr.io/cybericebox/laboratory-node:v1"))
	})

	It("pulls the digest the lab was pinned to, and the tag when nothing was pinned", func() {
		r, req := mk("cache-pin", "lab-web", "localhost:5035")
		var d laboratoryv1alpha1.Device
		Expect(k8sClient.Get(ctx, req.NamespacedName, &d)).To(Succeed())
		d.Spec.ImageDigests = map[string]string{"nginx:1.25": digA}
		Expect(k8sClient.Update(ctx, &d)).To(Succeed())
		_, err := r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		var dep appsv1.Deployment
		Expect(k8sClient.Get(ctx, req.NamespacedName, &dep)).To(Succeed())
		spec := dep.Spec.Template.Spec
		Expect(spec.Containers[0].Image).To(Equal("localhost:5035/c/default/docker.io/library/nginx@" + digA))
		Expect(spec.InitContainers[0].Image).To(Equal("localhost:5035/c/default/ghcr.io/cybericebox/laboratory-node:v1"), "no digest for the netconfig image: fall back to its tag")
	})

	It("leaves the images alone for a device created without the cache", func() {
		r, req := mk("cache-off", "lab-web", "")
		_, err := r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		var dep appsv1.Deployment
		Expect(k8sClient.Get(ctx, req.NamespacedName, &dep)).To(Succeed())
		Expect(dep.Spec.Template.Spec.Containers[0].Image).To(Equal("nginx:1.25"))
		Expect(dep.Spec.Template.Spec.InitContainers[0].Image).To(Equal("ghcr.io/cybericebox/laboratory-node:v1"))
	})

	It("starts a snapshot-backed pod from the cached base image and the raw snapshot image", func() {
		r, req := mk("cache-state", "lab-web", "localhost:5035")
		var d laboratoryv1alpha1.Device
		Expect(k8sClient.Get(ctx, req.NamespacedName, &d)).To(Succeed())
		d.Spec.State = &laboratoryv1alpha1.DeviceStateSpec{Enabled: true}
		Expect(k8sClient.Update(ctx, &d)).To(Succeed())
		_, err := r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		_, err = r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		var pod corev1.Pod
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "cache-state", Name: "lab-web-1"}, &pod)).To(Succeed())
		Expect(pod.Spec.Containers[0].Image).To(Equal("localhost:5035/c/default/docker.io/library/nginx:1.25"))
	})
})

type fakeResolver struct {
	digests map[string]string
	fail    map[string]bool
	failErr error // the error of a failed resolution (default: "upstream unreachable")
	calls   []string
	mu      sync.Mutex
}

func (f *fakeResolver) Resolve(_ context.Context, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ref)
	if f.fail[ref] {
		if f.failErr != nil {
			return "", f.failErr
		}
		return "", fmt.Errorf("upstream unreachable")
	}
	return f.digests[ref], nil
}

func (f *fakeResolver) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// pinnerOf is the background resolver of a lab reconciler over a fake registry.
func pinnerOf(res imagecache.Resolver) *imagecache.AsyncResolver {
	return &imagecache.AsyncResolver{Sources: map[string]imagecache.Resolver{imagecache.OperatorSource: res}}
}

// settleModes runs ensureModes until the lab no longer waits for its digests, as the controller does when the Pinner wakes it.
func settleModes(ctx context.Context, r *LabReconciler, lab *laboratoryv1alpha1.Lab) (bool, error) {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		updated, err := r.ensureModes(ctx, lab)
		if !reconcileutil.IsWaiting(err) {
			return updated, err
		}
		if lab.Status.ImageCache != nil {
			return false, fmt.Errorf("a lab that waits must not have decided its mode")
		}
	}
	return false, fmt.Errorf("the lab still waits for its digests")
}

const (
	digA  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digN  = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digN2 = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func pinLab() *laboratoryv1alpha1.Lab {
	l := newLab("pin")
	l.Spec.Devices = []laboratoryv1alpha1.DeviceTemplate{
		{Name: "web", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "nginx:1.25"},
		{Name: "db", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "registry.example.com/team/db:1"},
		{Name: "sw", Type: laboratoryv1alpha1.DeviceTypeHub},
	}
	return l
}

func TestLabPinsImagesToDigestsAtCreation(t *testing.T) {
	ctx := context.Background()
	lab := pinLab()
	res := &fakeResolver{digests: map[string]string{"nginx:1.25": digA, "ghcr.io/cybericebox/laboratory-node:v1": digN}}
	r := cachedLabReconciler(t, true, lab)
	r.Pinner, r.NetConfigImage = pinnerOf(res), "ghcr.io/cybericebox/laboratory-node:v1"
	if _, err := settleModes(ctx, r, lab); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"nginx:1.25": digA, "ghcr.io/cybericebox/laboratory-node:v1": digN}
	if fmt.Sprint(lab.Status.ImageDigests) != fmt.Sprint(want) || lab.Status.ImageWarning != "" {
		t.Fatalf("digests %v warning %q", lab.Status.ImageDigests, lab.Status.ImageWarning)
	}
	for _, c := range res.called() {
		if c == "registry.example.com/team/db:1" {
			t.Fatal("an image of a registry the cache does not serve is pulled directly and never resolved")
		}
	}
	web := r.deviceDigests(lab, lab.Spec.Devices[0])
	if fmt.Sprint(web) != fmt.Sprint(want) {
		t.Fatalf("web device digests %v", web)
	}
	// An image the cache does not serve stays unpinned; the netconfig image is pinned.
	if got := r.deviceDigests(lab, lab.Spec.Devices[1]); fmt.Sprint(got) != fmt.Sprint(map[string]string{"ghcr.io/cybericebox/laboratory-node:v1": digN}) {
		t.Fatalf("db device digests: %v", got)
	}

	// Stamped once: a later reconcile never resolves again.
	before := len(res.called())
	res.mu.Lock()
	res.digests["nginx:1.25"] = "sha256:moved"
	res.mu.Unlock()
	if _, err := r.ensureModes(ctx, lab); err != nil || len(res.called()) != before || lab.Status.ImageDigests["nginx:1.25"] != digA {
		t.Fatalf("pins are fixed at creation: %v %v", err, res.called())
	}
}

func TestLabFallsBackToTagsAndWarnsWhenResolutionFails(t *testing.T) {
	lab := pinLab()
	res := &fakeResolver{digests: map[string]string{"ghcr.io/cybericebox/laboratory-node:v1": digN}, fail: map[string]bool{"nginx:1.25": true}}
	r := cachedLabReconciler(t, true, lab)
	r.Pinner, r.NetConfigImage = pinnerOf(res), "ghcr.io/cybericebox/laboratory-node:v1"
	if _, err := settleModes(context.Background(), r, lab); err != nil {
		t.Fatal(err)
	}
	if _, pinned := lab.Status.ImageDigests["nginx:1.25"]; pinned {
		t.Fatal("an unresolved image must not get a digest")
	}
	if lab.Status.ImageDigests["ghcr.io/cybericebox/laboratory-node:v1"] != digN {
		t.Fatal("the other images are still pinned")
	}
	if !strings.Contains(lab.Status.ImageWarning, "nginx:1.25") || !strings.Contains(lab.Status.ImageWarning, "pulled by tag") {
		t.Fatalf("warning %q", lab.Status.ImageWarning)
	}
	if lab.Status.ImageCache == nil || !*lab.Status.ImageCache {
		t.Fatal("the lab still uses the cache, by tag")
	}
}

func TestNoPinningWithoutCacheOrResolver(t *testing.T) {
	lab := pinLab()
	res := &fakeResolver{}
	r := cachedLabReconciler(t, false, lab)
	r.Pinner = pinnerOf(res)
	if _, err := r.ensureModes(context.Background(), lab); err != nil || len(res.called()) != 0 || lab.Status.ImageDigests != nil {
		t.Fatalf("cache off: nothing is resolved: %v %v", err, res.called())
	}
	lab2 := pinLab()
	r2 := cachedLabReconciler(t, true, lab2)
	if _, err := r2.ensureModes(context.Background(), lab2); err != nil || lab2.Status.ImageDigests != nil || lab2.Status.ImageWarning != "" {
		t.Fatal("no resolver configured: tags are used without a warning")
	}
}

func TestClassImagesUsePinnedDigests(t *testing.T) {
	l := pinLab()
	cached := true
	l.Status.ImageCache = &cached
	l.Status.ImageDigests = map[string]string{"nginx:1.25": digA}
	rw := imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	got := classImages([]*laboratoryv1alpha1.Lab{l}, rw)
	want := []string{"localhost:5035/c/default/docker.io/library/nginx@" + digA, "registry.example.com/team/db:1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// What a registry answers never reaches a Lab's status, an event or the error of a refused lab, nor the group's warning: a resolver that
// fails with the body of the answer in its error (as go-containerregistry's does) is shown with the image name and our words only.
func TestPinFailureShowsNoTextOfTheRegistry(t *testing.T) {
	const secret = "INTERNAL-SECRET token=abc123\nsecond line"
	leaky := &transport.Error{StatusCode: 404, Request: &http.Request{URL: &url.URL{Host: "reg.example.com"}}, Errors: []transport.Diagnostic{{Message: secret}}}
	check := func(what, text string) {
		t.Helper()
		if strings.Contains(text, "SECRET") || strings.Contains(text, "abc123") || strings.ContainsAny(text, "\n\r") || !strings.Contains(text, "404") {
			t.Errorf("%s: %q", what, text)
		}
	}
	lab := pinLab()
	res := &fakeResolver{digests: map[string]string{"ghcr.io/cybericebox/laboratory-node:v1": digN}, fail: map[string]bool{"nginx:1.25": true}, failErr: leaky}
	r := cachedLabReconciler(t, true, lab)
	r.Pinner, r.NetConfigImage = pinnerOf(res), "ghcr.io/cybericebox/laboratory-node:v1"
	if _, err := settleModes(context.Background(), r, lab); err != nil {
		t.Fatal(err)
	}
	check("lab warning", lab.Status.ImageWarning)

	lab2 := pinLab()
	r2 := cachedLabReconciler(t, true, lab2)
	r2.Pinner, r2.NetConfigImage, r2.RequireDigest = pinnerOf(res), "ghcr.io/cybericebox/laboratory-node:v1", true
	_, err := settleModes(context.Background(), r2, lab2)
	var required *digestRequiredError
	if !errors.As(err, &required) {
		t.Fatalf("%v", err)
	}
	check("the refused lab (condition and event)", err.Error())

	g := &LabGroupReconciler{Mirror: imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries},
		Resolver: &fakeResolver{fail: map[string]bool{"ghcr.io/cybericebox/laboratory-lab:v1": true}, failErr: leaky}}
	if _, err := g.cachedImage(context.Background(), "ns", "ghcr.io/cybericebox/laboratory-lab:v1"); err != nil {
		t.Fatal(err)
	}
	check("group warning", g.takePinWarning("ns"))
}

func TestGroupImagePinning(t *testing.T) {
	rw := imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	g := &LabGroupReconciler{Mirror: rw, Resolver: &fakeResolver{digests: map[string]string{"ghcr.io/cybericebox/laboratory-lab:v1": digA}}}
	ctx := context.Background()
	if got, err := g.cachedImage(ctx, "ns", "ghcr.io/cybericebox/laboratory-lab:v1"); err != nil || got != "localhost:5035/c/platform/ghcr.io/cybericebox/laboratory-lab@"+digA {
		t.Fatal(got, err)
	}
	g.Resolver = &fakeResolver{fail: map[string]bool{"ghcr.io/cybericebox/laboratory-lab:v1": true}}
	if got, err := g.cachedImage(ctx, "ns", "ghcr.io/cybericebox/laboratory-lab:v1"); err != nil || got != "localhost:5035/c/platform/ghcr.io/cybericebox/laboratory-lab:v1" {
		t.Fatalf("a failed resolution falls back to the tag, got %s %v", got, err)
	}
	if got, err := (&LabGroupReconciler{}).cachedImage(ctx, "ns", "ghcr.io/x/y:1"); err != nil || got != "ghcr.io/x/y:1" {
		t.Fatalf("cache off: %s %v", got, err)
	}
	// With the cache on an image it cannot serve is refused, never pulled directly.
	if got, err := g.cachedImage(ctx, "ns", "registry.example.com/x/y:1"); !errors.Is(err, imagecache.ErrNotCacheable) || got != "" {
		t.Fatalf("a registry the cache does not serve: %q %v", got, err)
	}
	// The failure is kept for the group status once, with the image named.
	w := g.takePinWarning("ns")
	if !strings.Contains(w, "ghcr.io/cybericebox/laboratory-lab:v1") || !strings.Contains(w, "pulled by tag") {
		t.Fatalf("warning %q", w)
	}
	if g.takePinWarning("ns") != "" || g.takePinWarning("other") != "" {
		t.Fatal("a warning is taken once and belongs to its group")
	}
	lg := &laboratoryv1alpha1.LabGroup{}
	g.notePinFailure("ns", "x:1 (down)")
	g.reportPinWarning(lg, "ns")
	if !strings.Contains(lg.Status.ImageWarning, "x:1") {
		t.Fatalf("status %q", lg.Status.ImageWarning)
	}
	g.reportPinWarning(lg, "ns")
	if lg.Status.ImageWarning == "" {
		t.Fatal("a later reconcile without new failures keeps the recorded warning")
	}
}

func TestPullKeychainReadsOperatorPullSecrets(t *testing.T) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pull", Namespace: "laboratory-system"},
		Data:       map[string][]byte{corev1.DockerConfigJsonKey: []byte(`{"auths":{"ghcr.io":{"username":"gh","password":"tok"}}}`)},
	}
	c := fake.NewClientBuilder().WithScheme(retentionScheme(t)).WithObjects(sec).Build()
	k := &PullKeychain{Reader: c, Namespace: "laboratory-system", Names: []string{"missing", "pull"}}
	ref, _ := name.ParseReference("ghcr.io/o/a:1")
	a, err := k.Resolve(ref.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := a.Authorization(); cfg.Username != "gh" || cfg.Password != "tok" {
		t.Fatalf("%+v", cfg)
	}
	other, _ := name.ParseReference("quay.io/o/a:1")
	a, _ = k.Resolve(other.Context())
	if cfg, _ := a.Authorization(); cfg.Username != "" {
		t.Fatal("a registry without credentials is asked anonymously")
	}
}

// slowResolver answers only when released: a registry that takes its time.
type slowResolver struct {
	release chan struct{}
}

func (s *slowResolver) Resolve(_ context.Context, ref string) (string, error) {
	<-s.release
	return digA, nil
}

// A lab whose digests are not there yet does not hold the worker and decides nothing; the Pinner wakes it when they arrive, and the lab then
// pins exactly as it did when resolving inside the reconcile.
func TestLabWaitsForDigestsWithoutBlockingAndIsWoken(t *testing.T) {
	ctx := context.Background()
	lab := pinLab()
	slow := &slowResolver{release: make(chan struct{})}
	r := cachedLabReconciler(t, true, lab)
	woken := make(chan string, 4)
	r.Pinner = pinnerOf(slow)
	r.Pinner.Notify = func(w string) { woken <- w }
	r.NetConfigImage = "ghcr.io/cybericebox/laboratory-node:v1"

	start := time.Now()
	updated, err := r.ensureModes(ctx, lab)
	if !reconcileutil.IsWaiting(err) || updated {
		t.Fatalf("a lab waiting for digests: updated=%v err=%v", updated, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("the reconcile waited for the registry")
	}
	if lab.Status.ImageCache != nil || lab.Status.ImageDigests != nil {
		t.Fatal("nothing is decided while the digests are pending")
	}
	// the same lab asking again while it waits starts nothing new
	if _, err := r.ensureModes(ctx, lab); !reconcileutil.IsWaiting(err) {
		t.Fatal(err)
	}
	close(slow.release)
	select {
	case who := <-woken:
		if who != lab.Namespace+"/"+lab.Name {
			t.Fatalf("woke %q", who)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lab was not woken")
	}
	if _, err := settleModes(ctx, r, lab); err != nil {
		t.Fatal(err)
	}
	if lab.Status.ImageCache == nil || !*lab.Status.ImageCache || lab.Status.ImageDigests["nginx:1.25"] != digA {
		t.Fatalf("after the wake-up the lab is pinned: %+v", lab.Status)
	}
}

// Labs that start together share one resolution per image.
func TestLabsSharingAnImageResolveItOnce(t *testing.T) {
	ctx := context.Background()
	res := &fakeResolver{digests: map[string]string{"nginx:1.25": digA, "ghcr.io/cybericebox/laboratory-node:v1": digN}}
	pinner := pinnerOf(res)
	var labs []*laboratoryv1alpha1.Lab
	var rs []*LabReconciler
	for i := range 6 {
		l := pinLab()
		l.Name = fmt.Sprintf("pin-%d", i)
		labs = append(labs, l)
		r := cachedLabReconciler(t, true, l)
		r.Pinner, r.NetConfigImage = pinner, "ghcr.io/cybericebox/laboratory-node:v1"
		rs = append(rs, r)
	}
	var wg sync.WaitGroup
	for i := range labs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := settleModes(ctx, rs[i], labs[i]); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := len(res.called()); n != 2 {
		t.Fatalf("%d resolutions for 6 labs and 2 images: %v", n, res.called())
	}
	for _, l := range labs {
		if l.Status.ImageDigests["nginx:1.25"] != digA {
			t.Fatalf("%s: %v", l.Name, l.Status.ImageDigests)
		}
	}
}

// The gate refuses a manifest by tag by default, so a VPN or gateway image that cannot be pinned must not be handed to a pod as a tag:
// it would sit in ImagePullBackOff under a status that says "pulled by tag".
func TestGroupImageUnpinnableIsRefusedWhenDigestsAreRequired(t *testing.T) {
	rw := imagecache.Rewriter{Prefix: "localhost:5035", Registries: imagecache.DefaultRegistries}
	img := "ghcr.io/cybericebox/laboratory-lab:v1"
	g := &LabGroupReconciler{Mirror: rw, RequireDigest: true, Resolver: &fakeResolver{fail: map[string]bool{img: true}}}
	got, err := g.cachedImage(context.Background(), "ns", img)
	if err == nil || got != "" || !strings.Contains(err.Error(), img) {
		t.Fatalf("an unpinnable image with digests required: %q %v", got, err)
	}
	if w := g.takePinWarning("ns"); w != "" {
		t.Fatalf("no \"pulled by tag\" warning for an image that is not pulled: %q", w)
	}
}

// A device added to a lab that runs gets its image pinned like the first ones; what is pinned stays, whatever the tag does meanwhile.
const digR = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

func TestAddedDeviceImageIsPinnedAndTheOldDigestsStay(t *testing.T) {
	ctx := context.Background()
	lab := pinLab()
	res := &fakeResolver{digests: map[string]string{"nginx:1.25": digA, "ghcr.io/cybericebox/laboratory-node:v1": digN}}
	r := cachedLabReconciler(t, true, lab)
	r.Pinner, r.NetConfigImage = pinnerOf(res), "ghcr.io/cybericebox/laboratory-node:v1"
	if _, err := settleModes(ctx, r, lab); err != nil {
		t.Fatal(err)
	}
	// nothing new: no resolution at all
	before := len(res.called())
	if _, err := r.ensureModes(ctx, lab); err != nil || len(res.called()) != before {
		t.Fatalf("pinned labs ask nothing: %v %v", err, res.called())
	}
	// a device is added, and the tag of the first one has moved
	res.mu.Lock()
	res.digests["nginx:1.25"], res.digests["redis:7"] = "sha256:moved", digR
	res.mu.Unlock()
	lab.Spec.Devices = append(lab.Spec.Devices, laboratoryv1alpha1.DeviceTemplate{Name: "cache", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "redis:7"})
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if _, err := r.ensureModes(ctx, lab); !reconcileutil.IsWaiting(err) {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if lab.Status.ImageDigests["redis:7"] != digR || lab.Status.ImageDigests["nginx:1.25"] != digA || lab.Status.ImageDigests["ghcr.io/cybericebox/laboratory-node:v1"] != digN {
		t.Fatalf("digests %v", lab.Status.ImageDigests)
	}
}

// After an upgrade the platform images are new tags: a lab pinned before it pins them too, and a Device copies them from its lab, so the gate
// never sees an unpinned platform image of a live lab.
func TestUpgradeRepinsThePlatformImages(t *testing.T) {
	ctx := context.Background()
	const oldTag, newTag = "ghcr.io/cybericebox/laboratory-node:v1", "ghcr.io/cybericebox/laboratory-node:v2"
	lab := pinLab()
	cached := true
	lab.Status.ImageCache = &cached
	lab.Status.ImageDigests = map[string]string{"nginx:1.25": digA, oldTag: digN}
	res := &fakeResolver{digests: map[string]string{newTag: digN2}}
	r := cachedLabReconciler(t, true, lab)
	r.Pinner, r.NetConfigImage = pinnerOf(res), newTag
	if !r.hasUnpinnedImage(lab) {
		t.Fatal("a new platform tag is unpinned")
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if err := r.pinAddedImages(ctx, lab); !reconcileutil.IsWaiting(err) {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if lab.Status.ImageDigests[newTag] != digN2 || lab.Status.ImageDigests["nginx:1.25"] != digA || r.hasUnpinnedImage(lab) {
		t.Fatalf("digests %v", lab.Status.ImageDigests)
	}

	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: "pin-web", Namespace: "ns"}}
	dev.Spec = laboratoryv1alpha1.DeviceSpec{Name: "web", LabRef: "pin", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "nginx:1.25",
		ImageMirror: "localhost:5035", ImageDigests: map[string]string{"nginx:1.25": digA, oldTag: digN}}
	dr := &DeviceReconciler{Client: r.Client, NetConfigImage: newTag, MirrorRegistries: imagecache.DefaultRegistries}
	if err := dr.Create(ctx, dev); err != nil {
		t.Fatal(err)
	}
	if err := dr.repinPlatformImages(ctx, dev); err != nil || dev.Spec.ImageDigests[newTag] != digN2 {
		t.Fatalf("%v %v", err, dev.Spec.ImageDigests)
	}
	if got := dr.deviceImage(dev, newTag); !strings.Contains(got, "@"+digN2) {
		t.Fatalf("the platform image is pulled by digest: %s", got)
	}

	// A lab that has not pinned the new tag yet: the device waits; a tag the lab could not pin is left to the tag.
	delete(lab.Status.ImageDigests, newTag)
	if err := dr.Status().Update(ctx, lab); err != nil {
		t.Fatal(err)
	}
	dev.Spec.ImageDigests = map[string]string{"nginx:1.25": digA}
	if err := dr.repinPlatformImages(ctx, dev); !reconcileutil.IsWaiting(err) {
		t.Fatalf("waits for the lab: %v", err)
	}
	lab.Status.ImageWarning = "image tags not pinned to a digest, pulled by tag: " + newTag
	if err := dr.Status().Update(ctx, lab); err != nil {
		t.Fatal(err)
	}
	if err := dr.repinPlatformImages(ctx, dev); err != nil {
		t.Fatalf("an unpinnable tag is not waited for: %v", err)
	}
}

// The Deployment of a device that was made before an upgrade is converged to the new platform tags. The device's own digests are older
// than the tags, so the convergence must take the digests from the lab first: a reference by tag is refused by the registry gate
// (CIB_UNPINNED) and the pod of the live lab never starts again.
func TestConvergeOfAnEarlierDeploymentPinsTheNewPlatformImage(t *testing.T) {
	ctx := context.Background()
	const oldTag, newTag = "ghcr.io/cybericebox/laboratory-node:v1", "ghcr.io/cybericebox/laboratory-node:v2"
	lab := pinLab()
	cached := true
	lab.Status.ImageCache = &cached
	lab.Status.ImageDigests = map[string]string{"nginx:1.25": digA, oldTag: digN, newTag: digN2}
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := laboratoryv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(lab).WithStatusSubresource(&laboratoryv1alpha1.Lab{}).Build()

	dev := bootstrapDevice()
	dev.Name, dev.Namespace = "pin-web", "ns"
	dev.Spec.LabRef, dev.Spec.Type, dev.Spec.Image = "pin", laboratoryv1alpha1.DeviceTypeContainer, "nginx:1.25"
	dev.Spec.ImageMirror = "localhost:5035"
	dev.Spec.ImageDigests = map[string]string{"nginx:1.25": digA, oldTag: digN}
	dr := &DeviceReconciler{Client: c, NetConfigImage: oldTag, MirrorRegistries: imagecache.DefaultRegistries, Defaults: testDefaults}
	if err := dr.Create(ctx, dev); err != nil {
		t.Fatal(err)
	}
	// the Deployment as the old version made it: the init containers pinned to the old digest
	_, _, _, old := dr.workloadTemplate(dev)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: workloadName(dev), Namespace: "ns"},
		Spec: appsv1.DeploymentSpec{Replicas: ptrInt32(1), Template: corev1.PodTemplateSpec{Spec: old}}}
	if err := dr.Create(ctx, dep); err != nil {
		t.Fatal(err)
	}

	// after the upgrade the platform image has a new tag
	dr.NetConfigImage = newTag
	if err := dr.syncWorkload(ctx, dev, dep, 1); err != nil {
		t.Fatal(err)
	}
	var got appsv1.Deployment
	if err := dr.Get(ctx, client.ObjectKeyFromObject(dep), &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Spec.Template.Spec.InitContainers {
		if strings.Contains(c.Image, "laboratory-node") && !strings.HasSuffix(c.Image, "@"+digN2) {
			t.Errorf("init container %s is not pinned to the new platform image: %s", c.Name, c.Image)
		}
	}
	if dev.Spec.ImageDigests[newTag] != digN2 {
		t.Errorf("the device did not take the digest from its lab: %v", dev.Spec.ImageDigests)
	}

	// a lab that has not pinned the new tag yet: the Deployment keeps what it has, the device waits
	delete(lab.Status.ImageDigests, newTag)
	if err := dr.Status().Update(ctx, lab); err != nil {
		t.Fatal(err)
	}
	dev.Spec.ImageDigests = map[string]string{"nginx:1.25": digA, oldTag: digN}
	if err := dr.Get(ctx, client.ObjectKeyFromObject(dep), dep); err != nil {
		t.Fatal(err)
	}
	dr.NetConfigImage = "ghcr.io/cybericebox/laboratory-node:v3"
	before := dep.Spec.Template.Spec.DeepCopy()
	if err := dr.syncWorkload(ctx, dev, dep, 1); !reconcileutil.IsWaiting(err) {
		t.Fatalf("waits for the lab: %v", err)
	}
	if !equality.Semantic.DeepEqual(before.InitContainers, dep.Spec.Template.Spec.InitContainers) {
		t.Error("a Deployment must not be moved to an unpinned tag while the lab pins")
	}
}
