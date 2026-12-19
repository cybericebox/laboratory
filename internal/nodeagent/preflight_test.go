package nodeagent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
)

func registry(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func socket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pf") // a short path: a unix socket path is limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return path
}

func goodInput(t *testing.T) PreflightInput {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "io.containerd.snapshotter.v1.overlayfs"), 0o755); err != nil {
		t.Fatal(err)
	}
	cg := t.TempDir()
	if err := os.WriteFile(filepath.Join(cg, "cgroup.controllers"), []byte("cpu memory"), 0o644); err != nil {
		t.Fatal(err)
	}
	return PreflightInput{Persistence: true, Observation: true, ContainerdRoot: root, CRISock: socket(t), CgroupRoot: cg, RegistryAddr: registry(t, 401), RegistryInsecureDev: true}
}

func TestPreflightPassesOnAGoodNode(t *testing.T) {
	r := Preflight(context.Background(), goodInput(t))
	if r.StatePersistence != PreflightReady || r.RuntimeObservation != PreflightReady || len(r.Failures()) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightSaysWhatIsWrong(t *testing.T) {
	for name, tc := range map[string]struct {
		mod     func(*PreflightInput)
		persist string // the code, "" = ready
		observe string
	}{
		"containerd root missing (the k0s default on kind)": {mod: func(i *PreflightInput) { i.ContainerdRoot = "/var/lib/k0s/containerd-nope" }, persist: CodeContainerdRootMissing},
		"containerd root without a snapshotter":             {mod: func(i *PreflightInput) { i.ContainerdRoot = t.TempDir() }, persist: CodeSnapshotterMissing},
		"no root configured":                                {mod: func(i *PreflightInput) { i.ContainerdRoot = "" }, persist: CodeContainerdRootMissing},
		"CRI socket missing":                                {mod: func(i *PreflightInput) { i.CRISock = "/nonexistent.sock" }, persist: CodeRuntimeSocket, observe: CodeRuntimeSocket},
		"registry down":                                     {mod: func(i *PreflightInput) { i.RegistryAddr = "127.0.0.1:1" }, persist: CodeSnapshotRegistry},
		"registry broken":                                   {mod: func(i *PreflightInput) { i.RegistryAddr = registry(t, 503) }, persist: CodeSnapshotRegistry},
		"no CA and no development flag (the token would travel in the clear)": {mod: func(i *PreflightInput) { i.RegistryInsecureDev = false }, persist: CodeSnapshotRegistry},
		"no cgroup v2 tree": {mod: func(i *PreflightInput) { i.CgroupRoot = t.TempDir() }, observe: CodeCgroupV2Missing},
	} {
		t.Run(name, func(t *testing.T) {
			in := goodInput(t)
			tc.mod(&in)
			r := Preflight(context.Background(), in)
			check := func(what, got, want string) {
				code, bad := CodeOf(got)
				switch {
				case want == "" && got != PreflightReady:
					t.Errorf("%s: want ready, got %q", what, got)
				case want != "" && (!bad || code != want):
					t.Errorf("%s: want the code %s, got %q", what, want, got)
				}
				if why, _ := IsUnavailable(got); want != "" && why == "" {
					t.Errorf("%s: the detail for the operator is missing in %q", what, got)
				}
			}
			check("persistence", r.StatePersistence, tc.persist)
			check("observation", r.RuntimeObservation, tc.observe)
		})
	}
}

// What is not asked for is "disabled", not a failure; the annotations carry the results.
func TestPreflightOnlyChecksWhatIsAskedFor(t *testing.T) {
	r := Preflight(context.Background(), PreflightInput{ContainerdRoot: "/nope"})
	if r.StatePersistence != PreflightDisabled || r.RuntimeObservation != PreflightDisabled || len(r.Failures()) != 0 {
		t.Fatalf("%+v", r)
	}
	a := Unavailable(CodeRuntimeSocket, "x")
	if why, bad := IsUnavailable(a); !bad || why != "x" {
		t.Fatal(a)
	}
	if code, _ := CodeOf(a); code != CodeRuntimeSocket {
		t.Fatal(code)
	}
	// a value of an older node-agent, with no code, is unconfirmed
	if code, bad := CodeOf("unavailable: some old text"); !bad || code != CodeNodeUnconfirmed {
		t.Fatalf("%q %v", code, bad)
	}
}

// The check is repeated while it fails: when it passes, the engine is started once, the annotation turns ready and the recovery is told;
// while it fails the annotation follows the reason and nothing is started.
func TestPreflightRetryBringsPersistenceUpWhenTheCheckPasses(t *testing.T) {
	var mu sync.Mutex
	var rounds, enabled, told int
	var annotations []string
	results := []string{Unavailable(CodeSnapshotRegistry, "down"), Unavailable(CodeSnapshotRegistry, "down"), Unavailable(CodeRuntimeSocket, "no socket"), PreflightReady}
	r := &PreflightRetry{
		Log: logr.Discard(), Interval: time.Millisecond, First: Unavailable(CodeSnapshotRegistry, "down"),
		Check: func(context.Context, PreflightInput) PreflightResult {
			mu.Lock()
			defer mu.Unlock()
			v := results[min(rounds, len(results)-1)]
			rounds++
			return PreflightResult{StatePersistence: v, RuntimeObservation: PreflightDisabled}
		},
		Enable: func() error { mu.Lock(); defer mu.Unlock(); enabled++; return nil },
		Annotate: func(_ context.Context, v string) error {
			mu.Lock()
			defer mu.Unlock()
			annotations = append(annotations, v)
			return nil
		},
		Told: func(string) { mu.Lock(); defer mu.Unlock(); told++ },
	}
	done := make(chan error, 1)
	go func() { done <- r.Start(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the retry did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if enabled != 1 || told != 1 || rounds != 4 {
		t.Fatalf("enabled %d, told %d, rounds %d", enabled, told, rounds)
	}
	// the annotation followed the change of reason (the same reason is not written again) and ended ready
	if len(annotations) != 2 || annotations[0] != Unavailable(CodeRuntimeSocket, "no socket") || annotations[1] != PreflightReady {
		t.Fatalf("annotations %v", annotations)
	}
}

// With a context that ends first nothing is started.
func TestPreflightRetryStopsWithItsContext(t *testing.T) {
	enabled := 0
	ctx, cancel := context.WithCancel(context.Background())
	r := &PreflightRetry{
		Log: logr.Discard(), Interval: time.Millisecond, First: Unavailable(CodeSnapshotRegistry, "down"),
		Check: func(context.Context, PreflightInput) PreflightResult {
			return PreflightResult{StatePersistence: Unavailable(CodeSnapshotRegistry, "down")}
		},
		Enable:   func() error { enabled++; return nil },
		Annotate: func(context.Context, string) error { return nil },
	}
	done := make(chan error, 1)
	go func() { done <- r.Start(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err != nil || enabled != 0 {
		t.Fatalf("%v %d", err, enabled)
	}
}

// pushRelay is the push socket of the node-agent's relay: an HTTP server on a unix socket that answers every request with status and notes the
// paths it was asked.
func pushRelay(t *testing.T, status int) (string, *[]string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "push.sock")
	return path, pushRelayAt(t, path, status)
}

// pushRelayAt serves the push socket at path.
func pushRelayAt(t *testing.T, path string, status int) *[]string {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+r.Header.Get("X-Cib-Node-Token"))
		mu.Unlock()
		w.WriteHeader(status)
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &asked
}

// node-state holds no registry credential and no path to the registry: its check asks the node-agent's push relay and nothing else. This is
// the input the node-state DaemonSet runs with (chart: no STATE_REGISTRY_ADDR, no certificate authority, no token).
func nodeStateInput(t *testing.T, sock string) PreflightInput {
	in := goodInput(t)
	in.Observation = false
	in.RegistryAddr, in.RegistryCAFile, in.RegistryTokenFile, in.RegistryInsecureDev = "", "", "", false
	return in.ForNodeState(sock)
}

func TestNodeStatePreflightAsksTheRelayNotTheRegistry(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed} {
		sock, asked := pushRelay(t, status)
		r := Preflight(context.Background(), nodeStateInput(t, sock))
		if r.StatePersistence != PreflightReady {
			t.Fatalf("a relay that answers %d is up: %+v", status, r)
		}
		if len(*asked) != 1 || !strings.HasPrefix((*asked)[0], "HEAD /v2/lab/") || strings.TrimPrefix((*asked)[0], "HEAD /v2/lab/preflight/node/state/manifests/preflight ") != "" {
			t.Fatalf("the probe stays under what the push socket allows and carries no credential: %v", *asked)
		}
	}
}

func TestNodeStatePreflightSaysWhatIsWrongWithTheRelay(t *testing.T) {
	down, _ := pushRelay(t, http.StatusBadGateway)
	notSocket := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notSocket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, sock := range map[string]string{
		"the relay cannot reach the gate (502)":    down,
		"no socket yet (the node-agent is not up)": filepath.Join(t.TempDir(), "none.sock"),
		"not a socket": notSocket,
	} {
		r := Preflight(context.Background(), nodeStateInput(t, sock))
		if code, bad := CodeOf(r.StatePersistence); !bad || code != CodeSnapshotRegistry {
			t.Errorf("%s: %q", name, r.StatePersistence)
		}
	}
	// no socket named at all: said so, and the registry's own credentials are not asked for instead
	r := Preflight(context.Background(), nodeStateInput(t, ""))
	if code, bad := CodeOf(r.StatePersistence); !bad || code != CodeSnapshotRegistry || !strings.Contains(r.StatePersistence, "STATE_PUSH_SOCKET") {
		t.Errorf("no socket named: %q", r.StatePersistence)
	}
	// the rest of what node-state uses is still checked first
	in := nodeStateInput(t, down)
	in.ContainerdRoot = "/nope"
	if code, _ := CodeOf(Preflight(context.Background(), in).StatePersistence); code != CodeContainerdRootMissing {
		t.Errorf("containerd root: %q", code)
	}
}

// The mistake that switched persistence off on every node: the node-state input must never ask for a certificate authority or a token.
func TestForNodeStateDropsWhatNodeStateDoesNotHave(t *testing.T) {
	in := PreflightInput{Persistence: true, Observation: true, RegistryAddr: "gate:443", RegistryCAFile: "/ca", RegistryTokenFile: "/token", RegistryInsecureDev: true}.ForNodeState("/run/push.sock")
	if in.Observation || !in.ViaRelay || in.RegistryAddr != "" || in.RegistryCAFile != "" || in.RegistryTokenFile != "" || in.RegistryInsecureDev || in.PushSocket != "/run/push.sock" || !in.Persistence {
		t.Fatalf("%+v", in)
	}
}

// The two DaemonSets of a node start in no order: node-state may be up long before the node-agent serves its push socket. The check is
// repeated, the engine comes up when the relay appears, and what is going on is logged (a silent retry looks like a hung one).
func TestNodeStateStartsTheEngineWhenTheRelayAppearsLater(t *testing.T) {
	in := nodeStateInput(t, "")
	dir, err := os.MkdirTemp("", "late")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	in.PushSocket = filepath.Join(dir, "push.sock")
	first := Preflight(context.Background(), in).StatePersistence
	if _, bad := IsUnavailable(first); !bad {
		t.Fatalf("no relay yet: %q", first)
	}
	var mu sync.Mutex
	var lines []string
	log := funcr.New(func(prefix, args string) { mu.Lock(); lines = append(lines, args); mu.Unlock() }, funcr.Options{})
	enabled := make(chan struct{}, 1)
	var annotated []string
	r := &PreflightRetry{
		Log: log, Input: in, First: first, Interval: 5 * time.Millisecond,
		Enable: func() error { enabled <- struct{}{}; return nil },
		Annotate: func(_ context.Context, v string) error {
			mu.Lock()
			annotated = append(annotated, v)
			mu.Unlock()
			return nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- r.Start(context.Background()) }()
	time.Sleep(40 * time.Millisecond) // several failed rounds
	select {
	case <-enabled:
		t.Fatal("the engine started without a relay")
	default:
	}
	pushRelayAt(t, in.PushSocket, http.StatusNotFound)
	select {
	case <-enabled:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine did not start when the relay appeared")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(annotated) == 0 || annotated[len(annotated)-1] != PreflightReady {
		t.Fatalf("the node annotation ends ready: %v", annotated)
	}
	if len(lines) == 0 || !strings.Contains(lines[0], "repeated until it passes") {
		t.Fatalf("the retry says what it does: %v", lines)
	}
}
