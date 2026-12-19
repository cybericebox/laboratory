package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cybericebox/laboratory/internal/devicestate"
	"github.com/cybericebox/laboratory/internal/imagecache"
	"github.com/cybericebox/laboratory/internal/names"
	pubnames "github.com/cybericebox/laboratory/pkg/names"
)

// What a node can do for the lifecycle of a lab is checked once, at the start of its node-agent, and published on the Node (the
// annotations names.AnnotationStatePersistence and names.AnnotationRuntimeObservation). A wrong path of the chart must not hang a node
// or break its pod networking: the node-agent still serves, the feature that cannot work is switched off in this process, and the
// reason is on the Node, in an Event and in the answer of the management agent.

const (
	// PreflightReady, PreflightDisabled and the prefix of an unavailable result are the values of the node annotations.
	PreflightReady       = "ready"
	PreflightDisabled    = "disabled"
	preflightUnavailable = "unavailable: "
)

// Unavailable is the annotation value for a check that failed: "unavailable: CODE: detail".
func Unavailable(code, detail string) string {
	// one line, at most 500 characters: the admission policy of the node accepts nothing else
	detail = strings.Join(strings.Fields(detail), " ")
	if r := []rune(detail); len(r) > 500 {
		detail = string(r[:500])
	}
	return preflightUnavailable + code + ": " + detail
}

// IsUnavailable says the value is a failed check, and gives its detail (for the operator of the cluster).
func IsUnavailable(v string) (string, bool) {
	r, ok := strings.CutPrefix(v, preflightUnavailable)
	if !ok {
		return "", false
	}
	if _, detail, found := strings.Cut(r, ": "); found {
		return detail, true
	}
	return r, true
}

// CodeOf is the reason code of an annotation value that is a failed check; a value that carries none (an older node-agent) is
// NODE_UNCONFIRMED.
func CodeOf(v string) (string, bool) {
	r, ok := strings.CutPrefix(v, preflightUnavailable)
	if !ok {
		return "", false
	}
	code, _, _ := strings.Cut(r, ": ")
	for _, c := range AllCodes {
		if code == c {
			return code, true
		}
	}
	return CodeNodeUnconfirmed, true
}

// The fixed reason codes of a failed check. They are what leaves the cluster (GetFeatures): no node names, paths or error text. The detail
// stays in the Node annotation ("unavailable: CODE: detail"), the Event and the log, for the operator of the cluster.
const (
	CodeContainerdRootMissing = pubnames.ReasonContainerdRootMissing
	CodeSnapshotterMissing    = pubnames.ReasonSnapshotterMissing
	CodeRuntimeSocket         = pubnames.ReasonRuntimeSocket
	CodeSnapshotRegistry      = pubnames.ReasonSnapshotRegistry
	CodeCgroupV2Missing       = pubnames.ReasonCgroupV2Missing
	CodePersistenceDisabled   = pubnames.ReasonPersistenceDisabled
	CodeObservationDisabled   = pubnames.ReasonObservationDisabled
	CodeNodeUnconfirmed       = pubnames.ReasonNodeUnconfirmed
)

// AllCodes is the list of codes (the allow-list of a caller; public as pkg/names.UnavailableReasonCodes).
var AllCodes = pubnames.UnavailableReasonCodes

// checkError is a failed check: a code and the detail for the cluster's operator.
type checkError struct{ code, detail string }

func (e *checkError) Error() string { return e.detail }

func fail(code, format string, a ...any) error {
	return &checkError{code: code, detail: fmt.Sprintf(format, a...)}
}

// PreflightInput is what the check needs of the node-agent's configuration.
type PreflightInput struct {
	// Persistence and Observation say what is asked for.
	Persistence, Observation bool
	ContainerdRoot, CRISock  string
	CgroupRoot               string
	RegistryAddr             string
	// PushSocket is the unix socket of the node-agent's registry relay on which the snapshots are pushed. When it is set, persistence is
	// checked as node-state uses it: node-state has no credential and no path to the registry of its own, so what is asked is that the relay
	// answers and reaches the gate, not the registry itself (RegistryAddr, RegistryCAFile and RegistryTokenFile are not looked at).
	PushSocket string
	// ViaRelay says persistence is checked through that socket (node-state): an empty PushSocket is then a failed check, not a reason to ask the
	// registry for what node-state does not have.
	ViaRelay bool
	// RegistryCAFile and RegistryTokenFile: how the check speaks to the gate (TLS trusting that authority, the node-agent's own token);
	// empty: plain http without a token (a development setup, the tests).
	RegistryCAFile, RegistryTokenFile string
	// RegistryInsecureDev: plain http and no token (a development setup); without it a missing CA file is a failed check.
	RegistryInsecureDev bool
}

// ForNodeState narrows an input to what node-state uses: persistence only, checked through the node-agent's push relay on pushSocket, with no
// registry address, certificate authority or token (node-state has none of them).
func (in PreflightInput) ForNodeState(pushSocket string) PreflightInput {
	in.Observation = false
	in.ViaRelay = true
	in.PushSocket = pushSocket
	in.RegistryAddr, in.RegistryCAFile, in.RegistryTokenFile, in.RegistryInsecureDev = "", "", "", false
	return in
}

// PreflightResult is what the node supports.
type PreflightResult struct {
	// StatePersistence and RuntimeObservation are annotation values.
	StatePersistence, RuntimeObservation string
}

// Preflight checks, for what the config asks for, that the node has it: persistence needs the containerd root with a snapshotter, the
// CRI socket and the snapshot registry; native runtime observation needs the cgroup v2 tree and the CRI socket. Nothing here blocks for
// long (the registry is asked with a short timeout) and nothing is changed on the node.
func Preflight(ctx context.Context, cfg PreflightInput) PreflightResult {
	res := PreflightResult{StatePersistence: PreflightDisabled, RuntimeObservation: PreflightDisabled}
	if cfg.Persistence {
		res.StatePersistence = statusOf(checkPersistence(ctx, cfg))
	}
	if cfg.Observation {
		res.RuntimeObservation = statusOf(checkObservation(cfg))
	}
	return res
}

func statusOf(err error) string {
	if err != nil {
		var ce *checkError
		if errors.As(err, &ce) {
			return Unavailable(ce.code, ce.detail)
		}
		return Unavailable(CodeNodeUnconfirmed, err.Error())
	}
	return PreflightReady
}

func checkSocket(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fail(CodeRuntimeSocket, "the container runtime socket %s is not there (%v)", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fail(CodeRuntimeSocket, "%s is not a socket", path)
	}
	return nil
}

func checkPersistence(ctx context.Context, cfg PreflightInput) error {
	if cfg.ContainerdRoot == "" {
		return fail(CodeContainerdRootMissing, "CONTAINERD_ROOT is not set (devices.statePersistence.containerdRoot)")
	}
	fi, err := os.Stat(cfg.ContainerdRoot)
	if err != nil || !fi.IsDir() {
		return fail(CodeContainerdRootMissing, "the containerd root %s does not exist on this node: set devices.statePersistence.containerdRoot to the containerd root of the cluster (for example /var/lib/containerd, or /var/lib/k0s/containerd on k0s)", cfg.ContainerdRoot)
	}
	snap, _ := filepath.Glob(filepath.Join(cfg.ContainerdRoot, "io.containerd.snapshotter.v1.*"))
	if len(snap) == 0 {
		return fail(CodeSnapshotterMissing, "the containerd root %s has no snapshotter (io.containerd.snapshotter.v1.*): it is not the containerd root of this node", cfg.ContainerdRoot)
	}
	if err := checkSocket(cfg.CRISock); err != nil {
		return err
	}
	if cfg.ViaRelay {
		if cfg.PushSocket == "" {
			return fail(CodeSnapshotRegistry, "STATE_PUSH_SOCKET is not set: node-state pushes the snapshots through the push socket of the node-agent's registry relay")
		}
		return checkPushRelay(ctx, cfg.PushSocket)
	}
	if cfg.RegistryCAFile == "" && !cfg.RegistryInsecureDev {
		return fail(CodeSnapshotRegistry, "no certificate authority for the registry (STATE_REGISTRY_CA_FILE): the node's token would travel in the clear")
	}
	if cfg.RegistryInsecureDev {
		return checkRegistry(ctx, cfg.RegistryAddr, "", "")
	}
	return checkRegistry(ctx, cfg.RegistryAddr, cfg.RegistryCAFile, cfg.RegistryTokenFile)
}

// checkPushRelay asks the push socket of the node-agent's relay for a manifest that is not there: any answer that is not a server error shows
// that the relay is up and that it reaches the gate (a relay that cannot answers 502 or 503, and a missing socket is the node-agent not being
// up yet; the check is retried). It sends no credential: the relay adds the node's own.
func checkPushRelay(ctx context.Context, sock string) error {
	fi, err := os.Stat(sock)
	if err != nil {
		return fail(CodeSnapshotRegistry, "the push socket %s of the node-agent's registry relay is not there (%v)", sock, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fail(CodeSnapshotRegistry, "%s is not a socket", sock)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://relay"+pushProbePath, nil)
	if err != nil {
		return fail(CodeSnapshotRegistry, "the registry relay probe: %v", err)
	}
	tr := devicestate.UnixTransport(sock)
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return fail(CodeSnapshotRegistry, "the registry relay of the node-agent on %s does not answer: %v", sock, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fail(CodeSnapshotRegistry, "the registry relay of the node-agent answers %d: it does not reach the snapshot registry", resp.StatusCode)
	}
	return nil
}

// pushProbePath is under what the push socket allows (/v2/lab/<namespace>/<lab>/<device>/...) and names nothing that exists.
const pushProbePath = "/v2/lab/preflight/node/state/manifests/preflight"

// checkRegistry asks the snapshot registry for its API root: any HTTP answer that is not a server error shows it is there (401 is
// the registry asking for the credentials the node-agent has).
func checkRegistry(ctx context.Context, addr, caFile, tokenFile string) error {
	if addr == "" {
		return fail(CodeSnapshotRegistry, "the snapshot registry address is not set")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	scheme, client := "http", http.DefaultClient
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return fail(CodeSnapshotRegistry, "the registry certificate authority %s cannot be read: %v", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fail(CodeSnapshotRegistry, "the registry certificate authority %s holds no certificate", caFile)
		}
		host, _, herr := net.SplitHostPort(addr)
		if herr != nil {
			host = addr
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12}
		scheme, client = "https", &http.Client{Transport: tr}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+addr+"/v2/", nil)
	if err != nil {
		return fail(CodeSnapshotRegistry, "the snapshot registry address %q: %v", addr, err)
	}
	if tokenFile != "" && caFile != "" { // the token is sent over TLS only
		if err := imagecache.NewTokenFile(tokenFile).SetNodeToken(req.Header); err != nil {
			return fail(CodeSnapshotRegistry, "the node's registry token cannot be read: %v", err)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(CodeSnapshotRegistry, "the snapshot registry %s cannot be reached from this node: %v", addr, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fail(CodeSnapshotRegistry, "the snapshot registry %s answers %d", addr, resp.StatusCode)
	}
	return nil
}

func checkObservation(cfg PreflightInput) error {
	if _, err := os.Stat(filepath.Join(cfg.CgroupRoot, "cgroup.controllers")); err != nil {
		return fail(CodeCgroupV2Missing, "the host cgroup v2 tree is not at %s (CGROUP_ROOT): %v", cfg.CgroupRoot, err)
	}
	return checkSocket(cfg.CRISock)
}

// Annotations are the Node annotations of the result.
func (r PreflightResult) Annotations() map[string]string {
	return map[string]string{
		names.AnnotationStatePersistence:   r.StatePersistence,
		names.AnnotationRuntimeObservation: r.RuntimeObservation,
	}
}

// Failures are the unavailable results, one line each, for the Event and the log.
func (r PreflightResult) Failures() []string {
	var out []string
	if why, bad := IsUnavailable(r.StatePersistence); bad {
		code, _ := CodeOf(r.StatePersistence)
		out = append(out, "state persistence: "+code+": "+why)
	}
	if why, bad := IsUnavailable(r.RuntimeObservation); bad {
		code, _ := CodeOf(r.RuntimeObservation)
		out = append(out, "runtime observation: "+code+": "+why)
	}
	return out
}
