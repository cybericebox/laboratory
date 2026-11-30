package chart_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cybericebox/laboratory/internal/names"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

const (
	statePath = "devices.statePersistence."
	regPath   = "registry."
)

func render(t *testing.T, template string, into any, extra ...string) {
	t.Helper()
	out, err := helmTemplate(t, append(extra, "-s", template)...)
	if err != nil {
		t.Fatalf("helm template %s: %v\n%s", template, err, out)
	}
	if err := yaml.Unmarshal([]byte(out), into); err != nil {
		t.Fatalf("decode %s: %v\n%s", template, err, out)
	}
}

func envOf(c corev1.Container) map[string]corev1.EnvVar {
	m := map[string]corev1.EnvVar{}
	for _, e := range c.Env {
		m[e.Name] = e
	}
	return m
}

func TestStatePersistenceOffByDefault(t *testing.T) {
	// The tc demux (the default) has its own appArmorProfile (unconfined, for /sys/fs/bpf); this test looks at state persistence only.
	out, err := helmTemplate(t, "--set", "proxy.wg.mode=userspace")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, unwanted := range []string{"STATE_REGISTRY_CAPACITY", "STATE_PERSISTENCE", "containerd-root", "DAC_READ_SEARCH", "appArmorProfile"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("with state persistence off the chart must render nothing about it, found %q", unwanted)
		}
	}
	var cm corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &cm)
	for k := range cm.Data {
		if strings.HasPrefix(k, "STATE_") {
			t.Errorf("operator config has %s although the feature is off", k)
		}
	}
}

func TestStatePersistenceRendersRegistryAndWiring(t *testing.T) {
	on := []string{"--set", statePath + "enabled=true"}

	var dep appsv1.Deployment
	render(t, "templates/registry/deployment.yaml", &dep, on...)
	zot := dep.Spec.Template.Spec.Containers[0]
	if zot.Image != "ghcr.io/project-zot/zot:v2.1.21" {
		t.Errorf("registry image %q", zot.Image)
	}
	if dep.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Errorf("a ReadWriteOnce volume needs the Recreate strategy")
	}

	var pvc corev1.PersistentVolumeClaim
	render(t, "templates/registry/pvc.yaml", &pvc, on...)
	if got := pvc.Spec.Resources.Requests.Storage().String(); got != "20Gi" {
		t.Errorf("default volume size %s", got)
	}
	if pvc.Spec.StorageClassName != nil {
		t.Errorf("an empty storageClass must leave the cluster default, got %q", *pvc.Spec.StorageClassName)
	}
	if pvc.Annotations["helm.sh/resource-policy"] != "keep" {
		t.Errorf("the snapshot volume must survive an uninstall")
	}

	var svc corev1.Service
	render(t, "templates/registry/service.yaml", &svc, on...)
	if svc.Name != "laboratory-registry" || svc.Spec.Ports[0].Port != 5443 {
		t.Errorf("service %+v", svc.Spec)
	}

	var secret corev1.Secret
	render(t, "templates/registry/secret.yaml", &secret, on...)
	if len(secret.StringData["gatePassword"]) < 32 || !strings.HasPrefix(secret.StringData["htpasswd"], "gate:$2") || secret.StringData["username"] != "" || secret.StringData["password"] != "" {
		t.Errorf("only the gate's credentials are generated: %d entries", len(secret.StringData))
	}

	var zotConfig corev1.ConfigMap
	render(t, "templates/registry/configmap.yaml", &zotConfig, on...)
	cfg := zotConfig.Data["config.json"]
	var zc map[string]any
	if err := json.Unmarshal([]byte(cfg), &zc); err != nil {
		t.Fatalf("zot config is not JSON: %v\n%s", err, cfg)
	}
	st := zc["storage"].(map[string]any)
	if st["gc"] != true || st["rootDirectory"] != "/var/lib/registry" || st["gcInterval"] != "1h" {
		t.Errorf("storage %v", st)
	}
	if _, has := zc["extensions"]; has {
		t.Errorf("zot runs no sync extension: the gate fills the cache")
	}
	if _, has := st["retention"]; !has {
		t.Errorf("the cache is on, so its retention policy applies")
	}

	var opCfg corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &opCfg, on...)
	wantCfg := map[string]string{
		"STATE_PERSISTENCE_ENABLED": "true",
		"STATE_DEBOUNCE":            "5s",
		"STATE_EXCLUDE_PATHS":       "/tmp,/var/tmp,/run",
		"STATE_WRITE_QUOTA":         "512Mi",
		"STATE_MAX_FILE_SIZE":       "256Mi",
		"STATE_MAX_LAYERS":          "10",
		"STATE_MAX_ENTRIES":         "100000",
		"STATE_TENANT_QUOTA":        "10Gi",
		"STATE_RETENTION":           "168h",
	}
	for k, v := range wantCfg {
		if opCfg.Data[k] != v {
			t.Errorf("operator config %s = %q, want %q", k, opCfg.Data[k], v)
		}
	}

	var op appsv1.Deployment
	render(t, "templates/operator/deployment.yaml", &op, on...)
	for _, e := range op.Spec.Template.Spec.Containers[0].Env {
		if e.ValueFrom != nil {
			t.Errorf("operator %s comes from a Secret or a field: the operator holds no registry password, it shows the gate its own token", e.Name)
		}
	}

	// The operator dials the gate by its Service name with its own projected token (the registry has no password); the node-agent dials the
	// address of the internal load balancer. The relay port 5035, the cgroup root and the work directory are the images' own.
	for k, want := range map[string]string{"STATE_REGISTRY_ADDR": "laboratory-registry.laboratory-system.svc:5443", "STATE_REGISTRY_CA_FILE": "/etc/registry-ca/ca.crt",
		"STATE_REGISTRY_TOKEN_FILE": "/var/run/secrets/registry-gate/token"} {
		if opCfg.Data[k] != want {
			t.Errorf("the operator is passed %s = %q, want %q", k, opCfg.Data[k], want)
		}
	}
	if names.RegistryForwardPort != 5035 {
		t.Errorf("the registry is relayed on 5035: %d", names.RegistryForwardPort)
	}
	ds := nodeAgent(t, on...)
	agent := ds.Spec.Template.Spec.Containers[0]
	env := envOf(agent)
	if env["STATE_REGISTRY_ADDR"].Value != "registry.lab.internal:5443" {
		t.Errorf("the node-agent is passed the address of the gate: %q", env["STATE_REGISTRY_ADDR"].Value)
	}
	for _, baked := range []string{"STATE_FORWARD_PORT", "CGROUP_ROOT", "STATE_WORK_DIR"} {
		if _, set := env[baked]; set {
			t.Errorf("%s is not passed by the chart (the relay port is a constant, the others default in the image)", baked)
		}
	}
	// The node-agent keeps the relay only: the snapshot engine and its privileges are node-state's.
	for _, unwanted := range []string{"STATE_PERSISTENCE_ENABLED", "STATE_REGISTRY_USER", "STATE_REGISTRY_PASSWORD", "CONTAINERD_ROOT"} {
		if _, set := env[unwanted]; set {
			t.Errorf("the node-agent must not be passed %s (node-state's)", unwanted)
		}
	}
	for _, m := range agent.VolumeMounts {
		if m.Name == "containerd-root" {
			t.Errorf("the node-agent must not mount the containerd root")
		}
	}
	if caps := agent.SecurityContext.Capabilities.Add; hasCap(caps, "DAC_READ_SEARCH") {
		t.Errorf("node-agent capabilities %v", caps)
	}

	engine := nodeState(t, on...).Spec.Template.Spec.Containers[0]
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range engine.VolumeMounts {
		mounts[m.Name] = m
	}
	if m := mounts["containerd-root"]; m.MountPath != "/var/lib/k0s/containerd" || !m.ReadOnly {
		t.Errorf("containerd root must be mounted read-only at its host path, got %+v", m)
	}
	if mounts["host-cgroup"].MountPath != "/host/sys/fs/cgroup" {
		t.Errorf("host cgroup tree not mounted")
	}
	if caps := engine.SecurityContext.Capabilities.Add; !hasCap(caps, "DAC_READ_SEARCH") || !hasCap(caps, "SYS_ADMIN") {
		t.Errorf("node-state capabilities %v", caps)
	}
	for _, e := range engine.Env {
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			t.Errorf("node-state %s comes from a Secret: a node holds no registry credential", e.Name)
		}
	}
	if envOf(engine)["STATE_PUSH_SOCKET"].Value != "/run/cybericebox/registry-push/push.sock" {
		t.Errorf("node-state pushes through the unix socket of the relay: %v", envOf(engine)["STATE_PUSH_SOCKET"])
	}
	if m := mounts["registry-push"]; m.MountPath != "/run/cybericebox/registry-push" {
		t.Errorf("node-state mounts the directory it shares with the node-agent: %+v", m)
	}
	if _, direct := envOf(engine)["STATE_REGISTRY_ADDR"]; direct {
		t.Errorf("node-state has no direct path to the registry: it goes through the node-agent's relay")
	}
}

func hasCap(caps []corev1.Capability, name string) bool {
	for _, c := range caps {
		if string(c) == name {
			return true
		}
	}
	return false
}

func TestStatePersistenceValuesAreConfigurable(t *testing.T) {
	extra := []string{
		"--set", statePath + "enabled=true",
		"--set", regPath + "storageClass=fast",
		"--set", regPath + "size=100Gi",
		"--set", regPath + "image.tag=v9.9.9",
		"--set", statePath + "debounce=12s",
		"--set", statePath + "excludePaths={/cache,/var/log}",
		"--set", statePath + "writeQuota=1Gi",
		"--set", statePath + "maxFileSize=64Mi",
		"--set", statePath + "maxLayers=4",
		"--set", statePath + "retention=24h",
		"--set", statePath + "containerdRoot=/var/lib/containerd",
	}
	var pvc corev1.PersistentVolumeClaim
	render(t, "templates/registry/pvc.yaml", &pvc, extra...)
	if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName != "fast" || pvc.Spec.Resources.Requests.Storage().String() != "100Gi" {
		t.Errorf("pvc %+v", pvc.Spec)
	}
	var dep appsv1.Deployment
	render(t, "templates/registry/deployment.yaml", &dep, extra...)
	if !strings.HasSuffix(dep.Spec.Template.Spec.Containers[0].Image, ":v9.9.9") {
		t.Errorf("image tag not applied: %s", dep.Spec.Template.Spec.Containers[0].Image)
	}
	var cm corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &cm, extra...)
	want := map[string]string{
		"STATE_DEBOUNCE": "12s", "STATE_EXCLUDE_PATHS": "/cache,/var/log", "STATE_WRITE_QUOTA": "1Gi", "STATE_MAX_FILE_SIZE": "64Mi",
		"STATE_MAX_LAYERS": "4", "STATE_RETENTION": "24h",
	}
	for k, v := range want {
		if cm.Data[k] != v {
			t.Errorf("%s = %q, want %q", k, cm.Data[k], v)
		}
	}
	engine := nodeState(t, extra...).Spec.Template.Spec.Containers[0]
	for _, m := range engine.VolumeMounts {
		if m.Name == "containerd-root" && m.MountPath != "/var/lib/containerd" {
			t.Errorf("containerd root mount %s", m.MountPath)
		}
	}
}

func TestRegistryNeedsNodeAgent(t *testing.T) {
	out, err := helmTemplate(t, "--set", "nodeAgent.enabled=false", "--set", "registry.cache.enabled=true")
	if err == nil {
		t.Fatalf("the chart must refuse a registry without the node-agent")
	}
	if !strings.Contains(out, "nodeAgent.enabled") {
		t.Errorf("unexpected error: %s", out)
	}
}

// The cache is on by default (a lab node pulls only through it); where there is no lab node and it is off, the operator hears nothing of it.
func TestImageCacheIsOnByDefault(t *testing.T) {
	if got := operatorConfig(t)["IMAGE_CACHE_ENABLED"]; got != "true" {
		t.Errorf("IMAGE_CACHE_ENABLED = %q", got)
	}
	var cm corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &cm, noRegistry...)
	for k := range cm.Data {
		if strings.HasPrefix(k, "IMAGE_CACHE") || strings.HasPrefix(k, "REGISTRY_GATE") || k == "UPSTREAM_NAMESPACE" {
			t.Errorf("operator config has %s although there is no registry", k)
		}
	}
}

// What a release with no lab node and no cache looks like: nothing of the registry.
var noRegistry = []string{"--set", "registry.cache.enabled=false", "--set", "nodeAgent.enabled=false"}

func TestImageCacheAloneDeploysRegistryWithoutStatePersistence(t *testing.T) {
	cache := []string{"--set", "registry.cache.enabled=true"}

	var zotCfg corev1.ConfigMap
	render(t, "templates/registry/configmap.yaml", &zotCfg, cache...)
	var zc struct {
		Extensions map[string]any `json:"extensions"`
		HTTP       struct {
			Compat []string `json:"compat"`
		} `json:"http"`
		Storage struct {
			Retention struct {
				Policies []struct {
					Repositories []string `json:"repositories"`
					KeepTags     []struct {
						PulledWithin string `json:"pulledWithin"`
					} `json:"keepTags"`
				} `json:"policies"`
			} `json:"retention"`
		} `json:"storage"`
	}
	if err := json.Unmarshal([]byte(zotCfg.Data["config.json"]), &zc); err != nil {
		t.Fatal(err)
	}
	// zot only stores: the fill and the check of every pull are the gate's, so zot has no sync (no upstream list, no credentials file)
	if _, hasSync := zc.Extensions["sync"]; hasSync {
		t.Fatalf("zot runs no sync extension: %v", zc.Extensions)
	}
	var gateCfg corev1.ConfigMap
	render(t, "templates/registry/gate-configmap.yaml", &gateCfg, cache...)
	var list []struct{ Name, URL string }
	if err := json.Unmarshal([]byte(gateCfg.Data["registries.json"]), &list); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io", "quay.io": "https://quay.io", "registry.k8s.io": "https://registry.k8s.io"}
	for _, r := range list {
		if want[r.Name] != r.URL {
			t.Errorf("registry entry %+v", r)
		}
		delete(want, r.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing upstreams %v", want)
	}
	// Digest-pinned pulls of Docker-format images need the digests kept as they are upstream.
	if len(zc.HTTP.Compat) != 1 || zc.HTTP.Compat[0] != "docker2s2" {
		t.Errorf("http.compat must allow docker2s2 manifests: %v", zc.HTTP.Compat)
	}
	pol := zc.Storage.Retention.Policies[0]
	if pol.KeepTags[0].PulledWithin != "48h" || len(pol.Repositories) != 1 || pol.Repositories[0] != "c/**" {
		t.Errorf("retention %+v", pol)
	}

	// The registry, but none of the state persistence wiring.
	var dep appsv1.Deployment
	render(t, "templates/registry/deployment.yaml", &dep, cache...)
	if dep.Spec.Template.Spec.Containers[0].Image != "ghcr.io/project-zot/zot:v2.1.21" {
		t.Errorf("the cache needs the full zot image, got %s", dep.Spec.Template.Spec.Containers[0].Image)
	}
	var opCfg corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &opCfg, cache...)
	if opCfg.Data["IMAGE_CACHE_PIN_TTL"] != "30m" || opCfg.Data["IMAGE_CACHE_ENABLED"] != "true" || opCfg.Data["IMAGE_CACHE_PREFIX"] != "" ||
		opCfg.Data["IMAGE_CACHE_REGISTRIES"] != "docker.io,ghcr.io,quay.io,registry.k8s.io" {
		t.Errorf("operator config %v", opCfg.Data)
	}
	if _, on := opCfg.Data["STATE_PERSISTENCE_ENABLED"]; on {
		t.Errorf("the cache alone must not turn state persistence on")
	}

	agent := nodeAgent(t, cache...).Spec.Template.Spec.Containers[0]
	env := envOf(agent)
	if names.RegistryNodePrefix != "localhost:5035" {
		t.Errorf("the node-agent relays the registry on localhost:5035: %s", names.RegistryNodePrefix)
	}
	if _, on := env["STATE_PERSISTENCE_ENABLED"]; on || hasCap(agent.SecurityContext.Capabilities.Add, "DAC_READ_SEARCH") {
		t.Errorf("the snapshot engine's wiring must stay off")
	}
	for _, m := range agent.VolumeMounts {
		if m.Name == "containerd-root" || m.Name == "host-cgroup" {
			t.Errorf("mount %s belongs to state persistence only", m.Name)
		}
	}
}

func TestImageCacheCustomRegistriesAndAnonymousFill(t *testing.T) {
	extra := []string{
		"--set", "registry.cache.enabled=true",
		"--set", "registry.cache.registries={docker.io}",
		"--set", "registry.allowedRegistries={docker.io,registry.example.com}", // the cache serves what is allowed
		"--set", "registry.cache.extraRegistries[0].name=registry.example.com",
		"--set", "registry.cache.extraRegistries[0].url=https://registry.example.com",
		"--set", "registry.cache.anonymousFill=my-fill-login",
		"--set", "registry.cache.unusedTTL=12h",
		"--set", "registry.cache.pinTTL=5m",
	}
	var opCfg corev1.ConfigMap
	render(t, "templates/operator/configmap.yaml", &opCfg, extra...)
	if opCfg.Data["IMAGE_CACHE_REGISTRIES"] != "docker.io,registry.example.com" || opCfg.Data["IMAGE_CACHE_PIN_TTL"] != "5m" {
		t.Errorf("registries %q pin ttl %q", opCfg.Data["IMAGE_CACHE_REGISTRIES"], opCfg.Data["IMAGE_CACHE_PIN_TTL"])
	}
	var zotCfg corev1.ConfigMap
	render(t, "templates/registry/configmap.yaml", &zotCfg, extra...)
	if !strings.Contains(zotCfg.Data["config.json"], `"pulledWithin": "12h"`) || strings.Contains(zotCfg.Data["config.json"], "maxAge") {
		t.Errorf("unusedTTL must drive the retention, with no hard age cap:\n%s", zotCfg.Data["config.json"])
	}
	var dep appsv1.Deployment
	render(t, "templates/registry/deployment.yaml", &dep, extra...)
	found := false
	for _, v := range dep.Spec.Template.Spec.Volumes {
		if v.Name == "gate-anonymous-fill" && v.Secret.SecretName == "my-fill-login" {
			found = true
		}
	}
	if !found {
		t.Errorf("the anonymous-fill login must be mounted into the gate")
	}
	gate := containerNamed(dep.Spec.Template.Spec, "gate")
	if envOf(*gate)["GATE_ANONYMOUS_FILL_FILE"].Value == "" {
		t.Errorf("the gate is told where the login is")
	}
	if out, err := helmTemplate(t, "--set", "registry.cache.enabled=true", "--set", "registry.cache.credentialsSecret=old"); err == nil || !strings.Contains(out, "credentialsSecret was removed") {
		t.Errorf("the old value is refused loudly: %v\n%s", err, out)
	}
	if out, err := helmTemplate(t, "--set", "registry.cache.enabled=true", "--set", "registry.cache.registries={nope.io}"); err == nil {
		t.Errorf("an unknown built-in registry must be refused:\n%s", out)
	}
}

// The tag resolver of the operator and the agent asks the registries that the chart lists with an http:// url over plain http, as the gate
// does; none of the built-in ones.
func TestPlainHTTPRegistriesReachTheResolvers(t *testing.T) {
	set := []string{"--set", "registry.cache.enabled=true", "--set", "registry.cache.extraRegistries[0].name=registry.e2e.test",
		"--set", "registry.cache.extraRegistries[0].url=http://registry.e2e.test",
		"--set", "registry.cache.extraRegistries[1].name=reg.example.com",
		"--set", "registry.cache.extraRegistries[1].url=https://reg.example.com"}
	if got := operatorConfig(t, set...)["IMAGE_CACHE_PLAIN_HTTP_REGISTRIES"]; got != "registry.e2e.test" {
		t.Errorf("operator: %q", got)
	}
	if got := operatorConfig(t, "--set", "registry.cache.enabled=true")["IMAGE_CACHE_PLAIN_HTTP_REGISTRIES"]; got != "" {
		t.Errorf("the built-in registries are https: %q", got)
	}
	var dep appsv1.Deployment
	render(t, "templates/agent/deployment.yaml", &dep, append([]string{"--set", "agent.enabled=true", "--set", "agent.domain=a.example.com"}, set...)...)
	if got := envOf(dep.Spec.Template.Spec.Containers[0])["IMAGE_CACHE_PLAIN_HTTP_REGISTRIES"].Value; got != "registry.e2e.test" {
		t.Errorf("agent: %q", got)
	}
}

func TestAgentPrewarmWiring(t *testing.T) {
	on := []string{"--set", "registry.cache.enabled=true", "--set", "agent.enabled=true", "--set", "agent.domain=a.example.com",
		"--set", "imagePullSecrets[0].name=pull-one", "--set", "registry.cache.prewarm.concurrency=7"}
	var dep appsv1.Deployment
	render(t, "templates/agent/deployment.yaml", &dep, on...)
	env := envOf(dep.Spec.Template.Spec.Containers[0])
	// The agent reads the cache settings under the operator's names (IMAGE_CACHE_*); it holds no pull secret (the gate does the proof).
	want := map[string]string{
		"IMAGE_CACHE_ENABLED":       "true",
		"IMAGE_CACHE_REGISTRIES":    "docker.io,ghcr.io,quay.io,registry.k8s.io",
		"AGENT_PREWARM_CONCURRENCY": "7",
		"AGENT_PREWARM_TIMEOUT":     "10m",
		// the prewarm goes through the gate's TLS port, trusting the registry's own authority only
		"AGENT_PREWARM_GATE_ADDR":    "laboratory-registry.laboratory-system.svc:5443",
		"AGENT_PREWARM_GATE_CA_FILE": "/registry-ca/ca.crt",
	}
	for k, v := range want {
		if env[k].Value != v {
			t.Errorf("%s = %q, want %q", k, env[k].Value, v)
		}
	}
	mounted, caMap := false, ""
	for _, m := range dep.Spec.Template.Spec.Containers[0].VolumeMounts {
		mounted = mounted || m.Name == "registry-ca" && m.MountPath == "/registry-ca" && m.ReadOnly
	}
	for _, v := range dep.Spec.Template.Spec.Volumes {
		if v.Name == "registry-ca" && v.ConfigMap != nil {
			caMap = v.ConfigMap.Name
		}
	}
	if !mounted || caMap != "laboratory-registry-ca" {
		t.Errorf("the agent mounts the authority of the gate (a ConfigMap): mounted=%v configmap=%q", mounted, caMap)
	}
	if tlsOut, err := helmTemplate(t, append(on, "-s", "templates/registry/tls-secret.yaml")...); err != nil {
		t.Errorf("%v\n%s", err, tlsOut)
	} else if _, copyOnly, found := strings.Cut(tlsOut, "# The same authority for the management agent"); !found || strings.Contains(copyOnly, "private") || strings.Count(copyOnly, "BEGIN") != 1 || strings.Contains(copyOnly, "kind: Secret") {
		t.Errorf("the agent's copy is a ConfigMap that holds the authority certificate and nothing else:\n%s", tlsOut)
	}
	// the agent reads no Secret for the prewarm: the credentials of a call are the call's own
	if out, err := helmTemplate(t, append(on, "-s", "templates/agent/role-pullsecrets.yaml")...); err == nil {
		t.Errorf("the agent has no role over the pull secrets any more:\n%s", out)
	}

	// No registry: the agent knows nothing of it.
	var off appsv1.Deployment
	render(t, "templates/agent/deployment.yaml", &off, append([]string{"--set", "agent.enabled=true", "--set", "agent.domain=a.example.com"}, noRegistry...)...)
	for k := range envOf(off.Spec.Template.Spec.Containers[0]) {
		if strings.HasPrefix(k, "IMAGE_CACHE") || strings.HasPrefix(k, "AGENT_PREWARM") {
			t.Errorf("%s present with the cache off", k)
		}
	}
}

// The agent reaches the gate by its Service name over TLS with its own projected token: no registry account of any kind.
func TestAgentShowsTheGateItsOwnTokenForSnapshotExport(t *testing.T) {
	agent := []string{"--set", "agent.enabled=true", "--set", "agent.domain=a.example.com"}
	for name, extra := range map[string][]string{
		"persistence": {"--set", statePath + "enabled=true"},
		"cache":       {"--set", "registry.cache.enabled=true"},
	} {
		var dep appsv1.Deployment
		render(t, "templates/agent/deployment.yaml", &dep, append(agent, extra...)...)
		env := envOf(dep.Spec.Template.Spec.Containers[0])
		for k, want := range map[string]string{"AGENT_REGISTRY_ADDR": "laboratory-registry.laboratory-system.svc:5443", "AGENT_PREWARM_GATE_CA_FILE": "/registry-ca/ca.crt",
			"AGENT_PREWARM_GATE_ADDR": "laboratory-registry.laboratory-system.svc:5443", "AGENT_REGISTRY_TOKEN_FILE": "/var/run/secrets/registry-gate/token"} {
			if env[k].Value != want {
				t.Errorf("%s: %s = %q, want %q", name, k, env[k].Value, want)
			}
		}
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			if e.ValueFrom != nil {
				t.Errorf("%s: %s comes from a Secret or a field", name, e.Name)
			}
		}
		var token bool
		for _, v := range dep.Spec.Template.Spec.Volumes {
			token = token || v.Name == "registry-gate-token" && v.Projected != nil && v.Projected.Sources[0].ServiceAccountToken.Audience == "laboratory-registry-gate"
		}
		if !token {
			t.Errorf("%s: no projected token for the gate", name)
		}
	}
}

// The registry (zot) is installed only when something needs it: the image cache, state persistence or the platform images. With all three
// off nothing of it is rendered and everything that depends on it copes: no relay on the nodes, no registry address or Secret reference in
// the node-agent, the operator and the agent, no network policy rule.
func TestRegistryIsInstalledOnlyWhenNeeded(t *testing.T) {
	templates := []string{"templates/registry/deployment.yaml", "templates/registry/service.yaml", "templates/registry/pvc.yaml", "templates/registry/secret.yaml",
		"templates/registry/configmap.yaml", "templates/netpol/registry.yaml"}
	for _, tpl := range templates {
		if out, err := helmTemplate(t, append(append([]string{}, noRegistry...), "-s", tpl)...); err == nil && strings.TrimSpace(out) != "" {
			t.Errorf("both switches off: %s must render nothing:\n%s", tpl, out)
		}
	}
	// the whole release (agent on, to see its side too) mentions the registry nowhere
	out, err := helmTemplate(t, append(append([]string{}, agentSet...), noRegistry...)...)
	if err != nil {
		t.Fatalf("a release without a registry must render: %v\n%s", err, out)
	}
	for _, gone := range []string{"laboratory-registry", "STATE_REGISTRY", "AGENT_REGISTRY_ADDR", "AGENT_REGISTRY_USER", "registry-gate"} {
		if strings.Contains(out, gone) {
			t.Errorf("both switches off: %q must not appear anywhere", gone)
		}
	}
	var dep appsv1.Deployment
	render(t, "templates/agent/deployment.yaml", &dep, append(append([]string{}, agentSet...), noRegistry...)...)
	if env := envOf(dep.Spec.Template.Spec.Containers[0]); env["AGENT_REGISTRY_ENABLED"].Value != "false" {
		t.Errorf("the agent must be told there is no registry: %q", env["AGENT_REGISTRY_ENABLED"].Value)
	}
	// runtime observation reads no registry either (its settings sit in the same block as the snapshot engine)
	out, err = helmTemplate(t, "--set", "lifecycle.runtimeObservation.enabled=true", "-s", "templates/node-agent/daemonset.yaml")
	if err != nil || strings.Contains(out, "secretKeyRef") {
		t.Errorf("runtime observation needs no registry Secret: %v", err)
	}

	// each one of the three brings the registry, and the nodes get their relay
	for name, extra := range map[string][]string{
		"cache":       {"--set", "registry.cache.enabled=true"},
		"persistence": {"--set", statePath + "enabled=true"},
	} {
		out, err := helmTemplate(t, append(append([]string{}, extra...), "-s", "templates/registry/deployment.yaml", "-s", "templates/registry/service.yaml",
			"-s", "templates/registry/pvc.yaml", "-s", "templates/registry/secret.yaml")...)
		if err != nil {
			t.Fatalf("%s: helm template: %v\n%s", name, err, out)
		}
		for _, want := range []string{"kind: Deployment", "kind: Service", "kind: PersistentVolumeClaim", "kind: Secret"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the registry must render %q", name, want)
			}
		}
		var na appsv1.DaemonSet
		render(t, "templates/node-agent/daemonset.yaml", &na, extra...)
		env := envOf(na.Spec.Template.Spec.Containers[0])
		if env["STATE_REGISTRY_ADDR"].Value == "" || env["REGISTRY_ENABLED"].Value != "" {
			t.Errorf("%s: the node-agent gets the registry address and no switch-off: %+v", name, env["REGISTRY_ENABLED"])
		}
	}
	// state persistence itself does not depend on the registry being absent: it brings it, and the snapshot engine stays off without it
	var on appsv1.DaemonSet
	render(t, "templates/node-agent/daemonset.yaml", &on)
	if _, set := envOf(on.Spec.Template.Spec.Containers[0])["STATE_PERSISTENCE_ENABLED"]; set {
		t.Error("the snapshot engine stays off with state persistence off")
	}
}

// C-19: the registry volume can be made on a StorageClass with reclaimPolicy Retain, which the chart creates on request.
func TestRegistryRetainClass(t *testing.T) {
	on := []string{"--set", "registry.cache.enabled=true", "--set", "registry.retainClass.create=true", "--set", "registry.retainClass.provisioner=rancher.io/local-path", "--set", "registry.storageClass=ignored"}
	out, err := helmTemplate(t, append(on, "-s", "templates/registry/storageclass.yaml", "-s", "templates/registry/pvc.yaml")...)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	for _, want := range []string{"kind: StorageClass", "reclaimPolicy: Retain", "provisioner: \"rancher.io/local-path\"", "storageClassName: \"laboratory-registry\""} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "ignored") {
		t.Error("registry.storageClass is not used when the chart creates the Retain class")
	}
	if out, err := helmTemplate(t, "--set", "registry.cache.enabled=true", "--set", "registry.retainClass.create=true"); err == nil || !strings.Contains(out, "provisioner") {
		t.Errorf("a Retain class without a provisioner must be refused: %v %s", err, out)
	}
	if out, err := helmTemplate(t, "--set", "registry.cache.enabled=true", "-s", "templates/registry/pvc.yaml"); err != nil || strings.Contains(out, "StorageClass") {
		t.Errorf("by default the chart creates no StorageClass: %v %s", err, out)
	}
}

// C-2: the force-delete timeout of a pod stuck on a lost node is a chart value that reaches the operator.
func TestNodeLossForceDeleteAfterReachesOperator(t *testing.T) {
	for _, tc := range []struct{ set, want string }{{"", "5m"}, {"90s", "90s"}} {
		args := []string{"--set", statePath + "enabled=true"}
		if tc.set != "" {
			args = append(args, "--set", statePath+"nodeLossForceDeleteAfter="+tc.set)
		}
		var cm corev1.ConfigMap
		render(t, "templates/operator/configmap.yaml", &cm, args...)
		if got := cm.Data["STATE_NODE_LOSS_FORCE_DELETE_AFTER"]; got != tc.want {
			t.Errorf("set %q: STATE_NODE_LOSS_FORCE_DELETE_AFTER = %q, want %q", tc.set, got, tc.want)
		}
	}
}

func TestStatePersistenceNodeStateAppArmor(t *testing.T) {
	stateContainer := func(extra ...string) corev1.Container {
		t.Helper()
		var ds appsv1.DaemonSet
		render(t, "templates/node-state/daemonset.yaml", &ds, extra...)
		for _, c := range ds.Spec.Template.Spec.Containers {
			if c.Name == "node-state" {
				return c
			}
		}
		t.Fatal("no node-state container")
		return corev1.Container{}
	}
	// On: the default cri-containerd profile has `deny mount`, and the snapshot filter mounts read-only overlays.
	on := stateContainer("--set", statePath+"enabled=true")
	if sc := on.SecurityContext; sc == nil || sc.AppArmorProfile == nil || sc.AppArmorProfile.Type != corev1.AppArmorProfileTypeUnconfined {
		t.Errorf("with state persistence on node-state must run AppArmor-unconfined, got %+v", on.SecurityContext)
	}
	// The node-agent never does.
	if sc := nodeAgent(t, "--set", statePath+"enabled=true").Spec.Template.Spec.Containers[0].SecurityContext; sc != nil && sc.AppArmorProfile != nil {
		t.Errorf("the node-agent keeps the default AppArmor profile, got %+v", sc.AppArmorProfile)
	}
	// Observation alone: node-state runs the throttle monitor only, under the default profile and without the snapshot privileges.
	obs := stateContainer("--set", "lifecycle.runtimeObservation.enabled=true")
	if sc := obs.SecurityContext; sc.AppArmorProfile != nil || hasCap(sc.Capabilities.Add, "DAC_READ_SEARCH") {
		t.Errorf("without state persistence node-state keeps the default profile and no DAC_READ_SEARCH, got %+v", sc)
	}
}
