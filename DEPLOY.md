# Deployment Guide

CyberICEBox Laboratory installs via Helm. All configuration lives in `values.yaml` — no manual editing of YAML
manifests.

## Prerequisites

| Requirement | Version | Why |
|---|---|---|
| Kubernetes | **1.35 or newer** (the chart refuses an older cluster: `kubeVersion` in `Chart.yaml` and `templates/validate.yaml`) | KEP-2535 (`KubeletEnsureSecretPulledImages`, beta and on by default from 1.35, alpha and off in 1.33 and 1.34): the kubelet remembers which pull credentials pulled an image and, for a pod whose credentials are not in that record, goes to the registry instead of using the node's copy, so a tenant cannot start another tenant's private image that is already on the node; device pods run in user namespaces (`spec.hostUsers: false`, 1.33), native sidecars, ValidatingAdmissionPolicy |
| Container runtime | containerd 2.x | user namespaces for pods |
| Node kernel | 6.3 or newer | idmapped mounts for user-namespace pods |
| `kubectl` | 1.35+ | |
| `helm` | 3.12+ | |

**Kubelet settings that go with Kubernetes 1.35** (the pull-credential check; nothing here is set by the chart, it is the kubelet's configuration):

- `featureGates.KubeletEnsureSecretPulledImages: true` is the default from 1.35; do not switch it off.
- `imagePullCredentialsVerificationPolicy`: the default `NeverVerifyPreloadedImages` is right (the platform preloads no tenant image); `AlwaysVerify` also verifies images the kubelet did not pull.
- `imageMaximumGCAge` (default `0`, off): set it (for example `24h`). The kubelet's record of which credentials pulled an image has no time to live; it is deleted only when the image leaves the node. A pod
  with the **same** credentials as an earlier pull is started without asking the registry, so a credential revoked upstream keeps starting new pods on a node that still holds the image. This is not
  access for another tenant (other credentials are always checked), and it ends when the image is removed from the node: `imageMaximumGCAge` removes images unused for that long, the disk-pressure GC
  (`imageGCHighThresholdPercent`, default 85) the rest. A rotation that must take effect uses a **new** pull Secret (a new name): the kubelet accepts a changed credential inside the same Secret
  object without asking the registry. Running pods are never touched.

With `devices.security.userNamespaces: true` (the default) the operator's admission policy also refuses any device pod without `hostUsers: false`, so a
cluster that ignored the field would fail loudly instead of running devices as host root. The one exception is the pod of a vm-profile device
(`vm.enabled`): QEMU needs the host's `/dev/kvm` and `/dev/net/tun`, so it has no user namespace. The policy tells it by the label
`laboratory.cybericebox.com/device-profile: vm` (only the operator sets it) together with the launcher image (`vm.launcherImage`) as its first container, and
only that pod may carry the image volume of the disk and the KVM resource; the other rules of the policy apply to it as to every pod.
- Worker nodes need only k0s and a Linux kernel with the `openvswitch`, `geneve`, `wireguard`, `br_netfilter`, `nf_conntrack` and `nf_conntrack_netlink` modules (cgroup v2). Open vSwitch runs in the node-agent DaemonSet, which also loads the modules and sets the sysctls (`nodeAgent.hostPrep`; `net.core.fb_tunnels_only_for_init_net=2` keeps the kernel fallback tunnel devices gre0, gretap0, erspan0 out of every pod). The image ships Open vSwitch 3.7.1 (alpine 3.24); 4.0.0 comes with the next alpine stable release.

---

## 1. Create the Cluster (Kind example)

```bash
cat > kind-config.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF
kind create cluster --name lab --config kind-config.yaml
```

For a real cluster, skip this step and point `KUBECONFIG` at the existing config.

---

> A complete local k0s cluster (Lima VMs, Cilium, this chart, test lab and checklist) is in
> `$(LOCAL_K0S)/README.md` in the infrastructure repo (default `../infrastructure/providers/local`); `mise run cluster-up` uses the Kind config `hack/kind/kind-config.yaml` of this repo (`KIND_CONFIG`).

---

## 2. Configure

Create your `values.yaml` override file. Required: `operator.publicVPNEndpoint`, `operator.baseDomain` and, with the agent, `agent.domain`. Tenants (the platform backends that use the agent) are declared under `tenants:` (see [Tenancy](#tenancy)):

```yaml
# my-values.yaml
operator:
  publicVPNEndpoint: "vpn.example.com"         # REQUIRED: a host, or host:port (the port is proxy.wg.publicPort, 51820 by default)
  baseDomain: "lab.example.com"                 # REQUIRED
  supportEmail: "support@example.com"           # shown on the VPN probe page; defaults to support@cybericebox.com
agent:
  enabled: true
  domain: "ctl.example.com"                     # REQUIRED with the agent
tenants:
  platform: { }                                 # one Tenant per backend; the name is its client certificate CN
```

Domains are configuration only, with no defaults in code: `operator.baseDomain` (web devices are
`<device>-<code>.<baseDomain>`, the proxy serves `*.<baseDomain>`), `operator.publicVPNEndpoint` (the WireGuard
demultiplexer) and `agent.domain` (the management agent). See `docs/specs/domains.md`.

For Kind, use the node IP:

```bash
NODE_IP=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
cat > my-values.yaml <<EOF
operator:
  publicVPNEndpoint: "${NODE_IP}"
  baseDomain: "lab.local"
  proxySourceCIDRs: "${NODE_IP}/32"
EOF
```

The chart never receives secret values: create these Secrets before installing.

The proxy verifies the grants of device web hosts with the public access keys of the tenants, which a tenant registers by
enrolling (see [Enrollment & access keys](#enrollment--access-keys)); there is no key to create here.

The proxy holds no secret of its own: a device web host is opened with a **grant** the platform signs with the tenant's access key, and the proxy
verifies it with the tenant's public key (see "Web access: the grant").

With an ACME issuer (`certManager.selfSigned: false`) the wildcard proxy certificate needs DNS-01: create a
Cloudflare API token (Zone:Zone:Read + Zone:DNS:Edit on the zone) Secret in the cert-manager namespace and
name it in `certManager.dns01.cloudflare.apiTokenSecretRef`.

Full list of available values: see `charts/laboratory/values.yaml`.

---

## 3. Install

```bash
helm install laboratory ./charts/laboratory \
  --namespace laboratory-system \
  --create-namespace \
  -f my-values.yaml
```

What gets installed:

- CRDs (Pools, Tenants, LabGroups, LabGroupClients, LabGroupAccessPolicies, Labs, Devices, Connections, ImagePulls (prepull requests), and the internal
  LabVPNs, LabGateways, LabTrafficReports)
- `laboratory-system` namespace, the `laboratory-tenants` namespace (enrollment tokens of tenants) and the `laboratory-access-keys` namespace (their access keys) and the `laboratory-upstream` namespace (the credentials the registry gate proves a pull with; only the gate reads it)
- One `Tenant` per entry of `tenants:`, and `default`
- Operator (Deployment + RBAC)
- Node-agent (DaemonSet + RBAC) on every node of the lab pool
- Management agent (`agent.enabled`), the L7 proxy and WireGuard demultiplexer, and, the lab registry (zot and its gate) when `registry.cache.enabled` (the default, and not optional with the node-agent) or `devices.statePersistence.enabled` is on
- `laboratory-config` ConfigMap with your settings

**The proxy** (`proxy.*`) is the L7 HTTPS proxy, an unprivileged Deployment in `laboratory-proxy`, **two replicas by default**
(`proxy.replicas`), a PodDisruptionBudget with `minAvailable: 1` (`proxy.podDisruptionBudget`, rendered only with more than one replica) and a
a **required** pod anti-affinity by hostname: never two replicas on one node (with more replicas than nodes the extra ones stay Pending). For larger clusters
set `proxy.mode: daemonset`: one proxy pod on every node of the lab pool (`replicas` and the budget do not apply; the default is
`replicas`, a fixed count: on a one-node cluster set `proxy.replicas: 1`, and a live install refuses more replicas than nodes). In both modes the proxy requests are pods like any other, so the scheduler's room for lab pods on each node is what is left after them
(see "Platform reserve"). The WireGuard demux is not in that pod: it is its own DaemonSet `laboratory-proxy-wg` in the namespace `laboratory-wg`, on the nodes
on every node of the lab pool, with its own ServiceAccount, RBAC and the `laboratory-proxy-wg` Service (a `NodePort` with `externalTrafficPolicy: Local` in every mode: see "Pools and the entry"). `proxy.wg.mode` (`userspace`, `tc` or `xdp`; `tc` is the default; `userspace` is the way back and `xdp` is opt-in, see "WireGuard demux modes") decides its privileges: `tc` and `xdp` run on the host network
as root with the capabilities `BPF`, `NET_ADMIN` and `PERFMON` only and the host's `/sys/fs/bpf`, in a namespace that admits the privileged Pod Security level;
`userspace` is unprivileged on the pod network in a restricted namespace. The L7 namespace stays restricted in every mode. A visitor's session is the grant: the host-only cookie the proxy sets on `POST /_auth` lasts as long as the grant (`proxy.l7.grantMaxTTL`, 8h, is the longest `exp - iat` it accepts) and the proxy checks the grant's tenant key again every `liveCheckInterval`. The L7 proxy is stateless, so a request
may land on any replica. In `userspace` mode the demux keeps no state a restart would lose: a WireGuard client that lands on the other replica (after a reconnect, or when
the replica it used is gone) re-handshakes within its persistent keepalive, about 15 s. In `tc` and `xdp` the kernel keeps the sessions across a restart of the pod. Both pods are Guaranteed (requests = limits): L7 `500m`/`64Mi`,
demux `250m`/`128Mi`. Measured on the local stand (kubectl top, one replica): L7 serves about 5000 requests per second for 500m of CPU (0.1 ms per request;
p95 63 ms at 100 concurrent clients, 36Mi at 200), the demux in `userspace` mode is 1m idle and about 110m at ten active VPN peers (it relays the packets in userspace; `tc` and `xdp` are not measured under load yet),
and L7 load does not slow the tunnels (VPN latency p95 3-4 ms with 100 L7 clients).

Verify:

```bash
kubectl -n laboratory-system get pods
kubectl -n laboratory-system get configmap laboratory-config -o yaml
```

---

## 4. Upgrade (change config)

Edit `my-values.yaml`, then (the first upgrade to the WireGuard demux modes needs one step before it, see "Upgrade order" step 2):

```bash
helm upgrade laboratory ./charts/laboratory \
  --namespace laboratory-system \
  -f my-values.yaml
```

The ConfigMap is re-rendered from values. Operator pod restarts automatically (Deployment update triggers rollout).

**Image tags.** Production uses exact version tags (`operator.image.tag`, `vpn.image.tag`, `inetGateway.image.tag`, `proxy.image.tag`, `nodeAgent.image.tag`,
`agent.image.tag`; an empty tag is the chart's `appVersion`). The chart always refuses `latest` and an empty tag (there is no switch for it): a moving tag leaves
nodes on different images and a rollout cannot tell the versions apart. A release version is the tag of a release, the short commit (`sha-<short commit>`) of a development build. The image
pull policy is `IfNotPresent` when `pullPolicy` is empty.

**The VPN and gateway pods of existing groups.** They run `vpn.image` and `inetGateway.image` (the binary with the gateway egress filter, the anti-spoof check and the
WireGuard handling), so after a chart upgrade the operator brings every existing group's VPN and gateway Deployment to the configured image and pull policy, and to nothing else: a group's VPN keeps the size (CPU and memory) and the command it was created with, and a changed
`vpn.resources` reaches only new groups. The gateway is the same until it is rolled: a gateway that restarts anyway (the image, a security setting) takes the size of the day in that same roll (a group created with a size of its own gets that size again), so the proxy and DNS code of a new image never runs at the old forwarding-only size; a changed `inetGateway.resources` alone restarts nothing and reaches new groups and the next roll of the old ones. It does that **one group at a time**: a group's two pods restart together (its tunnels drop and the clients
re-handshake), and the next group starts when the previous one's pods are rolled out and available, or after 10 minutes if they never become so (a bad image does not
hold up the cluster, but it does reach the next group). Watch it with `kubectl get deploy -A -l app -o wide` (the `vpn` and `gateway` Deployments) and the operator log.
With the image cache on, the image is the pinned reference the operator resolves (`registry.cache.pinTTL`). The resolving runs in the
background (`registry.cache.pinConcurrency` at a time, one resolution per image however many labs ask): a new lab waits for its digests
without holding an operator worker. A tag that cannot be resolved is pulled by its tag, as before.

### The group's servers: the VPN and internet switches

A LabGroup runs two servers of its own: the **VPN server** (WireGuard for the clients, the access rules, the DHCP of the VPN gateways of its labs) and the **internet gateway** (DHCP, DNS, NAT, the web proxy and the egress filter of the Internet gateways of its labs). A lab has no DHCP of its own: only a connector (a VPN gateway or an Internet gateway of its `spec.gateways`) has. Each server has an explicit switch on the group, and its pod exists only while the switch is on:

| Switch | Field | Pod | Needed by |
|---|---|---|---|
| VPN | `spec.vpn.enabled` | `vpn` Deployment, Service, ServiceAccount, RoleBinding | a lab with a VPN gateway (kind `vpn`), a `LabGroupClient` (an access policy is not checked yet) |
| Internet | `spec.gateway.enabled` | `gateway` Deployment, ServiceAccount, RoleBinding | a lab with an Internet gateway (kind `internet`) |

- **Defaults.** Through the agent, an item that sets **neither** `vpn_enabled` nor `internet_enabled` (`LabGroupItem`, contract 2.7) is the old shape: the VPN follows `vpn_disabled` (on unless true) and the gateway is on, as groups always were. An item that sets **either** gets the explicit meaning: the one left unset is **off**. A platform that always sends both decides what a group costs. The agent writes both switches on the object explicitly. A group made by hand or before the switches (nothing set) keeps **both on**: an absent `spec.gateway.enabled` means on, and an absent `spec.vpn.enabled` follows the old `spec.vpn.disabled` (so a group that disabled its VPN still has none). `spec.vpn.enabled` wins when it is set; the agent keeps `disabled` equal to its opposite.
- **Turning on and off.** Both can be changed on a running group (`UpdateLabGroups`: `vpn_enabled`, `internet_enabled`; the old `vpn_disabled` still works and means the opposite of `vpn_enabled`; sending both with a contradiction is `InvalidArgument`). On makes the pod (queued by the scheduler like any pod of the group when it is on). Off removes the Deployment and its scheduling record, so a server switched on again is queued afresh. The group's keypair, subnet pools and clients are not touched: turning the VPN on later changes nothing for a client.
- **A lab that needs an off server is refused**, by the agent with a stable reason (`GROUP_VPN_OFF`, `GROUP_INTERNET_OFF`; `CreateLabs`, and `CreateLabGroupClients` for the VPN) and, for a Lab made by hand, by the operator: the Lab becomes `Failed` with the condition message `GroupVPNOff: ...` / `GroupInternetOff: ...` and a `ValidationFailed` event, and it is looked at again every 15 s, so it starts by itself when the switch is turned on. Nothing is made for it meanwhile (no address pool entry, no LabVPN, no LabGateway).
- **Turning a server off while a lab uses it is refused** by the agent: `GROUP_SERVER_IN_USE`, the text names the labs, nothing changes (a lab that is being deleted counts, until it is gone). Delete the labs first. A change made by hand on the object is not checked at the API server (a VAP cannot count labs): the pod goes, the labs that need it fail their next validation with the message above, and their gateway finalizers are released as for any group whose pod is gone.
- **Readiness.** A group is `Ready` (`status.phase`) without a VPN server when its VPN is off: it then reports `status.vpn.registered` false, no `current_vpn_boot_*`, no `vpn` entry in `status.pods`, and `LabGroup.vpn_enabled` false (new fields `vpn_enabled`, `internet_enabled` on `LabGroup`, contract 2.7; a group made before them reports both true). The demultiplexer routes no UDP to a group whose VPN is off.
- **Reservations** count the pods a group runs: a group with a server off requests less.

**What the daemon must change (contract 2.7; none of it is needed to keep working with groups that exist, all of it is needed for new ones):**
1. `CreateLabGroups`: send `vpn_enabled` and `internet_enabled` explicitly (always both: a daemon that sends neither still gets the old shape, VPN per `vpn_disabled` and the gateway on, so nothing breaks before it is changed; one that sends only one gets the other OFF). Set `vpn_enabled=true` when the group has a lab with a VPN connector (the daemon's hidden `ctl` gateway counts as one) or clients, and `internet_enabled=true` when a lab has an internet connector.
2. `SetLabGroupVPNDisabled` (`labagent/deploy.go:720-736`, `fleet.go:589`): send `vpn_enabled` (`LabGroupChanges.vpn_enabled`) instead of `vpn_disabled`; turn a switch ON before creating the first lab or client that needs it, and turn it OFF only after those labs are deleted (else `GROUP_SERVER_IN_USE`).
3. Map the new refusal reasons of `CreateLabs` and `CreateLabGroupClients` (`GROUP_VPN_OFF`, `GROUP_INTERNET_OFF`) and of `UpdateLabGroups` (`GROUP_SERVER_IN_USE`) to a planning error, not a retry.
4. Group readiness: `labagent/group_lifecycle.go:91` (`InitialReady`) and `:130` (`Ready`) and `eventLabObservationRepo/lifecycle.go:59` require `GetVpnRegistered()` and a current VPN boot (`network`). With the VPN off both are false forever. Use `vpnOK := !g.GetVpnEnabled() || (s.GetVpnRegistered() && network)` and put `vpnOK` where `s.GetVpnRegistered()` and `network` stand (read `vpn_enabled` from the `LabGroup`, not its status). Line `:123` (the Suspended case, `!s.GetVpnRegistered()`) is true anyway. Also keep checking `GetGatewaySize()`/`GetVpnSize()` only as plan values: they stay reported for a group with the server off.
5. The release fence of a **lab** needs no VPN boot for a lab without a VPN connector (the agent reports `access_fenced` true for it); check that `lifecycle.go` (`AccessFenceVpnBootId == ""`) is not applied to such a lab or to a group with the VPN off.
6. Planning: a group with a server off needs less (`groupNeedOf`), so the reservation the daemon makes for it can be smaller by that pod's size.

**Slim install: what changed in the defaults (upgrade notes).**
- **The agent runs one replica** (`agent.replicas: 1`, was 2). A values file that sets more than one is refused until `agent.multiReplicaAck=true` states that the backend does not use reservations through the agent (the quota and fit checks are serialized inside one process); the PodDisruptionBudget is rendered only with more than one replica.
- **A group's VPN server and internet gateway run only while their switches are on** (`LabGroup.spec.vpn.enabled`, `spec.gateway.enabled`, see above). Existing groups keep what they have (an absent switch is on; a disabled VPN stays off) and the VPN pod of a disabled group, which was a Deployment at zero replicas, is now deleted. A caller that sends neither switch (the daemon of today) still gets the old shape; a caller that sends either gets the explicit meaning (the other off).
- **The registry (zot and its gate) is installed only when `registry.cache.enabled` or `devices.statePersistence.enabled` is on**, and with the node-agent the cache is not optional (a lab node has no registry credential and pulls only through the gate; the chart refuses `nodeAgent.enabled` with `registry.cache.enabled=false`). An install with neither and no node-agent has no zot Deployment, Service, ConfigMap, Secret or network policy; the volume claim stays (`helm.sh/resource-policy: keep`).

### Feature switches of the laboratory

What a laboratory serves is set in the chart, once for the whole cluster. A lab (or a client, or a policy) that needs something that is off is **refused with a stable reason**, at three layers that say the same thing:

1. **The API server** (`ValidatingAdmissionPolicy` `laboratory-feature-lab`, `-group`, `-vpn-objects`, rendered by `templates/operator/feature-policy.yaml`). The real guard: it works with no agent and no operator running, also for `kubectl apply`. A rule is rendered only for a switch that is off, and it denies CREATE, and UPDATE that changes `spec`. An update that does not touch `spec` (a finalizer, a label) and a delete are never refused, so what was made before a switch went off can still be cleaned up.
2. **The management agent**: `GetFeatures` reports the truth (`vpn.enabled`, `internet.enabled`, `access.http/terminal/rdp/vnc`, `checks.enabled`, contract 2.8) and `CreateLabs`, `CreateLabGroupClients`, `SetLabGroupAccess`, `CreateLabGroups`, `UpdateLabGroups` refuse early, with the same reason in `ItemResult.reason`. This unloads the operator and the API server.
3. **The operator**: a Lab or a LabGroupClient that got through (made before the switch, or with the policy deleted) becomes `Failed` / `Ready=false` with the reason in the message and a `ValidationFailed` event.

| Chart value | Default | Off means | Reason (stable) |
|---|---|---|---|
| `vpn.enabled` | on | no WireGuard demultiplexer (`templates/wg`), no VPN pod in any group. Refused: a Lab with a VPN gateway, a `LabGroupClient`, a `LabGroupAccessPolicy` (only when the L7 proxy is off too, because the proxy reads it), `LabGroup.spec.vpn.enabled=true` | `VPN_UNAVAILABLE` |
| `inetGateway.enabled` | on | no internet gateway pod in any group. Refused: a Lab with an Internet gateway, `LabGroup.spec.gateway.enabled=true` | `INTERNET_UNAVAILABLE` |
| `proxy.enabled` + `proxy.l7.enabled` | on | no L7 proxy at all. Refused: every device access (http, terminal, rdp, vnc). HTTP(S) is served whenever the proxy is on | `ACCESS_UNAVAILABLE` |
| `terminal.enabled` | off | the console: no device access DaemonSet, no console route. Refused: a `terminal` access | `ACCESS_UNAVAILABLE` |
| `proxy.rdp.enabled` | off | RDP is not served (to a guest it goes over the VPN): the proxy answers "does not exist" for an `r` host, so a visitor learns nothing. Refused: an `rdp` access | `ACCESS_UNAVAILABLE` |
| `proxy.vnc.enabled` | off | the screen of a vm device (see "The screen of a vm"). It goes through the device access service, so the chart refuses to render it on without `terminal.enabled`. Refused: a `vnc` access | `ACCESS_UNAVAILABLE` |
| `checks.enabled` | off | no checker DaemonSet. Refused: a Lab with `spec.checks` | `CHECKS_UNAVAILABLE` |
| `consoleCables.enabled` | off | console lines (see "Console cables"). Refused: a Lab with a device that has `consolePorts` or `serialPorts`, or with `spec.consoleCables` | `CONSOLE_CABLES_UNAVAILABLE` |
| `scheduler.enabled` | on | every pod starts as soon as it exists. Not a refusal: nothing is asked of it by a user object | - |

The device access service (`terminal.enabled`) and the checker (`checks.enabled`) stay two separate DaemonSets. The VPN switch is independent of the proxy: `proxy.enabled=false` does not take the WireGuard demultiplexer away (`vpn.enabled` owns it). So an install that had `proxy.enabled=false` now gets the demultiplexer and, unless `proxy.networkPolicy.enabled=false`, its CiliumNetworkPolicy: a cluster without Cilium sets `proxy.networkPolicy.enabled=false`, and one that does not want the VPN at all sets `vpn.enabled=false` (or `proxy.wg.enabled=false`).

**The switches of a group** (`spec.vpn.enabled`, `spec.gateway.enabled`) are checked by the same policies. The operator copies them onto the group's namespace as the labels `laboratory.cybericebox.com/vpn-enabled` and `/internet-enabled` (`"true"` / `"false"`); the policy reads `namespaceObject`, and only the operator may set these labels (`laboratory-group-namespace-label`). A namespace without the labels (a group made before them, or one not made by the operator) is not checked at the API server; the agent and the operator still check. Reasons: `GROUP_VPN_OFF`, `GROUP_INTERNET_OFF`.

**Which CRD is guarded by what** (audit: `docs/research/2026-11-16-lab-crd-audit.md` in the project root):

| CRD | Needs | API server (policy) | Agent | Operator |
|---|---|---|---|---|
| `Lab` | VPN, internet, proxy accesses, checks, console lines | yes (cluster and group switches) | yes | yes (`validateGateways`) |
| `LabGroup` | VPN, internet (switches on) | yes (cluster switches) | yes | pod is not made when off |
| `LabGroupClient` | VPN | yes (cluster and group) | yes | yes (`Ready=false`, event) |
| `LabGroupAccessPolicy` | VPN or the L7 proxy | yes (both off) | yes | no controller to refuse; not enforced by a missing consumer |
| `Device` with console or serial ports, `ConsoleCable` | console lines | yes (`laboratory-feature-console`, rendered only while `consoleCables.enabled` is off; CREATE and spec-changing UPDATE) | - | not created when the feature is off |
| `LabVPN`, `LabGateway`, `Device`, `Connection`, `Pool`, `ImagePull`, `LabTrafficReport`, `LabActivityReport` | made by our components after the user object was admitted | not guarded (a check here would only risk the teardown) | - | not created when the feature is off |
| `Reservation`, `Tenant`, `MaintenanceWindow` | core | - | - | - |

**What the daemon must read** (contract 2.8, additive): `GetFeatures.vpn.enabled`, `internet.enabled`, `access.rdp`, `access.vnc`; the reasons `VPN_UNAVAILABLE`, `INTERNET_UNAVAILABLE`, `ACCESS_UNAVAILABLE`, `CHECKS_UNAVAILABLE` of `CreateLabs`, `CreateLabGroupClients`, `SetLabGroupAccess`, `CreateLabGroups` and `UpdateLabGroups` are a planning error, not a retry. A `CreateLabGroups` item in the old shape (neither switch) on a laboratory without a VPN or without an internet gateway is not refused: it gets those servers off.

**Upgrade note.** Turning a switch off on a running laboratory removes the component. Objects that already exist keep their `spec` and can be deleted and have metadata changed, but a change of the `spec` of a Lab that needs the feature is refused, and a group that has the server on stays as it is (only turning it on is refused). Turn the group switches off first (the agent refuses while a lab uses the server), then the chart switch.

### Allowed registries

`registry.allowedRegistries` is the list of registries lab images may come from. It is separate from the image cache and applies whether the cache is on or off. The default is the four registries the cache knows (`docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`). That is a change for an install that ran images from other registries (gcr.io, mcr.microsoft.com, a private one): add the registry to the list before the upgrade, or put `"*"` there to allow every registry (the list then checks nothing). An image that names no registry is `docker.io`; the Docker Hub spellings (`index.docker.io`, ...) are `docker.io`; a host with a port (`registry.example.com:5000`) is a registry of its own. The registries of the platform's own images (`vpn.image`, `inetGateway.image`, `nodeAgent.image`: the VPN, gateway and netconfig/probe pods) are added by the chart, so the list cannot lock the platform out.

Three layers, as for the feature switches:
1. **The management agent** refuses `CreateLabs` and `PrewarmImages` for an image from another registry: `PermissionDenied`, `ErrorInfo` reason `REGISTRY_NOT_ALLOWED` (`client.IsRegistryNotAllowed`), the message names the variant, the device, the image and its registry. A tenant's own `images.allow` can only narrow the list, never widen it. `GetFeatures.allowed_registries` reports it (`any` true for `"*"`, otherwise the canonical hosts, the platform's own included). Platform references (`platform:<name>@sha256:...`) are not looked at.
2. **The operator** fails a Lab made by hand whose device image is from another registry (`Failed`, message `REGISTRY_NOT_ALLOWED: device "web": ...`, `ValidationFailed` event). An image of the node's forwarder (`localhost:5035/...`: the cache, the platform registry, snapshots) is not looked at.
3. **The API server**: the policy `laboratory-operator-pods` denies a pod the operator creates (a device, the VPN or gateway pod) when an image or init-container image is from a registry that is not on the list; `localhost:5035` always passes. The rule is not rendered with `"*"`. A change of the list is a `helm upgrade`: the policy and the environment of the agent and operator change together, the pods restart.

Contract 2.8 adds `GetFeatures.allowed_registries`; the daemon should read it and show a task whose image is from another registry as not deployable here, and map `REGISTRY_NOT_ALLOWED` to a planning error, not a retry.

Contract 2.9 adds the `vnc` access entry of a vm device (`LabAccessEntry.protocol = "vnc"`, no port, `url` the vnc host `<device>-<code>v`) and makes `GetFeatures.access.vnc` true (it was always false); a grant for that host is of kind `vnc`. The daemon opens it like the console link (the form post of the grant). See "The screen of a vm".

Contract 3.6 adds `LabDeviceStatus.guest` (`GuestAgentsStatus`: `clipboard_agent`, `guest_agent`, `observed_unix_ms`) for a vm device: whether the guest runs a clipboard agent (spice-vdagent, the SPICE agent of the Windows guest tools) and our own guest agent. Absent for a device that is not a vm and until the launcher has said. The guest owns both ends of the ports, so the value is for people to read, never a decision. See "The screen of a vm".

---

## 5. Use

### Create a LabGroup (one per team/tenant)

```yaml
# labgroup-alpha.yaml
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: LabGroup
metadata:
  name: team-alpha
spec:
  vpn:
    enabled: true
```

```bash
kubectl apply -f labgroup-alpha.yaml
kubectl get labgroup team-alpha
# Wait for status.phase=Ready (the VPN pod is up), then take the namespace the operator made:
NS=$(kubectl get labgroup team-alpha -o jsonpath='{.status.namespace}')   # lg-team-alpha-<12 hex>
```

### Add VPN clients

The caller makes the WireGuard key pair and gives the cluster the **public** key: `spec.publicKey` is required. A client without it is not Ready (condition
`Ready=False`, reason `PublicKeyRequired`, and a Warning event of the same reason) and gets no address and no config. The cluster never holds the private key.

```bash
umask 077
wg genkey | tee alice.key | wg pubkey > alice.pub
```

```yaml
# lgc-alice.yaml
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: LabGroupClient
metadata:
  name: alice
  namespace: lg-team-alpha-<12 hex>   # the value of $NS above
spec:
  publicKey: <the content of alice.pub>
```

```bash
kubectl apply -f lgc-alice.yaml
kubectl -n "$NS" wait labgroupclient alice --for=condition=Ready --timeout=60s
# The WireGuard config is in the status. It holds the placeholder __PRIVATE_KEY__ where the private key goes:
# put the content of alice.key in its place.
kubectl -n "$NS" get labgroupclient alice -o jsonpath='{.status.config}'
```

The `[Peer]` section of that config has `AllowedIPs = <operator.labBaseNetwork>`, the whole lab range (`10.128.0.0/9` unless the chart
sets another). The config depends only on the client, its key, the endpoint and the range, so it does not change when a lab starts or an access rule
changes: it is taken once. What the client really reaches is decided by the VPN pod. With no rule for the client the tunnel comes up and nothing goes
through it to any lab; this is not a fault of the config: the group denies everything until a rule allows it. Two tunnels of two groups cannot be up on
one machine at the same time: both route the same range.

### Let a client reach a lab

A VPN client reaches a lab only through a VPN gateway of the lab (`spec.gateways`, kind `vpn`), and only when an allow rule of the group's
`LabGroupAccessPolicy` names the client, the lab and that gateway. A lab that has no VPN gateway cannot be reached over the VPN at all (the lab of the next
section has none). A small lab with one device on the gateway's /24:

```yaml
# lab-vpn.yaml
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: Lab
metadata:
  name: lab-vpn
  namespace: lg-team-alpha-<12 hex>   # the value of $NS above
spec:
  gateways:
    - { name: gw, kind: vpn }
  devices:
    - name: srv
      type: container
      image: ubuntu:22.04
      interfaces:
        - name: eth0
          addr: { type: static, addressRef: { gateway: gw, host: 10 } }
  connections:
    - endpoints: [{ device: gw, interface: eth0 }, { device: srv, interface: eth0 }]
---
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: LabGroupAccessPolicy
metadata:
  name: access-policy        # the one policy of the group; a complete replacement of the rules
  namespace: lg-team-alpha-<12 hex>
spec:
  operationId: init
  revision: 1
  rules:
    - { action: allow, clientNames: [alice], labNames: [lab-vpn], gatewayNames: [gw] }
```

```bash
kubectl apply -f lab-vpn.yaml
# the config of alice does not change with the rule: it already routes the whole lab range
kubectl -n "$NS" get labgroupclient alice -o jsonpath='{.status.config}'
```

The config of alice stays as it is: the gateway's `/24` is inside the range it already routes, and the VPN pod now lets the packets through. An
application that sends the policy through the agent API uses `SetLabGroupAccess` instead of this object.

### Create a Lab

A device is a `container` (an image) or an `unmanaged-switch` (also `hub`). Every connection joins two
endpoints: a container endpoint names an interface declared on the device; a switch endpoint names one of its ports,
`GigabitEthernet0/1` to `GigabitEthernet0/48`. An interface or a port is used by one connection only.

```yaml
# lab-01.yaml
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: Lab
metadata:
  name: lab-01
  namespace: lg-team-alpha-<12 hex>   # the value of $NS above
spec:
  devices:
    - name: attacker
      type: container
      image: kalilinux/kali-rolling:latest
      securityPreset: extended
      interfaces:
        - name: eth0
          addr: { type: static, ip: 10.0.0.2/24 }
    - name: target
      type: container
      image: ubuntu:22.04
      interfaces:
        - name: eth0
          addr: { type: static, ip: 10.0.0.3/24 }
    - name: sw1
      type: unmanaged-switch
  connections:
    - endpoints:
        - { device: attacker, interface: eth0 }
        - { device: sw1, interface: GigabitEthernet0/1 }
    - endpoints:
        - { device: target, interface: eth0 }
        - { device: sw1, interface: GigabitEthernet0/2 }
```

```bash
kubectl apply -f lab-01.yaml
kubectl -n "$NS" get lab,devices,connections
```

A lab reaches the VPN or the Internet through `spec.gateways` (kind `vpn` or `internet`, joined by a connection to endpoint `eth0` of the gateway) and
a device can be denied the Internet with `internet: deny`; there is no `spec.internet` field.

---

## Scheduler

When an event starts, the platform creates many Labs and LabGroups at once. The scheduler in the
operator starts their pods through a conveyor, so the cluster is brought up smoothly instead of
all at the same moment.

**Units and slots.** A unit is a top-level object: a *LabGroup* (its VPN and gateway pods) or a *Lab*
(one pod per container device; switches and hubs have no pod). A slot is a **pod**: an object needs as
many slots as it has pods. `scheduler.maxPods` pods (default 20) may be starting at once. A pod holds
its slot from the moment it is dispatched until it is Ready or declared failed.

**Conveyor.** The pods of an object are dispatched one object after another, and no other object's
pods are interleaved once an object has started. An object may start partially: with 3 free slots and
5 pods, 3 start now and 2 as slots free up.

**Service pods go first.** The VPN and gateway pods of a LabGroup have a lane of their own: they are
dispatched ahead of every queued Lab, so a new team is not held up by a burst of labs that wait for room
(`InsufficientResources`). They still need a slot and room, and they obey `deploy-after`.

**Larger labs first, with backfill.** Nothing is repacked during a running event, so the labs are placed to leave
no holes: inside a deploy group (and among the objects without one) the order is an object that is already being
dispatched, then the **explicit priority** (annotation `laboratory.cybericebox.com/deploy-priority`, an integer,
`0` when absent; higher goes first and wins over size), then the **larger lab** (the sum of its pods' CPU, then
memory), then arrival. The deploy groups themselves, their `deploy-after` dependencies and the group order
(arrival, i.e. the category order the platform creates them in) are unchanged: size orders objects only inside a group. A
group (or an independent lab) that does not fit now as a whole stays queued (`InsufficientResources`) and the ones behind it
go past it (**backfill**), so small labs fill the gaps while the big one waits; on the next pass the big one is first again.
The order of the pods inside one object is kept.

**Groups.** Objects with the same *deploy group* form a group (mixed kinds, one object or many). The
agent writes two operator-internal markers on LabGroups and Labs; the operator reads only these, never
user labels (and they work when someone applies the CRs directly):

| Marker | Meaning |
|---|---|
| label `laboratory.cybericebox.com/deploy-group=<key>` | the group of the object; key of at most 63 characters (base36) |
| annotation `laboratory.cybericebox.com/deploy-after=<key1>,<key2>` | the groups that must be **complete** (every pod Ready or failed) before this group starts |

The rules:

1. The group being dispatched (some pod out, some still pending) gets the slots first.
2. When it has **no undispatched pod left**, the next group starts once there are free slots for all its pods
   (a group larger than `maxPods` goes in slices of the free slots, its room checked as a whole) and room for all of
   them on the nodes; it does not wait for readiness. A group with a pod the operator has not set up yet (a lab created a
   moment ago) waits whole (`WaitingForTurn`, the message names the lab) until every pod of it is set up, so it never starts
   without some of them. Two limits bound the wait, and the earlier one decides. Every lab is waited for at most 15 minutes
   from its creation (enough for the operator's queues at the start of an event, about 150 labs). A lab with a Device the
   operator never made is also waited for at most 2 minutes from the operator's first work on the lab (`status.imageCache`
   set, as the scheduler saw it; a restart starts this again); a lab not worked on yet, or whose Devices exist but are not
   set up yet, is still in a queue and only the 15 minutes apply. A lab still not set up then gets one Warning event `PodsNotSetUp` and the
   group goes on without it, the whole lab out (none of its pods starts, also when some of them are set up); it joins later as
   the rest of its group once all its pods are set up. A lab in phase `Failed` is no member of its group at all.
3. The order of groups is arrival order (the creation time of their first object), except that a group
   with `deploy-after` starts only when all listed groups are complete. A group that waits for another
   does not hold up the groups after it. An unknown key waits too, and the status says so
   (`waiting for group X (not known yet)`); a cycle starts nothing.
4. Objects **without** a deploy group are independent: they go one object at a time, in creation order,
   after all grouped work that can start.
5. A late object (a team that registered late) joins its group: if the group is still being dispatched it
   goes with it, and a group that already finished is dispatched again first, ahead of the groups that
   have not started. Pods that already run are never affected.

**Before the first pod of a group** its images (those of all its Labs) are pulled onto the eligible nodes. The
scheduler makes a cluster-scoped `ImagePull` request `prepull-<hash>` listing the images and the nodes of
the lab pool; the node-agent of each listed node pulls them through the container
runtime's image service (CRI `PullImage`) from `localhost:5035/c/<tenant>/...`, that is through the registry gate, which allows the pull because the `ImagePull` lists this node, this exact reference and this tenant and writes its own entry in `status.nodes`. **No tenant code runs and no
pod is made**: the runtime only fetches and unpacks the image, so a tenant image with a hostile `/bin/sh` gets
nothing from the prepull.
Credentials are the tenant's own (see "Tenant images" below), never the platform's, and no node ever holds them: the gate reads them
in the namespace `laboratory-upstream` (the operator writes `tenant-<name>` there from the tenant's `images.pullSecret`) and proves the pull upstream itself. A request is one per
tenant and launch class. The group's pods wait until every listed node has resolved all images, then the request
is deleted. An image that **cannot be pulled** (a wrong name or tag, no access: the runtime refuses it) is
given up on at once, within seconds: the group goes on without it and its pods that use that image fail
through the normal per-pod `ImagePull` path (reason and error in `Device.status.scheduling.failure`). A node
whose node-agent does not answer holds the group until `scheduler.prepull.timeout`. Pulls on a node run two
at a time, 5 minutes per image (`IMAGE_PULL_CONCURRENCY`, `IMAGE_PULL_TIMEOUT` of the node-agent). `scheduler.prepull.timeout` is only a safety net for a pull that is slow
but not failing. A prepull gates **only its own group**: while a group's images are still being pulled
(reason `PreparingImages`), the pods of other groups and of independent objects are dispatched as the order and
dependency rules allow, and their own prepulls run meanwhile. Filling the registry cache beforehand is the
agent's job (`PrewarmImages`), not the scheduler's.

**Resource check.** A pod is dispatched only when one schedulable node (Ready, not cordoned, matching the
lab node selector, taints tolerated) has room for its CPU and memory together. The room of a node is its allocatable less
the platform reserve, the requests of the pods that are not lab pods and the packing reserve, less the lab pods on it and the
pods already dispatched to land there (see "Platform reserve" below). No sum over the cluster is checked: only this per-node
placement decides. Otherwise the queue waits (it does not fail) and the reason is in the status. The labs of one deploy group (an independent lab and each LabGroup alike) start
whole or not at all: every pod must find room on one node at once, else none starts (`InsufficientResources`), and a
group that waits does not hold up the others behind it. A group that does not fit even on the empty lab nodes waits with
`DoesNotFitNow` and starts once capacity returns (a node comes back, a rollout ends); it never starts partly. Each of its labs
gets one Warning event `GroupTooLarge` and the status message names the group, what it requests in all and the room of the
largest empty lab node. The platform puts one deploy group on a task for all teams, so **the largest task times the number of
teams must fit the empty room of the lab nodes** (with the reserves below), or that task does not start for anyone: the load
test checks this before an event. Only a pod that no single node can hold, its
CPU and memory together on the same node, is failed for good (`DoesNotFit`), with its whole group, and the queue goes on.
Each node counts with nothing on it: its allocatable less the platform reserve and the packing reserve. Every node of the
pool counts, cordoned, NotReady and rebooting ones too (the pool is the lab node selector without the `node-agent-ready`
label, which only says the node-agent runs now), so a drained or rebooting big node does not fail a pod; placement itself
still needs the label. With no
schedulable lab node at all the queue waits (`NoSchedulableNodes`). Every pass places the pods on the nodes in one simulation,
each pod whole on one node (its CPU and memory from the same node): first the lab pods already on a node and those dispatched
but not on a node yet, then the rest of every group that already has pods out, in arrival order, then the new groups. Such a
rest that places keeps that room and starts in it; one that does not place keeps nothing in that pass and waits, so it never
holds up the groups behind it (`DoesNotFitNow` when it does not fit even on the empty nodes beside its own running pods). A group
whose sum never fits its tenant's quota is failed at once (`TenantQuotaNeverFits`); one that fits only later waits
(`TenantQuota`).

**Fair order and aging.** Groups that already have pods out keep their order ahead of all others. Of the new groups, those
that run under a reservation (label `laboratory.cybericebox.com/reservation`) go first, the reservation with the lowest
satisfied share (used / reserved, memory, then CPU) first, then arrival; the unreserved groups follow in the order above. A
group that has waited in the queue longer than `scheduler.agingSeconds` (default `0`: aging is off; counted from when its
pods were last queued, so a resumed lab starts again from zero) is aged: the oldest aged group that waits only for room keeps
its placement on the empty nodes (beside its own running pods and the room stopped labs keep), and the other groups use only
the room not kept for it, so a stream of small groups cannot keep a big one out forever. One group at a time; the room is
free again once it starts, or once it waits for anything but room (quota, images, `DoesNotFitNow`). Only lab groups age and
are held back: the VPN and gateway pods of LabGroups are placed first and may use any room, so a new team always gets its
network. A group still waiting for its `deploy-after` groups never keeps room; once they are complete it ages by its arrival.
Aging is off by default: the room kept for the aged group is held against every other group of every tenant, without a time
limit, so on a node full of labs that run for a whole event one group that does not fit would stop all new work. Turn it on
once the reservation scopes the aged room (all work runs under reservations).

**Reservations.** A `Reservation` (cluster-scoped, `kubectl get res`) claims CPU and memory for a tenant from `spec.from` to
`spec.to`. A Lab or LabGroup with the label `laboratory.cybericebox.com/reservation=<name>` starts only if that reservation
exists for its own tenant (else it waits with `ReservationMissing`), its window is open (`ReservationNotActive`), and the
requests of the reservation's pods already out plus the whole group stay within `spec.resources` (`ReservationFull`). All
labs of a deploy group must carry the same label (or none): a group whose labs disagree waits whole with `ReservationMissing`
("objects of the group belong to different reservations"); its pods already out still count under their own label. A
reservation with a resource other than `cpu` and `memory`, or with `cpu` or `memory` missing, zero or negative, reserves
nothing. Pods already out always count and are never stopped, also when the reservation is made smaller than them. What an
open reservation has not used yet is kept on the nodes on every pass, the emptiest node first and with its CPU to memory
ratio: unreserved groups, the groups of other reservations and the aged group never use that room (a LabGroup's VPN and gateway
without the reservation neither); the reservation's own groups use it first. When the nodes cannot hold all of it, the
reservations whose groups come first in the fair order are kept first. Unreserved work (no label, e.g. the `default` tenant)
runs as before, in the room no open reservation keeps. The scheduler writes `status.used` (the requests of the reservation's
pods out, of its own tenant) and `status.groups` (the groups with pods out) at the same limited rate as the queue status, and
`status.usedAt`, when it counted them (refreshed every 30 s while the reservation is open, also when nothing changed; these
heartbeats have a small budget of their own per pass, the oldest first). A label that is there but empty names no
reservation: such a Lab or LabGroup waits with `ReservationMissing` ("the reservation label is empty"), never runs as
unreserved work and is never taken by the cleanup below.
Without the Reservation CRD (an upgrade that did not apply `crds/`) the operator still starts and keeps running: the scheduler
logs one warning and runs as if there were no reservations (unreserved labs start, labelled ones wait with
`ReservationMissing`), and the operator starts without the Reservation controller (one line in its log at start). Labelled
work keeps waiting with `ReservationMissing` also after `kubectl apply` of the CRDs, since no window would end without the
controller: restart the operator to get it.

**A Reservation deleted by hand.** A Reservation that is deleted (by hand or by the backend) instead of ending never reaches
its end, so the scheduler takes care of what ran under it: a Lab or LabGroup whose reservation label names a Reservation that
does not exist is never admitted (`ReservationMissing`), and one that has pods out already (a Lab also when stopped) gets the
notice of an ended reservation (`reservations.endingNoticeSeconds`, at least a minute, counted from when the scheduler first
saw it so, with a Warning event `ReservationGone`) and is then deleted. The scheduler must have seen it so on every pass of
that notice: a restart or a gap in the passes starts the notice again, and a Reservation that comes back calls it off. Before
the deletion the Reservation (it must still be gone) and the object (the same UID, the same label) are read past the cache,
and the object goes with its UID and resourceVersion as precondition; what is not deleted is tried again 30 s later. A
LabGroup whose namespace holds anything but labs of its own tenant under the same gone reservation is kept. Labs of the gone
name that never ran only wait. Without the Reservation CRD nothing is taken (the list then says nothing about what exists),
and with `scheduler.enabled=false` nothing either. Deleting the Reservation CRD deletes every Reservation with it. While the
CRD is absent nothing is deleted and no notice runs: the scheduler asks the API server's discovery whether the kind is served
before a notice starts and before any deletion, and reads the UID of the CRD (`get` on that one CRD). Reinstalling the CRD
does not bring the reservations back: from then on the labs under the missing names get a full notice and are deleted unless
the backend sends their reservations again within it (`reservations.endingNoticeSeconds`). A CRD deleted and applied again
between two passes is caught by its new UID: the notice given under the old one deletes nothing and starts again. The label alone decides: a running lab that gets the label of a
reservation that does not exist (a wrong label set by hand) is deleted after the notice, whatever its tenant.

**End of a reservation.** The operator moves `status.phase` with the clock: `Pending` before `spec.from`, `Active`, `Ending`
from `spec.to` minus the notice (chart `reservations.endingNoticeSeconds`, default `300`; condition `Ending=True`,
`status.noticeAt` = when the notice was given), `Ended` at `spec.to`. At the end every LabGroup and Lab of the reservation's
tenant with its label is deleted in one pass; labs of other reservations, unlabelled ones and other tenants' objects stay, and
a LabGroup of the reservation that still holds such labs is kept until they are gone (deleting it would drain them). Moving
`spec.to` past the notice calls the end off (`Ending=False`, reason `Extended`); moving `spec.to` into the past ends the
reservation at once. The end is written to the status (with the version read as precondition) before anything is deleted,
and later passes check it on the API server, so an extension the operator's cache does not hold yet never loses groups. An end
that passed while the operator was down is processed when it starts; for 10 minutes after `spec.to` the operator looks again
every minute (objects it did not see at the end go too). When the tenant of a reservation is gone (checked on the API server),
the reservation ends one notice after that is seen, at least one minute (or at `spec.to` if sooner, reason `TenantGone`), and
stays ended (an admin who resets the status by hand while a tenant of that name exists reopens it). The condition
`WithinAmount` says whether `status.used` fits `spec.resources`; its message keeps the generation and amount of the last fit
(`last fit: generation=G cpu=Cm memory=M`). When the backend made the reservation smaller than what runs (a newer generation,
and the amount lower than at the last fit in a resource that is over), it gets `Exceeded=True` with the deletion time; still
so one notice later (at least one minute, checked on the API server, and with `status.usedAt` younger than a minute: else
the deletion waits and the message says "usage not fresh"; when the server drops `status.usedAt`, an outdated Reservation
CRD, it says to apply the chart CRDs), the groups created more than 10 s before that notice are deleted
once, the reservation stays open, `Exceeded` turns False (`GroupsDeleted`) and the current amount becomes the
new baseline, so only a further shrink can delete again. A raise that brings the usage within the amount, or the usage
dropping within it, cancels it (a raise that is still short keeps the notice). Usage over the amount for any other reason
(device defaults changed, a Lab edited, a label moved: the scheduler recounts what runs; also usage that was already over the
last fitting amount before a shrink), or with an `Invalid` spec, only sets `OverAmount=True` and never deletes. With `scheduler.enabled=false` the usage conditions are off.
An ended reservation is deleted a day after its end. Resources that reserve nothing get the condition `Invalid=True`; the phase
still follows the clock.

**Capacity shortfall and unreserved work.** On every pass (with `scheduler.resourceCheck` on) the scheduler places the active
and future reservations on the empty lab nodes the way it keeps their room (emptiest node first, CPU to memory ratio kept), for
every stretch of time in which the same ones overlap, and adds what the active ones find no room for on the nodes now. When
either is short, every tenant with an active or future reservation gets `CapacityShortfall=True` (reason
`ReservationsDoNotFit`; the message has the peak, the room on the nodes and what is short); it turns False
(`ReservationsFit`) when they fit, and the metric `laboratory_reservation_shortfall{resource="cpu"|"memory"}` (cores, bytes) has
the same number. A warning only: nothing of a reserved tenant is stopped for it. The condition is written with the version read
as precondition, so the agent's `status.reserved` and `status.used` are never overwritten (and the agent's write conflicts
instead of erasing it). When the active reservations find no room now because unreserved work holds it (Labs and LabGroups
without the reservation label, e.g. the `default` tenant), every unreserved Lab and LabGroup of each tenant whose work holds that
room (without it the shortfall would be smaller) gets the annotation `laboratory.cybericebox.com/evict-at` (now plus
`reservations.endingNoticeSeconds`, at least a minute) and a Warning event. The cluster cannot know which of them matter, so all
of the tenant's unreserved objects are marked, stopped labs too. The annotation is removed as soon as the shortfall clears (or
the tenant's work no longer holds the room; a Normal event `UnreservedEvictionCancelled` says so). A mark alone never deletes:
the scheduler must also have seen the object as a marked target on every pass for one full notice. After a restart, a stopped
scheduler or passes where the capacity was unknown, a mark found with less than a full notice left is given again (now plus
the notice, with a new event), so the shortfall of the moment always gets its full notice. At its time the scheduler reads the
cluster again past its cache, and deletes in one pass, each with its UID and resourceVersion as precondition, the marked
objects whose tenant still holds the room and that are still unreserved; what is not deleted is tried again 30 s later. A
tenant counts as holding the room only if removing exactly what the cleanup would take of it (not a LabGroup it keeps, see
below) makes the shortfall smaller.
Objects with a reservation label (an empty one too) are never touched, and a LabGroup whose namespace holds a reserved lab or
another tenant's lab is kept (deleting it would drain that lab); its unreserved labs are deleted. A lab node that is NotReady
or cordoned has no room for the reservations: a node down longer than the notice (a reboot, an upgrade) can therefore have the
unreserved work on the other nodes deleted, as spec item 19 says (unreserved work has no guarantee). The agent writes only its
own tenant status fields (`reserved`, `used`, `observedAt`, a merge patch), so it never conflicts with the condition.

**Platform reserve.** CPU and memory that user labs can never consume, so the platform itself always has room.
It is kept on every schedulable node: an optional absolute reserve (`scheduler.platformReserveCpu`,
`scheduler.platformReserveMemory`, `"0"` = none) comes off the node first, and `scheduler.platformReservePercent` (10) of the
rest. It is applied after the kubelet's own reserve (a node's allocatable is already net of kube-reserved,
system-reserved and eviction thresholds), and the requests of every other pod scheduled on the node come off as well:
DaemonSets, the proxy (Deployment or DaemonSet mode alike) and system pods, not only lab pods.

**Failed pods.** A dispatched pod that is not Ready after `scheduler.startupTimeout` (5m), or that restarted
`scheduler.restartThreshold` times (5), is declared failed: its slot is freed, the group still completes,
nothing else is rolled back, and the device gets a warning: `Device.status.scheduling.failure` and, on the
Lab, `status.devices[].failure`, with the reason (`ImagePull`, `CrashLoop`, `Unschedulable`,
`StartupTimeout`, `PodNotCreated`, `DoesNotFit`, `TenantQuotaNeverFits`), the last error the node reported and the restart count. If the pod becomes
Ready later it is Started and the warning clears. A snapshot-backed device whose pod ended after it had started
is recreated at once, with no slot, as without the scheduler.

**Device resources and QoS.** Memory: request = limit (the limit wins, then the request, then `limits.device.defaultMemory`, 256Mi).
CPU may burst: the container requests `cpuRequest` (else `cpuLimit`, else `limits.device.defaultCpu`, 100m) and is limited to `cpuLimit` (else
the request), never below the request. Both are clamped to `limits.device.maxCpu`. A device with only a limit behaves as before (request = limit), one
with only a request has limit = request. The pod is therefore Burstable, not Guaranteed (the VPN and gateway pods stay Guaranteed). Everything that
plans counts the REQUEST: the scheduler, `SpecTotals`/`CheckSpec`, the group caps, the tenant quota and the reservation fit and budget; the CPU limit above
the request is a burst that nothing reserves (a 15m/60m device consumes 15m). The resources are applied when a device is created; running devices are not
changed. Each lab group namespace has one PodDisruptionBudget `lab-group` (`minAvailable: 2147483647`, so no eviction is ever allowed; not `maxUnavailable: 0`, which makes the disruption controller ask for the scale of a Device and warn "does not implement the scale subresource" on every sync; all pods of
the namespace), so node drains and the autoscaler do not evict running labs (see "Maintenance of a node" below).

**Packing reserve (hidden).** `scheduler.packingReservePercent` (15, 0-49) is the part of every lab node that is kept
unused, because nodes do not share memory and devices leave gaps between them, so the last part of a node can never be packed
full. It is taken **per node**, from what is free there after the platform reserve and the requests of the non-lab pods, by
the operator and the agent alike: the operator admits gangs only into the room of each node net of it (the placement
simulation above), and the agent reports `GetCapacity` and the features' tenant quota net of it: the smaller of the tenant's
quota and the real room of the lab nodes (a tenant without a quota is told the real room), each less its reserve.
`scheduler.packingReserveCpu` / `packingReserveMemory` (absolute quantities, `"0"` = none) replace the percentage for that
resource on every node; the agent takes that fixed amount once off a tenant's quota, which is a cluster-wide number, so with
several lab nodes the quota it reports is a little high. A tenant never sees the reserve or the nodes; the quota the operator
enforces is unchanged. The platform adds no buffer of its own. 15 % is the default and stays so for now; the value is
revisited from the load-test measurements (what the nodes really pack), in both roles at once.

**Bin-packing scheduler.** Lab pods (devices, VPN, gateway) are placed by a **second kube-scheduler** with one profile,
`laboratory-binpack` (chart `labScheduler.*`): `NodeResourcesFit` with `scoringStrategy: MostAllocated` (weight
`labScheduler.fitWeight`, 3) and the spreading `NodeResourcesBalancedAllocation` score off, so pods fill one node after
another instead of spreading and no hole is left everywhere. The operator puts `schedulerName` into the pods it creates
(`LAB_SCHEDULER_NAME`; the VPN and gateway Deployments of groups that already exist keep what they have). System pods keep the
cluster's scheduler. A second instance is the portable way (the control plane's own scheduler configuration, k0s included, is
not reachable from a chart); it runs in the release namespace with a lease of its own, the cluster's `system:kube-scheduler` and
`system:volume-scheduler` roles, and the image `registry.k8s.io/kube-scheduler` at the cluster's own version (override
`labScheduler.image` for an air-gapped registry). `labScheduler.enabled: false` leaves lab pods to the default scheduler. If the
lab scheduler is down, new lab pods stay Pending until it is back (running labs are not affected).

**Placement of a group.** Pod placement is the lab scheduler's (or the default one's), with soft preferences only (never required, so a full
node never blocks a lab and no node is added for them): a device pod prefers the node of another device of the same lab (weight 100: a
lab's traffic stays node-local), then a node that runs any pod of the same group (weight 50); the VPN and gateway pods prefer a node
with a lab of the group (weight 100), then a node with any pod of the group (weight 50; set when their Deployment is made, so groups
that exist keep what they have). The lab scheduler scores these preferences with `labScheduler.affinityWeight` (12), above
3 x `fitWeight`, so among the nodes that run the best match wins and the fuller node (MostAllocated) only breaks a tie. A new node
comes from the autoscaler only when a pod fits no running node. Nothing guarantees one node per group or per lab: a lab with a
fixed-speed wire that must stay whole needs a field of the Lab API and is not built yet.

**Device profiles (container, microVM).** A device has a profile (`devices[].profile`, empty = container). A microVM device is the same pod with
`runtimeClassName` set to the chart's RuntimeClass (`microvm.*`: Kata Containers with Cloud Hypervisor, `overhead.podFixed` 50m / 120Mi as a first guess),
and runs only on nodes labelled `cybericebox.com/profile-microvm=true` and `cybericebox.com/runtime-kata-clh=true` (infrastructure installs Kata on
`/dev/kvm` nodes and labels them). `microvm.enabled` is off by default; `profileLabels.enabled` (off) makes container devices and the VPN and
gateway pods select `cybericebox.com/profile-container=true`, for clusters with nodes meant for microVMs only: turn it on after every container node
carries the label. The operator adds the overhead to the pod's need in the placement simulation and to the reservation check, and places a profile
only in a room that runs it; `scaleUpProfiles` tells which profiles the autoscaler node groups can add. The agent reports every offered profile
(running now, after scale-up, overhead) in `GetCapacity.node_profiles` and refuses a lab with `PROFILE_UNSUPPORTED` / `PROFILE_UNAVAILABLE`. The guest
kernel is built by `.github/workflows/guest-kernel.yml` from `kernel/microvm/cybericebox.fragment`. A microVM pod sets no `hostUsers: false` and no TUN resource.

**The vm profile (full virtual machine).** `vm.enabled` (off by default) offers `profile: vm`: the pod of the device is an ordinary pod whose one container is the
launcher image `vm.launcherImage` (QEMU, `/vm run`), pulled through the image cache and pinned like the node-agent image. The disk is not delivered by
the node-agent: it ships inside the device's own OCI image (the qcow2 files and the file `top`, which names the qcow2 to boot, at the root of the image) and is mounted read-only at
`/disk` as a Kubernetes image volume (Kubernetes 1.35, containerd 2.1 or newer). The team's writes go to an overlay on an emptyDir (the device's
`vm.diskSizeGi`, else `vm.defaultDiskSizeGi`, plus 1 GiB), kept over container restarts and guest reboots and lost with the pod. The guest gets the device's
`cpuLimit` (rounded up) and `memoryLimit`, else `vm.defaultCPUs` and `vm.defaultMemory`; the pod requests and limits that plus `vm.overhead`, and the
scheduler, the quotas and the reservations count the overhead too. The pod asks for the extended resources `devices.cybericebox.com/kvm` and
`cybericebox.com/tun` (both from the node-agent's device plugin), carries only the capability NET_ADMIN, has no RuntimeClass and no user namespace, and
runs only on nodes labelled `cybericebox.com/profile-vm=true` (the node-agent sets it where `/dev/kvm` exists on an amd64 node). The pod is Ready when
QEMU runs the guest (`/vm ready`). `console0` of a vm device is `native: {kind: vm-serial}`, the guest's first serial port, served by QEMU as TCP 5000 of the
pod's loopback and bridged by the port keeper. `vm.allowTCG` lets a guest run without KVM (tests only). The guest agent that the disk image must carry (Linux binary and systemd unit, Windows binary and service) is shipped as the file-only image `cybericebox/laboratory-guestagent` (same tag as the other images); `/guestagent/INSTALL.md` in it describes the install.

**What a guest is told at boot.** The launcher attaches a cloud-init NoCloud seed (a read-only disk labelled `cidata`, built per launch in the memory volume) to every guest. It carries the host name (the device name), the addresses of the interfaces that have one (static or `dhcp-preset`; the guest's interfaces are named as the lab interfaces), and, for a **linux** guest, the variables of the device (`/etc/cybericebox/device.env`) and its bootstrap list (files, and the script run once under its time limit). The instance id is the UID of the Device, so a guest restored from its saved state does not run its first boot again. A **Windows** guest gets its host name from the seed (cloudbase-init) and its addresses from the guest agent command `cib-set-network`, which the launcher sends once the agent answers (up to 30 minutes after the start); a Windows device takes no variables and no bootstrap, and the agent refuses a list for it. A bootstrap of a vm has one attempt and reports no phase: the Device stays without `status.bootstrap`. Recipes for the Ubuntu and Windows Server disk images are in `hack/vm-images` (`mise run vm-image:ubuntu`, `vm-image:windows`).

**Mutable labs (contract 3.5).** A lab that runs can be edited through the agent: `AddDevices` (devices, connections and console cables of a spec fragment, with
their variables and bootstrap lists), `RemoveDevices` (the device with its connections and cables; the variables of the device are removed), `ReplaceDevices`
(the same name from a new template: the old device is deleted and a fresh one is made from the base image, its snapshots are not kept), `StopDevices` and
`StartDevices` (the pod goes, a device with state persistence is first captured with the required capture of a lab stop - container and vm alike, the pod is deleted when the capture is committed, within 90 s (`Device` operation `device-stop/<pod>`); a capture that fails or is not done in time is told by the event `StopCaptureFailed` and the device stops anyway, with only its exit snapshot - and starts from it again; the lab is ready without a stopped device
and it holds no room in the reservation). The agent checks an edit as `CreateLabs` checks a lab (limits, images, profiles, console rules, the graph of the lab, the
room left in the lab's reservation: `RESERVATION_FULL`) and only then writes `Lab.spec`; the operator does the work: it creates what is new, deletes what is gone,
and makes a device again when its template changed (it records the hash of the template on the Device). A switched-off device is not sent by the scheduler: it holds no start slot and no room, does not fail for having no pod, and a deploy
group that waits for its group does not wait for it. One that was never Ready goes through the queue when it is switched on. Its connections cannot be wired meanwhile; neither their switches nor the lab wait for them. Images of added devices are pinned like the first ones, and
the digests a lab already has stay. A stopped, retired or deleted lab is not edited. A device cannot be removed while a check of the lab is about it. Registry
credentials of a lab are not changed by an edit: a new private image must be pullable with the credentials of the lab or of its tenant.

**Maintenance of a node.** The `lab-group` budget blocks every voluntary eviction in a group namespace, the VPN and gateway pods included, so
`kubectl drain`, an autopilot upgrade or the autoscaler's scale-down wait on a node that still has lab pods. That is intended: a running lab is
never cut for maintenance (a cluster autoscaler too: lab pods also carry `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"`,
see "Maximum capacity and node autoscaling"). The flow is:

1. `kubectl cordon <node>`: new lab pods go elsewhere (the operator's scheduler skips unschedulable nodes). Running labs are not touched.
2. Wait until the labs on the node end: `kubectl get pods -A -o wide --field-selector spec.nodeName=<node>` (lab pods carry the label
   `laboratory.cybericebox.com/lab`; a VPN or gateway pod stays as long as its group has a lab on the node, so wait for the group).
3. `kubectl drain <node> --ignore-daemonsets --delete-emptydir-data` once only platform pods and DaemonSet pods are left; do the work; `kubectl uncordon <node>`.

To empty a node before the labs end, an operator can accept the cut explicitly: suspend the group (`LabGroup.spec.suspended: true`, devices stop, snapshot-backed
ones take an exit snapshot), or delete the pod with `kubectl delete pod`, which bypasses the budget (eviction goes through it, deletion does not). A node
that is lost (not drained) is handled by "Node loss" in "Device state persistence".

**Status.** `Lab.status.scheduling` and `LabGroup.status.scheduling` show the place in the queue:

```bash
kubectl get labs -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,PHASE:.status.phase,GROUP:.status.scheduling.group,POS:.status.scheduling.position,OF:.status.scheduling.length,WHY:.status.scheduling.reason,PENDING:.status.scheduling.pending
```

`group` is the deploy group, `position` the place among the objects that still have pods to dispatch
(0 when all are dispatched), `length` their number, `reason` why the next pod waits (`InFlightLimit`,
`WaitingForGroup` with `message` "waiting for group X", `WaitingForTurn`, `PreparingImages`, `TenantQuota`,
`InsufficientResources`, `DoesNotFitNow`, `NoSchedulableNodes`, `Withdrawn`; and `NodeStarting` when every pod is sent and
some wait for a node, see "Maximum capacity and node autoscaling"), `pods`/`pending` the pod counts. A Lab is in phase `Queued`
while none of its pods has been dispatched. The position is refreshed at a limited rate (at most 50 writes per
2 s tick, one per object per 10 s), so in a long queue it lags by a few seconds. Each pod's own state is
`Device.status.scheduling` (`Queued`, `Starting`, `Started`, `Failed`) and, for a group, `LabGroup.status.pods`.

**A worked example.** Window `maxPods: 2`. Three groups and an independent lab: lab `a` (group `g1`, devices
`web`, `db`), lab `b` (group `g2`, `deploy-after: g1`, device `web`), lab `c` (group `g3`, device `web`), lab
`i` (no group, device `web`).

1. All four labs and five devices are created and queued (`Queued`). Group `g1` is first: `a-web` and `a-db`
   take the two slots. `b`, `c`, `i` wait; `b` says `waiting for group g1`.
2. `a-db` is Ready (`Started`): a slot is free. `g1` has no pod left to dispatch, but `g2` waits for `g1`, so
   the next group, `g3`, starts: `c-web` is dispatched. `i` still waits: independent labs go after all grouped
   work that can start.
3. `a-web` and `c-web` are Ready: `g1` is complete, so `b-web` (`g2`) is dispatched, then `i-web`.
4. `b-web` never gets Ready: after 5 minutes it is declared `Failed` (reason `StartupTimeout`, or `ImagePull`
   with the pull error). Its slot is free, `g2` is complete, and the lab shows the warning in
   `status.devices[].failure`.
5. If `b-web` becomes Ready later after all, it is `Started` and the warning clears; nothing else changes.

**Values** (chart `scheduler.*`):

| Value | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` starts every pod as soon as its object is created |
| `maxPods` | `20` | pods starting at once; `0` = no limit |
| `startupTimeout` | `5m` | a pod not Ready after this is declared failed |
| `restartThreshold` | `5` | restarts after which a pod that is not Ready is declared failed |
| `platformReservePercent` | `10` | platform reserve: share of the schedulable CPU and memory (0-99) user labs never consume |
| `platformReserveCpu` / `platformReserveMemory` | `"0"` / `"0"` | absolute platform reserve of every schedulable node (quantities) |
| `packingReservePercent` | `15` | hidden packing reserve of every lab node (0-49): the operator admits and the agent reports net of it |
| `packingReserveCpu` / `packingReserveMemory` | `"0"` / `"0"` | absolute packing reserve of every lab node; replaces the percentage for that resource when not `"0"` |
| `labScheduler.enabled` | `true` | a second kube-scheduler with the bin-packing profile for lab pods (see "Bin-packing scheduler") |
| `resourceCheck` | `true` | `false` skips the free-resource check |
| `agingSeconds` | `0` | a group waiting longer than this has the room it needs kept for it (the oldest one only); `0` = no aging (the default: enable once reservations scope the aged room) |
| `prepull.enabled` | `true` | prepull the images of a group |
| `prepull.timeout` | `5m` | dispatch goes on after this long |

`reservations.endingNoticeSeconds` (default `300`, `0` = no notice): the Ending condition comes this long before the end of a
reservation.

The operator needs `get/list/watch` on nodes; the chart's ClusterRole has them.

## Metrics (where the launch time goes)

Three endpoints, all off by default, plain HTTP at `/metrics`, no authentication (keep them inside the cluster):

| Component | Chart values | Port |
|---|---|---|
| Operator | `operator.metrics.enabled`, `.port`, `.scrapeAnnotations` | 8080 |
| Node-agent (host network: open on the node's address, restrict it with the node firewall) | `nodeAgent.metrics.*` | 9442 |
| Agent | `agent.metrics.*` (with `agent.networkPolicy.enabled` the port is opened to the cluster, never to the world) | 9443 |

`scrapeAnnotations: true` puts `prometheus.io/scrape`, `prometheus.io/port` and `prometheus.io/path` on the pod, for a Prometheus that finds
pods by annotation; no ServiceMonitor is needed. No metric has a lab, pod, device, namespace or group name as a label; the labels are the
fixed stages, results and lock names listed here.

**Operator** (besides the Go and process metrics and controller-runtime's own: `workqueue_depth`, `workqueue_adds_total`,
`workqueue_queue_duration_seconds`, `workqueue_work_duration_seconds`, `controller_runtime_reconcile_time_seconds`,
`controller_runtime_reconcile_total`, `controller_runtime_reconcile_errors_total`, `controller_runtime_active_workers` and
`controller_runtime_max_concurrent_reconciles`, all with a `controller` label: lab, device, connection, labgroup...):
- `laboratory_device_launch_stage_seconds{stage}` histogram, once per device when it is Started. Stages, in order: `queue_wait` (queued ->
  dispatched), `pod_create`, `schedule` (-> PodScheduled), `sandbox` (-> PodReadyToStartContainers, Kubernetes 1.29 and later: sandbox and CNI),
  `init` (-> Initialized: the init containers, so their image pulls), `containers` (-> ContainersReady: the device image pull and start),
  `ready_probe` (-> Ready), `device_ready` (pod Ready -> the scheduler saw the Device Ready), and `total` (dispatched -> Device Ready). The
  pull of the device image is inside `containers` (the kubelet does not time it); `laboratory_image_pull_seconds` below times the prepull.
- `laboratory_lab_ready_seconds` histogram: a Lab's Ready condition went False (first reconcile, or a restart) -> every device and connection Ready.
- Scheduler: `laboratory_scheduler_slots_max`, `_slots_used`, `_queued_pods`, `_queued_objects`, `_queued_deploy_groups` (gauges),
  `_prepull_in_progress` (gauge), `_dispatched_pods_total`, `_tick_seconds`, and `laboratory_scheduler_prepull_wait_seconds{outcome}`
  (done, partial, timeout): how long a prepull barrier held a group.
- Digest pinning: `laboratory_image_pin_lookups_total{result}` (hit, pending, miss), `laboratory_image_pin_resolve_seconds{result}`
  (ok, error) and `laboratory_image_pin_pending` (resolutions running or queued).

**Node-agent**: `laboratory_nodeagent_setup_networks_seconds{result}` (one CNI ADD), `laboratory_nodeagent_wire_interface_seconds{result}` (one
interface, lock wait included), `laboratory_nodeagent_lock_wait_seconds{lock}`, `laboratory_nodeagent_lock_hold_seconds{lock,holder}` (the
node's wiring lock `veth`, and the function that held it), `laboratory_image_pull_seconds{result}` (present, pulled, error: one image of a
prepull) and the existing `laboratory_nodeagent_vni_orphans_*`.

**Agent**: `laboratory_agent_create_lab_seconds{state}` (one lab of a CreateLabs call, the group lock wait included),
`laboratory_agent_group_lock_wait_seconds`, and the pinning metrics above.

## Operator concurrency and API rate

The operator reconciles several labs, groups, devices and connections at the same time: `operator.workers.lab` (8), `operator.workers.group` (4),
`operator.workers.device` (16) and `operator.workers.connection` (8), each 1 to 64. An object is never worked on by two workers at once; the routing
key of a LabGroup is claimed under a lock before it is published, so groups may be reconciled in parallel. The device codes of one namespace are drawn one lab after another, and the pools hand out indexes one at a time per process, so a
burst of labs does not race. All workers share the API client of the operator; raise the numbers in steps and watch the API server latency
and the operator CPU (the operator limit in `operator.resources`, 2 CPU and 512Mi by default, is a starting value: set it from the load run in AWS). The client-side rate limit of
the operator's API client is `operator.api.qps` and `operator.api.burst` (200 and 400).

## Maximum capacity and node autoscaling

The operator knows nothing about an autoscaler. It knows two capacities of the lab nodes:

- **Current**: the room for labs of the lab nodes that exist and are schedulable (Ready, not cordoned, `node-agent-ready`,
  taints tolerated). A node that boots, a node a cluster autoscaler removes (taint `ToBeDeletedByClusterAutoscaler`) and a
  NotReady node do not count.
- **Maximum**: a **budget** for the autoscaled lab nodes, the nodes with the label `cybericebox.com/node-group` (infra sets it
  when a node of an autoscaled group joins). `capacity.budget.cpu` / `memory` is what those nodes may give together at most,
  as infra renders it: **the number of nodes × (allocatable − the DaemonSets' requests)**, no percentage taken (for example
  3 × m7i.xlarge: `9885m` and `44757612Ki`). The operator takes its platform and packing percentages itself. The fixed nodes
  (the controller, any node without the label) count with their real room only. So:
  - maximum = the real room of the fixed nodes + the larger of the real room of the autoscaled nodes and the budget;
  - virtual room = the budget less what the autoscaled nodes that exist give, counted the same way as the budget: for every
    autoscaled node of the lab pool, cordoned, NotReady, booting and the ones the autoscaler removes included (the autoscaler
    counts them in its totals), its allocatable less its DaemonSet pods; per resource, never below zero. A cluster at its
    budget therefore has no virtual room, whatever platform pods run on the autoscaled nodes. The operator then keeps its
    platform reserve percent and packing reserve percent on the virtual room, as on a real node (the absolute per-node
    reserves are not taken: the number of nodes to come is not known).

  Without a budget (both values empty, the default) the maximum is the current capacity.

**Admission against the maximum.** The placement simulation of the scheduler has the real nodes first, then the virtual room
as one aggregate room: a group may span nodes, and the cluster autoscaler picks which nodes it adds (`least-waste`), so the
placement on the virtual room is only an admission estimate. A group that fits real and virtual room together is sent whole;
its pods beyond the real room stay `Pending` (`PodScheduled=False`), and a cluster autoscaler, if infra installed one, adds
nodes for them. On the next passes these pods hold the virtual room they wait on, so no more than the maximum is ever sent.
With no lab node at all the queue goes on while virtual room is left (scale from zero). `DoesNotFitNow` and the
`GroupTooLarge` event come only for a group beyond the maximum. While virtual room is left no pod is failed with
`DoesNotFit` (a single device is capped by `limits.device.*`, and every node type infra uses is larger); without it the
per-node rule above holds as before. `CapacityShortfall`, the cleanup of unreserved work (spec decisions 6 and 19) and the
agent's `GetCapacity` use the maximum too; the condition message says how much of the capacity is on nodes not yet present. A
percentage tenant quota (`50%`) is a share of the maximum: the allocatable of the nodes that exist plus what the budget still
allows. `GetCapacity` also reports `current_*`, the same capacity without the budget's room; while there is virtual room its
largest device is the device limit (`limits.device.maxCpu` / `maxMemory`) or the largest real node, whichever is larger.

**Waiting for a node.** A sent pod **waits for a node** only when a budget is set, it has no node, and either the operator's
own placement sent its group partly onto the virtual room (recorded at dispatch, `status.scheduling.onBudget`: whatever the
scheduler says about the nodes that exist, so also with no lab node at all or while the only new node boots), or the scheduler
says the nodes lack resources a new node brings (`PodScheduled=False` with `Insufficient cpu`, `Insufficient memory` or `Too
many pods`). The placement is decided per group: when a group is placed partly on the real room and partly on the virtual room,
every pod of it is on the budget, so a pod of it that got the real room but still has no node (for any reason, a taint
included) also waits, and the group is withdrawn at the node timeout. A pod that no node of any autoscaled group can take (a
node selector or a taint no node template has) is withdrawn and queued again with its group at every node timeout, with the
scheduler's message, instead of failing: the scheduler cannot tell it from a node that is still coming. An
object whose pods are all sent and some wait so shows `status.scheduling.reason: NodeStarting` ("n pods wait for a node since
T") and gets one Normal event `NodeStarting`; the gauge `laboratory_pods_waiting_for_node` counts such pods. Such a pod holds
**no in-flight slot** (it pulls and runs nothing yet), so a group larger than `scheduler.maxPods` goes out whole within a few
passes and the autoscaler sees all of its demand at once; the budget still bounds it. The startup timeout does not fail it;
once it has a node, `scheduler.startupTimeout` counts from the moment it got the node. Any other pod without a node (no
budget, or a taint, a node selector, `cybericebox.com/tun`, a scheduler error) is failed after `scheduler.startupTimeout` as
before, reason `Unschedulable` with what the scheduler said.

**Gang commit.** A group must start as one commit. When a sent pod of a group still waits for a node (above)
`capacity.nodeTimeoutSeconds` (900) after the commit's last dispatch, the whole commit is withdrawn: every pod record goes back
to `Queued`, and the operator deletes every pod the commit made, the running (Ready) ones too. Its room, tenant quota and reservation
usage are free at once. The group keeps its place in the order and waits `Withdrawn` ("not every pod got a node within 15m0s;
withdrawn (attempt n), retry at T; the scheduler said: ..."; every record keeps that in `status.scheduling.schedulerMessage`)
for 1, 2, 4, 8 ... minutes, at most the node timeout, then it is sent again; retries do
not end. Each withdrawal gives a Warning event `Withdrawn` and counts in `laboratory_gang_withdrawals_total`. After three
withdrawals in a row the tenant gets the condition `GroupsWithdrawnRepeatedly` naming the groups, so the admin sees a stuck
group; it goes once the group starts. A pod that got a node and then fails (image pull, crash loop) keeps the per-pod rules
above, so a broken image never loops its group. A Ready pod never makes its group due, and a pod that was Ready once and lost
its node later is never withdrawn; but a Ready pod of a commit that is withdrawn goes with it. A commit is what was sent within
one node timeout of the earliest waiting pod: a lab that joins its deploy group later neither joins it nor moves its deadline,
and labs of the group sent long before are left alone.

Before it deletes a withdrawn pod the operator keeps the native identity the node-agent reported for it in the device's
`status.runtimeInventory`, as a lab stop does, so a later stop of the lab waits for its release. A withdrawn device that left
no such identity (its pod never got a node) holds a lab stop back at most 2 minutes; the stop then goes on and the Lab gets the
condition `WithdrawnRuntimeUnverified` naming the devices. A group stop ignores the `Queued` records of its stopped labs
(withdrawn, or stopped before their turn): they are never dispatched and hold nothing.

Without a budget no pod ever waits for a node, so no group is withdrawn: the behaviour is that of the scheduler before the
budget (a pod without a node fails `Unschedulable` after `scheduler.startupTimeout`).

**Breaker.** After a withdrawal, new groups go on the current nodes only (no virtual room) until a lab node becomes schedulable
that was not schedulable at the withdrawal, or one node timeout passes. A group that needs virtual room waits
`InsufficientResources` meanwhile. The gauge `laboratory_capacity_breaker` is `1` and the `CapacityShortfall` message adds "no
new lab node came within 15m0s: admission uses the current nodes only". The breaker only keeps new groups off the virtual
room: the reservations, the shortfall and the cleanup of unreserved work still count the maximum, so a temporary breaker never
evicts unreserved work, and the agent keeps reporting the maximum. The rest of a group that already has pods out may still be
placed on the virtual room. The breaker lives in the operator's memory: a restart forgets it, which allows one more try.

**What a cluster autoscaler must have** (infra installs it; the laboratory chart has no autoscaler code or values):

- a node template that matches the lab pods, or it never adds a node for them. On AWS, with scale from zero, these tags on
  each lab autoscaling group (the node labels and taint themselves are set at join):
  - `k8s.io/cluster-autoscaler/node-template/label/laboratory.cybericebox.com/node-agent-ready` = `true` (lab pods select it;
    the node-agent sets it on the node once it runs);
  - `k8s.io/cluster-autoscaler/node-template/label/cybericebox.com/lab` = `true` and
    `k8s.io/cluster-autoscaler/node-template/label/cybericebox.com/node-group` = `<group name>`;
  - `k8s.io/cluster-autoscaler/node-template/taint/cybericebox.com/lab` = `true:NoSchedule`;
  - `k8s.io/cluster-autoscaler/node-template/resources/cybericebox.com/tun` = the node-agent's TUN slots
    (`nodeAgent.devicePlugin.tunSlots`, default `1000`): pods of the TUN profile request `cybericebox.com/tun: 1`, the only
    extended resource lab pods request, which the node-agent's device plugin advertises only once the node runs;
  - the node's allocatable `ephemeral-storage`, if the autoscaler does not take it from the launch template
    (`k8s.io/cluster-autoscaler/node-template/resources/ephemeral-storage`): device pods request
    `devices.security.ephemeralStorage` (2Gi) each;
- `--max-node-provision-time` below the node timeout (12m for 15m), so it gives up before the operator withdraws;
- scale-down through the `lab-group` PodDisruptionBudget: lab pods carry `cluster-autoscaler.kubernetes.io/safe-to-evict:
  "false"` (VPN and gateway pods of a group that already runs get it with their next template change), so only empty nodes
  go;
- if it ignores pods of the `laboratory-binpack` scheduler, `--bypassed-scheduler-names=laboratory-binpack`.

**Before enabling the budget, apply the chart's CRDs** (`kubectl apply --server-side -f charts/laboratory/crds/`; `helm
upgrade` never updates `crds/`). The gang commit writes `withdrawals`, `retryAfter`, `onBudget` and `schedulerMessage` into the scheduling
records of Devices and LabGroups; an older CRD prunes them, and a withdrawal then deletes nothing and holds nothing back. The
operator checks this at start: with a budget and an older CRD it runs without the budget (as if `capacity.budget` were empty),
logs an error and gives a Warning event `CapacityBudgetDisabled` on the Device CRD; the agent makes the same check and then
advertises no budget either, so tenants never plan against a budget the operator does not use. A read of the CRDs that fails
for a passing reason is retried for about 30 s; only a missing field, a missing CRD or a refused read turns the budget off.
Apply the CRDs and restart the operator and the agent.

**Infra and the budget must count the same DaemonSets.** The operator compares the budget with the autoscaled nodes'
allocatable less the requests of the DaemonSet pods that run on them (node-agent, Cilium, kube-proxy and any other). Infra
must compute the budget from the same DaemonSets with the same chart values, and render it again when their requests change
(a new node-agent or Cilium size): otherwise the virtual room drifts by the number of nodes times the difference. Static and
mirror pods count in neither.

**Values** (chart `capacity.*`):

| Value | Default | Meaning |
|---|---|---|
| `budget.cpu` / `budget.memory` | `""` | room for labs the autoscaled nodes (label `cybericebox.com/node-group`) may give at most; both or neither; empty: no budget |
| `nodeTimeoutSeconds` | `900` | the gang commit: every sent pod of a group must have a node this long after the group's last dispatch |
| `placeholders.enabled` | `false` | hold the room of a Reservation with placeholder pods (below) |
| `placeholders.lead` | `10m` | how long before `spec.from` a reservation starts to hold its room: set it to the measured time a new lab node needs to join the cluster (`hack/stand` node join timing) plus a margin |
| `placeholders.block.memory` | `256Mi` | the memory of one placeholder; its CPU follows the cpu:memory ratio of the reservation |
| `placeholders.image.repository` / `tag` | `registry.k8s.io/pause` / `3.10` | the pause image the lab nodes pull directly (an exact tag); its registry is added to `registry.allowedRegistries` |

### Reservation placeholders

A Reservation says what a tenant will need; placeholders make it physically real, so that a node autoscaler adds the nodes **before** the
window opens. The laboratory stays autoscaler- and cloud-agnostic: a placeholder is a plain pod, and on a cluster without an autoscaler
it simply holds room that exists. (A cluster-autoscaler ProvisioningRequest was rejected: it works with that autoscaler only, a pod
template times a count does not fit real lab pods, and the booking expires.)

- **When.** From `spec.from - placeholders.lead` the reservation is *holding*: the other gangs stay off its room (as they do during the
  window). Nothing is admitted and nothing is evicted before `from` (the admission gate and the shortfall stay on the active window).
- **Pods.** Bare pods named `ph-<reservation>-<random>` in the release namespace, label `laboratory.cybericebox.com/placeholder=<reservation>`
  and no lab label, owned by the Reservation (garbage collected with it), the lab scheduler (`laboratory-binpack`), the lab node selector and
  tolerations, class `laboratory-reservation`, `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"`, `terminationGracePeriodSeconds: 0`,
  requests = limits of one block (Guaranteed), no service account token, non-root, read-only root file system, all capabilities dropped,
  seccomp RuntimeDefault. The image is pulled directly (not through the image cache: the registry gate serves the pods of lab and group
  namespaces only); set `placeholders.image` to the sandbox image of your nodes and nothing is pulled.
- **Count.** Before the window `ceil(unused / block)`, inside it `floor(unused / block)`, never more than the count of the moment
  before (`status.placeholders.desired` is the memory): a withdrawn gang gives its room back to the reservation but no placeholder comes back,
  so nothing flaps. `unused` is the amount less what the reservation has taken (dispatched pods, gangs admitted now).
- **Pod slots.** A node runs at most `allocatable.pods` pods (kubelet `max-pods`: 110 by default, 512 on infra nodes), the platform's and the lab
  pods among them. The operator never makes a block smaller than the largest lab node's memory divided by half of the free slots (slots
  less the most pods any lab node runs besides placeholders), so a full node of placeholders never runs out of pod slots before it
  runs out of memory, and half of the free slots are left for the lab pods that replace blocks. With 512 slots, 20 pods and a 64Gi node the 256Mi block
  becomes 267Mi; with 110 slots it becomes about 1.4Gi. The autoscaler is never asked for a node only to get pod slots.
- **Room accounting.** A placeholder is no foreign load: `nodecap.FreeForLabs` (the scheduler and the agent alike) does not take it off the node.
  The room it holds belongs to its reservation: the withheld room of a reservation comes from its bound placeholders on their real nodes
  first, the rest is withheld abstractly on the emptiest nodes as before; what placeholders hold beyond the unused part is nobody's.
  Other gangs and the remainders of admitted gangs never place on room that another reservation's placeholders hold.
- **Release before dispatch.** In the tick that sends a gang of the reservation the scheduler deletes the reservation's placeholders on the nodes
  the simulation placed the gang on (enough blocks to cover what the gang needs beyond the room that is physically free there) and the
  reservation's pending placeholders, then writes the dispatch. The pods are deleted with a grace period of 0, so the objects are gone from the
  API (and the kube-scheduler's cache) when the delete returns; the pods of the gang are created later by the device reconciler, from the status this tick writes.
  Same tick, not one tick later: a one-tick wait would only add 2 s without making it safer. If a delete fails the gang is not sent in that tick.
  While a pod of the reservation is sent and not on a node yet no placeholder is made for it (it could take the room the pod waits for).
- **End.** The reservation controller deletes every placeholder of the reservation when it ends, when its tenant is gone and when it is
  deleted (the scheduler also deletes those of a reservation that no longer exists and, with the switch off, all of them).
- **Status.** `status.placeholders` (`desired`, `bound`, `pending`) and the condition `PlaceholdersReady`: True when none is pending,
  False/`PlaceholdersStarting` while some wait for a node, False/`PlaceholdersPending` when some stay Pending longer than twice the lead (the
  autoscaler reached its limit or adds no node). Metric `laboratory_reservation_placeholders{state=desired|bound|pending}`.
- **Needs** `scheduler.enabled`, `scheduler.resourceCheck` and `priorityClasses.create`; the chart refuses the switch without them.
  `lead` is a duration of 1s to 24h and `block.memory` a quantity of at least 1Mi.

**To verify on a stand** (the kube-scheduler and the autoscaler cannot be tested without a cluster): (1) the autoscaler adds the nodes
for the pending placeholders within the lead and counts `laboratory-reservation` pods (priority 10 > the cutoff); (2) the kube-scheduler
binds placeholders to the lab nodes like lab pods (selector, tolerations, `node-agent-ready`, the startup taint) and the pause image
starts there; (3) a gang's pods bind right after the release, also with pending placeholders of other reservations around; (4) the
time from the delete to the free room in the kube-scheduler's cache, under load; (5) scale-down after the window: placeholders gone, the nodes
leave after `scale-down-unneeded-time`; (6) no `Too many pods` with a full node of blocks; (7) the node join time, to set `lead`.

**Smoke test (AWS, desired 0 → 1 → 0).**

1. Start: the lab autoscaling groups are at 0; the agent's `GetCapacity` is about the controller's room plus the budget (less
   the packing reserve).
2. Start a reservation and a deploy group that does not fit the controller: the group is sent, its pods are `Pending`, the
   Lab shows `NodeStarting`, the autoscaler logs a scale-up and the group's desired capacity is 1.
3. The node joins and gets `node-agent-ready`: the pods bind and become Ready, `NodeStarting` clears, the pods carry
   `safe-to-evict: "false"`.
4. Delete the group: after about 10 + 10 minutes the autoscaler removes the node, the desired capacity is 0, the instance is
   terminated and the Node object is gone.
5. A group larger than the controller's room plus the budget gets `GroupTooLarge` and no scale-up.
6. Set the group's max to 0 and start a gang of two labs, one that fits the controller and one that needs a new node: at 15m
   the whole gang is withdrawn (both workloads deleted, `Withdrawn`, attempt 1), `laboratory_capacity_breaker` is 1 and a
   new group that needs a node waits. Restore the max: on retry the node comes, the gang starts whole and the breaker clears.

---

## Workload names and user labels

**Names.** The name of a device's workload never contains the lab. Every container device gets a short
random code (3 characters, 4 after repeated collisions) when it is created, kept in `Device.spec.code`; the
Deployment is named `<device>-<code>` (a pod of it adds the ReplicaSet hash and 5 characters, at most 63 with a
device name of at most 35 characters), a snapshot-backed device's bare pod `<device>-<code>-<incarnation>`, and its
web Service, which is also its host label, `<device>-<code>`. The code is unique in the group namespace (checked
against the other devices' codes and the Services), so two labs may have a device of the same name in one
namespace. The relation between a pod, its device and its lab goes through owner references and the labels
`laboratory.cybericebox.com/lab` and `/device`, never through the name. The Device resource itself is still named `<lab>-<device>`, as the per-device
env Secret `<lab>-<device>-env`.

**User labels.** The labels of a Lab (and of a LabGroup) are copied onto its Devices and onto the pods of
those Devices (the VPN and gateway pods for a LabGroup), except the operator's own: every label with the prefix
`laboratory.cybericebox.com/` (`deploy-group` among them) and the keys `app`, `pod-template-hash` and
`controller-revision-hash`. They are kept in sync: a changed or removed label follows on the Devices and on live
pods, which are patched in place (metadata only, so nothing restarts); the copied keys are listed in the
annotation `laboratory.cybericebox.com/user-labels` so only they are removed.

---

## Maintenance windows

A **MaintenanceWindow** is how the cluster operator announces that maintenance (draining nodes, upgrades, restarts) may happen, so
the platforms that use the cluster can plan around it. The agent refuses and delays nothing during a window; the **backend** reads it
and its calendar gives this agent no capacity inside the window (or the capacity the window leaves), and flags the reservations that
overlap it.

```yaml
apiVersion: laboratory.cybericebox.com/v1alpha1
kind: MaintenanceWindow
metadata:
  name: kernel-upgrade-2026-10
spec:
  from: "2026-10-12T22:00:00Z"
  to: "2026-10-13T02:00:00Z"      # optional: empty = open-ended (until the object is deleted or edited)
  reason: kernel upgrade of the lab nodes   # shown to tenants, at most 500 characters
  tenants: [acme]                 # optional: Tenant names (client certificate CNs); empty = all tenants
  capacity: { cpu: "2", memory: 4Gi }   # optional: what the window leaves to the tenants; empty = nothing (the usual case)
```

The object is cluster scoped and created with `kubectl` by the cluster operator; the schema refuses a `to` that is not after `from`
and a `capacity` that names anything but `cpu` and `memory` (a resource it does not name is zero). `kubectl get maintenancewindows`
shows from, to and reason. The chart installs the CRD (`helm upgrade` does not update `crds/`: apply it first, as in the upgrade
notes) and gives the agent read-only access (`get`, `list`, `watch`); the operator does nothing with it. Without the CRD the call
fails with `FailedPrecondition` (never an empty list).

**Agent API.** `ListMaintenanceWindows(ListMaintenanceWindowsRequest{include_past}) returns (MaintenanceWindowList)`, over the same
mTLS as the rest. It returns the windows that apply to the **caller's tenant** (a window with no `tenants` applies to everyone; a
window that names other tenants is never listed and its tenants are never revealed), soonest `from` first, each as:

| Field | Meaning |
|---|---|
| `name` | the object name |
| `from_unix_ms`, `to_unix_ms` | the window; `to_unix_ms` is 0 for an open-ended window |
| `reason` | the operator's text |
| `state` | `Upcoming`, `Active` or `Past`, as of the call |
| `all_tenants` | true when the window applies to every tenant |
| `has_capacity`, `capacity_cpu_millicores`, `capacity_memory_bytes` | what the window leaves to the tenant; `has_capacity` false means nothing |

Windows that are over (`Past`) are left out unless `include_past` is set. There is no change feed: poll the call (the backend does,
every minute). The windows are **not** part of the Monitoring stream, which is a journal of per-tenant records; adding a record
kind that is filtered by a tenant list would complicate its deltas for little gain.

---

## Bandwidth protection

On by default (`bandwidth.enabled: true`). On, no participant, lab or group can saturate a node or the cluster network. Per node and per direction

    U = the node's bandwidth - the system reserve - the reserves of the platform pods that run on that node

and U is divided into classes: the **entry** (the WireGuard demux and the L7 proxy) gets 50 %, the **internet** (the gateways) 25 %, **Geneve** (traffic between nodes) 25 % (`bandwidth.shares`). Inside a class everyone gets a fair share, never more than a cap: a participant 20, a lab's internet 50, a lab's Geneve traffic 100 Mbit/s (`bandwidth.caps`). A participant also has a floor, `bandwidth.caps.participantMinKbps` (default 1000 kbit/s, 0 = none): with very many active participants the fair share would fall toward 1 kbit/s, and a console session needs about 1 Mbit/s, so a participant still gets the floor. The ceiling wins over the floor (a floor above `participantMbit` is clamped to it). **Accepted trade-off:** with a floor the shares of all the active participants together can exceed the entry class when there are very many of them; the floor is not taken back by the class bucket, and lab internet and Geneve shares have no floor. **Nothing inside a node is limited**; only what crosses nodes and what goes to the internet:

| What | Where | How |
|---|---|---|
| Geneve between nodes | the node-agent, on the OVS bridge | an OVS meter per lab that is split between nodes (table 7) and one meter for the node (table 8), chained: `t6 (local delivery) -> t7 meter(lab) -> t8 meter(node) + tunnel outputs`. Local delivery is never metered |
| the entry (participants of the VPN and of the web) | the demux (userspace: bytes per session, both directions; tc and xdp: the packet rate of the kernel fast path) and the L7 proxy (paced reads and writes, WebSockets too) | a token bucket per participant and one for the class; the share is the class divided by the participants active in the last seconds, up to the cap |
| the internet | the gateway pod, on each lab interface | a token bucket filter on the egress (to the lab) and a police on the ingress (to the internet) |

The label `cybericebox.com/node-bandwidth` gives a node's bandwidth in Mbit/s (`1562`, or `1562M`, `10G`); the cloud code sets it from the instance type, the Proxmox inventory from the NIC. A node without it is counted as `bandwidth.defaultMbit` (1000), so the fair sharing is exact only where the label is set; the per-participant ceiling works regardless of the label. A platform pod keeps bandwidth for itself with the annotation `cybericebox.com/bandwidth-reserve` (Mbit/s), taken off the node it runs on and no other. This chart annotates the registry (100) and the agent (20); the backend and the frontends declare theirs in the platform chart. All numbers are estimates until the load test.

Who computes what: the **operator** works every number out when something changes (a node's label, a pod that appears, moves or goes, a lab's gateway). It writes the gateways' ceilings as the annotation `cybericebox.com/bandwidth-limits` of each gateway pod, and the limits of every node into the ConfigMap `laboratory-bandwidth`, one key per node, in the namespace of the demux, of the L7 proxy and of the node-agent: the entry limits for the first two, the Geneve ceilings (the class and the cap of a lab) for the node-agent. The pods read their files and apply them themselves; the **node-agent** computes nothing and watches no pod, it reads the key of its own node and touches an OVS meter only when a rate changes (`mod-meter`; a delete would delete the flows that use the meter). The operator needs no right to write to nodes, and none to patch the demux, L7 or node-agent pods; it may read, make and change that one ConfigMap in those three namespaces.

Switching on (also by upgrading from a chart where it was off, as it is on by default now): a pod made before has no volume for its limits, so the **gateway pods that exist keep no ceiling until they are recreated** (changing the template of a Deployment would restart a team's gateway). The demux and L7 pods get the ConfigMap volume at the next rollout of their DaemonSet/Deployment. Switching off: set the shares and caps to 0, the pods then limit nothing; the meters of the node are removed when the node-agent sees zero limits.

Checks on a node (the bridge is `br-ovs`):

    ovs-ofctl -O OpenFlow13 dump-meters br-ovs          # meter 1 = the node, 16 + VNI = a lab
    ovs-ofctl -O OpenFlow13 meter-stats br-ovs          # packet_count / byte_count of the dropped band
    ovs-ofctl -O OpenFlow13 dump-flows br-ovs table=7   # the lab meters
    ovs-ofctl -O OpenFlow13 dump-flows br-ovs table=8   # the node meter and the tunnel outputs
    kubectl -n <group namespace> get pod -l laboratory.cybericebox.com/component=gateway -o jsonpath='{.items[*].metadata.annotations}'
    kubectl -n laboratory-wg get configmap laboratory-bandwidth -o yaml

Known limits (see `docs/research/2026-10-28-lab-bandwidth-plan.md`, "Open for owner"): the OVS meter counts the frame before the Geneve headers, so the Geneve class is scaled by `bandwidth.geneveOverheadFactor` (0.85); a flooded frame is copied to every remote node while the meter counts it once, so a lab's rate is divided by the number of remote nodes; the kernel fast path of the demux (tc and xdp) limits by bytes in the BPF program itself, so queueing disciplines do not matter: a byte bucket per session, written as the session's fair share of the class (the demux recounts the active sessions every 2 s), and one window for the class of the node. If the verifier of a kernel refuses the byte limiter the demux logs it and falls back to a packet rate per session (the packets of a session are assumed 1500 bytes; no class limit); the userspace demux adds a hop that is not counted. Nothing here is a guarantee: it is a ceiling.

## Lab checks (the checker)

`checks.enabled: true` (default `false`) switches on lab checks. The management agent then accepts labs that carry checks and the
`RunChecks` call, reports `features.checks.enabled`, and the chart renders the **checker**: a DaemonSet of its own, `laboratory-checker`,
apart from the node-agent (the node-agent wires the network of every new pod; a fault or load of the checks must not reach it). With the
option off nothing of the checker is rendered. The design record is `docs/specs/2026-11-11-lab-checkers-bootstrap-devices.md` in the platform
repository, the data model `docs/specs/lab-checks-bootstrap-contract.md`, the component `docs/specs/lab-checker.md`.

What it does: on each lab node it watches the Labs, the device pods **of its own node** (a field selector the API server applies) and, by name,
the Secret `<lab>-checks`; for the checks whose device runs on its node it makes the observations of the check (`file`, `custom`, and the built-in `directory`, `process`, `port`, `kernel_param`, `request`, `permission`), and writes the result into
`Lab.status.checks[id]` (only when the state, the value or the detail changed) and the token of a manual run into `status.checksRunAck`.
A device whose pod is not Ready, or whose bootstrap is not `done`, is not checked at all and its previous result stays.

| Setting | Meaning |
|---|---|
| `checks.enabled` | the option; renders the checker DaemonSet, its RBAC, its Cilium policy and the admission policies, **and the device access service** on the same nodes (the checker's only way to a device) |
| `checks.maxConcurrent` (4) | runs at once on one node; the service holds the same number. At most **one run of a lab at a time** on a node whatever this is |
| `checks.maxTimeLimitSeconds` (120) | the ceiling of the time limit of one run (the contract's own maximum is 600): a lab with a check that asks for more is refused by the agent, the checker runs nothing longer and the service kills a probe at it |
| `checks.manualCooldown` (10s) | the least time between two manual runs of one lab; `RunChecks` inside it fails with RESOURCE_EXHAUSTED |
| `checks.socketDir` (`/run/cib-checker`), `checks.socketUid`, `checks.socketGid` (65532) | the node directory the service makes its checker socket in and the checker mounts (read-only); the user and group the checker runs as |
| `checks.networkPolicy.enabled` (true) | CiliumNetworkPolicy: no ingress, egress to the API server only. **The chart refuses to render with the checker on and this off**, and likewise with `operator.admissionPolicy.enabled=false` or `terminal.networkPolicy.enabled=false` |
| `checks.resources` | requests and limits of the checker (a trimmed copy of every Lab of the cluster and the pods of its node are cached) |

The checker runs on the lab pool, like the node-agent; the image is the node image (`/node checker`).

**How a check reaches a device.** The checker holds **no container runtime socket** and reads **no file of a container from the node**. Every observation of every
device (container or micro-VM) is one run of the in-device probe (`/.cib/probe/probe check-file|check-exec|check-observe`, the static program every device mounts read-only)
that the **device access service** of the node makes in the device when the checker asks over a unix socket (`<socketDir>/checker.sock`). The request names where to look
(namespace, lab, device) and one subcommand with its one JSON argument; nothing the author expects is sent. The service, not the checker, decides what may run:

- the program is the platform's probe, the subcommand one of the three check ones: there is no field for another binary, an argument vector, an environment, a user or a
  container id (a request with an unknown field is refused, a subcommand like `put`, `launch` or `install` is refused);
- the container is found with the same white list as the console (a sandbox with both UIDs of the operator and no component label, then the running container of that pod
  named like the device): never the VPN, the gateway or a system pod; unlike the console it does not need the console label;
- the probe always runs **as root in the device** (the checker cannot ask for another user); for a `custom` check the probe itself drops to the check's user (default
  `nobody`). The capability sets follow the rule of "The exec" under Device console: the container's own for a root image; for an image that runs as an ordinary user, effective and permitted are the bounding set (so the probe can drop to the check's user and read a file of another user), never outside it;
- one run per lab at a time and `checks.maxConcurrent` per node (`busy` otherwise), a ceiling on the time limit, the output cut at 4 MiB.

The protection of the socket is **file permissions**, not the HMAC key of the console: it is mode 0660, group `checks.socketGid`, and the service closes at once a
connection whose peer (read with `SO_PEERCRED`) is not user `checks.socketUid` with that group. The service pod is a member of the group (`supplementalGroups`), which is
what lets a user without capabilities hand the socket to it.

**What the checker pod holds** (one container `checker`):

| What | Why |
|---|---|
| a plain user (`runAsNonRoot`, uid/gid 65532), **every capability dropped, none added**, no privilege escalation, read-only root file system, seccomp `RuntimeDefault` | it needs nothing else: it reads no container file (no `DAC_READ_SEARCH`, no uid 0) and runs nothing itself |
| one hostPath: `checks.socketDir`, read-only | the checker socket. Connecting to a unix socket needs no write on the mount. **No runtime socket, no containerd state directory** |
| no host network, PID or IPC; no port, no probe port | it accepts no inbound connection (exec probes look at two files; the Cilium policy denies ingress and allows the API server only) |
| ClusterRole: `labs` get/list/watch | the checks (names, devices), the `run-checks` annotation, bootstrap state, results. A Lab cannot be selected by node, so all are cached as stubs |
| ClusterRole: `labs/status` patch | server-side apply of `status.checks` and `status.checksRunAck` only (the admission policy `laboratory-checker-status` refuses any other status field, and refuses the write unless the checker's own node (from its bound token) is in the Lab's `status.deviceNodes`). `status.deviceNodes` is written by the operator only: the sorted, distinct nodes the devices of the lab run on now, taken from `Device.status.nodeName` on every status reconcile. A device that moves changes the list as soon as the Device reports its new node; a checker on that node is refused for that moment and writes on its next attempt. A compromised checker can therefore write results only for labs that run a device on its own node |
| ClusterRole: `pods` get/list/watch | readiness of the device pods of its node |
| Role (release namespace): `leases` get/create/update/patch | the keepalive; the admission policy `laboratory-checker-lease` limits it to the Lease of the node of the token |
| **no Secret right of its own** | the checks document of a lab (`<lab>-checks`) is read through a **Role the operator makes for that lab alone** (`get` on `secrets` with `resourceNames: [<lab>-checks]`, plus a RoleBinding to the checker ServiceAccount; both named `checker-checks-<lab>`, owned by the Lab, so they go with it). Only a lab with checks has them, and they are made only while `checks.enabled` is on (turning it off leaves existing ones in place, harmless: no checker runs under that ServiceAccount; they go with the Lab). The group namespace also holds the device environment, the bootstrap lists, the VPN keys and the pull secrets; the checker can read none of them. The operator gains, for this, `roles` create/delete/get/list/patch/update/watch in the namespaces where it works (the admission policy `laboratory-operator-scope` keeps Roles to the LabGroup namespaces, like RoleBindings) and loses the `bind` on the ClusterRole `laboratory-checker-secrets`, which no longer exists. It already holds `get secrets` there, so it needs neither `escalate` nor `bind` to hand the narrower right out. After an upgrade the operator makes the Role for every existing lab with checks on its first reconcile of the lab, and removes the old namespace-wide RoleBinding `laboratory-checker-secrets` from every group namespace on its first reconcile of the group. A checker that asks for the Secret before its Role exists is refused and asks again (backoff from 5 s, up to 5 minutes) |

**Security picture: what a compromise gives.**

| Component | Holds | A compromise gives |
|---|---|---|
| lab checker pod | the checks of labs and what the probe printed (never published), `get` on Secrets of the group namespaces, status patch of Labs, its Lease; the checker socket | a root probe run in any lab device through the socket (one lab at a time, the probe only), and reading the lab-level Secrets of the groups. It gives **no node, no runtime, no other pod, no file outside a device**: the labs and their checks, which is the owner's accepted ceiling |
| device access service pod | the container runtime socket (uid 0, no capability), the FIFO and socket directories, the shared secret, no Kubernetes API token, reachable only from the L7 proxy pods and the checker socket | **the node** (the runtime socket is root on it). It is small Go code with no cluster rights and two narrow entrances; its network policy admits the L7 proxy only |
| L7 proxy pod | the session key, the HMAC secret, `devices` read, EndpointSlices of the service's namespace | a shell in every device that has a console (the same class as its reach to every web port) and the participants' sessions; not the node |

**What is written.** `passed`, `not_passed`, `error`. `detail` names the part and the kind of expectation that did not hold, never an expected
value, an output or file content. A failed run (`error`: the container is not running, the command did not start or ran over its limit, a file
too large to decide) does not replace a published `passed`/`not_passed` until three scheduled runs in a row fail (a manual run publishes at once);
`firstPassedMs` is never cleared; a `once` check that has passed is never run again.

**Keepalive.** One Lease per node, `laboratory-checker-<node>` in the release namespace, label `laboratory.cybericebox.com/checker=true`,
renewed every 20 s for 60 s, with the annotations `laboratory.cybericebox.com/checker-state` (`ready` or `unavailable: <CODE>: <detail>`, the start-up
check of the node: a missing checker socket is `DEVICE_SOCKET_MISSING`) and `.../checker-version`. A fresh Lease means that silence of a check is
"no change". Nothing reads the Leases yet; see `docs/specs/lab-checker.md`.

Check it: `kubectl -n laboratory-system get ds laboratory-checker`, `kubectl -n laboratory-system get lease -l laboratory.cybericebox.com/checker=true -o yaml`.
A node whose device access service does not answer fails its checks with a reason (a check that never ran publishes `error`, and the Lease says why).

## Device console (the device access service)

`terminal.enabled: true` (default `false`) switches on the browser console of devices. The management agent reports it in the features
(`features.terminal.enabled`), so the backend can refuse or hide a console of a lab, and the chart renders the **device access service**: a
DaemonSet of its own, `laboratory-device-access`, on the lab nodes. With the option off nothing of it is rendered and the proxy has no console
setting and no extra right.
The same service also carries the lab checker's way to the devices (see "Lab checks"): with `checks.enabled` it is rendered even if `terminal.enabled` is off, then with no
network ingress at all (the checker uses a unix socket), no proxy secret and no proxy Role.

Path of a console: participant, L7 proxy (authorization), the service on the node of the device, a shell in the device. The browser opens
`https://<device>-<code>t.<operator.baseDomain>` (a host of its own per device; the last character of the first label is the kind of access; the platform page posts the grant for that host like for any device host). Nothing about the device is in a path or a query. The console has **no cookie**. `POST /_auth` on the console host carries a **console grant** (`kind: console`, audiences `laboratory-proxy` and `laboratory-device-access`, the host, the group, the lab and the device in it), is verified like any grant (the tenant's public key, the full host name, `exp - iat` within `proxy.l7.grantMaxTTL`) and is answered with the page itself (no redirect, no `Set-Cookie`). The grant is in a JSON data block of the page (the script-src stays `'self'`, no inline script or handler), never in a URL and never in a log. The page opens the WebSocket with `Sec-WebSocket-Protocol: cib.console.v1, <grant>`; the proxy verifies the grant, runs the same checks as for a web request (the group still belongs to the tenant, the access policy allows the lab, the lab is running), adds that the device has a console, and answers with `cib.console.v1` only. The service then verifies the same grant itself (see "Console grant and keys") and checks that it names this client, group, lab and device and that the tenant is the tenant of the device pod. There is no renewal in the connection: the grant is checked when a console opens; an open console runs to its idle and lifetime limits, to the grant's `exp` or until the live check cuts it; a reload shows "session over" and the user opens the device again from the platform. The WebSocket accepts the console host's own `Origin` and the origins the embedding lists allow (the same match as `frame-ancestors`); the live re-check
(`proxy.l7.liveCheckInterval`) closes a console whose client lost access. The proxy serves the terminal page itself (xterm.js 6 is embedded in
the binary, no CDN; no clipboard write, links only `http(s)` on a click, the title is ignored).

| Setting | Meaning |
|---|---|
| `terminal.enabled` | the option; renders the DaemonSet, its ServiceAccount, the Cilium policy; gives the proxy the console settings and its two read rights |
| `terminal.namespace` (`laboratory-device-access`) | the namespace of the service: its own (privileged Pod Security level for the hostPath; the proxy's one Role covers only it). The pod holds no image pull secret. It must not be the release or the proxy namespace |
| `terminal.grantMaxTTL` (8h), `terminal.keyReload` (15s) | the longest `exp - iat` of a console grant the service accepts (the agent reports the smaller of it and `proxy.l7.grantMaxTTL` to the backend), and how often the service rereads the mirrored tenant keys (see "Console grant and keys") |
| `terminal.embedding.allow`, `.deny` | the sites that may show the console page in a frame (see "Embedding"); empty = none |
| `terminal.port` (8080), `terminal.metricsPort` (9102) | stream and metrics ports of the service pod (plain HTTP on the pod network) |
| `terminal.containerdSocket` (empty = `nodeAgent.criSocket`), `terminal.containerdNamespace` (`k8s.io`) | the runtime socket of the node and the kubelet's containerd namespace |
| `terminal.fifoDir` (`/run/containerd/fifo`) | host directory for the FIFOs of the execs, mounted at the **same path**; create it on every lab node first. The service owns the subdirectory `cib-device-access` |
| `terminal.limits.*` | consoles per participant (3), per lab (10), per node (200); idle timeout (30m); lifetime (8h) |
| `terminal.networkPolicy.enabled` (true) | the Cilium policy of the service. **The chart refuses to render with the console on and this off**; so it does with `proxy.networkPolicy.enabled=false` |
| `terminal.networkPolicy.metricsFrom` | extra ingress peers for the metrics port; empty means nothing scrapes it |
| `terminal.securityContext` | `runAsUser`/`runAsGroup` (default 0) and `supplementalGroups` for a non-root run |

**How the service knows a container is a lab device (no Kubernetes API).** The kubelet gives the pod labels to the runtime as the labels of the
pod's *sandbox* container (not of the app containers). The operator stamps the UIDs of the Lab and of the Device (`laboratory.cybericebox.com/lab-uid`,
`/device-uid`) and, for a device with a console, `laboratory.cybericebox.com/terminal=true`. The service accepts a request `(namespace, lab, device)`
only when a sandbox with that namespace, lab and device name, both UIDs, no `laboratory.cybericebox.com/component` label (the VPN and gateway) and
the console label exists, and then takes the single *running* container of the same pod UID whose name is the device name. Labels are never read from
an app container: the CRI copies the labels of the image onto it, and the image of a device is written by a participant. It accepts no container id,
pod name or program path from a caller. The terminal command and user come from the lab (the proxy passes what the Device says, the service validates
them: the program must be an absolute path outside `/proc` and `/sys`, at most 32 arguments of at most 4096 bytes, the user a name or a number of a plain pattern); they are not secret and not a free choice of the participant.
**Without a user the console is the user of the image**, on every device (contract 3.8). A container that starts through the launcher (a bootstrap, a
service command, console or serial ports) runs as root and drops to `service.user`, so for such a device the service takes that user from the launcher's
own command line in the process block of the container; an image without `USER` is root, as in the image. A named user, `root` included, is used as named.
Console lines (`consolePorts`) are not the console: their program runs as before (`/bin/login` as root by default).

**The exec.** The process of a console is a copy of the process block of the device container (user, capabilities, `no_new_privs`, environment base,
working directory, rlimits; seccomp and AppArmor are the container's, applied by the runtime), as the CRI plugin does for `kubectl exec`; only the
arguments, `TERM`, the terminal and the user are set. The runtime does not clamp capabilities for an exec, so the capabilities are never built from
scratch (a unit test proves they are never wider than the container's). For a user that is not root the effective, permitted, ambient and inheritable sets are cleared and
only the bounding set stays (as runc, the CRI plugin and Docker do): otherwise a console opened as an ordinary user would be a shell with root's capabilities. For **root** the sets
follow the image: in a container that runs as root they are the container's own, unchanged; in a container whose image runs as an ordinary user the container's effective and
permitted sets are empty while the bounding set holds what the device may have, and a root with empty sets could not drop to another user (`CAP_SETUID`, `CAP_SETGID`), read a
file of another user (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`) or do what a root is for, so for a root exec there effective and permitted are set to the **bounding set**
(inheritable and ambient empty), as `docker exec -u 0` and runc do. Nothing outside the bounding set is ever given, so the device's security profile (its dropped
capabilities, seccomp, AppArmor, `no_new_privs`) still limits the root. One function (`ProcessFor`) does this for the console and for the checker's probe. **Kata:** the
shim does not pass capabilities from the exec spec (it reads only the arguments, environment, user, working directory and terminal) and the guest agent gives an exec
without capabilities the sets of the container's init, so on a micro-VM a root exec gets the container's own spec sets, not the ones written here; for an image that runs as
an ordinary user those may be empty, and then a `custom` check as another user and a `file` check on a 0600 file of another user may fail there. This is not verified:
`hack/device-access-check.sh <ns> <lab> <device> root` on a Kata device with a non-root image prints the sets of a root console and the checker path runs the same
two checks; a failure there is the finding to report (the options are to give such devices a root image user, or to add capabilities to the micro-VM device's spec). `no_new_privs`,
the AppArmor profile, the SELinux label, the rlimits and the OOM score of the container are carried over by the copy. A named user is looked up *inside* the device by the probe (`probe resolve-user`),
because the service cannot see the device's file system; the runtime gets numbers only. When a stream ends for any reason (the participant left, the shell
exited, idle, lifetime, an error, the service stopping) the service kills and deletes the exec and removes its FIFOs; a journal in the FIFO directory lets the
next start remove execs and FIFOs a crash left behind (containerd does not kill an exec when its client goes away).

**No file transfer.** There is none through the console: copy-paste only. Files come from the image, the bootstrap, or over VPN. (The earlier author option `files`, `/files`, `probe put`/`probe get` and the file limits were removed; the chart keys `terminal.limits.transfers`, `transfersPerClient`, `maxFileBytes` and `maxSessionBytes` no longer exist.)

**What it needs on the node, and why.**

| Privilege | Why |
|---|---|
| hostPath socket (`nodeAgent.criSocket`) | the native containerd client. **This is the widest right of the pod**: the socket is the full containerd API, root on the node. The service is the only component that holds it; its listener is reachable only from the L7 proxy pods (Cilium) |
| hostPath `terminal.fifoDir` (a `Directory`) | the client makes the FIFOs and the shim, on the host, opens them by the same path; no mount propagation is needed (the files appear in the same bind mount) |
| runs as uid 0, **all capabilities dropped**, no privilege escalation, read-only root file system, seccomp `RuntimeDefault` | the socket is root:root 0660 on k0s, so only uid 0 or the group root can connect; root without capabilities needs no DAC override for a file it owns, and the FIFO directory is made by this user for the root shim to open. A non-root run needs the socket's group in `terminal.securityContext.supplementalGroups` (and `runAsUser`/`runAsGroup`) and a FIFO directory that user can write; it is a value and not the default, because the group differs per installation (find it: `stat -c %g <socket>` on the node; `hack/device-access-check.sh` prints it and says how to test the non-root run). Pod Security `baseline`/`restricted` refuse hostPath (the namespace is labelled `privileged`), and SELinux/AppArmor may refuse the socket to a confined container |
| no host network, PID or IPC; no ServiceAccount token | the proxy dials the pod; the service needs no Kubernetes API |
| L7 proxy: ClusterRole `devices` get/list/watch | the node a device runs on and its terminal settings (a trimmed cache of the Devices) |
| L7 proxy: Role in the service's own namespace, `endpointslices` get/list/watch | the address of the service pod on that node (the headless Service `laboratory-device-access` has one EndpointSlice per ready pod: an address and a node name). The proxy reads **no pod**: pod specs of the operator or the registry never become readable by the internet-facing proxy. The namespace holds nothing else |

**Network.** The listener is bound to the pod IP only (downward API), not to every interface. The Cilium policy of the service admits ingress only from the pods `app=laboratory-proxy-l7` of the proxy namespace on `terminal.port`, and has no
egress (with `consoleCables.enabled` the device access pods also reach each other on `consoleCables.port`, and nothing else: see "Console cables"). The egress of the L7 proxy is narrowed to: the API server, the **device pods** of lab group namespaces (the namespace's group label *and* the pod's
`laboratory.cybericebox.com/device` label, no longer every pod of the namespace) and, with the console on, the service pods on their one port. What the proxy
dials in those namespaces is the web port of the pod behind the Service of an exposed device and nothing else (its traffic reports and the report preparation go
through the API server).

**Console grant and keys.** On top of the network policy a console is opened with a **grant** the platform signs for the one device host with the tenant's access key (EdDSA; `kind: console`, the group, the lab and the device in it). The proxy forwards it; it signs nothing and holds no secret shared with the service. The service verifies it with the tenant's **public** key, which the operator mirrors from the Secrets of `laboratory-access-keys` into the ConfigMap `laboratory-access-keys` of the service's namespace (public data; the service mounts it as files, `KEY_DIR`, optional so the pod starts before the operator has made it) and which the service rereads every `terminal.keyReload`. A grant for another group, device or tenant, an expired one, one with a bad signature and one longer than `terminal.grantMaxTTL` is answered `unauthorized` without saying which check failed. Removing a tenant key (`RemoveAccessKey`) stops console access within the kubelet's volume refresh (about a minute) plus `keyReload`. The service has no Kubernetes API token; the only Secret-like object it reads is that ConfigMap. Keep the node clocks in sync: the grant's `exp` and `iat` are checked against the service's clock.

**Embedding.** The console page may be shown in a frame of a platform page. Two lists decide and nothing is implied: the origin of the page's `Referer` must match an
`allow` entry and no `deny` entry (deny wins), otherwise the page says `frame-ancestors 'none'`. An entry is `https://host[:port]` or `https://*.base[:port]` where `*` is
exactly one label (`a.example.com`, not `x.labs.example.com`), leftmost only; a malformed entry fails the chart render and the proxy start. The lists are parsed once at start.
CSP cannot say "one label", so the proxy makes the header per response: it matches the Referer's origin itself and writes that one origin into `frame-ancestors`; the browser
enforces it against the real parent, so a forged Referer only yields a header that blocks the forger. The page answers `Vary: Referer` and is never cached; opened as a
top-level tab it works whatever the Referer. **Prefer exact entries** (the catalog site, the Academy site). With a wildcard, list in `deny` every host under it that must not
embed: the landing, the controller, the VPN host and the labs base domain (nothing is excluded implicitly). **The embedding site must not send `Referrer-Policy: no-referrer`**
(or the console cannot tell who frames it and refuses). The console needs no cookie, so it works in a frame of a site on another registrable domain than the labs (the web kind keeps its host-only `SameSite=Lax` cookie, which a cross-site frame does not get). The WebSocket `Origin` must be the console host itself or an allowed embedding origin.

**Console link.** Every access to a device through the proxy is addressed by a host name alone, and every access host looks the same: one label
`<device>-<code><kind>` under `<operator.baseDomain>`, where `<code>` is the random code of the device (`Device.spec.code`, 3 or 4 characters, unique in the group namespace)
and `<kind>` is ONE character that only says which access it is: `w` web, `t` console, `v` vnc, `r` rdp; any other character stands for nothing yet and the proxy answers
"not found". Internally, the web host of a device is `<device>-<code>w` (also the name of its web Service) and the console of the same device is `<device>-<code>t`. Parsing splits the label at its
last hyphen; it does not depend on the length of the code. The letters are the lab's private encoding (an internal note, not an interface): A client never parses the host: it takes the link and its kind from the access entry of the lab (`LabAccessEntry.protocol` + `url`), and frames a console link only if the entry says `terminal` and the host is one label under the labs domain (a CSP cannot say more, so `frame-src` is `https://*.<labs domain>`). The web host of a device never reads as its console, because its kind letter is `w`. The management agent puts the link in the `terminal` entry of
the lab's access list (`LabAccessEntry.url`, same source as the web host, empty until the device has its code), so the daemon builds nothing. The link is opened by the platform page like a device link: a form `POST` of the grant for that host to the host's `/_auth`. The proxy reads the device and the kind from the label, looks the device up among the devices of
the session's own group only and compares full hosts (Origin, lookup): the console host of another group, or of a lab the client may not use, is the same "not found" page,
and so is a kind that is not served (rdp, reserved, and vnc while `proxy.vnc.enabled` is off). The page and the WebSocket (`/ws`) are on that host. **Older devices:** the stored code is
only the random part, so a Device keeps its code whatever its length; a Service named before the kind character existed (`<device>-<code>`) is read as an unknown kind until its lab is
created again. There is no production data to migrate.

**Logs and metrics.** One log line at the start and one at the end of a stream with metadata only: kind, namespace, lab, device, client and group as the proxy
knows them (a pseudonym, no address), the console user and a short hash of the console command (so a wrong value stays visible afterwards), reason, duration,
bytes in and out. No content. Metrics on `terminal.metricsPort`: `device_access_streams_active`,
`device_access_streams_total{kind,reason}`, `device_access_bytes_total{kind,direction}`, `device_access_refused_total{code}`. Every byte of a stream passes
one function (`stream.pass`); recording a console could be attached there later and is not built.

**Not run yet.** Everything above was verified by unit tests with a fake runtime, by `helm template`, and by compiling for linux. Nothing was run on a live node:
first run needs one runc node and one Kata node (`hack/device-access-check.sh`).

Check it: `kubectl -n laboratory-device-access get ds laboratory-device-access`, then open a console of a lab with `terminal.enabled` in its device template.

## The screen of a vm

A `vm` device whose lab asks for a **vnc access** (`access: [{kind: vnc}]`, no port: the screen is the guest's display) can be opened in the browser. It is the console's scheme for the VNC server that the launcher always gives QEMU (`-vnc unix:/run/vm/vnc.sock`), and nothing opens a port on the pod network. Contract 2.9 (additive).

- **Switch.** `proxy.vnc.enabled` (off by default). It needs `terminal.enabled`: the stream goes through the device access service (the chart refuses a render with vnc and no terminal). `GetFeatures.access.vnc` is true when both are on and the service is deployed; a lab with a vnc access on a laboratory that does not serve it is refused with `ACCESS_UNAVAILABLE`. The limits (`terminal.limits`: per client, idle, lifetime, grant lifetime) and the embedding lists (`terminal.embedding`) are the console's.
- **Device.** Only a vm device (`profile: vm`) has a vnc access (the agent refuses it on a container device); the CRD takes no port or protocol for it. The operator marks the pod `laboratory.cybericebox.com/vnc: "true"`, which the device access service reads from the runtime (like the console label) and refuses a screen to a device without.
- **Host and entry.** The access host is `<device>-<code>v.<operator.baseDomain>` (kind character `v`). The lab's access list has an entry with `protocol: "vnc"`, no port and that URL (empty until the device has its code); the daemon takes the link from there and never builds it.
- **Grant.** The platform page posts a grant of **kind `vnc`** (not `console`), signed with the tenant's access key for exactly that host, to `/_auth` of the host, as for the console; a console or web grant opens no screen and a vnc grant opens no console or web host. The answer is the page (noVNC); the page opens a WebSocket with subprotocol `cib.vnc.v1` and the grant as the second one. The same checks as the console: the group of the tenant, the client's policy, the lab running, the Origin, the embedding lists, CheckLive (the stream ends within seconds when the policy or the lab goes) and the end of the grant.
- **Path.** Browser, L7 proxy, the device access service on the node of the device, an exec of `/vm vnc-bridge` in the VM container (the container's own process block: its user, capabilities and mounts), the VNC socket of QEMU. The socket has no password and is reachable by nobody else; the grant is the access control. The browser speaks RFB (noVNC 1.7.0, MPL-2.0, the files of the npm package unmodified and pinned by `SHA256SUMS`, served from the proxy binary; nothing is loaded from another host). The proxy carries the bytes as data frames and reads none of them; a slow browser slows the stream like TCP does (no acknowledgement window).
- **Clipboard.** QEMU gets a `qemu-vdagent` chardev with `clipboard=on` on a virtio serial port named `com.redhat.spice.0`, so a guest that runs a SPICE agent shares its clipboard with the viewer both ways (the extended clipboard of RFB): `spice-vdagent` on Linux (the Ubuntu image has it), the SPICE agent of virtio-win-guest-tools on Windows (the Windows image installs it; `hack/vm-images/windows/sources.env` pins it). The page puts what the guest copies into its panel and, where the browser allows it, into the browser's clipboard, and sends the browser's clipboard to the guest when the viewer is entered or focused, or from the panel. A guest with no agent has the fallback "type as key presses" (host to guest only). The pointer is a USB tablet (every guest has one).
- **Clipboard indicator (contract 3.6).** The launcher asks QEMU every few seconds (`query-chardev`: the `vdagent` chardev has `frontend-open` while the guest holds the port `com.redhat.spice.0`; one short QMP connection per round, the monitor takes one client at a time) and pings the guest agent, and writes the answer to `/var/lib/vmcap/ctl/guest` in its writable layer. The node-state pod of the node reads that file through containerd (the VM pod has no rights on the API) and writes `Device.status.guest` (`clipboardAgent`, `guestAgent`) when an answer changes; the lab controller copies it to `Lab.status.devices[].guest`, the agent sends it as `LabDeviceStatus.guest`, and the screen page asks the proxy (`GET /state` with its session token) every ten seconds: "Clipboard: both ways" with an agent, a note that only "type as key presses" works without one, and "checking" while the launcher has not said. The guest owns both ends of the port, so a hostile guest can fake the answer: it is for people to read, never a decision of the laboratory. No cost on the guest.
- **Installing the clipboard agent (`vm.clipboardAgent: install`).** Off by default: a task that must not change its guest does not set it. With it, the launcher adds the install to the seed disk (the `cidata` disk it already makes): a Linux guest gets a cloud-init `runcmd` that installs `spice-vdagent` and starts `spice-vdagentd`; a Windows guest gets a cloudbase-init PowerShell user-data script that runs the installer of virtio-win-guest-tools (the Windows image of `hack/vm-images/windows` enables cloudbase-init's user-data plugin for it). Offline first: files in `/usr/share/cybericebox/guest-agents` of the launcher image (`linux/*.deb`, `windows/virtio-win-guest-tools.exe`) are copied onto the seed disk under `agents/` and installed from there; without them a Linux guest uses its package manager (it needs a mirror it can reach) and a Windows guest cannot install (the launcher logs it). Limits: the guest must run cloud-init (Linux) or cloudbase-init with the user-data plugin (Windows), and the install runs once at the first boot of an instance (a guest restored from saved state does not run it again); a server without a graphical session has the daemon (the port opens, the indicator shows the agent) but no desktop clipboard to share. Whether it worked is the clipboard indicator above. The launcher image of this repository does not carry the installers yet; the directory is where an image builder puts them.
- **Not built.** Activity reports and the address ledger do not see screens yet (the report kinds are a closed list); the log has one line at the start and one at the end of a screen with metadata only. RDP stays a guest matter over the VPN.
- **Live check** (not run yet): a vm device with a vnc access on a test cluster with `terminal.enabled` and `proxy.vnc.enabled`: open the host from a platform page, see the login screen, type, move the pointer, copy text both ways, stop the lab (the screen closes), and open the host of another group (the same "not found" page).

## Console cables

`consoleCables.enabled: true` (default `false`) lets a container device declare **console ports** and **serial ports** and a lab join them
with **console cables**, like a console cable between a PC and a router. The design is `docs/internal-docs/laboratory/specs/console-ports-design.md`
in the project root.

- `devices[].consolePorts` (at most 4, `names.MaxConsolePorts`): `{name: console<n>|aux<n>, command, user}` runs the command on the line
  (default `/bin/login` as root), respawned like a getty; `{name, native: {kind: stdio}}` makes the line the service's own terminal;
  `{name, native: {kind: tcp, port}}` bridges a TCP port on the device's own loopback (an emulator's console).
  `kernelLog: true` (default off) also puts the guest kernel's messages on a console port that runs a command, like a kernel console
  ("Kernel log on a console port" below); only on a `profile: microvm` device, at most one port per device.
- `devices[].serialPorts` (at most 16, `names.MaxSerialPorts`): `{name: serial<n>, path}`, a character device inside the device, by default
  `/dev/ttyCON<n>`.
- `spec.consoleCables` (at most 64): `{serial: {device, port}, console: {device, port}}`. They are not `connections`: the operator makes a
  `ConsoleCable` object per cable (owned by the Lab), never a `Connection`, so a cable never reaches Open vSwitch or a VNI.

The ports of a Device are immutable (CEL), like its interfaces. The API server checks the shapes (names, the command path, `tcp` needs a
port, one of `command` and `native`, the two ends of a cable). The management agent reports the feature in `GetFeatures.console_cables`
(`enabled`, `max_cables_per_lab` 64, `max_bytes_per_second` 65536) and the port limits in `constants` (`max_console_ports`,
`max_serial_ports`), and the lab status carries `console_cables` (both ends, `line_up`, `reason`); all of it is contract 3.1.
`console_cables.kernel_log` (contract 3.2) says a console port may carry the kernel log: the lines are enabled, `microvm.enabled` is on
and every lab node's relay supports it ("Kernel log on a console port", rolling upgrades).

The switch also renders the device access service (it moves the bytes of the lines between the nodes). With the switch off a lab that has a
port or a cable is refused at the three layers of "Feature switches" with `CONSOLE_CABLES_UNAVAILABLE`; the policy
`laboratory-feature-console` also refuses a Device with ports or a ConsoleCable made directly, not through a Lab.

**Turning the switch off on a running laboratory.** Objects made while it was on stay and can still be deleted, and their metadata
(finalizers, labels) still changes; but an UPDATE that changes the spec of a Lab with ports or cables, of a Device with ports or of a
ConsoleCable is refused (`CONSOLE_CABLES_UNAVAILABLE`). Delete such labs, or turn the switch back on, before changing them.

**Upgrade.** Apply the chart's CRDs before `helm upgrade` (`kubectl apply --server-side -f charts/laboratory/crds/`; helm does not
update `crds/`). While the switch is on, the operator and the agent refuse to start on CRDs without `Device.spec.consolePorts` and the
operator watches the new `ConsoleCable` kind. With the switch off neither is required: an operator rolled out before the CRDs makes
no ConsoleCable call for a lab without cables and counts a missing ConsoleCable kind as no cable, so the labs keep running.

A device's port list (its JSON) is at most 64 KiB (`consolespec.MaxPortsSpecBytes`; the annotations of a pod are capped at 256 KiB):
a longer one is refused with `CONSOLE_CABLE_INVALID`.

**What the operator does.** A Lab whose ports or cables break a rule the CRD cannot express is failed with the reason `ConsoleCableInvalid`
(the agent refuses the same spec earlier: `InvalidArgument`, ErrorInfo reason `CONSOLE_CABLE_INVALID`): an end that is not a declared
port of that kind, a port used by two cables, a port named like an interface of its device, two `stdio` consoles on one device, a serial
path used twice, `vm-serial` (reserved with the vm profile), `kernelLog` on a device that is not `profile: microvm`, on a native
console or on two ports of one device, or a device with ports but no service command and user (it has to start through the launcher). For a valid lab it copies the ports onto the Devices, makes one `ConsoleCable` per cable (owned by the Lab, labelled
with it, name from both ends; an unplugged or re-plugged cable deletes the old object) and lists them in `status.consoleCables`. A line
that is down never holds the lab back from Ready.

The pod of a device with ports always starts the launcher (`-ports /.cib/portspec/ports.json`), as root like any launcher start, and
gets, besides what a launcher start already has:

- the annotation `laboratory.cybericebox.com/ports-spec` (the port list, JSON; not secret) and a downward API volume `cib-portspec`
  with it at `/.cib/portspec/ports.json`, read-only;
- the label `laboratory.cybericebox.com/ports`, a digest of that list: the device access service reads sandbox labels only, so it
  attaches a line only to a port of the list whose digest is on the pod;
- the memory emptyDir `cib-ports` (1 Mi) at `/.cib/ports` for the port keeper's unix sockets.

No capability, device node, device cgroup rule or host path is added. A device with ports but without a service command and its user, or
on a laboratory without the node image, is refused (`BootstrapRefused` event, `status.bootstrap` Failed with the reason).

**The port keeper (in the device).** Right before the launcher becomes the service (after the bootstrap, still as root) it starts the port
keeper, `probe ports`, the same static program in a session of its own; the keeper outlives the exec (the service, process 1, becomes
its parent). For each port it opens a PTY from the container's own `/dev/ptmx` (no `mknod`, no device rule, no capability):

- a **serial port** becomes a symbolic link at its path (`/dev/ttyCON<n>`) to the PTY slave, owned by the service user, mode 0660, in
  raw mode; `screen`, `minicom`, `picocom` or pyserial open it like a serial device;
- a **console port** runs its command on the slave as the controlling terminal of a new session, as its user (default `/bin/login` as
  root), with the container's environment and `TERM=vt100`; when it ends it is started again after 1 s, doubling to 30 s while it ends
  at once (a run of 10 s or more resets the delay), like a getty;
- `native: stdio`: the launcher opens the PTY, gives the keeper the master and makes the slave the service's stdin, stdout and stderr
  (so the service's output goes to the line, not to the container log: the container log of a device with a `stdio` console shows only
the launcher and the keeper);
- `native: tcp`: the keeper dials `127.0.0.1:<port>` in the device and bridges it, dialling again with the same delays.

Each line is served on a unix socket `/.cib/ports/<port>.sock` (directory 0700, socket 0600, root only), one client at a time: the keeper
answers an accepted client with one byte (0x06) and then the raw bytes; a second client is closed at once. While no client is attached
the keeper reads the line and drops the bytes, so a program never blocks; a client that reads too slowly loses the oldest output (a
bounded queue of 64 chunks of up to 4 KiB, like an overrun serial line) and one that takes nothing for 5 s is detached. Bulk output
(`cat` of a large file, a fast log on a `stdio` console) can therefore lose bytes on the way to a slow reader, as on a real 115200-baud
line: a console is for interactive work, not a file transfer path.

The keeper is the subreaper of its console programs: each runs in a session (and process group) of its own. When a program ends by itself
(a logout) it is only started again: as on a real machine the kernel hangs up the jobs of the terminal, and what was detached from it
(`nohup`, `setsid`, a daemon) keeps running; the keeper reaps it when it ends, so no zombie stays in the device. Only when the keeper
stops is the group of the current program killed. The stdio master is close-on-exec in the keeper: a console program, which may run as another user, never inherits the
service's terminal. The keeper's messages go to the container log (it gets the launcher's stderr before the stdio console replaces it);
a keeper started again by an attach logs to `/.cib/ports/keeper.log` (root only; a log above 256 KiB starts over at the next start). A port the keeper cannot make does not stop the others: it is recorded in
`/.cib/ports/<port>.failed` with the reason.

A `native: tcp` console is as private as the device and no more: any process in the device can connect to that loopback port too. The PTYs live as long as the container, so a logged-in session
survives a reconnect of the line. Nothing listens on a network: `ss -lnt` in the device shows nothing new, `ss -lx` shows the
keeper's sockets under `/.cib/ports`. What goes wrong with the ports (an unreadable list, a keeper that does not start) is written to
the container log, and the service starts anyway, without its lines.

`probe port-attach <port>` (what the device access service runs in the device, as root, `Terminal: false`) connects its stdin and
stdout to the socket; exit 2 for a name that is not a port name, 3 when the line already has a client, 4 when no keeper serves it, 5
when the keeper could not make that port (the reason on stderr). When
no keeper answers (root in the device killed it) the attach starts a new one and retries for 3 s, and only then reports a port recorded as
failed (exit 5), so a record left by an earlier keeper does not stop it: the lines of that device restart (a
`stdio` line cannot be made again: its master went with the keeper that started with the service).

**Kernel log on a console port.** A microVM device has a kernel of its own (Kata Containers boots a guest kernel per pod), so its console
line can show what the console of a real machine shows besides the login: `consolePorts[].kernelLog: true`. It is not a real `ttyS0`:
Kata with Cloud Hypervisor keeps the guest serial port off unless the hypervisor runs in debug mode, and the guest's `ttyS0` belongs to the
Kata guest image, not to the device (`docs/internal-docs/laboratory/research/2026-11-23-kata-serial-console.md`). Neither Kata's debug
mode nor the agent debug console is used, and nothing reads a log on the node.

**Not yet verified on a KVM node.** Before `kernelLog` is relied on in a release, PoC step 1 of the research note must confirm on a KVM
node, in a microVM device: the token `systemd.unit=kata-containers.target` on `/proc/cmdline`, `kernel.dmesg_restrict` 0,
`SYSLOG_ACTION_READ_ALL` working for the keeper (root, the device's own capabilities), the size of the ring buffer, and the timestamps of
the boot messages. Until then the feature is built and unit-tested only; every check below fails closed.

- **What the line shows.** When a client attaches (the cable's line comes up), the keeper writes the kernel's ring buffer to the client,
  every message since boot (the newest 64 KiB, with a line counting the ones left out), then every 500 ms the messages that came since,
  while the client stays; the program of the port (by default `/bin/login`) runs as before, and its prompt appears on the next Enter. A
  client always gets the ring buffer first, before any newer message. The kernel lines go towards the client only, never to the program,
  so they are not input. Each line ends with CR LF; control bytes (but the tab), format characters (bidi overrides, zero-width
  characters), the Unicode line and paragraph separators and bytes that are not UTF-8 are written as `?`, so a message cannot send an
  escape sequence to the terminal at the other end or change what it shows; a line is cut at 1 KiB.
- **Flood bound.** One poll writes at most 8 KiB, plus one notice line (16 KiB/s, a quarter of a line's 64 KiB/s): the rest of a burst
  (a netfilter `LOG` rule that logs every packet) is left out and counted in that notice line, so the login stays usable. The follow is
  by timestamp, so a burst that wraps the ring buffer between two polls loses what was overwritten.
- **Timestamps.** `CONFIG_PRINTK=y` and `CONFIG_PRINTK_TIME=y` are in `kernel/microvm/cybericebox.fragment` and checked at the kernel
  build; to be verified on a KVM node. At run time the keeper reads `/sys/module/printk/parameters/time` before the first read and on
  every dump: with `N` (`printk.time=0`), or when a message without a timestamp follows one with it, the line shows the notice instead of
  a log that would lose messages without a word.
- **How it is read, and the privileges.** `syslog(2)` `SYSLOG_ACTION_READ_ALL` (and `SIZE_BUFFER` for the size, one buffer kept across
  polls), by the keeper, which runs as root in the device with the device's own capability set: no capability is added (no
  `CAP_SYSLOG`), no device node (`/dev/kmsg` is not in a container's `/dev` and the device cgroup does not allow it), no volume, no
  host path. It works because the guest kernel does not restrict the kernel log (`kernel.dmesg_restrict` 0;
  `kernel/microvm/build.sh` fails a kernel with `CONFIG_SECURITY_DMESG_RESTRICT=y`) and Kata does not apply the container seccomp
  profile inside the guest by default (`disable_guest_seccomp`). A guest sysctl `kernel.dmesg_restrict=1` or a seccomp profile applied
  in the guest makes the read fail with `EPERM`: fail closed, with the notice. Any user of the device can run `dmesg` too: the line
  shows nothing the device does not already show.
- **Never the node's kernel.** On a container device the kernel is the node's, shared with every other tenant: the flag is refused there
  (CRD, agent, operator: `CONSOLE_CABLE_INVALID` / `ConsoleCableInvalid`), the operator writes `kernel_log` into the port list of a
  microVM device only, and the keeper itself reads nothing unless the kernel command line is a Kata guest's
  (`systemd.unit=kata-containers.target`). If that check, the timestamp check or a read fails, the line shows one line
  `[kernel log not available: <why>]` to each client and the keeper never tries again; the login works as before.
- **Rolling upgrades and rollbacks.** The guarantee is on the node side: a node that cannot do the kernel log never loses the other
  lines of a device. The digest of a port list (the pod label `laboratory.cybericebox.com/ports`) leaves `kernel_log` out, so it is
  the same for every release, and the node-agent never sends `kernel_log` to the device access service (the service checks port names
  and kinds only; the kernel log is the keeper's, which reads the list the operator wrote into the pod). A device access service of a
  release before the flag, which refuses an unknown field, therefore never sees it. The feature flag is best effort on top of that:
  the node-agent publishes `cybericebox.com/console-kernel-log` on its Node, `ready:1 <relay key>` when the device access service of
  the node answers on `cable.sock` with the feature `kernel-log`, else `unavailable: CONSOLE_KERNEL_LOG_UNSUPPORTED: ...` (or
  `CONSOLE_RELAY_UNREACHABLE`). The value names the relay key of the process that answered, so a ready left behind by an earlier process
  (a rolled-back service is a new process with a new key) no longer counts. The management agent reports `console_cables.kernel_log`
  only when every lab node ready for pods has a ready value of this revision with the relay key now on the node, besides the lines
  being enabled and `microvm.enabled` (the answer is cached for 5 s). A caller sends `kernelLog` only while it reports true.
- Not shown: anything after the container (and its keeper) is gone, a kernel panic, the firmware or a bootloader (there is none: direct
  kernel boot). That is step 2 of the research note (a serial socket of the hypervisor), with the same field.

**The relay (the device access service).** The line of a cable is moved by the device access services of the nodes of its two ends,
never over the lab network or a device NIC: a cable works with every lab interface down.

- **Attach.** An end is attached by running `/.cib/probe/probe port-attach <port>` in the device through the service's containerd exec
  (root in the device with the container's own process block and capability sets, no terminal, so raw bytes). The device is found by
  the white list of the device access service (a sandbox with the operator's UIDs, never the VPN, a gateway or a system pod, by namespace,
  lab and device), its pod must carry the lab's UID (`laboratory.cybericebox.com/lab-uid`: a lab deleted and made again with the same
  names is another lab), and the port list the node-agent sends must have the digest of the pod's `laboratory.cybericebox.com/ports`
  label and contain the port with its kind. Nothing else runs: the service builds the command itself. An attach answers with the byte
  0x06 once the keeper took it; an attach that ends first (exit 3 busy, 4 no keeper, 5 the port failed) is a line that is down
  (`PortDown`), tried again.
- **cable.sock.** The node-agent of a node tells the service of the same node, over `<consoleCables.socketDir>/cable.sock` (a node
  directory only the two pods mount; mode 0660 for group `consoleCables.socketGid`, and the peer must be user `socketUid` of group
  `socketGid`, checked with `SO_PEERCRED`), the whole set of lines of its node (PUT `/v1/lines`) and reads their state. A line names
  the ConsoleCable (namespace, name, UID), the lab and its UID, both ends with their port lists, and the role of the node: `owner`
  (the console end runs here) or `serial` (only the serial end runs here). There is no field for a program, a container or a user, an
  unknown field is refused, and at most 500 lines are taken per node. The service still has no Kubernetes API rights.
- **Same node.** The owner attaches both ends and copies the bytes in its own process.
- **Two nodes.** The owner dials the device access pod of the serial end's node at its pod IP and `consoleCables.port` (default 8081):
  a WebSocket on the pod network, never the lab network.
  - **Identities.** There is no shared key. Every device access process makes its own Ed25519 key pair at start and keeps the
    private key in memory only (never on a disk, gone with the process). It gives the public key to the node-agent of its node over
    `cable.sock`; the node-agent publishes it on its own Node as the annotation `laboratory.cybericebox.com/console-relay-key` (its
    admission policy lets it set that annotation on its own node only). The node-agents give their services, with each line, the key
    published on the peer's node. A node therefore holds no secret of any other node: a compromised node can sign only as itself and is
    served only for the lines whose console end runs on it.
  - **Handshake.** The dialer makes an ephemeral X25519 key and sends its node, the cable, its UID, the lab and its UID, both ends, its
    time, a 16-byte nonce and the ephemeral public key, signed with its identity. The acceptor finds the line its own node-agent gave it
    with the `serial` role, the same cable, UID, lab, lab UID and ends, and the dialer's node equal to the console end's node; it checks
    the signature with the key that node published, the time (within 30 s of its own clock, not before the acceptor process started,
    and not before the first open of that node the process accepted, so an open captured before a restart is not accepted again even
    from a dialer whose clock runs ahead) and the nonce (new for that node, and newer than any nonce of that node
    it had to forget). Only then does it sign anything: its reply carries its own nonce and ephemeral key, signed with its identity over
    the digest of the open, and the owner checks it with the key the serial end's node published. A refusal before authentication is
    unsigned, and a nonce that is not 32 hex characters is never echoed; the owner believes nothing of an unsigned refusal and reports
    the line `PeerUnreachable`. A newer authenticated stream for the same line replaces an
    older one.
  - **Transport.** The session secret is the X25519 secret of the two ephemeral keys, bound (HMAC) to the digest of both signed
    messages. Every message after the handshake is one frame sealed with AES-256-GCM, one key per direction and an authenticated sequence
    number. Nobody on the path can read the line, inject, change, drop, reorder, replay or splice a frame: the receiver ends the line on
    anything but the next frame under its own key. A replayed open (even one whose original never arrived) is accepted at most once and
    gives the replayer nothing: it lacks the dialer's ephemeral private key.
  - **The peer address.** The address of the serial end's pod comes from the node-agent over `cable.sock`; the service takes it only as
    the canonical form of a unicast pod IP (not loopback, link-local, unspecified or multicast, no zone) with the cable port of its own
    listener, checks it again before the dial, and builds the URL from the parsed address and its own port. A compromised node-agent can
    make it dial a pod IP on the cable port and nothing else, and the peer must still prove the published key of the serial end's node.
  - **Abuse bounds.** At most 64 handshakes are pending at once, 16 from one address, each must send its first message within 3 s.
    The nonce cache holds 20000 nonces, at most 2000 per dialer node (the node the signature proved; a node over its quota loses its own
    oldest), and when full forgets the oldest of all. It never refuses for room, so a flood never locks the lines of the others; a
    forgotten nonce stays unusable, since an open is refused unless it is newer than the newest forgotten open of its node.
  - **Rotation and restarts.** A key lives as long as its process: a restart of a device access pod is a new key. The node-agent of
    that node publishes it within a second; the node-agents of the peers give their services the new key with the next pass, which
    restarts the affected lines once (those lines dropped with the restarted pod anyway). Lines between two other nodes are not touched.
    To retire a key by hand, delete the device access pod of the node. There is nothing to rotate in a Secret.
- **Limits.** Each direction of a line is capped at 64 KiB/s (`max_bytes_per_second` of the feature; a real 115200-baud line is
  about 11 KiB/s) and blocks when the far side does not read; a write that is not taken for 30 s ends the line. A node runs at most 500
  lines. Past that the lines are taken in a fixed order (the oldest cable first, then namespace and name) and the tenants share the node:
  one line of each tenant in turn (the tenant label of the lab, else its namespace), and inside a tenant one line of each of its labs in
  turn, so neither a tenant with many labs nor a lab with many cables can take the lines of the others. A refused line is reported with
  the reason `NodeLineLimit`.
- **Retry.** A line that is down is tried again after 0.5 s, doubling to 10 s (back to 0.5 s after a line that stayed up 10 s). A
  device restart ends its attach: the line goes down and is attached again to the new keeper (the console program starts fresh). A
  restart of a device access pod drops the lines of its node; the node-agent gives them again within a second and the keepers keep
  their PTYs, so a logged-in session survives.
- **Network policy** (`terminal.networkPolicy.enabled`, Cilium): ingress on `consoleCables.port` only from the device access pods,
  egress of the device access pods only to the device access pods on that port; nothing else is opened (the proxy still reaches only the
  console port, and only with `terminal.enabled`). With the Cilium policies off the chart renders a plain NetworkPolicy
  `laboratory-device-access-cables` instead: ingress on the cable port only from the device access pods, the console port only from the
  L7 proxy pods, the metrics port as open as without a policy (it needs a CNI that enforces NetworkPolicy). The stream is authenticated
  and sealed on its own either way.
- **Metrics.** `device_access_console_lines{role,state}` (lines of the node, up and down) and `device_access_bytes_total{kind="line"}`;
  refused cable streams count in `device_access_refused_total{code="cable-…"}`. The log has one line when a line goes up or down
  (cable, role, reason), never its bytes.

| Value | Meaning |
|---|---|
| `consoleCables.port` (8081) | the port of the cable stream between the device access pods (on the pod IP) |
| `consoleCables.socketDir` (`/run/cybericebox/console-cables`) | the node directory of `cable.sock` (hostPath of the device access pod and the node-agent) |
| `consoleCables.socketUid`, `consoleCables.socketGid` (0, 0) | the user and group the node-agent runs as: the socket is 0660 for that group and the peer must be that user |

**The node-agent (who drives a line).** Every second the node-agent of a node computes the lines of its node from the ConsoleCables
and the `status.nodeName` of the Devices of their ends, and puts the whole set on `cable.sock`:

- a cable whose **console end** runs on the node is **owned** there: the line goes to the service with the role `owner` and, when the
  serial end runs on another node, the address of the ready device access pod of that node (its pod IP, from the pod cache: the
  node-agent may read pods, the service may not). Without such a pod, or while the serial end has no node, the line is not given and
  the cable says `PeerUnreachable` or `WaitingForDevice`;
- a cable whose **serial end** only runs on the node is given with the role `serial` and the node of the console end: the service of that
  node accepts the owner's stream for it, from that node only, and for nothing else;
- the owner's node-agent writes `ConsoleCable.status`: the node and the attach of each end, `lineUp`, and the `Ready` condition
  (`LineUp`, or `WaitingForDevice`, `PortDown`, `PeerUnreachable`); the operator sums it into `Lab.status.consoleCables` and the
  agent into `LabStatus.console_cables`. A down line never holds a lab or a device back from Ready. A line the node cannot run because
  it runs 500 already says `NodeLineLimit`;
- the operator stamps each ConsoleCable with the node of its console end (annotation `laboratory.cybericebox.com/console-node`, from the
  console Device's `status.nodeName`), and the admission policy `laboratory-node-agent-console-cable-status` lets a node-agent write the
  status of a cable only when that stamp names the node of its bound token (a status write cannot change the stamp). Until the stamp
  follows a moved console end the new owner runs the line but leaves the status for the next pass.

| Event | What happens |
|---|---|
| Lab starts | the owner attaches as soon as both devices run (retry 0.5 s doubling to 10 s); `lineUp` goes true |
| A device restarts in place | its attach ends, the line goes down (`PortDown`) and is attached again to the new keeper (the console program starts fresh) |
| A device is rescheduled | the node-agent of the node the console end now runs on owns the line; the old owner stops it and writes the cable down once unless the new owner already wrote it; a moved serial end changes the peer address |
| A device access pod restarts | the lines of its node drop and are given again within a second; the keepers keep their PTYs, so a logged-in session survives |
| The node-agent restarts | the lines keep running: an unchanged set changes nothing in the service |
| The lab network is down | no effect: the bytes never use it |
| Lab stopped or deleted | the ConsoleCables go with the Lab; the next pass stops their lines and the execs are removed |

The node-agent gets, with the switch on, `get/list/watch` on `consolecables` and `get/update/patch` on `consolecables/status` (none of
it with the switch off), the directory of `cable.sock` (`consoleCables.socketDir`) and the namespace and port of the device access pods.
The operator gets `patch` on `consolecables` (the stamp only; the spec is immutable).

**What the agent reports.** The node-agent keeps the annotation `cybericebox.com/console-relay` on its node: `ready` once the device
access service of the node answers on `cable.sock` with the relay of this release, `unavailable: CONSOLE_RELAY_UNREACHABLE: …` (or
`CONSOLE_RELAY_OUTDATED`) otherwise (the admission policy of the node-agent lets it change this annotation of its own node and no other).
Beside it, `cybericebox.com/console-kernel-log` says whether that service knows the kernel log of a console port (`ready:1 <relay key>`,
or `unavailable: CONSOLE_KERNEL_LOG_UNSUPPORTED: …`; the same policy); `GetFeatures.console_cables.kernel_log` needs it on every lab node.
With the switch off the node-agent writes nothing: no annotation, no line, no status.

**The relay keys.** With the switch on the node-agent also puts the public key the device access process of its node reports on
`cable.sock` on its Node (`laboratory.cybericebox.com/console-relay-key`, an Ed25519 key in base64url; the same admission policy lets it
set that annotation on its own node only, with that shape), and gives its service, with every line, the key published on the peer's node:
to the owner the key of the serial end's node, to the serial end the key of the console end's node. A peer whose node has published no
key yet gets no line (`PeerUnreachable`) until it does. The device access service still reads nothing of the Kubernetes API. `GetFeatures.console_cables.enabled` is true only when the switch is on **and** every lab node
that is ready for pods, and at least one, says `ready`; the backend's `ConsoleCablesAvailable` follows it. The reason of a node that
does not is on the Node, not in the answer (the feature has no reason field).

**Checks on a cluster.** `kubectl get consolecables -A` shows each line (`Line` column); `kubectl get nodes -o
jsonpath='{range .items[*]}{.metadata.name} {.metadata.annotations.cybericebox\.com/console-relay}{"\n"}{end}'` the relay of each node.
The kind e2e (`test/e2e/console_cables_test.go`) logs in over a cable on one node, after a device moved to the other node, and after a
restart of a device access pod.

## 6. Uninstall

```bash
helm uninstall laboratory --namespace laboratory-system
kubectl delete namespace laboratory-system
# CRDs are NOT removed by helm uninstall — remove manually if needed:
kubectl delete crd \
  pools.allocation.cybericebox.com \
  tenants.laboratory.cybericebox.com \
  labgroups.laboratory.cybericebox.com \
  labgroupclients.laboratory.cybericebox.com \
  labgroupaccesspolicies.laboratory.cybericebox.com \
  labs.laboratory.cybericebox.com \
  devices.laboratory.cybericebox.com \
  connections.laboratory.cybericebox.com \
  consolecables.laboratory.cybericebox.com \
  labvpns.laboratory.cybericebox.com \
  labgateways.laboratory.cybericebox.com \
  labtrafficreports.laboratory.cybericebox.com \
  imagepulls.laboratory.cybericebox.com
kubectl delete namespace laboratory-tenants laboratory-upstream
```

---

## Management agent API

The agent (`LabManager`, [`pkg/agent/protobuf/agent.proto`](pkg/agent/protobuf/agent.proto)) is a thin layer: it
writes custom resources and the per-device Secrets, and scheduling is the operator's job. The CRUD API is **plural
only**: every call takes a list, one object is a list of one. There are no singular calls.

| Family | Calls |
| --- | --- |
| LabGroups | `CreateLabGroups`, `ListLabGroups`, `UpdateLabGroups`, `DeleteLabGroups` |
| VPN clients | `CreateLabGroupClients`, `ListLabGroupClients`, `UpdateLabGroupClients`, `DeleteLabGroupClients` |
| Access | `SetLabGroupAccess` (the policies of many groups, full replacement) |
| Labs | `CreateLabs`, `ListLabs`, `UpdateLabs`, `DeleteLabs` |
| Reservations | `CreateReservations`, `ListReservations`, `UpdateReservations`, `DeleteReservations` |
| Devices | `ResetDevices`, `RescueDevices` |
| Other | `Ping`, `Monitoring` (stream), `GetCapacity`, `GetFeatures`, `ListMaintenanceWindows`, `PrewarmImages`, `GetLabGroupActivity` (only with `activityReports.enabled`) |

**References and ids.** Objects are named by id (`ItemRef{lab_group, lab, name}`), never by namespace; the agent
resolves the namespace from the group (`status.namespace`). A LabGroup, and the policy of one, is identified by `name`
alone; a client or lab by `lab_group` + `name`; a device by `lab_group` + `lab` + `name` (the device name).

Ids of LabGroups, Labs and LabGroupClients are **arbitrary strings of 1 to 64 characters** (no control characters), so
any client can use the API. The custom resource is named after the id when that already is a valid DNS-1123 label
(lowercase, at most 63 characters; every UUID is), so `kubectl` shows the real ids. Any other id gets the name `h` +
base36(SHA-256 of the id) (51 characters). The original id is kept in the annotation `laboratory.cybericebox.com/id`;
every answer (results, lists, `Monitoring`, access-policy rules) returns the original, and every lookup by id goes
through the same encoding (`names.EncodeName`). Two ids that would get one name (practically impossible) fail for that item.
Namespaces keep their composed names; device and pod names follow from the CR names.

**Answers.** A mutating call returns one `ItemResult{ref, state, error, retryable, reason}` per item, in request order (selector
calls: sorted by reference). `state` is `CREATED`, `EXISTS`, `UPDATED`, `DELETED`, `NOT_FOUND` or `FAILED`. A failing item
never fails the call; `retryable` marks failures a repetition cures (the object is still being deleted, the group
namespace is not ready yet). The call itself fails with `INVALID_ARGUMENT` only for a malformed request: more than 5000
items, a reserved or invalid label, an invalid selector, a duplicate item or variant id, an unknown variant, device
variables for a device the spec does not have.

**Idempotency.** Re-sending an item whose object exists with the same spec is `EXISTS` (device Secrets are rewritten
with the same values; labels the object lacks are added and reported as `UPDATED`). A different spec for an existing
name is `FAILED` for that item. A lab's spec is compared by a hash the agent stores in an annotation. A write onto an
object that is still being deleted fails with `retryable` (`TERMINATING`); repeat until the object is gone.

**Labels.** Every mutating call has request-level `labels` applied to every item, and per-item `labels` (the item wins on
a conflict). Labels pass through as given, with no re-encoding: keys and values must be valid Kubernetes labels (key
prefix and name, value at most 63 characters, allowed characters only), otherwise the call fails with `INVALID_ARGUMENT`
naming the item. Internal keys are never exposed: the prefix `laboratory.cybericebox.com/`, Kubernetes system keys (`kubernetes.io`, `k8s.io`
domains), `app` and `pod-template-hash` are rejected when set, stripped from every object in `List*` and in `Monitoring`
(the `labels` maps hold only the caller's labels), and a selector that names one (in `List*`, `Update*`, `Delete*`, the
device calls and `Monitoring`) fails with `INVALID_ARGUMENT`. Labels go onto the custom resource. The labels of a Lab are copied to its Devices and their pods when those are
created (a later `UpdateLabs` changes the Lab's labels only). Update calls take `LabelChanges{set, remove}`.

**Scheduling parameters** are dedicated fields, not labels: `deploy_group` (at most 64 characters) and `deploy_after`
(at most 32 deploy groups this one waits for, each at most 64 characters) on LabGroup and Lab items; no commas. The
agent writes the reserved label `laboratory.cybericebox.com/deploy-group` (the group itself when it is a valid label
value of at most 63 characters, otherwise `h` + base36(SHA-256), `names.DeployKey`) and two annotations that keep the
originals: `laboratory.cybericebox.com/deploy-group` and `laboratory.cybericebox.com/deploy-after` (the original keys,
comma-separated). The operator maps the `deploy-after` keys to group labels with `names.DeployKey`. `LabGroup` and `Lab`
return both fields as given.

**Selectors.** `ListLabGroups`, `ListLabGroupClients` and `ListLabs` take names (`items`) or a Kubernetes label selector
(`a=b,c in (d,e),!f`), never both; nothing means everything; `lab_group` narrows a listing of namespaced kinds to one
group. `Update*`, `Delete*` and the device calls take explicit items or `by_selector`. A selector must be non-empty and
may carry `expected_count`: when MORE objects match, nothing is done and the call fails with `FAILED_PRECONDITION`
(reason `COUNT_MISMATCH`, `client.CountMismatch(err)` returns the actual count). A selector matches at most 5000 objects.
For device calls the selector selects labs, and `device` names the device in each.

**Device variables are secrets only.** `DeviceEnv{device, vars}` becomes the write-only Secret `<lab>-<device>-env`
(loaded through `envFrom`, owned by the Lab). The agent never reads it back, and no variable ever lands in the Lab or
Device spec. A `spec_json` that carries `env`, `flags` or similar fields on a device is rejected, as is any unknown field.
There is no "flag" concept in the agent.

**Pull credentials are secrets only, too.** `LabVariant.registry_credentials` (at most 8, one per registry host, no
scheme or path; a password is required) become the write-only `kubernetes.io/dockerconfigjson` Secret
`<lab>-registry` (owned by the Lab; delete-then-create on every `CreateLabs` of the lab), and the agent sets
`Lab.spec.imagePullSecret` to its name. Without credentials the field stays empty; an `imagePullSecret` in `spec_json`
is always ignored. Credentials are never returned, logged or put in a status.

**Variants are not stored.** `CreateLabs` expands every variant into each Lab: the spec is copied into the Lab CR and
the variant's variables are merged with the lab's own (the lab wins per device and variable name) into the Secrets.

**State persistence** is a property of a device in the topology, set at creation and immutable (a lab's spec is never
updated): `devices[].persistence {enabled, debounce}` in `spec_json`, both optional, with the
platform defaults from the chart. `enabled: true` is refused when `devices.statePersistence.enabled` is off in the
chart (the agent reads it as `STATE_PERSISTENCE_ENABLED`, the operator's name); `debounce` must be positive. The excluded paths and the
quota are cluster settings of the chart (`devices.statePersistence.maxFileSize`, default `256Mi`: bigger files are skipped; `devices.statePersistence.excludePaths`, default `/tmp`, `/var/tmp`, `/run`; and `writeQuota`, default `512Mi`: the most of a
participant's writes kept per device). They are configurable only in the chart and cannot be requested per device.

### Reservations through the agent

Every LabGroup and Lab created through the agent runs under a **reservation** of its tenant (spec decision 17); see
"Reservations" in the Scheduler section for what the operator does with them. There is no switch around it:
`GetFeatures` (and `Monitoring.features`) reports `reservations {required: true, ending_notice_seconds}`.

**The calls.** A reservation is `ReservationItem{id, from_unix_ms, to_unix_ms, cpu_millicores, memory_bytes, labels}`.
The id is any string of 1 to 64 characters, encoded into the name of the cluster-scoped `Reservation` like every other
id (the original in the `id` annotation); the agent stamps the tenant label and `spec.tenant`. Times are kept to the
second. `CreateReservations` with the same window and amount again is `EXISTS`, with another `FAILED`; an id another
tenant uses is "not available". `UpdateReservations` (by id or selector) moves `to` and the amount at any time and
`from` only while the reservation has not started; `to` must stay in the future, and the id never changes, so extending
a window or enlarging it is always an update (an `ENDING` reservation turns `ACTIVE` again when `to` moves past the
notice). `DeleteReservations` removes it: the groups that ran under it get the ending notice and are then deleted (the
operator's path for a deleted reservation). `ListReservations` lists the caller's own. A window must be at most 31 days,
`to` after `from` and in the future, cpu and memory positive and at most `MaxInt64/1024` (else `FAILED` for that item); the
quota sums saturate, so no amount can wrap around.

**The tenant's quota.** A create, or an update that enlarges or extends a reservation, is refused with reason
`OVER_QUOTA` when the tenant's reservations would reserve more at the same time (from now on) than its quota (resolved
against the maximum, as `GetCapacity` reports it). A tenant without a quota is not checked; a smaller amount is always
accepted.

**One agent replica for reservations.** The quota check and the fit check below are serialized inside one agent process
(a lock per tenant, a lock per reservation), not across replicas. Two replicas that take calls of the same tenant at the
same time may both let a reservation through the quota check, and nothing behind the agent checks the quota of
reservations again. The chart default is therefore **`agent.replicas: 1`** (one platform is one client, one agent is enough;
scale only if one cannot cope), and the chart **refuses more than one replica** unless `agent.multiReplicaAck=true` states
that this backend does not use reservations through the agent. With one replica there is no PodDisruptionBudget (it would
block every node drain); the agent restarts on the same terms as before, and the platform reconnects.

**Groups and labs.** `LabGroupItem.reservation_id` and `LabItem.reservation_id` name the reservation; the agent writes
the reserved label `laboratory.cybericebox.com/reservation` from the field (never from client labels: the prefix stays
reserved). A lab's reservation is independent of its group's. `LabGroup` and `Lab` (lists and `Monitoring`) return the
id. Per item, in request order (what an accepted item takes counts for the next):

| Reason | When |
| --- | --- |
| `RESERVATION_REQUIRED` | no `reservation_id` |
| `RESERVATION_NOT_FOUND` | no reservation with that id in the caller's tenant |
| `RESERVATION_ENDED` | the reservation takes no more work: ended, being deleted, past `to`, or its tenant is gone (a `PENDING` one is accepted: the operator holds the work until the window opens) |
| `RESERVATION_MISMATCH` | the item's deploy group already runs, or is created in the same call, under another reservation (one deploy group, one reservation) |
| `RESERVATION_FULL` | the item does not fit what is left of the reservation: "not enough room in this reservation (needs ..., left ...)", `retryable` |

What is left is the amount less the requests of the reservation's LabGroups (VPN and gateway, the chart's sizes when
the group sets none) and Labs (their container devices, counted as the scheduler counts them) that are neither being
deleted nor stopped; queued objects count too. A create of an object that exists is idempotent and is not checked again.
The check is made by one agent replica under a lock per reservation; two replicas may let one extra item through, and
the operator then holds it (`ReservationFull`): the operator is the guarantee, the agent only refuses early (run one
replica, see above).

**Attach.** `UpdateLabGroups` / `UpdateLabs` with `changes.reservation_id` puts an object that runs under no
reservation under one of its tenant (not ended), without a fit check; only the label changes (no spec change, no pod
restart). An object that already runs under another reservation is refused with `RESERVATION_MISMATCH`, also through a
create that names another one.

**Monitoring.** `MonitoringUpdate.reservations` holds `Reservation{id, from, to, amount, labels, uid, status}` records
of the subscriber's tenant (the selector applies to their labels): the snapshot has all of them (ended ones until the
operator removes them, a day after the end), a delta the ones whose spec, phase, notice, conditions or usage changed,
the usage (`used_*`, `groups`, `used_at`) at most every 30 s per reservation. A removed reservation is a deleted key
`{kind: "Reservation", name: <id>}`. `status.ends_at_unix_ms` and `ending_reason` say when the groups under it are
deleted while an end is announced: `WindowClosing` at `to`, `TenantGone` one notice after it was given (or `to`), and
`AmountReduced` (`exceeded`, the phase may stay `ACTIVE`) one notice after the reservation was made smaller than what
runs under it, for the groups created before that.

### Tenancy

The agent serves several clients (tenants) from one cluster and keeps them apart. A tenant is a cluster-scoped
`Tenant` resource; the chart always creates `default` and the tenants listed in its `tenants:` values.

```yaml
tenants:
  platform:                  # the Tenant name = the client certificate CN (a DNS-1123 label)
    persistence:
      allowed: true          # may ask for device persistence (needs devices.statePersistence.enabled)
      writeQuota: 256Mi      # optional, capped by devices.statePersistence.writeQuota (the default)
      maxFileSize: 128Mi     # optional, capped by devices.statePersistence.maxFileSize (the default)
    quota:                   # optional; absent = no limit
      cpu: "50%"             # the sum of the CPU requests of the tenant's pods: "32", "500m" or a percentage
      memory: "40Gi"         #   of what the nodes of the lab pool allocate
```

Quote a quota value ("32", "50%"): it is a string. `default` may be listed to change its policy; unless it is, it may use
persistence and has no quota.

#### Tenant images

A tenant's images are pulled with the **tenant's** registry credentials, never the platform's, and the tenant can be limited to
the registries it is meant to use:

```yaml
tenants:
  acme:
    images:
      pullSecret: acme-registry   # kubernetes.io/dockerconfigjson Secret in laboratory-tenants (create it there yourself)
      allow:                      # optional; "registry/repository-prefix", equal or below
        - ghcr.io/acme/
        - docker.io/library
      push:                       # PromoteSnapshot writes a device's snapshot as an image; absent = the tenant cannot push
        secret: acme-push         # kubernetes.io/dockerconfigjson Secret in laboratory-push-secrets (create it there yourself;
                                  #   that namespace holds nothing else, the agent can get a Secret there by name)
        allow:                    # "registry/repository-prefix"; the repository must be equal or below an entry
          - registry.acme.example/team/
images:
  tenantDeny:                     # platform-wide, every tenant: the platform's private registries and organizations
    - ghcr.io/cybericebox-platform/
```

- **Device pods.** The platform's `imagePullSecrets` go only on the platform's own pods (operator, node-agent, agent, proxy, VPN and
  gateway). Device pods and the prepull never get them. A tenant with `images.pullSecret` has that Secret copied by the operator
  into each of its group namespaces as `tenant-registry` and set on its device pods; a tenant without one pulls anonymously.
  Adding or removing the secret later changes the pod template of the tenant's devices on their next reconcile (a running device
  is restarted by its Deployment). A missing or non-registry Secret keeps the group from reconciling, with the reason in the
  operator log.
- **Image cache.** A tenant with `images.pullSecret` (and a lab with credentials of its own) uses the cache like every tenant: the
  operator writes the credentials into the namespace `laboratory-upstream` (see "The namespace laboratory-upstream"), and the registry
  gate proves every pull against the upstream registry with them, so a private image is never fetched with anyone else's
  credentials and never served to a pod that cannot prove access. The platform's own credentials are never used for a tenant's images.
  Keep the platform's private repositories out of reach with `images.tenantDeny` (and the tenant's `allow`).
- **Allow and deny lists.** The management agent enforces them on `CreateLabs` (`PERMISSION_DENIED`, naming the device) and
  `PrewarmImages` (the image is `FAILED` and never fetched; the list of warmed images an empty request returns shows only what the
  tenant may use). Entries are `registry/repository-prefix`: a reference is covered when it equals an entry or lies below it, on
  path boundaries (`ghcr.io/acme` covers `ghcr.io/acme/web`, not `ghcr.io/acme-private/web`); a Docker Hub image is
  `docker.io/library/nginx`. A tenant with no `allow` may use any image `tenantDeny` does not exclude. `tenantDeny` always wins.
  A reference that names the platform's registry or image cache (`localhost:5035/...`) is refused outright: a
  tenant names the original image and the operator routes it. Labs created directly with kubectl are not checked.

- **Identity and certificate.** The tenant of a call is the CN of the verified client certificate, and the CN is the Tenant's name.
  The tenant obtains its certificate by enrolling with a one-time token (see [Enrollment & access keys](#enrollment--access-keys)): its
  private key stays with it. A certificate whose CN is not a Tenant is `PERMISSION_DENIED` on every call (the Tenant resources are the
  only allowlist). A call without a client certificate (TLS or mTLS off, local development) is the tenant `default`.
- **Stamp.** Every object the agent creates (LabGroups, Labs, VPN clients, access policies) gets the reserved label
  `laboratory.cybericebox.com/tenant`. The operator copies it to the Devices and pods of a Lab and the pods of a
  LabGroup. Like every reserved label it is hidden: never in answers, never accepted from a client, never allowed in a selector.
  Objects without the label (created before tenancy) belong to the `default` tenant.
- **Scope.** Every RPC is implicitly scoped to the caller's tenant: `List*`, `Update*`, `Delete*`, the device calls and `Monitoring`
  see only its objects, combined with the caller's own selector (which can narrow the scope but never widen it). Objects inside a
  LabGroup belong to the tenant of the group. Another tenant's object is `NOT_FOUND` for every operation, as if it did not exist.
  LabGroup ids are global: creating an id that belongs to another tenant fails for that item with "the id is not available", with
  no hint that it exists or is being deleted.
- **Persistence policy.** A topology may ask for `devices[].persistence.enabled` only if the platform allows persistence and
  the tenant's `persistence.allowed` is true; otherwise the agent refuses it (`INVALID_ARGUMENT`). The write quota and the
  maximum file size of a device are the tenant's, capped by the chart values (a tenant without its own gets the chart's), and are
  stamped on the Device when it is created, like the persistence choice itself: changing a Tenant later affects new devices only.
- **Group overhead.** Every LabGroup runs a VPN pod and an internet gateway pod of its own. Their resources are chart values
  (`vpn.resources`, `inetGateway.resources`: `cpu` and `memory`, requests = limits, so the pods are Guaranteed). The defaults are
  `100m`/`320Mi` for the VPN and `100m`/`96Mi` for the gateway. Measured on the local stand (kubectl top every 10 s): an idle VPN pod uses
  1m CPU (p95 4m) and 16Mi; with ten active peers pulling pages in a loop it peaks at 55m CPU and 195Mi, so 320Mi leaves about half as headroom; the gateway is a web proxy and a DNS answerer, so its CPU follows the traffic of the labs: about 1m per Mbit/s (kind, each lab 50 Mbit/s down, 2 Mbit/s up, 50 DNS q/s: 5 labs 102m average and 149m peak, 10 labs 113m and 208m peak; the test link, not the gateway, was the limit), memory 60-80Mi whatever the load, and a start under 10m CPU takes about 20 s. The VPN's data path is the kernel's WireGuard and its pod only manages peers and firewall rules. The operator
  uses them for a group created without an explicit size (see "Sizing of a group's own pods"); existing groups keep what they have (changing a value never restarts a live VPN). `GetCapacity`
  reports their sum as `group_overhead_cpu_millicores` and `group_overhead_memory_bytes`: what one group adds to its labs, for sizing a reservation.
- **Resource quota.** The scheduler caps the sum of the CPU and memory requests of the tenant's dispatched pods (started, starting
  or failed). A pod that would pass the cap waits, the lab's `scheduling.reason` is `TenantQuota`, and other tenants' pods go on.
  A percentage is a percentage of the CPU and memory the lab nodes allocate.
- **Capacity.** `GetCapacity` and the `capacity` of the `Monitoring` stream are the caller's view only: its quota (if any), what its
  pods reserve (the sum of their requests) and use (metrics-server, when installed), and what is free (quota minus reserved). The quota
  shown is net of the hidden packing reserve (see "Packing reserve"). No
  cluster totals are exposed. The same reserved and used totals are in `Tenant.status` (refreshed by the agent):
  `kubectl get tenant platform -o yaml`.
  The one number about the cluster layout is the **largest device the agent can place** (`has_max_device`, `max_device_cpu_millicores`,
  `max_device_memory_bytes`): per resource, the largest allocatable of a lab node (the nodes of the lab node selector, cordoned,
  NotReady and rebooting ones included, whether their node-agent runs now or not) net of the scheduler's platform reserve (`scheduler.platformReserveCpu/Memory` off
  the node first, then `platformReservePercent` of the rest, per node) and of the packing reserve. It is an upper bound per resource: the scheduler fails a pod (`DoesNotFit`) only when
  no single node holds its CPU and memory together. It is one amount: no node list, no node names, no per-node free room reach a
  tenant. The backend uses it to refuse planning a device that no node could hold; the per-node math stays in the agent and the
  scheduler. The two values may come from different nodes, so it can overstate a device that needs both at once; the
  scheduler fails such a device with `DoesNotFit`. It is not limited by the tenant quota, and it is absent (`has_max_device` false) for an
  agent that has no schedulable node or an older one.
- **Features.** Everything the laboratory owns that the backend needs reaches it only through the agent: `GetFeatures` and the
  `features` of the `Monitoring` stream (sent with the first message and again when they change; a change shows at the next
  heartbeat at the latest, so the backend needs no polling). The answer is the caller's tenant view:
  `state_persistence` (`available` = the cluster enables it AND the Tenant is allowed; the default debounce; the write quota and
  maximum file size, the tenant's limit capped by the cluster's; the excluded paths), `image_cache` (enabled, registries),
  `scheduler` (enabled, `max_pods`), `endpoints` (the labs domain, the VPN endpoint), `proxy` (`grant_max_ttl_seconds`: the longest exp - iat of a web grant the proxy accepts, 8h, chart `proxy.l7.grantMaxTTL`; the terminal's is `terminal.grantMaxTTL`) and `certificate` (`not_after_unix` of the client
  certificate the call came with, `issued_ttl_seconds` of new ones: the backend schedules `RenewCertificate` from the expiry, and the
  expiry changes only when it reconnects with the renewed certificate). Quotas and the group overhead stay in `GetCapacity`. The agent
  gets the cluster values from the same chart keys as the operator (`devices.statePersistence.*`, `scheduler.enabled/maxPods`,
  `registry.cache`, `operator.baseDomain`, `operator.publicVPNEndpoint`, `agent.enrollment.certificateTTL`).
- **Limits.** `limits` in the features (`device`, `lab`, `group`, `tenant`; 0 = no limit) is a sanity ceiling, not a sizing profile, and `CreateLabs`
  enforces it: `limits.device.maxCpu` (2000m) and `maxMemory` (4Gi) per device; `limits.lab.maxDevices` (20 devices; switches and
  hubs count, see "Lab ceilings" below); per LabGroup `limits.group.maxLabs` (50) and the optional sums over all its labs `limits.group.maxCpu` / `maxMemory`
  (`"0"` = unlimited); `limits.tenant.maxLabs` (0 = unlimited; the tenant's resource quota still applies). There is no per-lab resource
  cap. Devices are planned at their requests (the CPU limit above the request is a burst and is not counted), so a group's sum is what it reserves. A device's resources are its
  CPU request, else its CPU limit, else the planning profile `limits.device.defaultCpu` (100m) / `defaultMemory` (256Mi) (memory: limit, else request), which is also what the
  scheduler gives a device without resources. A variant over a device or lab cap is `InvalidArgument` naming the variant, the device and both
  numbers. Over a group or tenant cap the new items are `FAILED` (`ResourceExhausted` reason, not retryable); an item whose lab exists is
  not new. The counts are checked when the call arrives. Labs created directly with kubectl are not checked.
- **Monitoring** is cut to the tenant before the user selector.

### Required values and defaults

**The inputs.** The images and the chart take the minimum: `operator.publicVPNEndpoint`, `operator.baseDomain` and `operator.supportEmail` are
required (the render fails when one is empty), with an ACME issuer also `certManager.email`; everything else has a default that suits any
installation (an override stays possible, nothing is required). **One release tag** drives every image: `image.tag` (empty = the chart
appVersion); `<component>.image.tag` pins one image to another build. The images of the VPN, gateway and netconfig pods are passed to the
operator as `VPN_IMAGE` and `NETCONFIG_IMAGE` (the gateway is the VPN image, one image with two commands: `GATEWAY_IMAGE` is passed only when
`inetGateway.image` differs), and the operator refuses to start without them and without `SUPPORT_EMAIL`. `agent.domain` is derived
(`ctl.<operator.baseDomain>`) unless set, and the agent reads the lab domain and the VPN endpoint it reports from the operator's values.
**One name for one setting**: what both the operator and the agent read (the scheduler, the device limits, the state persistence and image cache
settings, the lab node selector and tolerations, the pod sizes, the pull secrets, the lab domain) is rendered once by the chart
(`laboratory.sharedEnv`) under the operator's names (`SCHEDULER_*`, `DEVICE_*`, `STATE_*`, `IMAGE_CACHE_*`, `LAB_NODE_SELECTOR`, ...), and the agent
reads the grant limits under the proxy's names (`GRANT_MAX_TTL`, `TERMINAL_GRANT_MAX_TTL`).
**Constants of the platform** are only ports INSIDE the cluster network, baked into the images and not values: the WireGuard port 51820 (the
VPN pods, the wg-demux and the `targetPort` of its LoadBalancer Service), the HTTPS port 8443, the probe ports of the proxy (8081 for L7, 8082 for the wg-demux), the metrics port of the wg-demux (8083), and
the registry relay port 5035 on every node. Everything else that is a tuning knob stays an **optional value** (and an optional environment
variable of the image with the same default, so it can be overridden without a rebuild): the agent's monitoring sizes (`agent.monitoring.*`),
`vpn.statsInterval`, the node-agent's host paths, socket, bridge, health port and device-plugin directory (`nodeAgent.ovsSocket`,
`ovsRunHostPath`, `ovsDBHostPath`, `grpcSocket`, `ovsBridge`, `healthPort`, `devicePlugin.dir`), `agent.namespace`, the priority class names
(`priorityClasses.<class>.name`), and, as environment variables only, `OPERATOR_ADMISSION_POLICY_TIMEOUT`, `OPERATOR_NAMESPACE`,
`OPERATOR_SERVICE_ACCOUNT`, `AGENT_SERVICE_NAMESPACE`, `AGENT_SERVICE_ACCOUNT`, `AGENT_RELEASE_NAMESPACE`, `AGENT_PULL_SECRET_NAMESPACE`, the
node-agent's `TUN_CHECK_PATH`, `CGROUP_ROOT`, `STATE_WORK_DIR`, `IMAGE_PULL_CONCURRENCY`, `IMAGE_PULL_TIMEOUT`, the registry address
(`STATE_REGISTRY_ADDR`, `AGENT_REGISTRY_ADDR`, `IMAGE_CACHE_PREFIX`, passed by the chart for the release namespace) and the TLS files of the proxy
and the agent (`TLS_CERT_PATH`, `AGENT_TLS_CERT`, ...). A values file that still sets one of the in-network ports (`operator.vpnServicePort`,
`registry.forwardPort`, `proxy.l7.listen`, `proxy.l7.healthPort`, `proxy.wg.listenPort`, `proxy.wg.healthPort`) fails the render ("... was
removed") instead of being ignored. Where a code default remains it mirrors the value in `values.yaml` (for example `registry.cache.pinTTL` 30m,
`nodeAgent.criSocket` `/run/k0s/containerd.sock`).

**The WireGuard port outside the cluster** is `proxy.wg.publicPort` (default 51820): the UDP port of the LoadBalancer Service, where clients connect
(the Service forwards it to 51820 inside). `operator.publicVPNEndpoint` is a host, or host:port. Without a port, `proxy.wg.publicPort` is appended, and
the result is what the operator and the agent advertise (`PUBLIC_VPN_ENDPOINT`; a binary without the chart also appends 51820 to a bare host). With a
port, the address is advertised as it is: that is for a front (a cloud load balancer, a firewall) that maps its public port to `proxy.wg.publicPort`.

**The WireGuard port of a VPN pod is reachable from the outside only.** The WireGuard listener of the VPN pod binds every address, so, left alone, a
device of the lab could send packets to it over a lab interface. At start, BEFORE the WireGuard interface exists, the VPN pod installs two INPUT rules for
its UDP port (the iptables of the pod, the IPv6 ones too when the pod has ip6tables): `-i <uplink> -p udp --dport 51820 -j ACCEPT`, then
`-p udp --dport 51820 -j DROP`. The uplink is `EXTERNAL_INTERFACE` (`eth0`, the pod network: the wg-demux of the proxy delivers the clients' packets
there). A packet to the port that arrives on any other interface, the lab interfaces `lab<N>` and the tunnel interface among them, is dropped, whatever
its source or destination address is. The CiliumNetworkPolicy of the VPN pod already lets only the proxy pod reach the port from the pod network; it
does not see the lab interfaces, which is why the rule is in the pod itself. The internet gateway pod has no listening port at all (no metrics, no
probes, no server), so a lab device finds nothing to reach there; its forwarding filter is unchanged. The ACME directory of the issuer is `certManager.acme.server`
(empty: the Let's Encrypt preset of `certManager.acme.presets` chosen by `certManager.staging`).

Also explicit values (each default mirrors the code default): `operator.groupNetworkPolicy.enabled` (true, the default-deny baseline of every
group namespace; `operator.networkPolicy.enabled` is the policy of the operator pod itself), `devices.statePersistence.retentionInterval` (10m),
`agent.id` (`laboratory-agent`) and `agent.tenantStatusInterval` (30s). The VPN pod samples its traffic statistics every `vpn.statsInterval` (30s); a new WireGuard handshake (a client that connects) is published within 2 s, without waiting for that interval.

**Defaults of the binaries that the chart also sets.** The operator's defaults are the safe ones the chart has: `OPERATOR_REQUIRE_ADMISSION_POLICY`,
`AGENT_ENABLED` and `PROXY_ENABLED` are on, and `--leader-elect` is on (`--leader-elect=false` and `OPERATOR_REQUIRE_ADMISSION_POLICY=false` for a manager
on a developer's machine, as `mise run run` does). The proxy's `MAX_CONNECTIONS` and `LIVE_TOTAL` default to 2500, the values the chart and its memory limit
(512Mi) were measured with.

### Enrollment & access keys

A tenant's private keys never leave it. The platform (the tenant's backend) generates its own client key and access key
pair, and sends the cluster only public material: a certificate request and the access public key.

1. **The token.** When a `Tenant` exists, the operator generates a random one-time enrollment token. Only its SHA-256 and
   expiry (`agent.enrollment.tokenTTL`, 24h) go to `Tenant.status.enrollment`; the token itself is shown once, in the Secret
   `tenant-<name>-enrollment` of the namespace `laboratory-tenants`. The admin reads it and hands it to the tenant:

   ```bash
   kubectl -n laboratory-tenants get secret tenant-platform-enrollment -o jsonpath='{.data.token}' | base64 -d
   ```

   When the token is used, the Secret is removed. An expired token disappears the same way. For a new token annotate the Tenant
   (the operator makes it, replaces the Secret and removes the annotation):

   ```bash
   kubectl annotate tenant platform laboratory.cybericebox.com/regenerate-enrollment-token=true
   ```

2. **Enroll** (agent RPC over plain TLS, server authentication only: the client has no certificate yet). The request is
   `{token, csr_pem, access_public_key_pem, access_key_id}`. The agent verifies the token (hash, expiry, unused) and the request
   (a valid signature; EC P-256 or stronger, or RSA 2048 or more; the requested subject is ignored), signs a client
   certificate with CN = the tenant name from the client CA (`agent.enrollment.certificateTTL`, 30 days, never past the CA), stores the
   access public key and burns the token. The answer is `{certificate_pem, chain_pem, not_after_unix}`: **tenant identity = the client certificate CN** (the tenant name, no prefix, a DNS label); there is no separate tenant field, a client reads the CN from the certificate. A used, expired
   or unknown token is `PERMISSION_DENIED` with one and the same message. Access keys are Ed25519 (PKIX PEM); an id is 1 to 64 characters
   of `A-Z a-z 0-9 . _ -`.
3. **Renewal and rotation** (mTLS, as the tenant). `RenewCertificate{csr_pem}` issues a new certificate with the same CN for a
   new key. `RotateAccessKey{public_key_pem, key_id}` adds a key (a tenant keeps at most 10); `RemoveAccessKey{key_id}` removes one,
   never the last. A rotation overlaps: add the new key, switch the backend to it, remove the old one.
4. **Where the keys are.** The agent keeps them in the Secret `tenant-<name>-access-keys` of `laboratory-access-keys` (one entry per key id,
   the PEM public key); the proxy reads them from there (it watches that namespace and nothing else). The agent has no role in `laboratory-tenants`.
5. **Grants.** The proxy accepts a device web session only as a **grant**: a compact JWS signed with EdDSA by an access key of the tenant it
   names (header `kid` = the key id, `typ` = `cib-grant`; `iss` = the tenant, `aud` = `laboratory-proxy` (and `laboratory-device-access` for a console), `sub` = the LabGroupClient, `iat`, `nbf` and `exp`
   at most `proxy.l7.grantMaxTTL` (8h) apart), plus `group_id`, `lab`, `dev`, `kind` (`web` or `console`) and `host` (the FULL host name of the device access host, `<device>-<code><letter>.<base domain>`, which must equal the request's host without its port: a grant opens one device and no other host of the same group). The platform's page posts it (`grant`, and an optional `next` path) to `https://<host>/_auth` from a new tab; the proxy requires the `Origin` of the post to match `proxy.l7.platformOrigins` (an empty list refuses every grant), verifies the grant and answers `303` with the host-only cookie `cib_grant` (`Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain`; `Max-Age` = `exp - now`); every later request on that host verifies the cookie again, bound to the same host. The grant is in no URL and no `Referer`, and a `GET /_auth` consumes nothing. Every failure (signature, expiry, host, kind, tenant, origin, size) is the same card, `expired` with `401`. The group must belong to the issuer (the tenant
   label of the LabGroup): a tenant cannot open another's labs, even with a perfect signature, and a session stops when its group
   changes owner or the tenant's key is removed (a verified cookie is cached for at most 30 s). There is no renewal and no sliding session: the platform issues a new grant when the user opens the device again. There is no shared lab access key and the proxy holds no secret of its own.
   **Two lists must be kept as a pair.** `proxy.l7.platformOrigins` says which pages may *post* a grant to `/_auth`, and `terminal.embedding.allow` says which pages may *frame*
   the console page and open its WebSocket (the `Origin` is matched against it). Both must cover every site that opens a device, including an event site served on per-event hosts
   (use `https://*.base` entries, with the `deny` list for the hosts under it that must not embed): a site in one list and not the other posts and gets a console that will not frame, or the reverse.
   **A page that sends `Referrer-Policy: no-referrer` makes the browser send `Origin: null` on the form post, which the proxy refuses (the card `expired`)**: the platform pages that
   open devices must send a policy that keeps the origin (`strict-origin-when-cross-origin`, the browser default; not `no-referrer`).
   The cookie is named `__Host-cib_grant` (`proxy.l7.grantCookieName`): the prefix makes a browser accept it only as `Secure`, `Path=/` and without a `Domain`, so a sibling site under the parent
   domain cannot set or shadow it; a request that carries two cookies of the name carries no grant.
6. **Without enrollment.** Setting `agent.tenantCertificates.enabled` makes cert-manager issue a client certificate (and key) per tenant into
   the Secret `laboratory-agent-client-<name>-tls`. This is a manual fallback, off by default; the access key must then be
   registered some other way (the agent only writes it through `Enroll` and `RotateAccessKey`).

The agent accepts a connection without a client certificate and requires one for every call except `Enroll`. The CA key
(`laboratory-agent-ca`) is mounted into the agent for signing.

**Limits.** Ids and deploy keys at most 64 characters, `deploy_after` at most 32 keys, at most 5000 items per call, a request of at most 4 MiB (`MaxRecvMsgSize`; a bigger one is refused with `ResourceExhausted` before it is decoded, so split a very large batch into several calls) and an answer of at most 64 MiB (`MaxSendMsgSize`; the Go client sets
the matching call options), bounded internal concurrency (16 calls to the Kubernetes API per request).

### Examples (Go, `pkg/agent/client`)

```go
conn, _ := client.NewConnection(client.Config{Endpoint: "agent.example.com:443", TLS: client.TLS{Enabled: true, /* ... */}})
defer conn.Close()

// LabGroups: request labels for all, item labels per group, scheduling fields.
res, _ := conn.CreateLabGroups(ctx, &pb.CreateLabGroupsRequest{
    Labels: map[string]string{"event": "e1"},
    Items: []*pb.LabGroupItem{
        {Name: "e-1-t-1", Labels: map[string]string{"team": "alpha"}, DeployGroup: "0198c0a4-7a41-7000-8000-000000000001"},
        {Name: "e-1-t-2", DeployAfter: []string{"0198c0a4-7a41-7000-8000-000000000001"}},
    },
})
for _, r := range res.Results { fmt.Println(r.Ref.Name, r.State, r.Error) }

// Suspend every group of the event, but only if exactly the 2 expected ones match.
conn.UpdateLabGroups(ctx, &pb.UpdateLabGroupsRequest{
    BySelector: &pb.Selector{Selector: "event=e1", ExpectedCount: proto.Int64(2)},
    Changes:    &pb.LabGroupChanges{Suspended: proto.Bool(true)},
})

// VPN clients: the config with the private key is in the CREATED result, once.
cl, _ := conn.CreateLabGroupClients(ctx, &pb.CreateLabGroupClientsRequest{
    Items: []*pb.LabGroupClientItem{{LabGroup: "e-1-t-1", Name: "p-alice"}, {LabGroup: "e-1-t-1", Name: "p-bob"}},
})
fmt.Println(cl.Results[0].Client.Status.Config)

// Access for many groups at once.
conn.SetLabGroupAccess(ctx, &pb.SetLabGroupAccessRequest{Policies: []*pb.LabGroupAccessPolicy{{
    LabGroupName: "e-1-t-1",
    Rules: []*pb.LabGroupAccessRule{{Action: pb.LabGroupAccessAction_LAB_GROUP_ACCESS_ACTION_ALLOW, ClientNames: []string{"p-alice"}, LabNames: []string{"web"}, GatewayNames: []string{"vpn"}}},
}}})

// Labs: each variant (spec + common variables) is sent once, items refer to it.
conn.CreateLabs(ctx, &pb.CreateLabsRequest{
    Labels: map[string]string{"event": "e1"},
    Variants: []*pb.LabVariant{{
        VariantId: "web-v3", SpecJson: specJSON,
        Env: []*pb.DeviceEnv{{Device: "web", Vars: map[string]string{"MODE": "ctf"}}},
    }},
    Items: []*pb.LabItem{
        {LabGroup: "e-1-t-1", Name: "c-1", VariantId: "web-v3", Env: []*pb.DeviceEnv{{Device: "web", Vars: map[string]string{"FLAG": "..."}}}},
        {LabGroup: "e-1-t-2", Name: "c-1", VariantId: "web-v3", Env: []*pb.DeviceEnv{{Device: "web", Vars: map[string]string{"FLAG": "..."}}}},
    },
})

// Rewrite one device's Secret, delete all labs of a group's round, reset a device.
conn.UpdateLabs(ctx, &pb.UpdateLabsRequest{Items: []*pb.UpdateLabItem{{LabGroup: "e-1-t-1", Name: "c-1",
    Changes: &pb.LabChanges{Env: []*pb.DeviceEnv{{Device: "web", Vars: map[string]string{"FLAG": "new"}}}}}}})
conn.DeleteLabs(ctx, &pb.DeleteRequest{BySelector: &pb.Selector{Selector: "round=1", LabGroup: "e-1-t-1"}})
conn.ResetDevices(ctx, &pb.DevicesRequest{Items: []*pb.ItemRef{{LabGroup: "e-1-t-1", Lab: "c-1", Name: "web"}}})
```

---

## Nodes

### A new node and the CNI config

The node-agent's init container `install-cni-conf` wraps the node's real CNI config (Cilium's) with `cni-gate` in `00-cybericebox.conflist`. On a fresh node
Cilium can need minutes (image pull, agent start, scale-out on a cloud), and until its config exists the init container **waits and retries every 5 s**; the node-agent
pod stays `Init:1/2` and the log says `install-cni: waiting for base CNI config`. It never writes a substitute config on its own: a pod must not get an address from anything but
the cluster's CNI, because a node with a different pod network for some of its pods breaks routing and can collide with the pod CIDR. If a node stays in `Init` for a
long time, look at the CNI agent on that node (`kubectl -n kube-system get pods -o wide`), not at the node-agent.

`nodeAgent.cniFallbackTimeout` (default empty) is the explicit opt-in for a cluster that has no other CNI: with a Go duration such as `10m`, a built-in `ptp` + `host-local`
config (10.244.0.0/16) is written after that long without a base config. Leave it empty on any cluster with Cilium.

### The lab interfaces of the VPN and gateway pods

A team's VPN pod and gateway pod have one interface per lab (`lab<N>`, the lab's network index). The Deployment's pod template carries **no list** of them: the node-agent
derives the list from the group's `LabVPN` and `LabGateway` objects (the operator makes one per lab with a VPN or an internet leg; it lives until the VPN or gateway
process has cleaned up after the lab). It attaches a lab's interface to the **running** pod's network namespace when the object appears and takes it out
(OVS port and veth) when the object is gone. Adding or removing a lab therefore never changes the Deployment and never restarts the team's VPN or gateway pod: the tunnel and
the sessions stay. The VPN and gateway processes already wait for `lab<N>` to appear and react to their `LabVPN` / `LabGateway` objects (addresses, routes, allowed IPs,
NAT and egress rules), so nothing else is needed. A pod that is (re)created gets all the interfaces its group's objects list. Only the node-agent of the pod's node acts, and
only on its own node: after a pod moves to another node, its legs are made there.

Test plan on the stand (a group with VPN and internet on two labs):

1. `kubectl -n <group-ns> get pods -l laboratory.cybericebox.com/component=vpn -o wide`; note the pod name and IP, and the `RESTARTS`/`AGE` of the `vpn` and `gateway` pods.
2. Connect a participant with the client's WireGuard config and keep a continuous `ping` of a device of lab 1 running.
3. Create lab 2 (VPN on) in the same group. Expect: the `vpn` pod name, IP and AGE do not change; `kubectl -n <group-ns> exec deploy/vpn -- ip -br link` shows `lab2` next to `lab1`;
   `LabVPN labvpn-<lab2>` reaches `Ready`; the ping does not drop, and a device of lab 2 is reachable over the same tunnel.
4. Repeat with a lab that has the internet leg: the `gateway` pod does not restart; `ip -br link` in it shows the new `lab<N>`; the lab's devices reach the internet.
5. Delete lab 2. Expect: `lab2` disappears from `ip -br link` of the `vpn` (and `gateway`) pod, the OVS port is gone on the node
   (`kubectl -n laboratory-system exec ds/laboratory-node-agent -c ovs -- ovs-vsctl list-ports br-ovs` has no port named like the lab's leg), the pod name, IP and AGE are unchanged, the ping of
   lab 1 never dropped.
6. Create and delete five labs in a row: the pods do not restart at all. Check `kubectl -n <group-ns> get deploy vpn gateway -o jsonpath='{.items[*].metadata.generation}'` is the same before and after.
7. Delete the `vpn` pod by hand: the new pod gets `lab1` and any other lab's interface from the objects (a few seconds after it is Running), and `LabVPN` returns to `Ready`.
8. Restart the node-agent pod of the node (`kubectl -n laboratory-system delete pod <node-agent-pod>`): the pods and their interfaces stay; no leg is removed for a lab that still exists.

### Which nodes run labs

A lab pod (device, VPN, gateway) needs the node-agent of its node: the node-agent wires the device's network into Open vSwitch and its `cni-gate` plugin is
what gives the pod its interfaces. A pod that lands on a node without a working node-agent gets a plain Cilium address and no OVS wiring: a lab outside the
layer-2 isolation model. Two rules keep that from happening:

1. **The node-agent runs on exactly the nodes that can host lab pods: the lab pool.** Its DaemonSet has the pool's selector (`node-restriction.kubernetes.io/cib-pool=lab`, a constant of the chart) and the pool's tolerations (`pools.lab.tolerations`) and, in addition, tolerates Cilium's `node.cilium.io/agent-not-ready` taint so that it starts while the CNI
   comes up. There is no `excludeControlPlane`. A schedulable control-plane node takes labs only when infrastructure labels it into the lab pool and `pools.lab.tolerations` tolerate its taint, for example
   `{key: node-role.kubernetes.io/control-plane, operator: Exists}`. A node outside the lab pool has no node-agent and takes no lab.
2. **A lab pod is placed only on a node whose node-agent is ready.** The node-agent sets the label `laboratory.cybericebox.com/node-agent-ready=true` on its own node once
   it is up (Open vSwitch is programmed, the gRPC socket listens) and removes it when it stops. The chart adds this label to the lab node selector (`LAB_NODE_SELECTOR` of the
   operator, `LAB_NODE_SELECTOR` of the agent too: the same value under the same name), so it is a required node selector of every VPN, gateway and device pod, and the scheduler and the capacity numbers count only
   marked nodes. A node whose node-agent stops (rollout, crash loop, removed) takes no new lab pods; pods already there keep running. After a hard crash the label stays until the pod restarts
   (a few seconds); a node-agent that is gone for good leaves a stale label, which you remove with `kubectl label node <node> laboratory.cybericebox.com/node-agent-ready-`.
   The node-agent may patch only that one label of its own node: the ValidatingAdmissionPolicy `laboratory-node-agent-label` (rendered with `operator.admissionPolicy.enabled`) refuses any other
   change and any other node, using the node name in the bound token of its pod.

Check a node: `kubectl get nodes -L laboratory.cybericebox.com/node-agent-ready` and `kubectl -n laboratory-system get pods -l app=node-agent -o wide`. A new node takes labs only after its
node-agent is `Running`.

### Pools and the entry

**Pools.** The cluster is split into pools of nodes told apart by the label `node-restriction.kubernetes.io/cib-pool` (a label a node cannot set on itself, so a rooted
node cannot move into another pool). The selector of a pool is a **constant of the chart**: there is no value to point a component at another pool, and a values file that
sets a `nodeSelector` of a component is refused. Infrastructure labels the nodes before the chart is installed (a node without the label takes no pod and the install
leaves them Pending) and owns the taints; the only values are the tolerations of the two pools, `pools.lab.tolerations` and `pools.labControl.tolerations`.

| Pool (`cib-pool=`) | Runs |
| --- | --- |
| `lab` | the device, VPN and gateway pods (made by the operator), the node-agent, node-state, the device access service, the checker, the WireGuard demux and the L7 proxy |
| `lab-control` | the operator, the management agent, the lab scheduler and the registry (zot and its gate) |

The pods of the lab pool hold no registry credential and no image pull secret; the pods of the lab-control pool keep the platform's `imagePullSecrets`. The firewall
between the pools (a lab node reaches nothing of the control pool) is infrastructure's.

**The entry** has no Gateway: the proxy and the VPN, and with `exposure: open` the agent, are reached from outside the cluster through `NodePort` Services with
`externalTrafficPolicy: Local`, behind load balancers that infrastructure makes. The client's address reaches the pod as the TCP peer (the load balancer must preserve it), and each load balancer health-checks the nodes it targets,
so a node without a pod of the component takes no traffic.

| Service | Port | Values |
| --- | --- | --- |
| `laboratory-proxy-l7` (namespace `laboratory-proxy`) | TCP 443 to the proxy's own TLS (`proxy-tls`) | `proxy.l7.service.nodePort`, `proxy.l7.service.externalIPs`, `proxy.l7.service.annotations` |
| `laboratory-agent` (only with `exposure: open`; otherwise `ClusterIP`) | `agent.grpcPort` (mTLS stays) | `agent.service.nodePort`, `agent.service.externalIPs`, `agent.service.annotations` |
| `laboratory-proxy-wg` (namespace `laboratory-wg`) | UDP `proxy.wg.publicPort` to 51820, in every demux mode | `proxy.wg.nodePort`, `proxy.wg.service.externalIPs`, `proxy.wg.service.annotations` |
| `laboratory-registry` | TCP 5443, the gate (nodes, by `registry.gate.address`) | `registry.gate.service.nodePort`, `registry.gate.service.annotations` |

**External IPs of the public entries.** A load balancer that delivers to the node with its own address and the public port as the destination (Google's
passthrough load balancers) instead of the node port needs that address on the Service: `proxy.l7.service.externalIPs`, `proxy.wg.service.externalIPs` and, with
`exposure: open`, `agent.service.externalIPs` (one IPv4 address each, empty by default; infrastructure sets them on Google only). Cilium then serves address:port on
the node with the same `Local` policy. An in-cluster pod that dials such an address is answered by Cilium on its own node, so these entries must have no
in-cluster callers (they have none: the backend dials the agent's Service name). The registry gate takes no external IP: its callers are the lab nodes, and on
Google its load balancer port is its node port (`registry.gate.address` carries that port). `registry.gate.service.externalIPs` is refused at install time.
The chart refuses an address that is not one plain IPv4 address of the load balancer: a CIDR, a name, more than one address, the wildcard, loopback, link-local
`169.254.0.0/16` (the metadata service), multicast `224.0.0.0/4` and reserved `240.0.0.0/4` (with the broadcast address). The refusal is fail closed for the L7
proxy and the agent: a value that is refused, or an agent value without `exposure: open`, stops the render, so the Service is never made with it. It is not a gate
for the VPN: the wg-demux admits every UDP datagram on its port and holds no keys, so WireGuard's own handshake of the VPN pods is the only boundary.

**Exposure** (`exposure`: `closed`, `partial` by default, `open`; infrastructure's `LABORATORY_EXPOSURE`) decides the agent's entry. With `closed` and `partial` the agent is
in-cluster only: its Service is `ClusterIP` and the platform's backend dials `laboratory-agent.laboratory-agent.svc:<agent.grpcPort>` over the pod network, verifying the
certificate's name (`agent.domain`). With `open` the Service is the `NodePort` above for a public listener, and its policy admits the allowlist
`agent.networkPolicy.ingressFrom.fromCIDR` (required; never `0.0.0.0/0`); in-cluster callers keep the Service name. `agent.service.nodePort` and `fromCIDR` are refused
without `open`. The proxy and the VPN are public in `partial` and `open` (`closed` changes nothing for them yet).

**Rollout order.** `partial` (the default) works only after the platform side has changed: the backend dials the Service name with a separate verify-name
(`AGENT_ENDPOINT=laboratory-agent.laboratory-agent.svc:<agent.grpcPort>`, `AGENT_SERVER_NAME=<agent.domain>`) and the platform namespace has an egress rule
to the agent pods on the agent port (infrastructure; cluster-layout A2/A3). Deploy that change together with this chart. Until it is deployed, install with
`exposure: open` and the backend's address in `agent.networkPolicy.ingressFrom.fromCIDR`, so the backend keeps reaching the agent through the public listener.

**A laboratory without the platform** (infrastructure's `PLATFORM_COUNT=0`; the platform and the Brain run elsewhere) has no pod that matches the default `fromEndpoints` (namespace `platform`, `app: backend`), so nothing in the cluster reaches the agent, and its callers are outside ones: it runs with `exposure: open`, and the platform or the Brain dials the public listener (`ctl.<domain>:<agent.grpcPort>`) from an address in `agent.networkPolicy.ingressFrom.fromCIDR`. A test client inside such a cluster has to look like the backend (a pod labelled `app: backend` in the namespace `platform`) or the list `agent.networkPolicy.ingressFrom.fromEndpoints` has to name it; the endpoint, the enrollment token and the allowlist of that site are described in `infrastructure/docs/agent-exposure.md` and `docs/test-cluster-google.md`.

**Ingress of the lab-control pool.** The platform pool shares a tunnel with this pool, so its namespaces (the release namespace and the agent's) hold a default-deny ingress
policy (`laboratory-default-deny-ingress`, every endpoint, one empty rule), and each component admits only its real callers:

| Component | Admitted | Values |
| --- | --- | --- |
| agent | gRPC port: `agent.networkPolicy.ingressFrom.fromEndpoints` (default namespace `platform`, `app: backend`; each entry names its namespace and at least one pod label, since a namespace-only entry would admit every pod there; identity and source-prefixed keys are refused); with `open` also `fromCIDR`; metrics port from the cluster when `agent.metrics.enabled` | `agent.networkPolicy.*` |
| operator | nothing (no webhook, no conversion webhook, gateway statistics through the API); metrics port from the cluster when `operator.metrics.enabled` | `operator.networkPolicy.enabled` |
| lab scheduler | nothing (a client of the API server only) | `labScheduler.networkPolicy.enabled` |
| registry gate | 5443 from the lab nodes, the operator and the agent (below) | `registry.networkPolicy.enabled` |

The default deny covers **the whole namespace**: any pod on the pod network that is placed in `laboratory-system` or `laboratory-agent` without a policy of its own
(a debug pod, a sidecar tool, a future component) accepts no connection from another pod or from outside; give it its own CiliumNetworkPolicy. Pods on the host
network (the node-agent, node-state) are not governed by pod policies. The metrics ports admit the whole cluster when they are switched on (off by default):
no scraper exists yet, so there is no narrower source to name; narrow the rule when one is deployed.

The kubelet's probes come from the local host, which Cilium admits by default (`allow-localhost`, which infrastructure does not change); `kubectl port-forward` enters a pod
through the kubelet and is not affected. The proxy's pod
policy admits the `world` entity on its container port. Whether Cilium classes a `Local` NodePort client as `world`, and whether `host` or `remote-node`
must be added for the node health check, is proved on the staging cluster (`docs/laboratory/specs/pools-release.md`, S3); for the agent with `open`: a
`NodePort` Service with `externalTrafficPolicy: Local` has no `healthCheckNodePort` (Kubernetes allocates one only for `type: LoadBalancer`), so the load balancer
checks the traffic node port, which is forwarded to the agent pod like any connection; the check's source (the load balancer's addresses or the cloud's health-check
ranges) must therefore be in `fromCIDR`. The proxy and the demux use **no cluster DNS**: the proxy takes the
address of a device pod from the Device it watches, the demux the VPN pod's address from `LabGroup.status.vpn.backend`, and both fail closed (`404`, `503`, no table entry) when it is missing or stale. The
agent and the operator keep one DNS rule each, for the gate's Service name and the upstream registries.

What infrastructure sets: `registry.gate.address` (the internal load balancer of the gate), the node ports above when the load balancer needs fixed ones, `proxy.l7.platformOrigins` (the
origins of the platform's pages, from its domain), `pools.lab.tolerations` and `pools.labControl.tolerations` (the taints), and `operator.baseDomain`, the agent's domain and `proxy.wg.publicPort` as before.

### Label keys

Every key we own is under our domain `cybericebox.com`; the retired `cybericebox.io/*` is not ours and nothing here reads or tolerates it.
The chart and the code use `cybericebox.com/lab` (node label and the taint `=true:NoSchedule`), `cybericebox.com/edge`,
`cybericebox.com/node-group` (the budget of the autoscaled nodes) and the startup taint `cybericebox.com/node-starting`. The laboratory's
own keys stay: `laboratory.cybericebox.com/*` (node-agent-ready, lab-uid, device-uid) and the resource `cybericebox.com/tun`.
This is a clean switch, with no old-key compatibility, done while no labs run: infra moves the node labels, the taints and the autoscaler's
`--startup-taint` to the new keys in the same pass, right before the laboratory upgrade, and the lab pool's taint (`pools.lab.tolerations`) uses `cybericebox.com/lab`. A lab node still labelled or tainted with the old keys takes no labs.

### The startup taint of a new lab worker

A new worker turns `Ready` about 10-15 seconds before its node-agent has registered the `cybericebox.com/tun` device and set the
`node-agent-ready` label. The Cluster Autoscaler sees a real node that cannot hold the pending lab pod and scales up once more. The fix is a
startup taint, in this order:

1. **laboratory first** (this release). The node-agent, the WireGuard demux and the proxy DaemonSet tolerate
   `cybericebox.com/node-starting` (`NoSchedule`). The node-agent removes the taint from its own Node when the three hold: the node-agent has
   labelled the node (`node-agent-ready=true`, set last, so the device plugin is up), the Node's allocatable shows `cybericebox.com/tun` above
   0 (the kubelet has the plugin registered; not waited for when `TUN_SLOTS=0`), and then it patches `spec.taints` with a JSON patch
   guarded by a test of the current list, retried when the node changed. A node without the taint is not touched, so this is safe to roll out
   before infra adds the taint. The admission policy `laboratory-node-agent-label` lets the node-agent remove this one taint and nothing else.
2. **infra second.** Lab workers are created with the taint `cybericebox.com/node-starting=true:NoSchedule`, and the Cluster Autoscaler runs with
   `--startup-taint=cybericebox.com/node-starting`, so it treats the node as not ready yet instead of as a node that fits nothing.

Rolled out the other way round, the node-agent of a tainted node would never start (nothing tolerates the taint) and the node would stay empty.

## Security hardening

Findings of the isolation audit (`docs/security/2026-10-02-laboratory-isolation.md`) and how the laboratory answers them.

### Layer 2 between teams: fail-secure Open vSwitch

The bridge `br-ovs` is `fail_mode=secure`, and table 0 ends in `priority=0 actions=drop` (the standalone default, a `NORMAL`
learning switch over every port of the bridge, would bridge the ports of different teams). A device port forwards only after its own
table-0 flow (`in_port` to the VNI) is installed, so a port that has no flow, for whatever reason, reaches nobody:

- **CNI ADD to reconcile.** The port exists before the connection reconciler binds it; until then its frames are dropped.
- **Node-agent restart.** At start the node-agent clears tables 0 and 6, installs the default drop, and the reconcilers bring the flows of
  the live ports back within seconds. L2 of the lab devices on that node is interrupted for those seconds (by design: fail-secure).
- **OVS restart.** The flows are not persistent; the bridge is secure, so nothing is forwarded until they are reinstalled.
- **Rebinding a port.** The table-0 flow is replaced in place (an `OFPFC_ADD` with the same match and priority replaces), never deleted
  and added again, so there is no gap.
- **A device interface without a Connection** never gets a flow and stays isolated.
- **Stale flows.** When a refresh of the port map shows that an OpenFlow port number is gone (or now belongs to another port), the
  table-0 flow of that number and every flow that outputs to it (table 6 flood) are deleted before the number can be reused.

Check on a node: `ovs-vsctl get bridge br-ovs fail_mode` is `secure`, and `ovs-ofctl -O OpenFlow13 dump-flows br-ovs table=0` has no
`NORMAL` action and ends with `priority=0 actions=drop`.

### Connections started by a lab towards a participant

By default a device of a lab cannot **start** a connection to a VPN client (a participant's machine): from the lab to a client the VPN pod forwards only replies to connections the client started. Connections from a participant to the devices, and between devices, are not affected. A VPN gateway of a lab opts out with `reverseConnections: true` in its entry of `spec.gateways` (exercise key `reverse_connections` of the VPN gateway), for a reverse shell or an out-of-band callback; an Internet gateway has no such switch. `GetFeatures.vpn.reverse_connections` tells a caller that this agent enforces the default.

- **Where.** In the VPN pod's own network namespace, in the access chain of FORWARD (`internal/vpn`). A device cannot reach that namespace and has no other route to a client address, so it cannot change or bypass the rule.
- **Rule (`VPN_FIREWALL=iptables`, the default).** The lab-to-client rule of a pair is `-i labN -o wg0 -d <client> -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j <relation chain>`. A packet that is not an established or related one in the reply direction falls to the final DROP of the chain: new connections, and also packets of a connection a device started earlier (they go in the original direction). TCP, UDP and ICMP are covered, ICMP errors that belong to a client-started flow (fragmentation needed, port unreachable) pass as RELATED. Conntrack helpers are off in the pod, so a payload (FTP active mode) cannot create a related connection: such a data connection from a device is lab-started and is blocked. With the switch on the rule has no conntrack match.
- **Rule (`VPN_FIREWALL=nft`).** The nft gate is stateless, so a lab that may not start connections is **tracked** (its traffic is left out of the notrack sets) and its lab-to-client pairs are in the set `reply_rev`, matched with `ct state established,related ct direction reply`; the pairs of a lab with the switch on stay in `allow_rev`, untracked and stateless as before. The notrack key for the lab-to-client direction is (lab interface, client), so one client can have an open lab and a blocked one. So with nft the default labs cost conntrack entries (as with iptables); only labs that opted in keep the no-conntrack path. Turning the switch ON to OFF makes the traffic of that lab tracked from the next packet: a TCP session the client started before that sees a brief stall until the client's next packet creates its entry.
- **Known limit (both).** A TCP connection a device started before the block (a reverse shell open when the pod is upgraded) has no conntrack entry in the new pod; with `nf_conntrack_tcp_loose=1` (the kernel default) the client's next packet in that connection is picked up as a new entry with the client as originator, after which the device's packets look like replies. Only already established connections can continue this way; a new connection needs a SYN, which is refused. Switching loose pickup off would also break every participant session through a VPN pod that restarts, so it is not done.
- **Changing it.** The VPN pod reads the Lab and rebuilds the access chain in one `iptables-restore`: the relation chains, counters and conntrack entries stay, devices are not restarted, and sessions the client started keep running. Turning the switch off also deletes, through ctnetlink, the connections the lab had started towards clients (same mechanism as revoking access). The lab spec is not changed by the API after creation, so in practice the value is the one given at creation.
- **Labs that exist when this is installed.** They have no value, which is `false`: blocked as soon as their group's VPN pod runs the new program (the operator rolls VPN pods one group at a time). A lab that relied on a reverse shell stops working until it is recreated with the switch on; its devices are not restarted by the change itself.
- **Cost.** With iptables no new conntrack entries (these flows are tracked already for the accounting) and one extra match on packets from the lab to a client. With nft the no-conntrack benefit applies only to labs that allow reverse connections; every other lab is tracked.
- **What is reported.** `LabStatus.gateways[].lab_initiated_blocked` (agent API, contract 2.0) is true only when the gateway's switch is off AND the VPN gateway program of its group confirmed the block on the gateway's `LabVPN` (`status.labInitiatedBlocked`, written after the rules are in the kernel). A group whose VPN pod still runs an older program never writes it, so after an upgrade a lab is reported as not blocked until its group's VPN pod has been rolled; it is never reported blocked on the strength of the spec alone. `FeaturesResponse.vpn.reverse_connections` is computed from the rules both gates generate (`vpn.LabInitiatedBlockEnforced`), not set by hand.
- **Dropped packets (administrator only).** One counting rule per VPN gateway of a lab without the switch (iptables: `cibblk:<labN>` in the access chain; nft: set `blocked_labs`) counts what it sent towards the clients and nothing accepted: new connections and anything that is not a reply. The VPN pod writes the count on the lab's `LabVPN` (`status.labInitiatedDropped`, at most every 30 s, since the VPN process started) and the operator exposes it as `laboratory_vpn_lab_initiated_dropped_packets{namespace,lab}` on its metrics endpoint (off by default, `--metrics-bind-address`). It is not in the agent API: the platform backend never sees it.
- **Not affected.** DHCP and the ping of the pod's own lab address are INPUT/OUTPUT of the VPN pod, not forwarding. IPv6 is not forwarded by the pod at all.

### Revoking access cuts live sessions

FORWARD in the VPN pod accepts established connections before the access chain, so replacing the chain stops only new connections.
After every rewrite of the chain (a policy change, a client added, removed or given a new address, a lab becoming ready or not) the VPN pod
therefore deletes, through ctnetlink, every tracked connection that a client opened to a lab network and that no allow rule covers.
The next packet of such a session is a new connection, which the chain refuses; an open SSH session, reverse shell or download ends within
the reconcile (a second or two). A lab that stops being ready also loses its open sessions. A failed delete is retried by the next reconcile.

The L7 proxy checks access once per request, so a WebSocket (a web terminal) or a long download would also outlive a lock. The proxy
therefore keeps every request in flight and, every `proxy.l7.liveCheckInterval` (10s), runs the same checks again (the group still belongs
to the tenant that issued the session; the client still exists and the group policy allows it the lab) and closes the ones that fail: a plain
request is cancelled, an upgraded connection is closed. A lock takes effect within about the check interval plus the proxy's cache lag.
No connection lives past the session's absolute end or `proxy.l7.liveMaxLifetime` (12h).

### Device interface names and MACs

A device's `interfaces[].name` is a lowercase word of at most 15 characters (`^[a-z][a-z0-9-]{0,14}$`; `lo`, `eda` and `accessport`
are reserved: `eda` is the delegated Kubernetes network of a device that publishes a port through the L7 proxy, the EDA interface; `accessport` is its name before the rename). `eth0` is allowed: a device with lab
interfaces has no real `eth0`, the CNI leaves a stub the lab interface replaces. `interfaces[].mac` is `random` or a **unicast**
hardware address (`aa:bb:cc:dd:ee:ff`; the second hex digit of the first octet is even; not all zeros). A multicast or broadcast MAC
is refused. The same rules are in the CRDs (`Lab`, `Device`: a client that bypasses the agent is refused by the API server) and in the
agent (`CreateLabs` answers `INVALID_ARGUMENT` before anything is created); the operator and the node-agent drop an entry that
still gets through.

The routes of the EDA interface (`eda`) do not stay in the pod's main table: cni-gate moves them, in the same CNI ADD, into table 100 and adds `ip rule from <eda address> lookup 100` (priority 1000), so a default gateway of a lab interface never takes the replies to the L7 proxy. A device with `NET_ADMIN` (the `extended` profile) may flush the table or delete the rule: the node-agent checks every 10 seconds and puts them back; a deleted EDA interface is reported once as a `Warning` event `EDALost` on the pod (reset the device).

**EDA rename (accessport to eda) and what stays compatible.** The in-pod interface and the `network.cybericebox.com/default-network` annotation value are `eda` for every pod created from this release on. Pods created earlier carry `accessport`; they keep working until they are recreated (a reset, a device edit that rolls the pod, a lab restart), and nothing converts them in place: cni-gate wires the interface name the node-agent returns from the annotation of the pod, and the node-agent checker (`EDAChecker`) reads the interface name from that annotation (`names.IsEDAIface` accepts both), so the source routing is kept and `EDALost` is reported for an old pod too (the event reason is the new one for old pods as well). The CRD rule and the agent/operator checks reserve **both** `eda` and `accessport` as lab interface names for as long as the legacy value is accepted (kept as long as a pod created before the rename may still run; there is no deadline in the code: `names.LegacyAccessPortIface` and its uses are removed in a later release once the owner confirms none is left). Unchanged on purpose: routing table 100, rule priority 1000, the device `access[]` list and its kind values (`http`, `terminal`, `vnc`, `rdp`), the host letters (`w`, `t`, `v`, `r`), the web Service name `<device>-<code>w`, the `LabAccessEntry` protocols and every labpb field name: they are stored in the daemon database and in archives. They are documented as "the EDA access list". Observability: the logger name is `eda`, the event recorder `node-agent-eda`.

**VPN access is per client and per connector (contract 2.4).** A VPN gateway of a lab is a flat segment: its own /24 and nothing behind it (a switch or an in-lab router does not extend it; deeper networks are reached by pivoting from a device on the segment). A client reaches a connector only when an allow rule of the group's `LabGroupAccessPolicy` names the laboratory AND the gateway: `LabGroupAccessRule{action, clientNames, labNames, gatewayNames, include}` (proto `LabGroupAccessRule.gateway_names = 4`, `include = 5`). There is no access to a whole laboratory: `gatewayNames` empty on an allow rule grants no VPN reach (the browser access of the laboratory, which the L7 proxy decides per laboratory, is unchanged). `include` narrows the reach inside one connector to a list of subnets of its /24, `AccessInclude{host, prefix}` (`host` 0..255 is the last octet of the first address of the subnet, `prefix` 24..32, `host` must be a multiple of the subnet size; `{0,24}` is the whole segment, `{10,32}` one device). The entries are relative because the /24 is allocated by the operator. No ranges, no excludes; several entries and several allow rules are a union, an allow without `include` opens the whole /24, an invalid entry is refused (agent `INVALID_ARGUMENT`, CRD validation) and, if one still reaches the VPN pod, dropped rather than widened. `include` needs an allow rule with `gatewayNames`. Deny wins over allow, per connector: a deny rule with empty `labNames`/`gatewayNames` means every laboratory/every VPN gateway. Default direction is unchanged: the lab answers the client only (replies), unless the gateway has `reverseConnections`.

The WireGuard config of a client (`LabGroupClient.status.config`) has the whole `labBaseNetwork` as `AllowedIPs`, admitted or not, so a rule change or a new lab never changes the config. The routes of the client are not part of the access control: the VPN pod enforces the rules whatever the client routes (only the admitted pairs are forwarded, participants never reach each other, and of the pod itself only the status page and ping of the group's gateway address answer). Towards a client the VPN pod does not check the source address of a packet from a lab (`vpn.firewall: iptables`; `nft` does): a lab that may only answer passes replies of the client's own connections only, and a lab with `reverseConnections` may send from any source address, which a client that routes the whole range accepts. Clients made by a laboratory that wrote narrower `AllowedIPs` get the new config in `status.config`; a copy taken before, with its private key, keeps the old routes until its `AllowedIPs` line is replaced by the range (`GetFeatures.lab_base_network`).

`LabGroupAccessRuleStatistics` (and `LabGroupAccessPolicy.status.rules`) keep one row per client, laboratory and action and now carry `gateway_names` (7), the connectors the row covers. The byte counters are the client's in that laboratory, over all its connectors: the platform traffic ledger is keyed by (client, laboratory), so they are not split per connector yet.

**Activity reports (`activityReports.enabled`, default false; contract 2.5).** When on, the laboratory keeps, for a short time, the RAW facts of what happened in a lab group, and the management agent hands them to your own platform when it calls `GetLabGroupActivity`. They are data handed only to your own platform through the agent API; the laboratory sends nothing anywhere by itself, aggregates nothing and stores nothing longer than the ring below. It is not telemetry and it has no other destination. When off (the default) no writer runs, no `LabActivityReport` is written, `GetFeatures.activity.enabled` is false and the call answers `FAILED_PRECONDITION` "activity reports disabled". The facts of the check results, the readiness, the lab status and the `LabTrafficReport` totals stay as they are, whatever this value is.
- **Three facts.** (1) Internet egress: per lab, per minute, the source address the lab used, the destination address and port, the protocol (tcp), the bytes up (from the lab) and down, the number of connections, first and last seen. It is the TCP the internet gateway's proxy carries (HTTP and TLS by name); the rest is dropped by design. The gateway keeps these rows only when it was made with the option, and the operator's egress monitor (`internetEgress.monitor.enabled`) must be on, because the operator pulls the gateways' minutes. The administrator's connection log on the operator's volume is unchanged and still holds no address. (2) Console sessions: when a client opened and closed the console of a device (two events with one `session_id`; a replica that dies leaves a session open, so a platform treats an open session older than `terminal.limits.maxLifetime` as closed). (3) Devices touched: per client and lab address, the bytes in both directions per minute (and the protocol), from the connection tracking of the VPN pod: only with `vpn.firewall: iptables` (the default); with `nft` there is no per-address count and no such event, and `GetFeatures.activity.device_touch` (contract 2.6) is false, so a platform sends "not reported" and not zero. A flow that ends between two polls (5 s) may lose its last bytes, and a flow already running when the pod starts counts its whole counters in the first minute.
- **Attribution inside a lab is best effort.** The egress fact carries the source ADDRESS only. Which device owns it is for the platform to say: the author may set any addresses, a DHCP server may run inside the lab and the routing may be complex. The platform should rely only on the FACT of egress per lab; the same holds for the destination addresses of the touches.
- **Where the facts sit.** Each writer (the VPN pod `vpn`, each L7 proxy replica `proxy-<pod>`, the operator `egress`) keeps a ring of at most 1000 events and one hour in a `LabActivityReport` of the group namespace (status; written at most once a minute and only when there are new events: an idle writer, and a group in which nothing happens yet, make no API call at all, so a lab startup burst adds nothing). Events carry a per-writer sequence that never repeats, also across a restart. The platform pulls about once a minute with a cursor; if it is slower than the ring, or a ring overflowed, the response sets `gap` and its totals are a lower bound. The agent deletes the report of a writer that is gone (empty and not written for two hours). The VPN pod and the gateway of a group keep the setting they were made with: it reaches a group when those pods are next created.
- **The call.** `GetLabGroupActivity(lab_group_name, cursor, limit (default 1000, at most 5000), kinds)` returns `events` (`at_ms`, `lab_name`, and one of `egress`, `console`, `touch`), `next_cursor` (always set; pass it back unchanged), `has_more` (call again at once) and `gap`. Egress and touch events are deltas of the minute that ends at `at_ms`: sum them. The cursor is opaque and per writer, so a filtered call does not see an event again. `NOT_FOUND`: no such group or another tenant's; `INVALID_ARGUMENT`: a cursor this agent did not give. RBAC: the VPN role, the proxy reports role and the operator write only their own `LabActivityReport`; the agent role lists, reads and deletes them in the group namespaces, on demand when the platform calls (no watch, no informer).

**Per-device internet (`devices[].internet: allow|deny`, contract 2.2).** A device reaches the public internet only through an Internet gateway whose network it is on. `internet: deny` (default `allow` when empty) is refused at the agent (`CreateLabs` answers `INVALID_ARGUMENT`) and, for a spec that reaches the cluster by another way, by the operator (`InternetDeniedDeviceOnInternetNetwork`, phase Failed), for any wiring in which that device shares a broadcast domain with an Internet gateway, directly or through switches and hubs; its other networks (a VPN entry, a lab network without an exit) are free. The operator fails closed: on that refusal it also deletes the Connections that attach the denied device, so an update that denies a device already on the exit network (or wires it there) never leaves the wiring of the last good spec in place. A CRD CEL rule is not used: the domain runs through switches and hubs, and the list of connections has no bound for the cost budget; the agent and the operator share one check (`LabSpec.InternetConflicts`). It is meant for the devices of AI opponents and other devices the platform drives out-of-band (EDA): the brain sets it on them. A student's device and a grader's device are left alone and must be given the same policy as each other (symmetric); the platform never adds a special grader rule. Limit: the guarantee is about the broadcast domain. A device with `deny` that is wired to a second device on another network, which in turn sits on the Internet gateway's network and forwards with NAT, can still be routed out by that second device; the gateway's anti-spoof rule drops anything whose source is outside its own /24 and NAT is the author's choice, so an author who must have no egress places the denied device behind no forwarding device of that kind. The NetworkPolicy of a published device admits only the proxy on the published port and no egress.

The `network.cybericebox.com/networks` pod annotation that carries them to the node-agent is a JSON array
(`[{"iface":"eth1","mac":"02:..."}]`; lab VPN and gateway ports add `"name":"<ovs port>"`), so no character of a name can start another
entry.

### What a lab can reach through its internet gateway

A lab with an Internet gateway leaves through the gateway pod of its group, and **only through services inside that pod**:

- The lab's TCP 80 and 443 end in a transparent **web proxy** (the name comes from the TLS server name or the HTTP `Host`, the address the
  lab chose is never used, no TLS termination). It refuses a bare IP, no name, Encrypted ClientHello, a name without a public address, and a
  small list of tunnel services (ngrok, trycloudflare, localtunnel, Tailscale, ZeroTier ...: `internetEgress.proxy.tunnelSuffixes`). A connection lives at most 10 minutes;
  one host name takes at most 5 new connections per second from one lab, and at most 20 per second from all the labs of a gateway together (`internetEgress.proxy.hostNewPerSecond`, `hostGatewayNewPerSecond`).
- Every port 53 of the lab (any address, UDP and TCP) ends in a small **DNS answerer**: A records for public IPv4 addresses, empty answers for
  AAAA/HTTPS/SVCB (no ECH keys), 50 queries a second per lab. The upstream resolvers are `internetEgress.dns.upstreams` (public ones).
- ICMP echo is forwarded (5 a second per lab); every other TCP, UDP and protocol (SMTP, SSH, VPN, QUIC, DoT) is **dropped**. Traceroute shows
  the gateway as its last internal hop: ICMP errors from internal addresses never reach the lab (use `traceroute -I`; UDP probes are dropped).
- Per lab: download `bandwidth.caps.labInternetMbit` (50 Mbit/s), upload `bandwidth.caps.labUploadKbps` (2 Mbit/s, pure ACKs not counted), and
  a cluster-wide upload total `bandwidth.caps.uploadTotalMbit` (100; a static share, with `bandwidth.enabled`, which is on by default).
- The proxy keeps per-minute summaries (lab, host name, connections, bytes, refusals; no content, no user address). The operator pulls them
  every minute from the gateways, which write them into a `LabEgressReport` (one object named `gateway` per group namespace, at most 30 minutes and a bounded number of rows; the operator logs it and acknowledges it in `spec.ackedThrough`, and the gateway then drops what was taken; no port is served and no pod is called) and keeps the **connection
  log** for the cluster's administrator only (it is never sent to the daemon or any other client): by default on a PersistentVolumeClaim of
  the operator (`internetEgress.log.persistence`: 10Gi, `helm.sh/resource-policy: keep`; ReadWriteOnce, so the operator Deployment is `Recreate`), in daily files
  `egress-YYYY-MM-DD.jsonl`, gzipped when the day (UTC) is over and deleted after `internetEgress.log.retentionDays` (30) days. A restarted
  operator goes on where the log ends (the gateways keep the last hour; a longer outage leaves a gap). Search it with
  `kubectl -n laboratory-system exec deploy/laboratory-controller-manager -- /manager egress-log --host pypi.org [--lab L] [--namespace N] [--from 2026-11-01] [--to 2026-11-03] [--limit N]`
  (`--host '*.example.com'` for a name and everything under it; one JSON row per line: minute, namespace, lab, host, conns, up, down, denied). With
  `persistence.enabled=false` and no `log.dir` the rows go to the operator's own log (logger `egress-monitor.egress-log`) instead. The operator also reports to the administrator
  only: the monitor logs once per change what it sees (`egress monitor sees`).
  It flags a lab (condition `EgressAttention` and a Warning Event) when `hostLabs` labs reach one host name within ten minutes or the lab sits
  at its caps in `capMinutes` of the ten. The operator's metrics endpoint is off by default (`--metrics-bind-address`), so the metrics below exist only where it is on. Metrics: `laboratory_egress_labs_flagged`, `laboratory_egress_minutes_pulled_total`, `laboratory_egress_pull_failures_total`.
  A device gets an address on the internet network from the gateway only when the lab asks for it (`internet.dhcpServer.enabled` with ranges); otherwise give the
  device a static address on that network. Check a running cluster with `hack/egress-check.sh` (from a device of a lab with the internet).

What the gateway may reach itself, and what the proxy connects to, is limited to the **public internet only**:

- The denied ranges are **a constant of the code** (`internal/egress`), not a setting, and there is no allow-list exception: a lab needs no
  internal service and must not learn where it runs. They are: `10/8`, `172.16/12`, `192.168/16` (so the node, VPC, pod and service networks of a
  typical cluster, and an internal load balancer of the control plane), CGNAT `100.64/10`, link-local `169.254/16` (the cloud metadata service),
  loopback `127/8`, `0/8`, `192.0.0/24`, `198.18/15`, and multicast and reserved `224/3`; and the IPv6 equivalents (`::/128`, `::1/128`,
  IPv4-mapped and NAT64, `fc00::/7`, `fe80::/10`, `ff00::/8`, discard and documentation). Public addresses of nodes are not listed: protect them with
  the cloud firewall (security groups).
- Its iptables chain `LABEGRESS` (first in FORWARD for traffic leaving the pod) drops what a lab sends to those ranges (IPv6 through ip6tables
  where the pod has it); the web proxy and the DNS answerer drop those ranges from the answers and refuse to connect there.
- Its `CiliumNetworkPolicy` allows egress to the world **except** the same ranges (`toCIDRSet` with `except`, for `0.0.0.0/0` and `::/0`), and
  to the API server entity on ports 6443 and 443 only (the gateway's own reconciler; the entity covers every port of a node the API server
  runs on, so the ports are what limits it). The VPN pod's policy has the same port limit. The labs themselves can reach the API server
  neither directly (default-deny) nor through the gateway (the filter above).
- A gateway that already runs is restarted by the operator with the new image; the old `GATEWAY_EGRESS_*` environment variables are removed from
  it. Verify from a lab device behind an Internet gateway: the metadata address, a node address and the API server are unreachable, a public address is
  reachable.

### Hardening of the lab pods

| Pod | Token | Seccomp | Capabilities (everything else dropped) | Other |
|---|---|---|---|---|
| Device | never | RuntimeDefault | the base set plus the profile's (see below) and, for an in-image DHCP client, NET_ADMIN and NET_RAW | no service links; `ping_group_range` sysctl; `ephemeralStorage` limit; `hostUsers: false` by default |
| Device `netconfig` init | never | RuntimeDefault | NET_ADMIN, NET_RAW | no privilege escalation |
| VPN | kept (talks to the API) | RuntimeDefault | NET_ADMIN, NET_RAW | no privilege escalation, **no privileged init container** |
| Gateway | kept | RuntimeDefault | NET_ADMIN, NET_RAW, NET_BIND_SERVICE (its DHCP server binds port 67) | no privilege escalation |

- **Device security profiles** are a fixed catalog in the code (`internal/profiles`), each with a stable ID. The settings only say which catalog profiles
  are enabled (`devices.security.profiles`, default both); the agent reports the enabled IDs (`device_profiles` in the features) and refuses a lab whose
  device asks for another one (`InvalidArgument`, naming the device). The spec field is still `securityPreset`; an empty value is `standard`; the only other value is `extended`. Never in any profile: SYS_ADMIN, SYS_MODULE, SYS_RAWIO,
  SYS_TIME, SYS_BOOT, DAC_READ_SEARCH, BPF, PERFMON, SYSLOG, AUDIT_CONTROL, MAC_ADMIN, MAC_OVERRIDE, MKNOD, privileged, host network, PID and IPC, hostPath.

  | ID | Adds to the base set | Covers |
  |---|---|---|
  | `standard` (default) | SYS_PTRACE, IPC_LOCK, LINUX_IMMUTABLE; ping through `net.ipv4.ping_group_range` | web, API, databases, mail, DNS, LDAP, SSH, FTP, Samba, privilege escalation (sudo, SUID, cron, capabilities), cracking, crypto, forensics, gdb and strace, `chattr`, mlock, ping, nmap connect scan, noVNC desktop |
  | `extended` | standard plus NET_RAW, NET_ADMIN and `/dev/net/tun` | nmap SYN and OS scan, tcpdump, scapy, ARP spoofing, MITM, Responder, routers and firewalls, DHCP server, WireGuard, OpenVPN, tun pivoting, VLAN, GRE, VXLAN, IPsec, Linux bridge, FRR |

  The base set of every device is AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, NET_BIND_SERVICE, SETGID, SETPCAP, SETUID, SYS_CHROOT; all other
  capabilities are dropped. Privilege escalation stays allowed in a device on purpose: lab images run `sudo` and setuid binaries.
- **`/dev/net/tun`.** The node-agent is a kubelet device plugin and advertises the extended resource `cybericebox.com/tun` (`nodeAgent.devicePlugin`: the
  kubelet's device-plugins directory, always `/var/lib/kubelet/device-plugins` (the kubelet hardcodes it, on k0s too, whatever its root-dir is), and `tunSlots`, 1000 per node). A device pod with the `extended` profile
  requests one (request = limit) and the kubelet passes `/dev/net/tun` and nothing else from the host; no extra daemon, no hostPath. The host needs the `tun`
  module loaded at boot (infrastructure); without the device the slots are advertised unhealthy and such pods stay Pending. The plugin checks that the device exists on the **host** through the kernel's sysfs entry `/sys/class/misc/tun/dev` (`TUN_CHECK_PATH`; present exactly when the tun module is loaded; the container's own `/dev` has no tun even when the host does, and sysfs needs no extra mount). The plugin is optional by construction: the node-agent is also the CNI, so the device-plugins host path is `DirectoryOrCreate` and a failure in the plugin (no directory, no kubelet socket, no registration) is only logged and retried every 30 s, never blocking the pod. Its log lines (`device plugin: ...`) say when it waits for the kubelet, registers, advertises, and when the health of the host device changes.
- **VPN conntrack accounting.** The switches `nf_conntrack_acct` and `nf_conntrack_timestamp` need a writable `/proc/sys`, which an unprivileged
  container does not have. The VPN pod carries the annotation `network.cybericebox.com/conntrack-accounting: "true"` and the node-agent sets them in the
  pod's network namespace when it wires the pod (CNI ADD). If that fails the flow collector still counts attempts and replies, only bytes stay zero.
- **User namespaces** (`devices.security.userNamespaces`, a hidden setting, default `true`): device pods run with `hostUsers: false`, so root in a device is
  not root on the node. Needs Kubernetes 1.35+ (1.33+ for this field), containerd 2 and kernel 6.3+. Check on the cluster that device networking (the veth is moved into the
  pod namespace by the node-agent), state snapshots, `sudo` and setuid binaries, and images with UIDs above 65535 still work.
- **Ephemeral storage** (`devices.security.ephemeralStorage`, 2Gi): the writable layer, logs and emptyDirs of one device. Without a limit a device can fill
  the node's disk and DiskPressure evicts other pods. The PID limit is a node setting: set the kubelet's `podPidsLimit` (`--pod-max-pids`) in the
  cluster configuration (not a pod field).
- Not done here: a sandbox RuntimeClass (gVisor, Kata) for hostile images, and Pod Security Admission on the group namespaces (the lab pods need NET_ADMIN,
  which `baseline` allows, but the `extended` profile adds more; the admission policy below is the guard that matters for the operator).

### Which pods the node-agent wires

`cni-gate` looks at the namespace of the pod only. A pod in a namespace named `lg-*` (the namespaces of the LabGroups) goes through the node-agent (`SetupNetworks`);
if the node-agent does not answer, the ADD is refused and the kubelet retries it: a lab pod never reaches Cilium on its own. A pod of **any other namespace** goes straight to the
real CNI and the node-agent is not called, so the system pods of a node (Cilium, CoreDNS, kube-proxy, the node-agent itself) start with the node-agent down or not yet up. DEL
always reaches the real CNI; for a pod outside `lg-*` it does not ask the node-agent. No taint is added: `node-starting` and `node-agent-ready` keep lab pods off a node without a node-agent.

Two ValidatingAdmissionPolicies (`operator.admissionPolicy.enabled`, template `operator/lab-namespace-policy.yaml`) keep the prefix true for everyone:

- `laboratory-group-namespace-label`: the label `laboratory.cybericebox.com/group` may be added, changed or removed on a Namespace only by the operator's ServiceAccount,
  and only on a name starting with `lg-`.
- `laboratory-network-pods`: a pod (and the template of a Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or CronJob) with one of the annotations
  `network.cybericebox.com/networks`, `default-network` or `conntrack-accounting` is refused outside `lg-*`.

A LabGroup recorded under the old naming (the bare group name as its namespace, kept in `status.namespace`) is not provisioned any more: the operator raises the Warning event
`LegacyNamespace` and does nothing (deleting it works). Its pods could not be wired, and the policies would refuse the network annotations there. Recreate such a group.
`nodeAgent.enabled` (always on) requires `operator.admissionPolicy.enabled=true`; the chart refuses to render without it.

### Which nodes carry the flows of a VNI

Each node-agent keeps the ConfigMap `vni-ledger-<node>` (release namespace) with the VNIs its node has flows for. A number is written there **before** the first flow of it is
installed (no record, no flow) and taken out **after** the removal of its flows is confirmed. The operator's sweeper does not return a retired VNI to the pool while any node's
ledger has it, **whether or not the Lab that owned it still exists**; an unreadable ledger stops the sweep. Metrics of the operator: `laboratory_vni_held_unacknowledged_slots`,
`laboratory_vni_held_oldest_seconds` (with a log line after 15 minutes), `laboratory_vni_ledger_missing_nodes`.

A node that has left the cluster keeps its ledger, and its VNIs stay held (the log names the node). When the node is certainly gone, settle it by hand:
remove the policy `laboratory-vni-ledger-guard` (and its binding), then `kubectl -n laboratory-system delete configmap vni-ledger-<node>`, then `helm upgrade` to restore the policy. Nothing clears it by itself.

At start and every two minutes the node-agent compares the VNIs in its flows and its ledger with the pool (`VNIOrphanReconciler`). A VNI whose slot is retired, or back in the pool with
no Device or Connection naming it, has its flows removed (under the lock of the pod wiring, the slot read again under it) and leaves the ledger; the node-agent logs it and raises a
`VNIOrphanRemoved` event on the Node. A VNI whose slot is held by a lease, and any VNI whose slot cannot be judged, is never touched. Flows of a VNI the ledger did not know
(from before the ledger) are written into it first. The node-agent may write only its own node's ledger ConfigMap (policy `laboratory-node-agent-ledger`). Nobody else may change or delete a ledger ConfigMap, a cluster administrator included
(policy `laboratory-vni-ledger-guard`; the namespace controller may delete it only while its namespace is being deleted). Settling the ledger of a node that is certainly gone means
removing that policy first, deleting the ConfigMap, and installing the policy again (`helm upgrade`). Keys are VNIs only (0 to 16777215); an entry that is not a VNI is ignored and counted
in `laboratory_vni_ledger_invalid_entries`.

### Finalizers: who removes them, and what happens when that component is gone

| Finalizer | On | Removed by | Component gone |
|---|---|---|---|
| `cybericebox.com/vpn` | LabVPN, LabGroupClient | the VPN process in the group's VPN pod (DHCP, firewall rules, the lab network, the client's WireGuard peer: all of it lives in the pod) | the operator removes it when the group's `vpn` Deployment is missing or at zero **and** no VPN pod is left (read without the cache): a suspended group, a group being deleted. A running Deployment or a living pod keeps the finalizer |
| `cybericebox.com/gateway` | LabGateway | the gateway process in the group's gateway pod | the same rule with the `gateway` Deployment |
| `cybericebox.com/ovs-cleanup` | Device, Connection | the node-agent of the node (ports, flows, VNI in Open vSwitch **on the node**) | **not removed by anyone**: the state outlives the node-agent pod (it is in the node's switch), so a node-agent that is down only delays the release; a node that left the cluster holds its VNIs and scopes until it is settled by hand (see "Which nodes carry the flows of a VNI") |
| (no finalizer) the access fence of a stop | Lab | the VPN pod proves that a stopped lab is cut off | a stop in a group suspended on purpose (the `vpn` Deployment is there and at zero, no pod is left, read without the cache; a Deployment that is missing waits) takes the fence as `no-vpn-pod`: there is no access to cut. A resumed group builds its access from the state of the day, and a stopped lab is not ready, so no rule allows it. A stop with a running VPN waits for the real fence; a start never takes the shortcut |
| `cybericebox.com/controller` | LabVPN, LabGateway | the operator, after the pod's own finalizer | n/a |
| `cybericebox.com/lab`, `labgroup`, `labgroupclient` | Lab, LabGroup, LabGroupClient | the operator | n/a |

### Namespaces of the lab groups

The namespace of a **new** LabGroup is `lg-<name, at most 40 characters>-<8 hex of the SHA-256 of the whole name>` (at most 52 characters), never the bare group
name. The group name is chosen by a tenant, so without the prefix it could equal an existing namespace; with it, it never can (the CRD also refuses the
names of the system namespaces outright). On top of that the operator **never adopts or deletes a namespace without the group's label**
`laboratory.cybericebox.com/group=<group>`: a namespace that exists under the name a group would get, without that label, is refused (the group stays
unprovisioned) and, when the group is deleted, left exactly as it is. The operator puts the label on every namespace it creates.

The namespace is recorded in `LabGroup.status.namespace`, and everything (the operator, the demux, the L7 proxy, the agent) uses that. Scripts that derive the
namespace from the group name must read `status.namespace` instead.

### The L7 proxy under hostile clients

- **HTTP server limits** (`proxy.l7.readHeaderTimeout` 10s, `readTimeout` 5m, `idleTimeout` 2m, `maxHeaderBytes` 65536) apply before any routing or
  authentication: a client that dribbles its headers or body, or opens connections and says nothing, is cut instead of holding a connection forever (an
  unauthenticated slowloris could otherwise exhaust the proxy). There is no write timeout, because responses stream; an upgraded (WebSocket) connection has
  its deadlines cleared and lives at most `LIVE_MAX_LIFETIME` (12h), with the access policy re-checked every 10 s.
- **The grant** lives as long as `proxy.l7.grantMaxTTL` allows (8h; the backend caps `exp` with the value the agent reports). It is a bearer for one host; the proxy cannot make it single-use,
  because its replicas share no memory, and the host binding, the tenant's key, the `Origin` check on delivery and the limit on its life are the controls.
- **The grant cookie belongs to the proxy.** Any `Set-Cookie` of its name in a device's response is removed, so a device cannot set,
  replace or clear it; the device's own cookies pass. The grant never goes to the device: the cookie, any header, the query and the `Referer`
  are stripped from the request, and a WebSocket upgrade carries none of it.

### The lab that is starting

A request to a lab whose service cannot be reached yet (the connection is refused because the pod is not Ready, there is no route, the
connect times out) is not answered with an error. A browser gets a small page «Лабораторія запускається…» (in the language the visitor chose on the platform, the `cib_lang` cookie, else in the browser language,
Ukrainian by default) with the platform crest pulsing as the loader, `503` and `Retry-After: 4`; the page asks again by itself every
4 seconds (`<meta http-equiv="refresh">`, no script) and the lab opens as soon as it answers. Only a `GET` or `HEAD` is repeated; any
other client gets `503 lab is starting` as plain text. A lab that does not exist, was turned off or is refused to the client keeps the
«not available» page (`404`), and a lab that answers wrongly (it hangs up, the response is broken) keeps the `502` card.

### The access log of the L7 proxy

The proxy writes one structured line (`request`, logger `proxy-l7.access`) for every request it forwards to a lab: `lab` (the lab id),
`method`, `path` (without the query, cut at 200 characters), `status`, `upstreamMs` (until the lab answered with its headers, or failed),
`bytes` (the body sent back to the client), `clientCancel` (the client left before the end) and `slow`. A request is slow when
`upstreamMs` is above `SLOW_REQUEST` (default `2s`, a Go duration). No address of a client is logged. A websocket upgrade is one line with
status `101` and no bytes; its traffic is metered, not logged. Requests the proxy refuses before the lab (no session, unknown lab, rate
limit) are not in this log.

### Sizing the proxy

The sizes in `proxy.l7` and `proxy.wg` come from measurements, repeated by two tests (`go test ./internal/proxy/...`, not in `-short`): `TestL7MemoryPerConnection` starts the
proxy as a separate process, holds 300, 1000 and 2000 requests in flight (each one a TLS connection, the HTTP server, the reverse proxy and an upstream connection to a
backend that never finishes the response) and reads the process's heap and stacks after a collection; `TestConntrackMemoryAtTheCap` fills the demux's conntrack table to its cap.

| | measured | chart |
|---|---|---|
| L7 proxy, idle | about 4 MiB | |
| L7 proxy, per connection with a request in flight | about 105 KiB | `maxConnections: 2500` is about 260 MiB |
| L7 proxy, informer caches (Services, LabGroups, clients, policies of all groups) | tens of MiB at several hundred groups | headroom of about 60 MiB |
| L7 proxy memory | | `proxy.l7.resources` 512Mi (the Go runtime stays under 80% of it, 410 MiB) |
| wg-demux, per conntrack entry | about 190 bytes | `maxEntries: 100000` is about 18 MiB, about twice that while the map grows |
| wg-demux memory | | `proxy.wg.resources` 128Mi |

`maxConnections` and the memory limit go together: past `maxConnections` a client waits in the kernel's backlog (the header timeout frees the places of silent clients), which
is a slow answer; a pod killed for memory cuts every request in flight on it. If you raise `maxConnections`, raise the memory by about 130 KiB per connection (the measured
cost with 25% headroom) and keep `liveTotal` at or below it. A request in flight is also a connection for the proxy, so `liveTotal` above `maxConnections` has no effect.

**To serve more clients, add proxy pods, not limits.** The L7 proxy is stateless (a session is the grant in the cookie): `proxy.replicas`
(each replica takes its share of the connections the load balancer sends it; never two on one node), or `proxy.mode: daemonset` for one proxy on every node (larger clusters). The demux's table is per pod
and the demux is a DaemonSet on the lab pool, so its capacity is the number of lab nodes times the numbers above; a WireGuard client whose packets land on another demux
re-handshakes (about 25-35 s, see the proxy rollout below), so change the entry nodes outside an event.

### Probes and rollouts

Every long-running component says when it really serves, and a rollout waits for that.

| Component | Ready (readiness) means | Liveness | Rollout |
|---|---|---|---|
| operator | the informer caches have synced (`/readyz` on :8081) | `/healthz` | one pod, leader election |
| agent | the mTLS port is bound: it is opened only after the CRD check and the setup (TCP probe; a startup probe waits up to 3 minutes for the CRDs) | the port answers | `maxSurge 1`, `maxUnavailable 0`, `agent.minReadySeconds` (10) |
| L7 proxy (`l7` container) | the HTTPS listener is bound and the caches (groups, clients, policies, access keys) have synced (`/readyz` on :8081) | `/healthz` | see below |
| wg-demux (`wg-demux` container) | the UDP socket is bound, the caches have synced and every LabGroup has been put in the demux table; in `tc` and `xdp` also: the programs are attached in front on every device and the entry addresses are known (`/readyz` on :8082) | `/healthz` | see below |
| node-agent | Open vSwitch answers over both channels (database and OpenFlow) and the caches have synced (`/readyz` on `127.0.0.1:9440`; loopback only, it is on the host network) | `/healthz`: Open vSwitch answers (a node-agent whose channels hang is restarted; the watchdog still exits when they are lost) | one node at a time (`maxUnavailable 1`), `nodeAgent.minReadySeconds` (20) |

- **Proxy rollout.** A new proxy pod must stay Ready for `proxy.minReadySeconds` (20) before the next one is replaced, so the replicas never go together: the demux keeps one replica's table while the other
  fills its own. The Deployment's pod anti-affinity is required (one replica per node), so a surge pod needs a node without a replica: when a live `helm upgrade` can count the nodes and there are more than replicas, the
  rollout starts the new pod first (`maxSurge 1`, `maxUnavailable 0`); otherwise it replaces one pod at a time (`maxSurge 0`, `maxUnavailable 1`), held back by readiness. `proxy.surge: true|false` forces either.
  WireGuard clients whose packets reach a new demux pod re-handshake (they keep their sessions on the other replica as long as it is up), so expect the clients of a replaced pod to reconnect within about 25-35 s
  (their keepalive and rekey timers), and do not upgrade the proxy during an event if that matters.
- **Shutdown.** After SIGTERM the proxy's HTTP server stops taking connections and lets requests in flight finish, up to `proxy.terminationGracePeriodSeconds` (45), after a preStop sleep of
  `proxy.preStopSleepSeconds` (5) that lets the load balancer and the Service stop sending connections to the pod. The agent does the same with its calls: it stops taking new ones and finishes the running ones for up to
  `agent.shutdownGrace` (30s), so a `CreateLabGroupClients` that has made a participant's WireGuard key (returned only in the answer) is not cut; what is left after the grace (long streams such as Monitoring) is
  closed, and its client resumes. `agent.terminationGracePeriodSeconds` (45) is above the preStop sleep plus the grace.
- A pod that is not Ready is taken out of its Service, so a node-agent or proxy that cannot serve gets no traffic; a pod that fails liveness is restarted by the kubelet.
- If a probe fails on a cluster whose CNI blocks the node's own traffic to pods, allow the kubelet (host entity) to reach the probe ports; Cilium allows it by default.

### When a device is Ready

A device used to be Ready as soon as its container ran, even while the application inside was still starting (a participant then met the proxy's "unavailable" page). Now a container device has a **readiness probe** in two cases:

- **A published web port** (the `http` entry of `access` in the device spec): the device is Ready once the application answers on that port. `http` (the default) and `https` ports get an HTTP `GET /` (any answer below 500 counts, so a page behind a login or a 404 on `/` is fine; a 5xx or a refused connection is not; the certificate is not verified); any other protocol gets a TCP connect. Nothing to configure.
- **`waitReadyFile: true`** on a device template (exercise device editor: "Wait for the /run/ready file"): the device is Ready once the file `/run/ready` exists inside the container. With both, both must hold.

A device with neither is Ready when it runs, as before. A lab is Ready only when all its devices are (this was already so; the probe makes "Ready" mean the application is up), so the L7 proxy's starting page shows until then.

How it works:

- The probe is an **exec** probe, not an `httpGet` from the node: it runs `/.cib/probe/probe ready ...` inside the container, so it needs neither a route from the node to the pod (the access port is wired by the node-agent; the network policy of a published device admits only the proxy) nor a shell in the image, and it decides what "answers" means (an `httpGet` counts only 200-399, so an application answering 401 or 404 on `/` would never be Ready). It tries the loopback and every other address of the container.
- The `probe` program is a static binary of the node image (`/probe`). An init container (`cib-probe`, the node image, no capabilities, read-only root) copies it into an `emptyDir` that the device container mounts **read-only** at `/.cib/probe`, so an image without a shell works and the participant (root in the device) cannot replace it. It is the same for Deployment devices and for state Pods; the rescue pod of a device with state persistence has no probe (a shell is not the application).
- Readiness only, nothing that kills: no liveness probe, and no startup probe except on a device with a bootstrap (below), so a container is never restarted by it. Timing: no initial delay, every 2 s, up to 30 s of failures before a Ready device is marked NotReady again.
- Only **new** devices get the probe: the Deployment of a running device is never rewritten. Without the node image (`NETCONFIG_IMAGE`) there is no probe.
- The scheduler's start timeout (`scheduler.startupTimeout`, 5m) counts to Ready: an application that needs longer than that to open its port, or never creates `/run/ready`, is declared failed after it, and shown Started if it becomes Ready later.
- `/run` is not part of the state snapshots (`excludePaths`), so a device restored from a snapshot has no `/run/ready` until the application creates it again.

### Start order: a device after other devices (contract 3.8)

`devices[].startAfter` names devices of the same lab: the device's application starts only when **all of them are Ready**, as above (a device without a
condition of readiness: running; a microVM too; a vm: its machine runs, the guest may still be booting).

```yaml
devices:
  - { name: db, type: container, image: postgres:17, waitReadyFile: true }
  - { name: web, type: container, image: my/web:1, startAfter: [db] }
```

- **Only at the start of the whole lab** (the first start, and a start after a stop of the whole lab). A restart, reset or crash of one device waits for
  nothing and touches no other device.
- **A dependency that does not start** (`ImagePull`, `CrashLoop`, `StartupTimeout`, ...) fails its dependents as soon as the scheduler declares it
  failed, without waiting for their own timeout, with the reason `DependencyFailed` and the message `did not start because <device> did not start`.
  The name is the first cause of a chain: in `a` → `b` → `c` with a failed `a`, both `b` and `c` name `a`. A failed device may still become ready
  (an image pulled at a later try): then the verdict is taken back and the dependents start. The verdict is the scheduler's: with
  `scheduler.enabled=false` no device is ever declared failed, and the dependents simply keep waiting.
- **A dependency that is switched off** (`StopDevices`, also when the whole lab was started with it off) is named the same way at once
  (`DependencyFailed`); switched on and Ready, its dependents start. A device that was already let go is not touched.
- **A replaced device** (`ReplaceDevices`) that was let go is let go again at once; a device added to a running lab does wait for its dependencies.
- **What moves a waiting device** is an event (a dependency coming up, its own pod), with a recheck once a minute in case one was lost. The release
  itself is confirmed against the API server, not the operator's cache: it holds for the whole start of the lab, and the cache may still say "Ready"
  from before a stop.
- **The rules**: at most 8 names; only container, microvm and vm devices on both sides (never a switch, hub or gateway); no unknown name, no device
  itself, no cycle. The management agent refuses a wrong list (`START_ORDER_INVALID`), the operator refuses a lab made by hand the same way.
- **What is reported**: `LabDeviceStatus.waiting_for`, and `scheduling.failure` with `dependency`. `GetFeatures.start_order` says the laboratory does
  it; an older one drops the field and starts everything at once.
- **How it is done**: the pod of a waiting device is made, placed and counted like any other, so admission, placement and reservations are as without
  the order; it holds its CPU and memory while it waits, but no scheduler slot, and its startup timeout counts from the moment it is let go. Its first
  init container (`cib-start-wait`) waits for the annotation `laboratory.cybericebox.com/start-released`, which the operator sets and the downward API
  brings into the pod.
- **MicroVM devices need the shared file system of Kata (virtio-fs)**: the release reaches the waiting init container through a downward API volume,
  and a runtime that copies volumes into the guest at start (`shared_fs = none`) would never update it: the device would wait with no reason given. That
  setting is the runtime's on the node, which the laboratory does not read, so nothing refuses it beforehand: check it on the cluster before using
  `startAfter` with microVM devices.
- **Proven by unit tests only; a real cluster has to show**: how fast the kubelet brings the annotation into a running init container (seconds are
  expected), that the admission policy lets the operator set it, the same under the microVM and vm profiles, and that a device with a `dhcp-preset`
  interface gets its address after the wait.

### Device bootstrap and the service command

A container or micro-VM device may carry a **bootstrap list** (files to place and an optional script, Secret `<device>-bootstrap`, written by the agent) and a **service command** (`spec.service`, from the image configuration; the author may override the command). The Secret is never read by the operator; it only references it. Full VMs are not covered.

How the pod of such a device differs from a plain one:

- **The main container starts the launcher**, not the image's entrypoint: `/.cib/probe/probe launch [-bootstrap] [-attempt N] [-ports F] [-user U] [-workdir W] -- <service command and arguments>` (a device with console or serial ports always starts this way, see "Console cables"). The launcher is a mode of the in-device `probe` program (package `internal/launcher`; no shell or libc needed in the image). It starts as **root** (`runAsUser: 0`), whatever user the image names, so it can place root-owned files. It then places the files (owner and group by name from the container's own `/etc/passwd` and `/etc/group`, or numeric), runs the script with its interpreter under the list's time limit (the text goes through a pipe, never a command line or a file; its output is discarded), overwrites and removes the list, and **replaces itself (exec) with the service** under the service user, with the supplementary groups and `HOME` of that user. Process 1 is the service. The service environment is what the container received (image env and the `<device>-env` Secret); nothing comes from the bootstrap.
- **Delivery without traces.** The init container `cib-bootstrap` (node image, no capabilities, read-only root, root user) is the only container that mounts the Secret (volume `cib-bootstrap-src`, read-only, mode 0400, not optional: a pod without its list waits). It copies `bootstrap.json` into the memory-backed emptyDir `cib-bootstrap` (2 Mi), which the device container sees at `/.cib/boot`. After a successful bootstrap that directory holds only empty marker files. The list is also gone from the pod spec: the Secret is referenced by one volume only.
- **Only on a clean filesystem.** The controller decides per pod and records it in the annotation `laboratory.cybericebox.com/bootstrap`: `run` (first start, reset to the original image, or a start from the base image because no saved state exists or the saved state came from a bootstrap that did not finish) or `skip` (the pod starts from a saved state: the launcher only starts the service, and the Secret and the stager are not in the pod). A rescue pod bootstraps nothing. A snapshot taken from a half-bootstrapped filesystem is deleted, never restored.
- **Failure.** A failed file placement, a non-zero script exit or the time limit ends the launcher with exit code 78 and a termination message (JSON; a fixed phrase such as `the script exited with code 3`: never file contents, paths, script text or output). Three attempts (`internal/labchecks.BootstrapMaxAttempts`) with pauses of 10 s and 30 s (the launcher sleeps before the second and third attempt). After the third the device stays in `status.bootstrap.phase: failed` with the reason; the launcher then only waits, so nothing restarts in a loop. A reset of the device (`state.resetToken`) lets it try again. A device without state persistence retries in place (the kubelet restarts the container on a fresh writable layer, the list is still in the memory volume); a device with state persistence is a bare Pod that is recreated for each attempt, and the controller counts the attempts in the status.
- **Recreate, not restart in place.** A Deployment pod has `restartPolicy: Always`: when the service ends, the kubelet restarts the container in place, without running the init containers and without the files the bootstrap placed. The launcher notices (the marker `started` is in the memory volume, the list is gone), exits with code 79 and a `recycle` message, and the operator **deletes the pod** (it watches the pods of bootstrapped devices), so the ReplicaSet creates a new one that runs the whole sequence. The device is not Ready in between. A device with state persistence is a bare Pod with `restartPolicy: Never` and is recreated by the operator as before.
- **Readiness.** A bootstrapped device has a **startup probe** (`probe ready -file /.cib/boot/settled`, every 2 s, for just over the longest bootstrap) that passes when the launcher is done with the device (succeeded, or gave up), and a readiness probe that needs `/.cib/boot/ok` (written only on success) **and** the device's own condition (port or `/run/ready`). With no condition of its own, Ready follows the bootstrap. This is the one case where a device has a startup probe; it kills a container whose launcher never finishes.
- **Status.** `status.bootstrap` (`phase` pending, done or failed; `attempts`: the failed attempts so far while pending, the attempts it took when done, the used ones when failed; `reason`) is copied into the lab's `status.devices[]`.
- **Refused, no pod.** A device with a bootstrap and no service command (neither `spec.service.command` nor `args`: the controller cannot know what to start afterwards), or on a laboratory without the node image (`NETCONFIG_IMAGE`), gets `status.bootstrap.phase: failed` with the reason and a `BootstrapRefused` event; the pod is not created.
- **Service command without a bootstrap.** The launcher is used too (the user and the working directory of the image are applied by it); an empty `service.user` is refused (by the agent, and by the launcher itself): the user must be named, `root`, `0` or `0:0` being the explicit root (the backend sends `0` for an image with no `USER`; a numeric id needs no `/etc/passwd`). Without the node image the command and arguments are set on the container directly and the user is not applied. A `service` block with no command and no args changes nothing.
- **Micro-VM (Kata) devices** use the same pod, with what they have today: the RuntimeClass, no `hostUsers: false`, no TUN. See the list of what is still to be verified on a real node in `docs/specs/lab-checks-bootstrap-contract.md`, section 10.
- Hardening: every setting of a plain device pod is kept (drop ALL plus the profile's capabilities, seccomp, no service account token, ephemeral storage). The launcher needs CHOWN, DAC_OVERRIDE, FOWNER, SETUID and SETGID, which are in the base set already; the only change is `runAsUser: 0, runAsGroup: 0` on the main container, which a bootstrapped or command-overriding device needs and a plain one does not get.

### The WireGuard demux under hostile senders

The demux (`wg-demux`) reads one public UDP port for every team. It holds no keys (the VPN pods do; WireGuard's own handshake is the security boundary), so
everything a stranger can make it hold or spend is capped (`proxy.wg.limits`):

- **No per-packet logs.** Nothing is logged for an incoming datagram (a flood could otherwise fill the log pipeline).
- **No limit per source address.** One NAT (a venue, a campus) hides a whole event behind one address, and behind a load balancer in SNAT mode the clients of a node
  share its address: any per-address cap would cut off a whole event. What is capped is shared by everyone:
- **Table cap:** `maxEntries` conntrack entries in all (two per session). A handshake that would pass it is dropped and the client retries.
- **Handshakes in progress are short-lived:** the entry of an init is made before anything is authenticated (the mac1 key derives from the group's public key, which
  every participant has), so it lives only `partialTTL` (15 s) unless the VPN pod answers; a completed session keeps its entry for 3 minutes after its last packet.
  Spoofed inits therefore cannot hold the table for minutes. They can still use up the global handshake budget (below): that needs a rate limit by source,
  which cannot be told apart from a venue, so watch the proxy's logs and the Cilium flow logs for such a flood instead.
- **Global rates:** `globalHandshakeRate`/`globalHandshakeBurst` for handshake initiations of all sources together (each costs a scan of the groups' mac1 keys), and
  `missRate`/`missBurst` for packets, all sources together, that match no session or come from an address the session does not expect, so guessing the 32-bit
  session index is rate-limited. Per session: `sessionRate`/`sessionBurst` packets per second, so one participant cannot use the demux's CPU up.
- **Roaming works as before**, but one session changes address at most once per `roamInterval`; a packet from a third address inside the interval is dropped and
  moves nothing. An index a live session owns is never taken by another handshake (the handshake is dropped). In `userspace` the Service's policy is `Cluster`, so
  the new source port of a roamed client is a new flow that Cilium may hand to the demux of another node (chance (N-1)/N with N demux pods), which knows no session:
  the client then re-handshakes, about 15 s (as with the replicas before the demux modes). Fewer demux pods (`proxy.wg.nodeSelector` on the edge nodes) make it rarer.
- **Type 2** (the server's answer) is accepted only from the VPN pod the init was forwarded to; **type 3** (cookie reply, the peer's own load protection) is
  forwarded, only from the exact address the session expects, and never moves the session.

One overloaded VPN pod only hurts its own team: the demux caps are shared, the pods are not.

### WireGuard demux modes

`proxy.wg.mode` decides how the demux moves the WireGuard transport packets. The handshakes (and everything the fast path does not know) always go through the demux
process, which is also what keeps the session table and the caps of the section above.

| Mode | What moves the transport packets | Pod | Restart of the demux pod |
|---|---|---|---|
| `userspace` | the demux process, packet by packet | pod network, non-root (65532), no capabilities, namespace `laboratory-wg` at the restricted level | the clients re-handshake: about 15 s lost (measured on the stand: 74 of 149 pings) |
| `tc` | eBPF programs on the node's external devices (tcx), in front of Cilium's | host network, root, capabilities `BPF`, `NET_ADMIN`, `PERFMON` only (not privileged), the host's `/sys/fs/bpf`, namespace at the privileged level | nothing is lost (0 of 148 pings): the maps and links stay pinned and the kernel keeps forwarding |
| `xdp` | the same, plus an XDP program that judges and rewrites the client's packets at the device | as `tc` | as `tc` |

**`tc` is the default** (owner decision 2026-12-01; its load test is still to be done). `xdp` is opt-in, switched on only after the XDP test, done together with the owner; `userspace` is the way back. There is no silent fallback: a `tc` or `xdp` pod that cannot start its
fast path (no `BPF` capability, a foreign XDP program on the device, ...) exits and crash loops, and the operator takes the mode from the same value
(`WG_DEMUX_MODE`; a value other than the three fails the render and the operator start). To go back to `userspace`, see below.

**What the fast path does.** A transport packet of a session the demux has completed is rewritten and forwarded in the kernel: client to server on the node's
network device, server to client on `cilium_host` (servers on other nodes) or on the host-side veth of the server's pod (a server on this node).
Everything else is passed on to the demux process unchanged, and `wg_demux_fastpath_packets_total` counts why: no session (`passed_miss`), a packet from another
address than the session's (`passed_source`, a roam: the process moves the session), an idle session (`passed_stale`), no route or no metadata
(`passed_route`, `passed_meta`; why a route lookup failed: `fib_no_neigh`, `fib_not_forwarded`, `fib_no_route`, `fib_other`). A route whose next hop has no neighbour entry yet (`fib_no_neigh`, for example the pod subnet routed via the node's own `cilium_host` address) is not left to the slow path: the packet is redirected with `bpf_redirect_neigh` and the kernel resolves the next hop (`neigh_redirected`). The per-session rate (`sessionRate`/`sessionBurst`) is enforced in the kernel with one bucket per session for both directions
(`dropped_rate`). Over-rate packets are dropped there. IPv6 stays on the slow path.

**Entry discovery.** The kernel judges only packets sent to the demux's entry addresses: each node address with the Service's UDP nodePort, and the Service's
LoadBalancer and external IPs with the UDP port (IPv4). Each demux pod watches its own Service and Node and keeps the set current; the entry set is what `/readyz` waits for.
A change of `proxy.wg.nodePort` or of the Service's address needs no restart.

**Cilium.** The programs sit in front of Cilium's on the device (tcx), and a demux resync (`DEMUX_BPF_RESYNC`, 10 s) puts them back in front when another
program takes the head: on the stand, a foreign program inserted at the head was ahead for 1-6 s and then ours were first again, with no pings lost. Cilium
holds no NAT or conntrack state for the tunnel clients (the stand checks it is empty), so the Cilium agent can restart without touching the tunnels (0 pings lost). Two consequences:

- **The server sees the node, not the client.** In `tc` and `xdp` the VPN pod sees the packets from the node's `cilium_host` address (in `userspace`, from the demux pod's address). Roaming
  still works, the demux moves the session.
- **`externalTrafficPolicy: Local`.** The VPN Service is a `NodePort` with `Local` in every mode (the client's address reaches the demux, and a
  packet arrives on a node that runs a demux pod, which the load balancer's health check of the nodes enforces). The fast path picks the Service's
  external addresses up as soon as the Service has them and drops them when it loses them (checked on the stand).

**Limits of `xdp`.**

- It attaches in native (driver) mode and falls back to generic mode when the driver refuses: on the stand's veth devices it attaches generic (`bpftool net show` says `generic`).
- It refuses to start when the device already has an XDP program of someone else: Cilium's XDP acceleration (`loadBalancer.acceleration`) must be off on the entry devices. Use `tc` there.
- A driver without XDP metadata room costs nothing: the frame passes untouched and the `tc` program handles it as in `tc` mode (`passed_meta`).
- On AWS, the ENA driver takes native XDP only with an MTU up to 3498. This is a driver limit, not a check of ours, and it is not tested here: the load test must confirm it.

**Metrics.** `:8083` of the demux (bound to the node's address in `tc`/`xdp`; in `userspace` the network policy admits the host entity only): `wg_demux_mode{mode}`, `wg_demux_sessions`,
`wg_demux_sink_errors_total` (sessions that could not be written into the fast path; the slow path keeps forwarding them), `wg_demux_packets_total{type}` (what the demux socket took, by message type)
and, in `tc`/`xdp`, `wg_demux_fastpath_packets_total{result}`. In `tc` and `xdp` the transport packets the process still sees stay near zero.

**Pins.** The maps and links of `tc`/`xdp` are pinned under `/sys/fs/bpf/cybericebox/wg-demux` on the node (`DEMUX_BPF_PIN_PATH`). A new demux pod takes the pinned state over and restores the
sessions of the old one as soon as it knows every group. Stopping the pod leaves the pins: the kernel keeps forwarding until the next pod takes over.

**Switching back to `userspace`.**

1. Set `proxy.wg.mode: userspace` and upgrade. The rollout replaces the pods one node at a time.
2. A `userspace` pod does not remove the pins, so the old programs keep forwarding. On every node that ran `tc` or `xdp`, run `/proxy proxy-wg detach` of the same image as a one-off
   pod: `nodeName` set, `hostNetwork: true`, root, `seccompProfile: RuntimeDefault`, capabilities `BPF`, `NET_ADMIN` and `PERFMON` only, the host's `/sys/fs/bpf` mounted, in a namespace that admits that
   (`laboratory-wg` is restricted in `userspace`; use another). The manifest is in `hack/kind-demux/e2e.sh`, the `detach` step.
3. It removes every link and pin of the fast path (`bpftool net show` has no `wg_` program, and `xdp` leaves the device). The clients come back on the slow path: on the stand both tunnels were back within 60 s.

**What the load test must measure** before `tc` or `xdp` goes to production:

- The CPU of the demux and of the node at the event's number of peers and at the peak rate, in each mode, against the `userspace` numbers above (`userspace` costs about 110m at ten active peers).
- The throughput and latency of a tunnel, and `dropped_rate`, `passed_*` and `wg_demux_sink_errors_total` under load: the share of packets that stay on the slow path.
- A demux pod restart and a Cilium agent restart with the clients busy: the loss, and the tcx order afterwards.
- `xdp` on the real NIC: native or generic mode, the metadata, and the ENA MTU limit above.
- The LB-IPAM setup of the real edge (the address of the demux Service, the nodePort path behind the load balancer).

### Revoking client certificates: the enrollment epoch

A client certificate cannot be revoked one by one, so the agent keeps an **enrollment epoch** per tenant: `Tenant.status.certificateEpoch`, a number that
moves by one at every enrollment. A certificate carries the epoch it was issued in and the UID of the Tenant (a private extension), and works only while both
equal the Tenant's now: an exact comparison, no clock. Consequences:

- **Enrolling again revokes every certificate issued before** (a leaked one included), even one issued a millisecond earlier: give the tenant a new token (see
  "Enrollment & access keys") and enroll. A revoked certificate also cannot be used to renew itself. Renewal is limited to once per
  `agent.server.renewMinInterval` (10 s) per tenant, and a renewed certificate is in the epoch it was read in, so one renewed just before an enrollment dies with it.
- **Enrolling replaces the tenant's access keys** with the one in the request, so a key that the holder of a revoked certificate added does not outlive the
  revocation, and a tenant whose ten slots were filled can always enroll again.
- **The default tenant is revocable like any other**: with mTLS on every certificate needs its Tenant object, `default` included (the chart creates it), and an
  empty common name is refused.
- **A tenant deleted and created again under the same name** has another UID: the certificates of the old tenant stop working.
- **The CRD has to be new** (`kubectl apply --server-side -f charts/laboratory/crds/`): an API server that does not know `status.certificateEpoch` drops it, and
  `Enroll` then fails loudly (after burning the token) with a message that says so.
- **Checked before the token is spent**: a request that is bound to fail (no CA to sign with, a key id of `.` or `..`) is refused without burning the token. The
  token is burnt before the certificate is signed (a conditional write: of any number of requests with the same unused token exactly one wins); if signing then
  fails, the token is spent and the admin issues a new one.
- **Streams** (Monitoring, snapshot export) are authorized again every `agent.server.streamRecheck` (30 s): a stream whose certificate was revoked or has
  expired is cut and the caller gets the reason. Connections are replaced after `agent.server.maxConnectionAge` (1 h).

### The agent under hostile callers

The agent is reachable by anyone who can reach its host, so what a caller without a certificate can cost is bounded before anything is decoded:

- **Two servers behind one port.** The agent completes the TLS handshake itself and sends a connection that presented a client certificate to the main
  server (full API, requests up to 4 MiB), and one that did not to the **Enroll server**, which knows only the Enroll call, reads messages of at most
  `agent.server.enroll.maxMessageBytes` (64 KiB), and is rate limited (`rate` 5 per second, `burst` 10, all callers together). Nothing a caller without a
  certificate sends reaches the main server or is buffered beyond 64 KiB. A caller that already has a certificate enrolls through a connection without one (the
  client library's connection without a keypair).
- **Connections**: the TLS handshake has a timeout and at most `maxHandshakes` run at once; at most `maxAnonymousConns` connections without a certificate are open
  in total. There is no per-address limit and no per-address connection rate: behind a TLS passthrough route the address seen is the gateway's, so such a limit
  would be a global one that a single anonymous host could use up to lock out every tenant. Raise `maxAnonymousConns` and `maxHandshakes` if enrollments queue up.
- **Streams and keepalive**: `maxConcurrentStreams` (64) per connection, a connection ends after `maxConnectionAge` with `maxConnectionAgeGrace`, and a client
  that pings more often than `keepaliveMinTime` (10 s) is disconnected.
- **The token is found by a label.** The operator labels a Tenant with the start of its unused token's hash (`laboratory.cybericebox.com/enrollment-token`), so an
  Enroll costs one narrow, cached list instead of a read of every Tenant. A token issued before the label existed gets it when the operator next reconciles the Tenant
  (at its start): until then that token is not found, and the admin can ask for a new one.
- **One replica by default** (`agent.replicas: 1`, one platform is one client). More than one is refused unless `agent.multiReplicaAck=true` (reservation fit and quota
  are serialized per process, see "Reservations through the agent"); acknowledged replicas are spread over nodes with a PodDisruptionBudget (`minAvailable: 1`). The Monitoring
  journal and the prewarm progress are per replica.
- **mTLS off is development only**: the agent always serves TLS and asks for client certificates; the one switch `agent.allowInsecure=true`
  (`AGENT_ALLOW_INSECURE=true`) turns the client-certificate check off and makes every caller the default tenant. (`agent.mtls.enabled`, `AGENT_TLS_ENABLED` and
  `AGENT_MTLS_ENABLED` are gone.)

### Device state under abuse

A participant is root in the device and controls what its writable layer holds, so the snapshot engine bounds what a layer can cost:

- **Entries.** The byte quotas count only the bytes of regular files, so `devices.statePersistence.maxEntries` (100000) caps the entries (files,
  directories, links) of one snapshot layer and of a squashed chain (the merge keeps a map of every path in memory and stops at the cap). Over it the last good
  snapshot is kept and the status warns, like the byte quota. An entry whose names and attributes pass 8 KiB is left out of the snapshot.
- **No device nodes.** Character and block devices and named pipes are never kept in a snapshot.
- **Watching.** The node-agent watches at most `devices.statePersistence.maxWatchedDirs` (2000) directories of one layer with inotify (the kernel's watch limit
  is shared by everything on the node); past it the layer is only polled (about every 30 s), so a change is noticed later but nothing else on the node starves.
- **The registry is shared.** `devices.statePersistence.tenantQuota` (10Gi, `"0"` = none) caps the snapshots of ALL one tenant's devices together (the sizes
  recorded in their status), so one tenant cannot fill the volume for everyone; `Tenant.spec.persistence.registryQuota` gives a tenant less. A snapshot that
  would pass it is refused like one over the write quota. The agent reports the tenant's `registry_quota_bytes` and `max_entries` in the features.

### zot's data directory

zot runs as the unprivileged user 65532. `fsGroup` makes a volume writable for it only when the storage provisioner honours it; a hostPath or
local-path volume, keeps its owner and zot fails with `open /var/lib/registry/cache.db: permission denied`.
The registry pod therefore has one init container, `own-data`, that runs `chown -R 65532:65532 /var/lib/registry` as root with only the CHOWN, DAC_OVERRIDE
and FOWNER capabilities and a read-only root file system, and does nothing else. It runs on every start (a no-op once the volume is owned), so no manual step is needed; on a large volume the first start takes as long as the chown.

### The registry gate

The registry pod has two containers: **zot** (the storage) and the **gate** (`/node registry-gate`, the image of the node). The Service `laboratory-registry` is a `NodePort` with `externalTrafficPolicy: Local` (a ClusterIP with `registry.gate.hostNetwork`, see below) and has one port, the gate's **TLS** port 5443 (`registry-tls`); there is no plain port. zot listens on `127.0.0.1:5001` of the pod
only and has one account, `gate`, so there is no path to zot that does not pass the gate (and no kubelet probe on zot: the gate's `/readyz`, on port 5002, answers only while zot accepts a connection, and its `/healthz` only while zot answers `/v2/`).

**Who may call, and how they are known.** Nobody holds a registry password: there is no reader, writer or platform account outside the pod. Every request carries the header `X-Cib-Node-Token`, a projected ServiceAccount token with the audience `laboratory-registry-gate`, which the gate checks with a `TokenReview` (the API server checks signature, expiry, audience and that the pod still exists) and remembers for at most `registry.gate.tokenCacheTTL` (5m). Three accounts may call: the **node-agent** of a lab node (its relay sets the header from the token mounted in its pod and removes every `X-Cib-*` and `Authorization` header a client sent; containerd and the kubelet send nothing the gate reads), the **operator** and the **management agent**. The gate learns the node of a node-agent token from the pod the token belongs to, and with `registry.gate.bindSource` (on) the peer address of a node's token must be one of that node's addresses, so a token read from one node cannot be used from another (this needs the client address to survive the internal load balancer: the target group must preserve it).

**How a node reaches it.** The nodes have no cluster DNS. They dial `registry.gate.address` (`host:port`, required), the internal load balancer of infrastructure whose target group points at the node port of the Service (`registry.gate.service.nodePort`; the chart makes the certificate of the gate for that name or address, plus the Service names). The authority is published as the ConfigMap `laboratory-registry-ca` (public data: `ca.crt`) in the release namespace and the agent's, and every caller trusts only it. The Secret that holds the server key, `laboratory-registry-tls`, is mounted by the registry pod alone: a node can read every Secret a pod bound to it mounts, so no node-side pod mounts one. The operator and the agent use the Service name (`laboratory-registry.laboratory-system.svc:5443`).

**On the network of the node (`registry.gate.hostNetwork.enabled`, opt-in, off by default).** A load balancer that delivers to its own address and the port of its rule, never to a node port (Google's internal passthrough load balancer), cannot reach a NodePort that Cilium's kube-proxy replacement serves on the node addresses only, and pointing `registry.gate.address` at a node address instead makes Cilium on the client node rewrite the call, so the gate no longer sees the node's own address and `bindSource` fails. So in this mode the registry pod (zot and the gate) runs with `hostNetwork: true` on the lab-control node (`dnsPolicy: ClusterFirstWithHostNet`, strategy Recreate frees the port), and the gate listens on `registry.gate.hostNetwork.port` (5443) of the node itself. Infrastructure forwards that same port from the internal load balancer to the lab-control pool, health-checks it there (only the node that runs the pod answers), and `registry.gate.address` is `<load balancer address>:<port>` (the chart refuses an address that does not end in that port). The Service becomes a ClusterIP (the operator and the agent still use `laboratory-registry.<namespace>.svc:5443`), and `registry.gate.service.nodePort` must be empty.

- *Source address.* The load balancer is a passthrough: the packet reaches the node with the lab node's own source address and the load balancer address as destination (the guest agent of the backend adds a local route for that address), so `bindSource` sees the real lab node and nothing on the client side rewrites it (the address is no Service's frontend, and 5443 is outside the NodePort range).
- *Certificate.* `registry.gate.address` is an IP name of the gate's certificate (and the Service names stay), as without the mode. A Secret `laboratory-registry-tls` made before the address was set keeps its old names: delete it and upgrade.
- *zot.* It stays on the loopback, which is now the node's: `registry.gate.hostNetwork.zotPort` (15001) and the health port of the gate (`healthPort`, 5002) listen on 127.0.0.1 only, and the kubelet probes the loopback. A process of the node (or another pod on its network) can reach zot's port, but zot has one account, the gate's, whose password only the gate container mounts, and no anonymous access, so it can neither read nor write.
- *Network rule.* A pod on the node's network has the identity of the node, so the `CiliumNetworkPolicy` of the registry does not apply to it and the chart does not render it in this mode. The rule is the provider's firewall: the lab pool may reach the lab-control pool on the gate port only (nothing else of lab to lab-control), the health checkers reach that port, and nothing else is opened on it from outside the cluster. A Cilium host policy was not chosen: a policy with a node selector turns the node's ingress into default-deny for everything the policy does not list (SSH, the kubelet, the API, the tunnel), so one mistake locks the node out, and the cost of shipping it in a chart that does not know the provider is higher than its gain. What a pod of the cluster could still reach (the gate port of the node, over the tunnel) still needs a ServiceAccount token that the gate checks (audience, account, TokenReview), the second lock as before. The callers inside the cluster are covered on their side: the egress policies of the operator and the agent allow the gate's port to the node entities (`host`, `remote-node`) instead of the registry pod, which is no endpoint in this mode (a pod policy cannot name which node; the gate still checks the token).
- *Where it is on.* Google (infrastructure sets it and the port); the AWS path keeps the NodePort and the target group of the network load balancer.

**What it may do in the cluster** (`templates/registry/rbac.yaml`): create `tokenreviews`; read, list and watch `pods` and `nodes`, and the devices, labs, imagepulls, tenants and labgroups of the laboratory (the schedule it decides from); read, list and watch Secrets in the namespace `laboratory-upstream` and nowhere else. It writes nothing in the cluster.

**Tenant label.** The operator stamps `laboratory.cybericebox.com/tenant` on every device pod next to `group-name` (and a digest of the terminal command and user as `terminal-spec`). device-access refuses a grant whose issuer is not the pod's tenant, and a pod without the label is refused. The chart needs nothing for it; a pod made before the upgrade is refused until its device is recreated.

**What it decides.** A node may pull `localhost:5035/c/<tenant>/<registry>/<repo>...` only when a pod bound to that node has exactly that reference (or an `ImagePull` lists the node, the reference and the tenant), the pod's tenant is the tenant of the path segment, and the upstream registry accepts that tenant's credentials; the content is then served from the shared tree `c/<registry>/<repo>` (the tenant segment is not stored, so nothing is duplicated). A blob is served only inside the grant of a manifest the node was served for the same reference. A snapshot `lab/<ns>/<lab>/<device>` is pulled by the node that has the device and pushed by it under the budget, interval, quota and reserve of `devices.statePersistence.*`, which the gate enforces (`GATE_*`); nodes have no delete, and the gate removes superseded snapshots after `supersededGrace`. The operator and the agent may read what they need for the retention sweep, a device reset, the export of a snapshot and the prewarm. Everything else is `403`. A request in the old form `c/<registry>/...` is refused. `registry.cache.requireDigest` (on by default) refuses a manifest requested by tag (`403 CIB_UNPINNED`); set it to `false` only for a cluster that must pull images the operator cannot resolve.

What it does for the image cache (requests under `/v2/c/<tenant>/<registry>/<repo>/...`, only `GET` and `HEAD` of manifests and blobs; everything else of that path is refused): for every pull the check of **5.2** of the design (`docs/research/2026-11-16-zot-tenant-cache.md`).

| Request | The gate does |
| --- | --- |
| registry not in the list | `403`, `IMAGE_REGISTRY_NOT_ALLOWED` |
| tenant segment that maps to no tenant, or a reference no pod of that tenant on the node has | `403`, `DENIED` |
| a registry for which the tenant has no credential | asks the upstream registry anonymously (token, then `HEAD`); public: serves; not public: refused |
| a credential | `HMAC(key, registry, user, secret)` and the repository give the decision; a verified tenant is served for `decisionMaxAge` (2m) and then served while it is checked again in the background; a new tenant for the same credentials is always checked first; a refusal is repeated for `deniedFor` (30s) and clears every tenant of those credentials at once |
| a check | one token request (when the registry asks for one) and one `HEAD` of the object with the tenant's credentials: `200` allowed, `401`/`403`/`404` denied, `429`/`5xx`/timeout unreachable (not a denial: see `staleIfError`) |
| a tag | resolved upstream with the tenant's credentials on every request (one `HEAD`); the answer carries the digest |

The decisions live in the memory of the gate (a restart costs one check per repository and credential, and no grant survives it; it can never allow what was not allowed). If the API server is unreachable the gate decides from the caches it holds for `registry.gate.apiStaleMax` (15m) and then answers `503`. Credentials are in memory only, never in a log, a metric label, a header or on disk, and are read only from the namespace `laboratory-upstream`. The key of the hash and the gate's account in zot are in the registry Secret (`gateKey`, `gatePassword`) and mounted into the gate container alone. Resources: `registry.gate.resources`.

### The namespace laboratory-upstream

Writers are limited by name with an admission policy (`laboratory-upstream-writers`, rendered with `operator.admissionPolicy.enabled`): the management agent creates and
deletes only `lab-*` (its Role has `create` and `delete` and no `get`, `update` or `list`: it writes a lab's credentials by deleting and creating the Secret), the operator
writes only `tenant-*` and `platform` and deletes those and `lab-*`.

It holds the credentials the gate proves a pull with against the upstream registries, in three kinds of Secret with one writer each: `tenant-<name>` (the operator, from `Tenant.spec.images.pullSecret`), `lab-<hash>` (the management agent, from the registry credentials of a variant call; the operator deletes those of a lab that is gone) and `platform` (the operator, from the `imagePullSecrets` of the chart: the credentials of the platform's own VPN, gateway and netconfig images). Only the registry gate has a right to read there (a namespaced Role, no cluster-wide Secret right), no pod references these Secrets, and no lab node holds a credential of any kind: a node cannot pull a private image directly, only through the gate with the node's schedule.

### Registry volume: keep the data when the claim goes

The registry volume (`laboratory-registry`, `registry.size`) holds every device snapshot. `helm.sh/resource-policy: keep` protects the claim from
`helm uninstall` only. When the claim or the namespace is deleted, the fate of the data is decided by the **reclaim policy of the PersistentVolume**, which
it takes from its StorageClass: `Delete` (the default of local-path and of the AWS EBS class) deletes the volume and every snapshot with it. Use a class
with `reclaimPolicy: Retain`. The volume is ReadWriteOnce and, bound with `WaitForFirstConsumer`, stays on the node it was made on:
moving the registry to other nodes of the lab-control pool leaves its pod Pending until the
snapshots are moved to a new volume there, or the node that holds the volume is the only one labelled into the pool. The chart can create it:

```yaml
registry:
  retainClass:
    create: true
    provisioner: rancher.io/local-path   # k0s stand (local-path-provisioner 0.0.24 or newer, the stand has 0.0.31)
    # AWS:  provisioner: ebs.csi.aws.com, parameters: {type: gp3, encrypted: "true"}, allowVolumeExpansion: true
```

The class is named `registry.retainClass.name` (default `laboratory-registry`), kept on uninstall, and used for the claim instead of `registry.storageClass`.
The local stand (`infrastructure/providers/local/laboratory/values.yaml.tmpl`) and the AWS cluster role already set it. Without it the chart works as before and
the volume is only as durable as the class you name in `registry.storageClass`.

- The reclaim policy is copied into a PersistentVolume when it is made: a volume that already exists keeps the policy it has. To protect one, run
  `kubectl patch pv <name> -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'` (the PV is named in `kubectl -n laboratory-system get pvc laboratory-registry`).
- Getting a retained volume back: the PV stays `Released` with a `claimRef` to the old claim. Remove it (`kubectl patch pv <name> --type json -p '[{"op":"remove","path":"/spec/claimRef"}]'`),
  and create the claim `laboratory-registry` with `volumeName: <name>` (or install the chart again, then bind by `volumeName`). zot picks the data up as it was.
- On local-path the PV is a directory on one node; node loss still loses it. Retain protects against a deleted claim, not against a lost disk. EBS volumes
  survive the node but not the zone. The snapshots are the participants' work: back the volume up (EBS snapshots, or a copy of the directory).
- Growing `registry.size` needs a class with `allowVolumeExpansion: true` (set `registry.retainClass.allowVolumeExpansion`); without it `helm upgrade` is
  refused by the API server.

### Who may read the registry

zot is shared by every team and the image cache, but only the gate talks to it (one account, `gate`, on the loopback of the pod); what a caller may read is the gate's decision (above), split by repository:

- **The image cache** (`c/<registry>/<repo>`): a pod's pull, by the node that runs it, for its tenant, after the upstream proof. Public images are cached per tenant (the proof is made for each tenant), the bytes once.
- **The snapshots of the labs (`lab/**`) and the shared `base` repository:** pulled by the node that hosts the device (the pods that pull a snapshot name it by digest), pushed by it under the gate's limits; read by the agent (export) and the operator (retention, reset, `RetainedBytes`).
- **The platform never writes to the registry.** There is no `platform/**` repository, no writer account and no network path from the platform's namespaces: the platform asks the management agent to prewarm the cache (`PrewarmImages`), and the agent pulls through the gate.
- The network policy admits the lab nodes (the Cilium entities `host` and `remote-node`, for the internal load balancer), the operator and the agent on the gate port, and nothing else.

### The laboratory's error journal

`MonitoringUpdate.errors` (an `ErrorJournal`) carries what broke in the laboratory since the last message of the stream (the first message covers the last ten
minutes), for the platform's error journal (see `docs/specs/error-journal.md`):

- **`components`**: per component instance (`operator`, `node-agent` per node, `l7-proxy`, `wg-demux`, `vpn`, `gateway`, `agent`) the error groups since the
  last message: a stable `fingerprint` (component, error path, normalized text), the `kind` (the first name of the logger: `reconcile`, `ovs`, `registry`, ...),
  the `normalized` message (numbers, ids, names, hosts and addresses replaced), the `count`, first and last time, and up to three recent `samples`. Only for a
  tenant with `Tenant.spec.receivesLabErrors` (chart `tenants.<name>.receivesLabErrors: true`: set it for the platform's own backend, not for a customer).
- **`deploy_failures`**: the failed deploys of the **subscriber's own** labs, with a reason code (`ImagePull`, `CrashLoop`, `Unschedulable`, `StartupTimeout`,
  `DoesNotFit` for devices and the group's VPN and gateway pods; `LabFailed` and `LabError` for a lab in that phase without a device to blame), the group and lab ids, and a
  redacted message. Each failure is sent once, and again if its reason changes.
- **`client_cert_not_after_unix`**: the expiry of the connection's client certificate, with the first message, when it changes and about hourly.

**How it is collected, without log access.** Every component counts its error-level log lines (the agent its error lines) in memory by fingerprint and publishes the
groups that changed, about every 30 s, as a Kubernetes Event (`reason: ErrorJournal`, label `cybericebox.com/error-journal`, one event per fingerprint, updated in place;
the API server keeps them for an hour). The operator, the node-agents and the proxy publish into the release namespace, the VPN and gateway pods into their group
namespace. The agent reads the release namespace (a read-only Role `laboratory-agent-events`) and every group namespace (the events permission it already has there),
turns the cumulative totals into deltas, and keeps a bounded ring. The permissions added for this: the agent's read-only Role on events in the release namespace, and
`events` create/patch for the proxy in a namespaced Role `laboratory-proxy-events` of the release namespace, not in its ClusterRole (the operator, node-agent, VPN and gateway already could). It is best effort: a cluster that refuses the events loses the
journal, nothing else.

**What never leaves.** Every message is redacted where it is written and again where it is read: private keys, JWTs, bearer tokens, credentials in URLs, values of
`password`/`token`/`secret`-like keys, email addresses, IPv4, IPv6 and MAC addresses, uuids, hashes, host names, object names (`namespace/name`, group namespaces), and
any quoted string (they hold tenant and group names); a message is cut to 300 characters. The fingerprint is made from the further normalized text, so
occurrences that differ only in numbers or names group together. Nothing names a tenant or a participant.

### Service pods and images

The service pods of the laboratory are hardened without a setting:

| Pod | User | Root file system | Capabilities | Seccomp |
|---|---|---|---|---|
| operator | non-root | | all dropped, no privilege escalation | RuntimeDefault |
| agent | non-root (65532) | read-only (`/tmp` is an emptyDir) | all dropped, no privilege escalation | RuntimeDefault |
| L7 proxy | non-root (65532) | read-only | all dropped, no privilege escalation | RuntimeDefault |
| wg-demux, `userspace` | non-root (65532) | read-only | all dropped, no privilege escalation | RuntimeDefault |
| wg-demux, `tc` / `xdp` (host network) | root | read-only | all dropped, then `BPF`, `NET_ADMIN`, `PERFMON`; not privileged | RuntimeDefault |
| zot (registry) | non-root (65532, `fsGroup` for the volume) | writable | all dropped, no privilege escalation | RuntimeDefault |
| node-agent and OVS | root, **privileged** (it drives OVS and pod networking on the host) | | | |

Every service pod, the node-agent included (the node-agent container, the OVS sidecar and the init containers each have their own `nodeAgent.resources`,
`ovsResources`, `initResources`), and zot (`registry.resources`) has requests and limits, so one runaway process cannot starve a node. The values are starting
points: measure on your nodes. The kubelet's `podPidsLimit` is a node setting (infrastructure). The directory of the node-agent's socket
(`/run/cybericebox`) is `0700`: only root can reach the socket that drives pod networking.

Images (one `Dockerfile`, six targets), all bases pinned by digest:

- controller, agent and proxy: `gcr.io/distroless/static:nonroot`, user 65532, no shell, no package manager; the final stage holds only the binary.
- lab (the VPN and gateway pods): built **from scratch** with only the alpine `iptables` and `ip6tables` and their libraries and the `/lab` binary: no shell, no
  busybox, no package manager. It stays root: Kubernetes gives capabilities (NET_ADMIN) only to root.
- node: alpine with Open vSwitch, iproute2 and a shell, as root: the OVS start script and the host-prep and CNI-install init containers are shell, and the
  node-agent drives the host. It is the one image that keeps a shell, because the role needs it.
- vm (the pod of a device with the `vm` profile): alpine with QEMU (x86_64), qemu-img, OVMF, iproute2 and the `/vm` launcher, `linux/amd64` only, as root (taps and
  `tc` need NET_ADMIN). The guest disk is not in it: it comes in the device's own image, mounted at `/disk`.

### Operator permissions

The operator is not a cluster-admin in disguise. Its ClusterRole (`laboratory-manager-role`) holds:

- full access to the platform's own resources (`laboratory.cybericebox.com`, `allocation.cybericebox.com`) and to Namespaces (the namespace of
  every LabGroup is made and removed by it);
- **read-only** access (get, list, watch) to nodes, pods, services, serviceaccounts, endpoints, deployments, networkpolicies,
  poddisruptionbudgets and rolebindings: the informers of its controllers and the scheduler's view of node capacity;
- create/update/delete of RoleBindings, and `bind` on exactly three ClusterRoles (`laboratory-operator-namespaced`, `laboratory-vpn-role`,
  `laboratory-agent-role`).

It has **no cluster-wide access to Secrets**, and no cluster-wide write access to anything that lives in a namespace. What it writes inside
a namespace (Secrets, Services, ServiceAccounts, Deployments, bare pods, NetworkPolicies, CiliumNetworkPolicies, PodDisruptionBudgets) comes
from RoleBindings to the ClusterRole `laboratory-operator-namespaced`, which exist only in: each LabGroup namespace (the operator creates
the binding itself right after the namespace, with the RoleBinding rights and the `bind` verb above), the release namespace (made by this
chart: the platform pull secrets it copies into `laboratory-upstream`) and, as narrower Roles, `laboratory-tenants` (Secrets only), `laboratory-upstream` (Secrets only: the upstream credentials the gate reads) and
`laboratory-access-keys` (the tenants' public keys, which it mirrors into a ConfigMap of the device access service). The manager reads Secrets
straight from the API server instead of caching them, because an informer would need cluster-wide list and watch.

What remains, and why: the operator can still create a RoleBinding in any namespace to the three roles it may bind, so on its own RBAC cannot
stop a compromised operator from giving itself its working role in, say, `kube-system`. That is the job of the admission policy:

**Admission policy** (`operator.admissionPolicy.enabled`, default on; the chart needs Kubernetes 1.35+ anyway). Three `ValidatingAdmissionPolicy` objects, each with a
`Deny` binding, apply to the operator's ServiceAccount only (anyone else is unaffected):

- `laboratory-operator-scope`: it may create, change and delete Secrets, ServiceAccounts, Services, Endpoints, pods, Deployments, DaemonSets,
  NetworkPolicies, CiliumNetworkPolicies, PodDisruptionBudgets and RoleBindings **only in namespaces labelled `laboratory.cybericebox.com/group`** (the
  namespaces of its LabGroups, which it labels when it creates them) and, except RoleBindings, in the release namespace and `laboratory-tenants`.
- `laboratory-operator-namespaces`: it may create only labelled namespaces, and change or delete only namespaces that already carry the label
  (so it cannot label `kube-system` and take it over).
- `laboratory-operator-pods`: a pod it creates, directly or through a Deployment or DaemonSet, may not be privileged or use the host's network, PID
  or IPC namespace, or mount a host path.

Together with the RBAC above, a compromised operator can read no Secret outside its namespaces and cannot start a pod that reaches into a node.
(CEL does not expose `ownerReferences`, so "a namespace of a LabGroup" is the label.) Denials say which policy refused. The policies are tested on a real
API server (`internal/controller/laboratory/admission_policy_test.go`).
The platform's own resources and Namespaces are cluster-wide because LabGroups, Labs and the VNI pool are cluster-scoped or cross-namespace.
The `config/rbac` kustomize role generated from the kubebuilder markers is for the development install only; the chart's roles are the
deployed ones.

## node-state (the snapshot engine and the CPU throttle monitor)

`laboratory-node-state` is a DaemonSet of its own, apart from the node-agent, rendered only while `devices.statePersistence.enabled` or
`lifecycle.runtimeObservation.enabled` is on (and `nodeAgent.enabled`; `lifecycle.profile: full` switches both on). It runs the same image
(`/node node-state`) on the same nodes (the lab pool), and takes over from the node-agent the work that needs the container runtime's files
and the host cgroups and is not pod networking:

| What | Where it runs |
| --- | --- |
| the snapshot engine of device state, its start-up check and retry, the Node annotation `cybericebox.com/state-persistence` | node-state, only with `devices.statePersistence.enabled` |
| the CPU throttle monitor (`Device.status.cpuThrottle`) | node-state, whenever it is rendered |
| the registry relay on `127.0.0.1:5035` and its push socket (it sets the node's own token on every request; there is no account on the node) | node-agent, always |
| the runtime observer and its journal, the annotation `cybericebox.com/runtime-observation` | node-agent, with `lifecycle.runtimeObservation.enabled` (it is part of the OVS port and VNI retirement there) |

Why: the node-agent wires every new pod and is `system-node-critical`; the privileges of the snapshot engine are not its. node-state has
`appArmorProfile: Unconfined`, `DAC_READ_SEARCH`, `SYS_ADMIN`, the containerd root (read-only) and the cgroup tree; the node-agent has none of
these any more except the cgroup tree and the journal directory of the observer (only with the observation on). node-state is on the host
network and reaches the registry **only through the node-agent's relay** (a unix socket in the directory the two share, `/run/cybericebox/registry-push/push.sock`;
there is no network path from it to zot, no registry credential on the pod, and the push rules are the gate's). It has its own ServiceAccount: it may read devices, labs and pods, write the status of devices, patch the capture annotation of a Device-owned Pod, and annotate its own
node; the node and Pod writes are confined by the admission policies `laboratory-node-state-annotation` and `laboratory-node-state-capture`, and
the `devices/status` guard of native reports (`laboratory-node-agent-device-runtime`) covers it too. Its priority is the platform class (below
the node-agent's `system-node-critical`), the probe port `nodeState.healthPort` (9441, the loopback of the node), and `nodeState.resources`.

It needs the lab registry and the node-agent (the chart refuses `devices.statePersistence.enabled` without them). If the node-agent (the
relay) is not up when node-state starts, the persistence check fails with `SNAPSHOT_REGISTRY_UNREACHABLE` and is repeated every 30 s until it
passes; no snapshot is taken meanwhile. If node-state is down, devices keep running and nothing is snapshotted; a device that ends in that time
has no exit snapshot. A node that is ready for pods but has not got its `state-persistence` annotation from node-state yet counts as
`NODE_UNCONFIRMED` for `GetFeatures`. Upgrading from a chart where the node-agent ran the engine: the new node-agent no longer starts it and
node-state starts it; both hold the capture owner lock of `/var/cache/cybericebox/state` briefly, so node-state may restart once until the old
node-agent pod is gone.

## Device state persistence (optional)

By default a device is a container in a Deployment: when it restarts, it starts again from its image and the work
done inside it (files, configuration, installed packages) is lost. With device state persistence the **writable
layer** of a device container survives an *unplanned* restart: a crash, an out-of-memory kill, an eviction or the loss
of a node. Planned reboots of a whole OS are out of scope (such tasks belong in VMs).

### What is and is not kept

- Kept: files of the container filesystem (everything except the excluded paths below), including deletions and
  file ownership and attributes.
- Not kept, exactly as in a VM reboot: memory, running processes, open connections, live netfilter rules and routes.
  The device gets the same MAC address on every start, so its DHCP lease is the same.
- When a node dies, the work of the last few seconds (the debounce period plus the snapshot time) is lost.
- Flags and other secrets reach a device as environment variables from a per-device Secret and are never files of the
  writable layer, so they are not part of a snapshot.

### Enable

```yaml
registry:                     # the lab registry (zot and its gate), shared with the image cache (below)
  gate:
    address: registry.lab.internal:5443   # required: the internal load balancer the nodes dial
  storageClass: ""            # empty = cluster default
  size: 20Gi
devices:
  statePersistence:
    enabled: true
    debounce: 5s              # quiet time of the writable layer before a snapshot
    excludePaths: [/tmp, /var/tmp, /run]
    writeQuota: 512Mi         # write quota per device (the most of a participant's writes we keep)
    maxFileSize: 256Mi        # a file larger than this is never snapshotted
    maxLayers: 10             # snapshot layers before they are squashed into one
    retention: 168h           # how long a deleted lab's snapshots are kept
    containerdRoot: /var/lib/k0s/containerd   # host path of the containerd root
```

`enabled: false` (the default) renders nothing of the feature and keeps today's behaviour. With `true`:

- the chart deploys the lab registry ([zot](https://zotregistry.dev) behind the gate) in `laboratory-system`: a
  PersistentVolumeClaim (`registry.storageClass`, `registry.size`; it is kept on `helm uninstall`), a Service, and a
  Secret with the generated gate account (the only one);
- the switch only **allows** persistence. Each device decides for itself with `persistence.enabled` in its topology
  (see "State persistence" in the agent API): such a device runs as a bare Pod (`restartPolicy: Never`) that the operator owns
  and recreates, every other device as a Deployment, and one lab may mix both. The choice is stamped on the Device
  (`spec.state`) when it is created and is immutable, so flipping the switch later never changes an existing device;
- the **node-state** DaemonSet (see "node-state" below) runs the snapshot engine whenever persistence is allowed, and snapshots only the
  devices that run as snapshot-backed Pods.

Requirements on the nodes (nothing has to be installed or configured on the host):

- containerd 2.x with the default `overlayfs` snapshotter, cgroup v2, and the image layers kept in the content store
  (containerd's CRI option `discard_unpacked_layers` must be `false`, which is the default);
- TCP port 5035 free on `127.0.0.1` of every node (a constant of the images: the relay port of the registry);
- the node-state DaemonSet mounts `containerdRoot` read-only and the host cgroup tree, and gets the
  `DAC_READ_SEARCH` capability (the node-agent has neither the mount nor the capability). Set `containerdRoot` to the containerd root of your distribution (k0s:
  `/var/lib/k0s/containerd`; stock containerd: `/var/lib/containerd`);
- the node-state container runs with `appArmorProfile: Unconfined` (the node-agent keeps the runtime's default profile). On nodes with AppArmor (Ubuntu, Debian) containerd
  otherwise puts every non-privileged container under its default profile `cri-containerd.apparmor.d`, which has
  `deny mount`; the snapshot filter mounts read-only overlay views of a device's layers, so every snapshot would fail with
  `failed to mount /tmp/containerd-mount...: permission denied`. The container has `SYS_ADMIN` for the mounts, so this adds no
  capability. Kubernetes 1.30 or newer is needed for the field. On nodes without AppArmor (kind, SELinux distributions) it
  changes nothing, which is also why kind never shows the failure.

Residual risk of the Secret rule. With `devices.statePersistence.enabled` the node-state ClusterRole holds `get` on Secrets in all namespaces
(without the switch the rule is not rendered). The pull Secrets of a device pod live in lab namespaces the operator creates at run time, so the
chart cannot name them; node-state's code reads only the pull Secrets of a device pod of its own node, but RBAC does not enforce that and an
admission policy cannot restrict reads. If a node-state pod were taken over, it could read any Secret whose name it knows (for example the
registry and device access Secrets of the platform, and the pull Secrets of other tenants), on other nodes too. This is planned to be replaced
by credentials delivered by the operator, after which the rule goes away.

A node-state that still runs under an enforced `cri-containerd` profile (a chart older than this fix, or a policy that
overrides the profile) checks it at startup: it logs one error `state persistence is on but snapshots cannot be taken on
this node` (it reaches the error journal), puts `AppArmor blocks snapshots: ...` on every device it follows, and takes
no snapshots there (it never freezes the containers for a snapshot that cannot work). The devices keep running; their
state is not saved until the node-agent restarts under the right profile.

### How it works

1. **Registry access without host setup.** The node-agent (host network) relays `127.0.0.1:5035` to the registry
   Service. Snapshot images are referenced as `localhost:5035/lab/<namespace>/<lab>/<device>@sha256:...`;
   containerd treats `localhost` registries as plain HTTP, so the kubelet pulls them with no `registries.yaml`,
   certificates or DNS on the node. Reads are anonymous and reachable only from the node itself and the operator; writes
   need the generated credentials (node-agent and operator).
2. **When a snapshot is taken.** Changes of the container's overlay upper directory are detected with inotify plus a
   periodic scan (the scan catches what events miss, for example when the kernel watch limit is reached). After the layer
   has been quiet for `debounce` (at the latest after 30 seconds, or six debounce periods if longer, of continuous writes), the node-agent freezes
   the container cgroup (`cgroup.freeze`), runs `syncfs`, asks containerd's diff service for the difference between the
   container's active snapshot and its parent, and thaws the container. When the container exits (containerd
   `TaskExit`) the layer is final, so the snapshot is taken without freezing, before the pod is removed.
   Without a cgroup v2 freezer the snapshot is taken unfrozen (crash-consistent).
3. **What a snapshot is.** An OCI image in the registry: the base image layers (uploaded once, shared by all devices
   through cross-repository mounts from the `base` repository) plus one snapshot layer per container run, with the
   base image configuration (entrypoint, environment, working directory) unchanged. `excludePaths` and the runtime's
   own mount points (`/dev`, `/proc`, `/sys`, `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`, the service account
   directory) are left out of every layer. When the chain exceeds `maxLayers` the snapshot layers are squashed into
   one (whiteouts are preserved, so deletions of files of the base image stay deleted).
   **Owner ids.** A device pod runs in a user namespace (`hostUsers: false`), and the diff of its writable layer holds the host ids of the
   files. The node-agent translates every owner through the container's uid and gid maps (from its OCI spec), so a snapshot holds the ids
   inside the container and restores under any new id range; an id outside the map is written as 0 and logged. Without a user namespace
   nothing changes.
4. **Large files.** A regular file larger than `maxFileSize` (default `256Mi`) is left out of the layer, like an excluded path
   but for that file only; everything else is snapshotted normally. `status.state.warning` of the Device names the skipped
   files with their sizes (the first 10 and a count of the rest) and stays while the files are there. Whiteouts are not affected.
5. **Write quota.** If a snapshot would make the kept layers larger than `writeQuota` (uncompressed), the last good
   snapshot is kept and `status.state.warning` of the Device is set; the warning clears with the next good snapshot. The quota is the
   total backstop and applies after the large files were skipped.
6. **Recreate.** When the pod ends, the operator waits until the node-agent marks the exit snapshot done
   (`status.state.exitSnapshotPod`) or 30 seconds have passed, deletes the pod and creates the next one from the latest
   snapshot (`status.state.image`). Pods are named `<device>-<incarnation>`. A device that keeps ending within 30
   seconds of its start is recreated with a growing back-off (2s, 4s, ... up to 2 minutes).

### Status and controls

`Lab.status.devices[].state` and the agent's `LabDeviceStatus.snapshot` report, per device: the time of the last
snapshot, the time it was last restored from a snapshot, its size in bytes, a quota or failure warning, and whether
rescue mode is on. The management agent has two calls, meant for organizers and admins only (the platform backend
enforces who may call them); both take explicit `(lab_group, lab, device)` items or a selector plus a device name
(see [Management agent API](#management-agent-api)):

- `ResetDevices` deletes the devices' snapshots and starts them from the base image again;
- `RescueDevices` (`enable`) starts the devices from their latest snapshot with a shell
  (`/bin/sh`, kept alive with `sleep`) instead of the image entrypoint, to repair a configuration that makes the
  service crash. It needs a shell in the image. `enable=false` returns to the normal start. Snapshots keep being taken
  while the device is in rescue mode.

Rescue mode runs `/bin/sh` in a loop that leaves on any stop signal (an image may name its own, nginx uses `SIGQUIT`).

Both set fields on `Device.spec.state` (`resetToken`, `rescue`) that the operator acts on.

### Node loss

A snapshot-backed device is a bare Pod, so a dead node does not recreate it by itself. When the node goes NotReady, the control plane's taint
eviction sets a deletion time on the pod, but only the node's kubelet can confirm the deletion, so the pod stays `Terminating` and the device stays
down. The operator closes this gap: a device pod that has been `Terminating` for `devices.statePersistence.nodeLossForceDeleteAfter` (default `5m`,
`"0"` = never; env `STATE_NODE_LOSS_FORCE_DELETE_AFTER`) on a node that is NotReady (Ready `False` or `Unknown`) or no longer in the cluster is force-deleted
(grace period 0), and the device is recreated on another node from its last snapshot (the same path as after a crash). The timer starts at the pod's deletion time,
which is the eviction time plus the pod's grace period, so the device is down for about the taint toleration, plus the grace period, plus this timeout.
A pod on a node that is Ready is never force-deleted, however long it takes to stop. The work since the last snapshot is lost
(see "What is and is not kept"). Deployment-backed devices (no persistence) are replaced by their ReplicaSet and need none of this.

Runbook for a lost node:

1. `kubectl get nodes` shows it `NotReady`; `kubectl get pods -A -o wide --field-selector spec.nodeName=<node>` lists what was on it.
2. Wait for the timeout above. The operator log has `force-deleted a device pod stuck terminating on a lost node`; the device's `status.state` moves to a new incarnation.
3. To go faster, or for a pod that is not a device (VPN, gateway), delete it yourself: `kubectl -n <ns> delete pod <pod> --force --grace-period=0`.
   Only do this for a node that is really down: the container may still run on a node that has only lost its network.
4. If the node is dead for good: `kubectl delete node <node>`. The pods on it go at once and the devices are recreated.
5. When the node returns, its kubelet removes the leftover containers.

### Retention of deleted labs

The snapshots of a lab are not deleted with the lab. The operator runs a sweep every 10 minutes: for each snapshot
repository whose Lab no longer exists it records the time it first noticed this in the ConfigMap
`laboratory-snapshot-retention` (namespace `laboratory-system`), and once `retention` (default 168h) has passed it deletes
the lab's repositories. zot's garbage collection (`registry.gc.interval` and `registry.gc.delay`, both 1h by default)
then attempts to free unreferenced blobs. The sweep confirms manifest deletion only; physical reclaimed bytes and timing remain unavailable until separately verified GC evidence. A lab recreated under the same
name before the deadline cancels the deletion.

### Turning it off

`devices.statePersistence.enabled: false` only stops new devices from using persistence (the agent refuses a topology that asks
for it). Devices that already run as snapshot-backed Pods keep that mode, but they depend on the registry and on the
snapshot engine of node-state, which the switch also removes (node-state is not rendered then, unless the runtime observation is on). Leave the switch on until the last such device is
deleted (or accept that they stop being snapshotted).

### Operating it

```bash
# Snapshot state of one device
kubectl -n <lab-namespace> get device <lab>-<device> -o jsonpath='{.status.state}{"\n"}'

# Registry logs and volume usage
kubectl -n laboratory-system logs deployment/laboratory-registry
kubectl -n laboratory-system get pvc laboratory-registry

# Node-agent: snapshot activity of a node
kubectl -n laboratory-system logs -l app=node-agent -c node-agent | grep device-state
```

Size the volume for the base images plus (devices x `writeQuota`) in the worst case. If a device's warning says
`state persistence unavailable`, the node's containerd does not use the overlayfs snapshotter or the paths above are
not mounted. A device whose snapshot image cannot be pulled stays in `ImagePullBackOff` and its status warning says
`snapshot image unavailable`; the operator never falls back to the base image on its own (that would lose state
silently). Fix the registry, or use `ResetDevices` to start it from the base image.

If a device's warning says `AppArmor blocks snapshots` (or `snapshot failed: filter layer: failed to mount ...:
permission denied`), the node-agent runs under the runtime's default AppArmor profile: see "Enable" above. Check it with

```bash
kubectl -n laboratory-system exec <node-agent-pod> -c node-agent -- cat /proc/1/attr/current   # must say: unconfined
```

### Testing it on a real node

kind does not apply AppArmor, so the end-to-end suite cannot catch a profile that blocks the snapshot mounts. Before a
release that touches the snapshot path, and on every new node image (distribution, kernel, containerd), run this on a
real lab node of a test cluster with AppArmor on (for example Ubuntu with k0s):

1. Deploy the chart with `devices.statePersistence.enabled: true`. `cat /proc/1/attr/current` in the node-state
   container says `unconfined`, and its log has no `snapshots cannot be taken` error.
2. Create a lab with a persistent device. Inside it: write a file, change a file's mode and owner, delete a file that
   comes from the image, make a symlink and a sparse file.
3. Within the debounce node-state logs `container frozen for the snapshot` with no `snapshot` error after it; the
   Device's `status.state` has a snapshot (image, size, layers) and no warning; the image is in the registry.
4. Delete the device's Pod. The operator recreates it with the next incarnation from the snapshot, and every change of
   step 2 is there, with the same owners and modes.
5. Stop and start the lab: the exit snapshot is taken (`mark exit`, no `exit snapshot` error) and the state comes back.
6. Limits: write past `writeQuota` (a warning, the last snapshot stays), past `maxEntries` (the same), and run a
   required capture (it succeeds and records its image).
7. With more than one lab node: drain the node, the device starts on another node and restores from the registry.
8. Afterwards: the kernel log has no overlayfs or AppArmor errors from node-state, and `mount | grep
   containerd-mount` in the node-state container is empty (no mount is left behind).

---

### CPU throttling of a device

A device whose container keeps hitting its CPU limit is slow because of the limit, not because of its work. Every 30 seconds
node-state reads the CFS counters (`nr_periods`, `nr_throttled` of `cpu.stat`, cgroup v2) of the device containers of its node and
keeps the last five minutes of them. The share of throttled periods, rounded to steps of 10, goes to `Device.status.cpuThrottle`
(`percent`, `windowSeconds`, `observedAt`) when it changes; the lab controller copies it to `Lab.status.devices[].cpuThrottle`, and the
agent sends it on in the device status of the lab (`LabDeviceStatus.cpu_throttled_percent` and `cpu_throttle_window_seconds`, in
`ListLabs` and in the monitoring stream). The field is absent (0 on the wire) while the container is not throttled, is idle (the
counters only run while it is busy), has no CPU limit, or ran for less than about 30 CFS periods. The platform treats a device above
**50** as starved and may alert staff; the laboratory itself only exposes the data. Nothing is read for a container node-state
cannot find in the cgroup tree (`CGROUP_ROOT`, default `/host/sys/fs/cgroup`). Existing clusters need the new CRDs (`kubectl apply`
of the chart's `crds/`, `helm upgrade` does not apply them) and the new agent proto.

## Image cache (optional)

Every lab pulls its images (device images, the VPN and gateway images, the netconfig init container) from their
registries on every node. With the image cache on, the lab registry sits in between as a shared cache: the
first pull of an image makes the **registry gate** fetch it from the upstream registry and store it in zot, and every
other node pulls it from zot, inside the cluster. Every pull is proved against the upstream registry with **the tenant's
credentials**, which only the gate holds, so a cached private image is never served to a tenant that has no
right to it. It saves upstream bandwidth and rate limits (Docker Hub) and speeds up a burst of labs. The gate and the
decisions it makes are described in "The registry gate" above.

```yaml
registry:
  cache:
    enabled: true
    unusedTTL: 48h          # a cached image nobody pulled for this long is deleted
    registries: [docker.io, ghcr.io, quay.io, registry.k8s.io]   # built in
    extraRegistries: []     # - name: registry.example.com
                            #   url: https://registry.example.com
    redirects:              # where a registry may redirect its MANIFEST requests to (host patterns)
      registry.k8s.io: ["*.pkg.dev"]
```

**The registry is installed only when something needs it:** `registry.cache.enabled` or `devices.statePersistence.enabled`, and a lab node has no other way to get an image, so the chart refuses `nodeAgent.enabled` without the cache (the cache is on by default). With both off and no node-agent the chart renders no zot Deployment, Service, Secret, ConfigMap or network policy, the agent has no registry address (a snapshot export is refused, PrewarmImages is off), and the operator and the agent get no registry setting. Switching the last feature off removes the zot Deployment but not the volume claim (`helm.sh/resource-policy: keep`), so the snapshots and the cache are found again when a feature is switched back on; delete the claim by hand when the data is not wanted. The registry Secret (the generated gate account) is made again with new values. `statePersistence.enabled` turns the device snapshots on, `cache.enabled` the image cache (the full zot image, about 70 MB
compressed on amd64 and arm64). Needs `nodeAgent.enabled`, and `registry.gate.address`.

- **How the nodes reach it.** The node-agent relays `127.0.0.1:5035` on every node to the gate at `registry.gate.address` (TLS, the node's own
  ServiceAccount token), and containerd reads `localhost:<port>` as a plain-HTTP registry, so nothing is configured on the host. The relay has two
  listeners: TCP `127.0.0.1:5035` for containerd and the kubelet (`GET` and `HEAD` of `/v2/c/**` and `/v2/lab/**` only: no push, no mount, no delete can arrive
  through it) and a unix socket `/run/cybericebox/registry-push/push.sock` (mode 0600) for node-state's snapshot push, in the host directory the two share. To
  rotate the certificate, delete the Secret `laboratory-registry-tls` and upgrade the release. A change of `registry.gate.address` (its host: the port is not in the certificate) makes
  a new certificate by itself, together with a new authority (the Secret records the names it covers in the annotation `laboratory.cybericebox.com/tls-sans`; one without it
  is made again once). The registry, the operator, the management agent and the node-agents carry a checksum of the authority and roll when it changes.
- **What is rewritten.** The operator rewrites `REG/repo:tag` (and `@sha256:` references) into
  `localhost:<port>/c/<tenant>/REG/repo:tag` (a registry with a port is written `host__port` in the path, `reg.example:5000` as `reg.example__5000`, because a reference may not have a colon in its path; the gate reads it back; the tenant is the one of the lab, never anything a caller sends; `default` when there is no label; a name outside `[a-z0-9-]` or the reserved `platform` is encoded as `t-<12 hex>`), for registries in `registry.cache.registries` and `extraRegistries` only. Names
  follow Docker rules: `nginx` is `docker.io/library/nginx:latest`. With the cache on **every** image of a lab goes
  through it: an image of a registry the cache does not serve, or a reference that does not parse, is **refused**, never
  pulled directly (the agent refuses it at `CreateLabs`, the operator for a Lab made by hand and when a device starts). So the
  chart requires every registry of `registry.allowedRegistries`, and the registry of every platform image (`vpn.image`,
  `inetGateway.image`, `nodeAgent.image`: `docker.io` when the repository names none), to be one the cache serves, and refuses
  `"*"` there; add the others to `registry.cache.extraRegistries` with their URL. Snapshot images are not rewritten. The gate maps `REG` back to the upstream registry of its list (the ConfigMap
  `laboratory-registry-gate`, reloaded within seconds when it changes: no restart of the gate and none of zot); a
  registry that is not in the list is refused with `403` (`IMAGE_REGISTRY_NOT_ALLOWED`). zot keeps the cache under the
  repositories `c/REG/repo` (the tenant segment is dropped), readable and writable by the gate's account alone. **No pod of a lab carries an image pull
  secret**, and every container with such an address pulls with `imagePullPolicy: Always`, so the gate authorises every start.
- **Redirects of an upstream registry.** The gate proves a pull by asking the upstream registry (a manifest `HEAD` with the pull's credentials) and
  treats a redirect answer as inconclusive (`503`, `IMAGE_REGISTRY_UNAVAILABLE`). `registry.k8s.io` answers every manifest request with a `307` to a
  regional Google Artifact Registry host (`*.pkg.dev`), so it needs an explicit exception: `registry.cache.redirects` maps a registry (built in or from
  `extraRegistries`) to the host patterns its manifest requests may be redirected to, an exact host or one leading `*.` for subdomains only. The default is
  `registry.k8s.io: ["*.pkg.dev"]`; a list set for a registry replaces its default (`[]` or `null` follows none), and a registry not in the map follows
  no redirect. The gate follows a redirect (301, 302, 303, 307, 308; at most 3 in a row, each checked again against the original registry's patterns)
  only when its `Location` (a relative one is resolved first) is `https`, has no userinfo and no port, names a host (not an IP address) that matches the
  patterns; the request to it carries the method and `Accept` only. The pull's credentials are sent to the registry's own URL and its token realm
  (`authHosts`) and to no redirect target. The final answer is judged as a direct one (200 proves, 404 as before, anything else is
  inconclusive, a 401 or 403 from the target included: it never saw the credentials, so it is no denial), within the one time limit of a direct request (`GATE_UPSTREAM_TIMEOUT`). A bare `*`, an IP address, a port, a scheme, and a pattern
  that is a public suffix alone (`*.com`, `*.co.uk`) are refused: the chart rejects malformed entries when it renders, and the gate refuses to start with a
  list it cannot enforce (a changed list that is bad is not loaded and the old one stays in force, with an error in the log). The same list reaches the gate
  in `registries.json` of the ConfigMap `laboratory-registry-gate`. Only the gate calls upstream registries (zot has no sync of its own), and the registry
  pod's egress is open, so the redirect targets need no network rule here; a cluster that restricts egress by hosts must allow the targets
  (`*.pkg.dev` for `registry.k8s.io`).
- **Redirects while filling, and what a fill checks.** A blob or a manifest is fetched after the decision is made, and a registry may redirect that fetch
  (a blob to a CDN). No host list applies there (CDNs vary), so the gate follows a redirect (at most 5, never with the pull's credentials) only to the
  registry's own origin or to a target that is `https`, has no userinfo, uses the default port (none or 443) and names a DNS name: an IP address in any form
  (dotted, decimal, hex, octal, short, IPv6, with a zone), a name without a dot and a trailing dot are refused. Whatever the name resolves to is judged when the
  connection is made, for these redirect hops and for the redirect hops of a manifest proof alike: loopback, private (RFC 1918, `fc00::/7`), link-local
  (`169.254.0.0/16` with the metadata address, `fe80::/10`), CGNAT (`100.64.0.0/10`), unspecified, multicast and reserved addresses, and an IPv4-mapped,
  NAT64, 6to4 or IPv4-compatible form of those, are refused, so a name that is changed to an internal address after the check cannot pass. A refused hop
  makes the answer inconclusive (`503`). A cluster that sends the gate's traffic through an HTTP proxy (`HTTPS_PROXY`) is judged at the proxy's address,
  not the target's. The gate also checks the bytes: a manifest fetched by digest and a blob must hash (sha256) to the digest asked for. A blob is hashed while
  it streams and its last byte is held back until the hash matches, so on a mismatch zot never receives a complete body (nothing is stored, whatever zot
  checks itself) and the client's download stays short; a miss streamed through on a full volume is checked the same way. A request for a byte range that
  the cache cannot answer from a stored blob is answered with the whole blob, verified (a range is never passed on from upstream: it cannot be hashed).
- **Fixed per lab.** The mode is recorded in `Lab.status.imageCache` when the lab is first reconciled, and the
  device image is written to `Device.spec.imageMirror`; switching the cache on or off never changes existing labs.
  The VPN and gateway images of a lab group are rewritten when the group's pods are created.
- **Scheduler.** With the cache on, the prepull request lists the rewritten images, so the first node warms
  zot and the others pull from it.
- **Snapshots.** The cache tree `c/` is the gate's: the base layers of a device snapshot are uploaded once to the shared `base` repository (and linked
  from there), or mounted by the gate from the cached repository of the device's own image on that node.
- **Upstream credentials.** They are the tenant's, kept in the namespace `laboratory-upstream` and read only by the gate (see above); the pod carries
  none. The tenant of a pull comes from the path of the image address. For one registry the lab's own credentials win over the tenant's, and several
  labs of one tenant that name the same reference are tried in turn (the trust boundary is the tenant). The platform's own pods (VPN, gateway) use the tenant
  segment `platform` and the Secret `platform`. For rate-limit relief on **public** images set `registry.cache.anonymousFill` to the name of a
  `kubernetes.io/dockerconfigjson` Secret of the release namespace: the gate uses it only to fill an image it proved
  readable without credentials (never for a private image, never to prove anything).
- **Digest pinning.** A tag can move upstream during an event. When a lab is created with the cache on, the operator
  asks the upstream registry (directly, with the pull secrets; not through zot, which would answer from its store)
  for the digest of each device image and of the netconfig image, once, and the lab's pods pull
  `localhost:<port>/REG/repo@sha256:...`. The digests are recorded in `Lab.status.imageDigests` and copied to
  `Device.spec.imageDigests`; the prepull uses them. A lab with registry credentials of its own, or whose tenant has some,
  is pinned with **those** credentials: the operator reads the lab's Secret (and the tenant's), keeps a resolver made of them in
  memory for as long as it is asked for (one per fingerprint of the documents; labs with the same credentials share it and
  another credential set never gets its answers), and records the digest, so every device of the lab pulls the same content
  through the gate by digest, with the same credentials. The operator's own pull secrets never resolve a tenant's image, and the
  netconfig image (the platform's) is always resolved with them. The lab waits (briefly) for its own Secret, which the agent writes
  right after the Lab. **Which images, and what an install needs.** The operator resolves the images that a lab or a group pod pulls through the gate: the device images, the netconfig image (the node image, `nodeAgent.image`) and the VPN and gateway images (`vpn.image`, `inetGateway.image`, the `laboratory-lab` image). A normal install by release tag (`vX.Y.Z`, public images on Docker Hub or GHCR) needs nothing more than the operator's HTTPS egress to those registries (the chart's operator network policy allows it when the cache is on). The pods of the chart itself (operator, agent, proxy, node-agent, registry) are pulled by the kubelet directly and are not pinned. An air-gapped or private-registry install lists its mirror in `registry.cache.extraRegistries` (a plain `http://` url is asked over plain http by the operator and the agent as well as by the gate, `IMAGE_CACHE_PLAIN_HTTP_REGISTRIES` is set by the chart), points `vpn.image`, `inetGateway.image` and `nodeAgent.image` (and every lab image) at that registry, gives the operator its credentials (`imagePullSecrets`) and lets it reach the mirror; otherwise a tag the operator cannot resolve fails the lab (`IMAGE_DIGEST_REQUIRED`) and the group, or, with `requireDigest` off, is pulled by tag. The kind stand of the e2e tests does this: its own plain registry is a listed registry, and the lab, node and device images are published there. With `registry.cache.requireDigest` off, a failed resolution falls back to the tag and is named in `Lab.status.imageWarning`; with it on (the default) the lab is not created (`IMAGE_DIGEST_REQUIRED`, naming the images). A resolved digest is remembered for `registry.cache.pinTTL`
  (default 30m), so labs created in the same wave get the same image. The VPN and gateway images of a group are
  pinned the same way when the group's pods are created; a failure there is recorded in `LabGroup.status.imageWarning` (pulled by tag), or, with `requireDigest` on (the default), refuses the pods of the group and names the image.
  Both warnings reach the management agent (`LabStatus.image_warning`, `LabGroupStatus.image_warning`). With `requireDigest` off, an image whose digest cannot be resolved is pulled by its
  tag and named in `Lab.status.imageWarning` (and a Warning event on the Lab). An image reference that already carries `@sha256:` is never looked up. The operator takes the digest from the `Docker-Content-Digest` header of its own `HEAD` to the
  upstream registry (or, for a node with one architecture, from the index body it fetched), following redirects like any HTTP client; the gate later fetches that digest and refuses content that does not hash to it, so a digest named by a redirect target is only ever usable with content that target serves. The operator's (and the agent's) resolver guards its redirects like the gate: a first request goes where the reference says, whatever the address, but a redirect hop (at most 3) must be `https` on the default port, to a DNS name with no userinfo, and is connected through a dialer that refuses loopback, private, link-local, CGNAT and the other internal addresses at connect time (`HTTPS_PROXY` stays honoured; the check then judges the proxy's address). What a registry answers never reaches `Lab.status.imageWarning`, `LabGroup.status.imageWarning`, an event or a log: only the image name, the registry host, the HTTP status and a reason in the laboratory's own words (`imagecache.SafeError`). The operator needs HTTPS egress to the
  upstream registries for this (the chart's operator network policy allows it when the cache is on).
- **Platforms.** The gate stores only what a pull reads: the image manifest of the pulled platform and its blobs. An
  index of several platforms is answered from the gate's memory (zot refuses an index whose children it does not hold,
  and only one platform is ever pulled), so it is fetched from upstream once after a restart of the gate. When every
  lab node has one architecture the operator pins the digest of that platform's manifest instead of the index. zot runs
  with `http.compat: [docker2s2]` so that Docker-format manifests keep the digest the upstream registry says.
- **What the gate stores, and when.** zot refuses a manifest whose blobs it does not hold, and a pull reads the manifest
  first: the gate keeps the manifest in memory and stores it in zot (by digest and under a tag of its own, which is what
  zot's retention works on) when the last blob it lists is stored. A blob is stored while it is streamed to the pod; a
  second pull of the same layer, also at the same time, waits for that one download. A layer that another cached
  repository holds is linked in without a download, but only after one `HEAD` of that exact blob in the requesting
  repository with the caller's own credentials answered 200 (a manifest that lists a digest proves nothing). A `404` for
  an object is answered `404` and changes no decision; only `401`, `403` or a refused token refuse a repository. A
  redirect from the upstream registry is never a proof: only a `200` is.
- **A full volume.** Above `registry.cache.diskHighWater` percent of the volume the gate stores nothing new: a miss is
  streamed through from the upstream registry with the pull's credentials, hits are still served. Pods keep starting,
  slower.
- **An upstream outage.** A pull of a tenant already verified for those credentials is served for
  `registry.cache.staleIfError` (10m); an older one, and any tenant never verified, gets `503`
  (`IMAGE_REGISTRY_UNAVAILABLE`, so the pod shows `ImagePullBackOff`); an image that was public stays served for the whole
  outage. The metrics of the gate are on its health port (`:5002/metrics`).
- **Retention.** The cache is not an archive. zot's retention policy deletes a cached image that nobody pulled for
  `registry.cache.unusedTTL` (default 48h, counted from the last pull of the manifest, so an image in use is not
  deleted), and its garbage collection frees the blobs; the image is simply fetched again on the next pull. Only
  `c/**` is subject to it: snapshot repositories (`lab/...`) are never touched. (A later phase makes the operator report
  the images of live labs to the gate, which keeps them from expiring.)
- **Size.** The registry volume (`registry.size`) holds the cached images as well: plan for the images of the labs you
  run, next to the snapshots.

#### Upgrading to the pools release

The laboratory, the platform's backend and frontends and infrastructure are released together; there is no shim for an old counterpart.

1. **Label the nodes first.** Every pod selects its pool by the constant label `node-restriction.kubernetes.io/cib-pool` (`lab`, `lab-control`); a node
   without it takes no pod and the install leaves them Pending. Infrastructure sets the label and the taints of the pools.
2. **Values.** `registry.gate.address` is required; `registry.cache.enabled` is on and not optional with the node-agent; every registry of
   `registry.allowedRegistries` and the registry of every platform image must be served by the cache (`registry.cache.extraRegistries`, name and URL; `"*"`
   is refused). The values of the earlier layouts (`gateway.*`, `proxy.sharingKey`, `proxy.sharedNamespaces`, `proxy.service`, the old session and traffic
   policy values) are refused or ignored as the chart says; a nodeSelector of a component is refused.
3. **Image references change.** Every cache reference gains the tenant segment and pods lose their `imagePullSecrets`; the new gate refuses the old form and
   the old gate does not know the new one. Labs and VPN and gateway pods made before the upgrade keep the old reference in their spec and fail at their next
   pull (every pull is `Always`): upgrade between events, and recreate them. Never roll the node-agent DaemonSet before the registry pod is ready (one
   `helm upgrade` installs both).
4. **The entry changes.** The proxy and the VPN (and the agent with `exposure: open`) are NodePort Services with `externalTrafficPolicy: Local` behind a load balancer of
   infrastructure (see "Pools and the entry"); the proxy takes the client address as the TCP peer. With the default `exposure: partial` the agent is a `ClusterIP` Service the
   backend dials by name.
5. **Rollback** restores the old behaviour only together with the old backend and frontends.

### Cache prewarm

An event starts many labs at once. The first pull of an image through the cache makes zot fetch it from the upstream
registry, which is slow for the first lab. **Prewarm** fills the cache before the event. It is done by the
management agent only (the operator and the scheduler take no part), through one RPC:

`PrewarmImages(PrewarmImagesRequest{images}) returns (PrewarmImagesResult{images[]})`, each element
`{image, state, error, digest, updated_unix_ms}` with `state` one of `QUEUED`, `WARMING`, `DONE`, `FAILED`, `SKIPPED`.

- **Asynchronous and idempotent.** The call returns at once with the current state of every requested image; repeat it
  to poll. A new image starts; a `QUEUED` or `WARMING` one is only reported; a `FAILED` one is tried again once
  30 seconds have passed since it failed (so a poller sees the failure); a `DONE` one older than 30 minutes is checked
  again. An empty list reports every image the agent knows. The status is kept in the agent's memory: after an agent
  restart, ask again (the images are checked in seconds).
- **What it does.** Through the registry gate, like a pod. Without credentials, the agent resolves the tag to the digest the
  operator will pin labs to (the manifest of the node platform when every lab node has one architecture, the index
  otherwise), asks the gate for that manifest, and reads the config and every layer blob through it (the gate proves the
  image is public, fetches and stores what it serves); it then asks the gate (a `HEAD`, answered with the header
  `Registry-Gate-Cache: hit` only for an object in the cache's own storage) whether **every blob** is stored (an index: every
  platform manifest too), and only then reports `DONE` with the digest. A lab created later pins the same digest and its
  nodes pull from the cache with no upstream traffic.
- **Images that need credentials.** Send `registry_credentials` with the call (one per registry, as for `CreateLabs`). The agent
  warms such an image through the gate with the call's own credentials (`Authorization: Basic <user>:<secret>`, no tenant prefix) and the
  tenant of the caller's certificate: the gate proves access against the registry with them, exactly as for a pod, and resolves a tag itself
  (a lab with credentials is not pinned). The gate trusts the agent without a schedule match (it is an account it knows) but limits it to
  `registry.allowedRegistries`, the disk high-water mark and `registry.gate.agentMaxFills` fills at once. No platform or operator credential
  ever reaches the upstream registry, and the gate reads no Secret for a prewarm. A prewarm gives no node an image: a node still needs its
  own schedule match to pull from the cache. The state of such an image is kept for those
  credentials only (a hash is part of its key), is not in the list an empty request returns and is not shown to a call that brings
  other credentials. An image that needs credentials and is named without them is `FAILED` with the gate's answer.
- **Concurrency and time.** `registry.cache.prewarm.concurrency` images at once (4), at most `registry.cache.prewarm.timeout`
  (10m) for one; every image has its own error.
- **`FAILED` for a registry the cache does not serve:** an image of a registry that is not in the cache list
  (`registry.cache.registries`, `extraRegistries`), or a reference that does not parse, is refused, as it would be at
  `CreateLabs`. The whole call fails with `FailedPrecondition` when the cache is not enabled.
- **Retention.** The manifest request counts as a pull for the cache's `unusedTTL` (48h), as does every later check.
  Prewarm within 48 hours before the event, or repeat the call: an image nobody pulled for 48 hours is deleted.
- **Requirements.** `agent.enabled` and `registry.cache.enabled`. The chart gives the agent the Service address of the gate's TLS port
  (`AGENT_PREWARM_GATE_ADDR`), the authority it trusts there (the ConfigMap `laboratory-registry-ca` in the agent's namespace,
  `AGENT_PREWARM_GATE_CA_FILE`), its own projected token for the gate, the registry list, and opens the network
  policies between the agent, the gate and the upstream registries. The agent reads no Secret.

---

## Monitoring stream

`LabManager.Monitoring` (agent.proto) is the server-push stream the platform backend follows. One agent can serve
several backends at once (for example two platform instances against one cluster): each opens its own stream with its
own selector, minimum interval and position, and all of them are fed by **one** poller and **one** in-memory journal.

The poller reads **informer caches** (LabGroups, Labs, LabGroupClients, access policies, traffic reports, Devices, Reservations, and the pods of devices),
not the API server: a poll costs no call to it, however many groups there are, and the pod metrics are read in one call for the whole cluster at
most every 15 s. The informers run only while somebody is subscribed (they start with the first stream and stop with the last), and a list or watch error of the API
never turns into a deletion: the caches keep the last objects they saw, a poll that cannot observe is skipped (and logged), and a failing metrics API keeps
the last usage numbers. The price is memory: the caches hold the objects of all tenants (tens of MiB at thousands of labs), so raise `agent.resources` with
the number of labs. An object written a few milliseconds ago may appear in the next poll, not in the current one. For the caches the agent's cluster role (`laboratory-agent-cluster`) has **read-only** list and watch on labs, devices, clients, access policies and traffic reports in all namespaces (and watch on pods); its writes stay inside the group namespaces, through the role the operator binds there.

### Request

| Field | Meaning |
|---|---|
| `selector` | Kubernetes label selector (`instance=a`, `tier in (gold,silver),!legacy`). Empty = everything. Invalid: `InvalidArgument`. |
| `min_interval_ms` | Least time between two messages of this stream; changes in between are merged into one message. Bounded below by 10 ms; the agent observes the platform every `agent.monitoring.pollInterval` (1s), so that is the real resolution. Default 5 s when unset. |
| `resume_after_sequence`, `agent_epoch` | Where to resume (below). 0 / empty = no resume. |

### What is sent

- The **first message** is either a full **snapshot** (`snapshot = true`: replace everything you hold) or, on a successful
  resume, the merged updates you missed (`snapshot = false`). Then deltas follow. A delta holds the changed or new
  records (`groups`, `labs`, `clients`, `policies`, `traffic`, `reservations`), `deleted_keys`, and `capacity` when it changed.
- Every message carries `agent_epoch` and `sequence`, the position of the stream up to which everything has been sent
  (or filtered out as not matching). A quiet stream sends an empty heartbeat every 30 s with the position, so that the
  stored position stays inside the journal window.
- **Selector.** It is matched against the Kubernetes labels of the object itself: LabGroup, Lab, LabGroupClient, the
  access policy and the Reservation. A deletion is delivered iff the deleted object matched (the journal keeps the labels of deleted objects).
  A traffic report is cut down to the touches of labs that match, and dropped when none do (it follows the labels of
  its lab). **Capacity always goes to everyone.** A change of labels that moves an object out of the selector is not
  sent as a deletion: use labels that do not change (an instance or tenant id).
- **Labels** are set through the same API: `labels` on `LabGroup`, `Lab`, `LabGroupClient` (create and update) and on
  `LabGroupAccessPolicy`. Updates merge labels in; a label is never removed this way. The access policy takes the labels of
  its LabGroup plus its own, so a selector that matches a group also matches its policy. The labels are part of the
  messages (`labels`, field 10).

### Resume contract for the backend

1. Keep, per stream, the last `sequence` and `agent_epoch` of the last message you **processed**.
2. On every (re)connect send them as `resume_after_sequence` and `agent_epoch`.
3. Look at the first message: `snapshot = true` means replace your state with it (the agent restarted, the epoch changed,
   or the journal no longer reaches back to your position); `snapshot = false` means apply it on top of what you hold.
4. Sequences grow within an epoch and may skip numbers (updates that did not match your selector). Never assume
   `sequence + 1`. A new `agent_epoch` always starts a new snapshot.
5. If the stream ends with `ResourceExhausted`, your consumer was too slow: its buffer of `subscriberBuffer` updates
   overflowed and the agent dropped it so that the others are not held back. Reconnect with your last position (a
   snapshot follows if the journal lost it). Any other error: reconnect the same way.

The journal lives in the agent's memory: an agent restart gives a new epoch (a snapshot), and a position older than
`journalSize` updates or `journalAge` is answered with a snapshot too. Sizing: an update is a few KiB, so the default 10000 updates are tens of MiB at
most; raise `agent.resources` together with `journalSize`.

```yaml
agent:
  monitoring:
    journalSize: 10000      # updates kept for resuming subscribers
    journalAge: 15m         # how long an update stays
    pollInterval: 1s        # observation period while anybody is subscribed
    subscriberBuffer: 256   # updates a subscriber may lag before it is dropped
```

---

## Snapshot export

`ExportDeviceSnapshot(DeviceSnapshotRequest{ref}) returns (stream SnapshotChunk)` hands the platform the **latest state** of a
device with state persistence as one file, for archiving or analysis (for example after an exercise). `ref` is the
device: `lab_group`, `lab`, `name` (the device name). There is no layer history: the snapshot layers of the device's
chain are squashed into one.

**Stream.** The first message is `meta`, then `data` chunks, then `trailer`:

- `meta`: the device ref; `base_image` (as in the device spec) and `base_image_digest` (when the lab pinned it);
  `base_layer_digests` (compressed digests of the base image layers in the snapshot image, in order);
  `snapshot_digest` (manifest digest in the registry) and `snapshot_unix_ms`; `squashed_layers` and `layers_size_bytes`
  (the sum of the uncompressed sizes of the squashed layers, an upper bound of the content); `format`; `chunk_size`.
- `data`: the bytes of the archive, in order; every chunk is `chunk_size` (1 MiB) long except the last.
- `trailer`: `compressed_bytes` and `sha256` (hex) of the whole data stream, for the receiver to verify.

**Archive format.** The concatenated data is a **gzip** stream of one **tar** archive, laid out as an OCI image
layer: it holds the files that differ from the base image and applies on top of it. A file deleted since the device
started is a **whiteout** entry `<dir>/.wh.<name>` (it also hides the file of the base image), a directory emptied and
refilled is marked by `<dir>/.wh..wh..opq`. Whiteouts come first in the archive. Ownership, modes, symlinks and
extended attributes are those of the snapshot. Paths excluded from snapshots (`/tmp`, `/var/tmp`, `/run`, the runtime's
mount points) are not in it. To look at the files: `tar xzf archive.tgz` (the `.wh.` entries show as regular empty
files); to apply it to a base image rootfs, use any OCI layer applier.

**How.** The agent reads the snapshot image through the registry gate (the chart passes its address as
`AGENT_REGISTRY_ADDR` whenever persistence or the cache is on, and the agent shows the gate its own token), squashes the layers while it streams (they are read
twice from the registry; nothing is stored on the agent) and compresses with gzip. A caller that goes away stops the
export.

**Errors.** `FailedPrecondition`: the device has no state persistence; it has no snapshot yet (nothing differs from the
base image, or the first snapshot is not taken); the agent has no registry address. `NotFound`: no such device or
group. `Unavailable` with a message: the registry could not be read.

The export is of the snapshot the registry holds at that moment; changes the node-agent has not snapshotted yet (the
last debounce period) are not in it. For a device that must be exported with everything, stop it first: its exit
snapshot is taken at once.

---


## Running a command in a device (ExecDevice)

`ExecDevice(ExecDeviceRequest{ref, command, env, stdin, timeout_seconds}) returns (stream ExecDeviceChunk)` (contract 3.5) runs one command in one
device of the caller's tenant and streams stdout and stderr chunks, then one exit message. It is for the brain's create-time work and for tools of a
tenant that must look into a device; it is **off by default** (`agent.exec.enabled`), because it lets the holder of a tenant certificate run code in that
tenant's devices. When it is on, the agent gets `pods/exec: create` in `laboratory-agent-role`, which is bound only in the group namespaces, never in the
cluster-wide role, and `AGENT_EXEC_ENABLED=true`; when it is off the call answers `FAILED_PRECONDITION`.

- The command is an argument vector (no shell). A container or microVM device runs it in its main container through `pods/exec`, with the container's
  user; `env` goes through `env(1)` of the image. A **vm** device runs it in the guest through the guest agent (`guest-exec`, then `guest-exec-status`
  every 0.2 to 2 seconds): each step is `/vm ga` run in the launcher container, so the device image must carry the guest agent (image
  `cybericebox/laboratory-guestagent`) and the guest must have booted. A guest command's output arrives when it has ended.
- Limits: 256 elements and 128 KiB for command and env, 1 MiB of stdin, 16 MiB of output in all (the rest is dropped and `output_truncated` is set),
  `timeout_seconds` 60 by default and 900 at most. When the time ends the call answers `timed_out` and stops waiting; the process may keep running in
  the device.
- The device must belong to the caller's tenant (`NOT_FOUND` otherwise) and have a running pod (`FAILED_PRECONDITION` otherwise).
- The guest agent also takes one configuration command of its own, `cib-set-network` (host name, and static addresses, routes, name servers or DHCP by
  the MAC of the interface; Linux with `ip`, Windows with PowerShell): see `cmd/guestagent/INSTALL.md`.
## Priority and sizing of the pods

### Priority classes

Every pod the laboratory runs carries a PriorityClass (created by the chart, values `priorityClasses`), so the scheduler never evicts the
system for a lab:

| Pods | Class | Value |
|---|---|---|
| node-agent | `system-node-critical` (built in) | |
| operator, agent, L7 proxy, wg-demux, registry | `laboratory-platform` | 1000000 |
| VPN and gateway of a group | `laboratory-group` | 10000 |
| device | `laboratory-device`, `preemptionPolicy: Never` | 100 |
| reservation placeholder (only with `capacity.placeholders.enabled`) | `laboratory-reservation`, `preemptionPolicy: Never` | 10 |

A VPN or a gateway may evict a device or a placeholder, never the other way round: a device never evicts anything, and a placeholder is
removed by the operator, never by preemption of a device. The operator sets the group and device
classes on the pods it creates (env `PRIORITY_CLASS_GROUP`, `PRIORITY_CLASS_DEVICE`, from the same values; `PRIORITY_CLASS_RESERVATION` with the
placeholders on), and its admission policy lets it
create a pod only with one of these (the reservation class only with the placeholders on). The chart refuses values that do not satisfy
reservation < device < group < platform, and a reservation value of -10 or below: the cluster autoscaler ignores such pods
(`--expendable-pods-priority-cutoff`, -10 by default), so it would never add a node for a placeholder. `priorityClasses.create=false`
leaves the creation to you (the same names must exist). Group pods that were made before the classes existed keep running without one until
they are recreated: the operator does not roll them for this.

### Sizing of a group's own pods

The VPN and the gateway pod of a group are sized by the platform, not by the chart alone (a pod exists only while its group switch is on, see "The group's servers: the VPN and internet switches"):

- **The agent reports how** (`GetFeatures`, `group_pods`): for the VPN `base + per_user * users`, at most `max_users` users; for the gateway
  `base + per_unit * labs` that use the internet, at most `max_labs` labs; CPU and memory both; the maximum size is the base plus the per-unit
  value times the maximum. Values: `vpn.sizing` (`baseCpu`, `baseMemory`, `perUserCpu`, `perUserMemory`, `maxUsers`) and `inetGateway.sizing`
  (`baseCpu`, `baseMemory`, `perLabCpu`, `perLabMemory`, `maxLabs`). Measured: a VPN about 16Mi idle and about 195Mi and 55m with 10 active peers,
  a gateway 60-80Mi (page cache included) and about 1m CPU per Mbit/s of lab traffic; defaults `baseCpu: 20m`, `perLabCpu: 40m`, `baseMemory: 96Mi`, `perLabMemory: 2Mi`. `group_pods` also carries the default size (`vpn.resources`, `inetGateway.resources`), which must not exceed the maximum
  (the agent refuses to start otherwise).
- **The backend computes the size** for the group it plans (the VPN for the event's largest team, the gateway for the group's internet labs) and
  passes it in `CreateLabGroups` (`vpn_size`, `gateway_size`: `cpu_millicores`, `memory_bytes`). The agent refuses a size that is not positive in both
  values or is over the maximum (`INVALID_ARGUMENT`); the same request again is `EXISTS`, another size is a different spec. Without a size the pod gets
  the default.
- **The operator creates the pod Guaranteed at exactly that size** (`LabGroup.spec.vpn.size`, `spec.gateway.size`, fixed once set) and never resizes it.
  A group's reservation in the scheduler is what its pods request. An upgrade converges only the image and the pull policy of existing pods.

`GetFeatures` also reports the constants of the device model (`constants`: 16 interfaces per container device, 48 ports per switch or hub, a hard
ceiling of 64 devices per lab; the chart's `limits.lab.maxDevices`, 32 by default, is `limits.lab.max_devices`) and the quota the cluster gives the tenant
(`tenant_quota`, the quota `GetCapacity` reports against; no `has_*` flag = no limit).

## Network Layout

| Network                | Default         | Usage                                                                                   |
|------------------------|-----------------|-----------------------------------------------------------------------------------------|
| `labBaseNetwork`       | `10.128.0.0/9`  | The one address space of the lab networks (the standard range): `AllowedIPs` of every client config, reported in `GetFeatures.lab_base_network` |
| Client subnet          | `10.128.0.0/23` | The first block of `labBaseNetwork` (`vpn.clientPrefixLength`, 22 to 24, default 23); VPN gateway at .1, clients at 10.128.0.2-10.128.1.254 (509) |
| Subnet of a gateway    | `10.128.N.0/24` | N >= 2 with a /23 client subnet (>= 1 for a /24, >= 4 for a /22): the first free number of the group's pool, for a VPN entry or an Internet exit |

`10.128.0.0/9` is the **standard range**. A lab author who writes literal addresses into a lab uses the other private ranges (`10.0.0.0/9`,
`172.16.0.0/12`, `192.168.0.0/16`), so they never meet the networks the laboratory gives out. Whoever sets another `operator.labBaseNetwork`
must adapt their documentation and lab modules. The management agent reports the range in use (contract 3.7,
`GetFeatures.lab_base_network`, a CIDR), so a platform can warn an author whose addresses overlap it; an agent older than the field leaves it
empty. The same range is the `AllowedIPs` of every WireGuard client config (see "VPN access is per client and per connector"), so a change of
`operator.labBaseNetwork` also means new client configs.

`vpn.clientPrefixLength` applies to the groups created after the change. A group keeps the client subnet it was made with (the size of its
`vpn-clients` pool says which: 254 is a /24, 510 a /23, 1022 a /22) and the lab networks it already has: a group made as a /24 keeps client
subnet `10.128.0.0/24` and lab-subnets numbers from 1, and a new one gets `10.128.0.0/23` and numbers from 2. Nothing is renumbered.

A lab declares its gateways in `spec.gateways` (VPN entries and Internet exits); each takes its own number, and the numbers of the gateways
of one lab are unrelated. At most `maxLabGateways` (10) gateways per lab. The pool of a group is as big as the network (32767 numbers for a
/9) and only moves forward. `vpnBaseNetwork` and `inetBaseNetwork` do not exist any more: `labBaseNetwork` is the only setting.

### The return route to the participants

The replies of a device reach a participant only through the VPN pod (host .1 of the lab's VPN network), so a device interface
connected to the VPN network (directly or through switches and hubs) needs a route to the client subnet via that gateway. The
operator adds it, the author writes nothing:

- **static addresses**: the operator adds `<client subnet> via <lab VPN .1>` to the interface routes it renders (the Lab template is
  not changed). The client subnet is the first block of `labBaseNetwork` (`10.128.0.0/23` for a new group, `10.128.0.0/24` for one made before `vpn.clientPrefixLength`), where the WireGuard clients live. Nothing
  is added when the interface already has a route that covers the client subnet or already uses the VPN gateway as its default
  gateway. An existing lab gets the route (and its device pods restart) at the first reconcile after the operator upgrade.
- **`dhcp-preset`**: the lab VPN DHCP server sends the route as a classless static route (option 121), together with the default
  route via .1 (RFC 3442: a client that understands option 121 ignores the router option). The netconfig init-container applies it.
- **`dhcp` (the image's own client)**: works only when the image's client applies option 121 (dhclient and `udhcpc` with the
  routes option do, many minimal clients do not). Otherwise the image has to add the route itself, or use a static address.

---

## Troubleshooting

```bash
# Operator logs
kubectl -n laboratory-system logs deployment/laboratory-controller-manager

# Node-agent logs (specific node)
kubectl -n laboratory-system logs -l app=node-agent -c node-agent --tail=50

# Inspect applied config
kubectl -n laboratory-system get configmap laboratory-config -o yaml

# Render chart without installing (dry-run)
helm template laboratory ./charts/laboratory -f my-values.yaml | less
```

## Upgrade order and hardening rules

The rules below come from the second security audit (docs/security/2026-10-02-laboratory-reaudit.md). Where an existing object could
slip under a stricter check, the component that runs it clamps or ignores the bad value instead of failing.

**Upgrade order.**

1. Apply the CRDs first: `kubectl apply --server-side -f charts/laboratory/crds/`. `helm upgrade` does not update the `crds/`
   directory, so without this step the new validation patterns below are missing on an upgraded cluster (the code does not rely on
   them, they are the second line), with one exception: the capacity budget relies on the scheduling fields of the gang commit,
   so with an older CRD the operator runs without the budget (see "Maximum capacity and node autoscaling"). Apply the CRDs before
   enabling `capacity.budget`. A missing Reservation CRD does not stop the operator either, but reservations do not work
   until it is applied and the operator restarted (see "Reservations").
   A rollback to an operator without reservations leaves the `laboratory.cybericebox.com/evict-at` annotations and the
   `CapacityShortfall` condition of the Tenants behind; the old operator ignores them. To tidy up:
   `kubectl annotate labs,labgroups -A --all laboratory.cybericebox.com/evict-at-` and remove the condition from
   `Tenant.status.conditions` by a status patch.
2. Once, when upgrading from a version where the VPN Service lived in `laboratory-proxy` (before the WireGuard demux modes): delete it right before
   `helm upgrade`, outside an event: `kubectl -n laboratory-proxy delete svc laboratory-proxy-wg --ignore-not-found`. The Service moves to
   `laboratory-wg`, and Helm creates the new one before it deletes the old one, so with a fixed `proxy.wg.nodePort` the create fails ("provided port
   is already allocated") and the upgrade stops halfway. The VPN is down from this step until the new demux pods are Ready, and every client
   re-handshakes. Once migrated the step does nothing: every release tag so far already has the Service in `laboratory-wg`, so an upgrade from a release needs no step (`hack/kind-demux/e2e.sh upgrade` checks the plain upgrade from the last release; with `KIND_DEMUX_UPGRADE_FROM` naming an older base that still has the Service in `laboratory-proxy` it checks the step too).
   The old Service is gone before a non-atomic `helm upgrade`: if that upgrade fails for another reason, the VPN has no Service until it is run again or rolled back.
3. `helm upgrade` (the operator, agent, node-agent and proxy roll out together; the operator and the agent can run in either order).
4. The notes of each item below say what, if anything, must happen in a different order. In short, before `helm upgrade`:
   - the cluster is Kubernetes 1.35 or newer (the chart refuses an older one), or `operator.admissionPolicy.enabled=false` is set on purpose (the chart refuses to skip the policies silently, and the operator exits at start when they are not enforced);
   - the tenant `default` exists (the chart creates it): with mTLS on, every certificate, the default tenant's included, needs its Tenant object;
   - the CRDs of the console cables are applied (step 1: the new `consolecables` CRD and the `consolePorts`/`serialPorts` fields)
     before `consoleCables.enabled` is turned on: with it on, the operator and the agent wait for `Device.spec.consolePorts` in the
     published schema and exit after 60 s without it. With it off nothing waits: the operator does not watch ConsoleCables, and a
     missing ConsoleCable kind counts as no cable, so a lab never fails because of it;
   - apart from step 2, nothing else has to be done by hand: the operator rolls the VPN and gateway pods when their template changes, the agent runs two replicas and the node-agents roll one at a time.

### Device resources (R-2)

- A device resource value must be a positive quantity (no exponent, at most 24 characters) and at most 1024 cores or 1 TiB. The agent
  refuses `"0"`, negative, overflowing and out-of-bound values on CreateLabs with an error that names the device; the CRD has the same
  pattern. The sums use saturating arithmetic.
- The operator ignores such a value on an object that got past the check (the next candidate or the default is used), so a pod never
  runs without limits. A CPU above the chart maximum (`limits.device.maxCpu`, `DEVICE_MAX_CPU` for the operator) is clamped to it.
  A memory above `limits.device.maxMemory` (`DEVICE_MAX_MEMORY`) is **never clamped**. A device that does not exist yet, or never ran,
  is **refused**: it gets no pod and `Device.status.conditions` Ready=False with the reason `DeviceMemoryAboveMaximum` and a message
  naming the requested and the maximum amounts, plus a Warning event; a Lab with such a device fails (Ready=False, the same reason and
  event) and creates none of its devices. Nothing counts a refused device (the scheduler, the agent's reservation fit, the lab's
  configured allocation). A device exactly at the maximum is accepted. The agent already refuses such a lab on CreateLabs, so this only
  stops an object made by hand.
- A device that **already exists** above the maximum (the maximum was lowered, or the lab predates this rule) is not refused and its
  lab does not fail: a running pod is left alone, and a device that already ran (its pod ended, or the scheduler withdrew it) is
  recreated at its **declared** size and counted at that size. The Device and its Lab get the warning condition `MemoryAboveMaximum`
  (True, reason `DeviceMemoryAboveMaximum`) and one Warning event; the condition goes when the maximum is raised again.

### Image policy and the registry forwarder (R-3)

- The agent refuses an image reference that names an IP address in any spelling (`127.0.0.1`, `127.1`, `0x7f.1`, `[::1]`), `localhost`
  (and `*.localhost`), or a host without a dot, and one with empty, `.` or `..` path components or characters outside printable ASCII.
  A tenant names the original image on a public registry; the operator routes it through the cache.
- Registry hosts are compared canonically: lowercase, no trailing dot, default ports `:443` / `:80` dropped, and `index.docker.io`,
  `registry-1.docker.io`, `registry.hub.docker.com` and `docker.io` are one registry. The deny list (`images.tenantDeny`) matches the host
  whatever the port, so `ghcr.io:8443/platform/x` is denied with `ghcr.io/platform`. The cache host is refused by
  host, not by prefix. Allow-list entries are canonicalised the same way.
- The node-agent's relay answers `405` to anything but `GET` and `HEAD` on its TCP port and shows the gate only the node's own token; no client header
  is forwarded.
- `images.tenantDeny` still defaults to empty: the chart cannot know which repositories of an installation are private. Set it to the
  platform's private organizations.
- **Platform images are gone.** A device image written `platform:<name>@sha256:...` and the `images.platformOnly` switches (the chart value and
  `tenants.<name>.images.platformOnly`) are removed: the platform does not write to the lab registry, and its images are fetched through the cache like any
  other image.

### Names and system pods (R-19)

- **System pods are selected by `laboratory.cybericebox.com/component`** (`vpn`, `gateway`), a label under the platform prefix that no
  caller can set, never by `app`: device pods carry `app=<device name>`, so a device named `vpn` can never join the VPN Service or match
  the network policies written for the VPN. The VPN Service, the `vpn-egress` and `gateway-egress` Cilium policies, the label sync,
  the scheduler and the node-agent all use it. The web Service and web NetworkPolicy of a device select by the lab and device labels.
- **Reserved device names**: `vpn`, `gateway`, `internet` are refused on CreateLabs and by the Lab CRD (a CEL rule on the device name,
  ratcheting: a Lab that already has such a device can still be updated).
- **Device object names** are `<lab>-<device>-<hash>` (10 hex over the pair with a separator no name contains), so two pairs never
  share a name; the env Secret is `<device object name>-env`. A bare `<lab>-<device>` would be ambiguous (lab `a-b` with device `c`, lab
  `a` with device `b-c`).
- **Gateway**: each lab interface of the gateway pod may send only from its own subnet (`LABSRC`), the forward rule accepts only
  `lab+` interfaces towards the outside, and the filter is built in the order that is never open (policy DROP, then the egress and
  source filters, then the accepting rules; the egress chain is rebuilt beside the old one and the jump switched, so a restart has no
  gap). A pod without ip6tables logs that it forwards no IPv6.
- **CRDs.** Apply the CRDs first (see the upgrade order above) so the reserved-name rule and the device ceiling (`maxItems: 64`) are present.

### The admission policies are required, and checked (R-8)

- **The chart no longer skips the policies silently.** `operator.admissionPolicy.enabled` (default true) needs a ValidatingAdmissionPolicy cluster (the chart as a whole needs Kubernetes 1.35 or newer, and refuses an older one). The opt-out is explicit: `operator.admissionPolicy.enabled=false` accepts, on purpose, that the operator's ServiceAccount
  can bind its role in any namespace.
- **The operator checks at start** (`OPERATOR_REQUIRE_ADMISSION_POLICY`, set by the chart from the value above) that the three policies and their bindings exist
  and deny, and that they are enforced: it asks the API server, in dry run (nothing is written), for a RoleBinding in the namespace `default` and for a namespace
  that is no group's, and both must be refused by the policies themselves. It retries for 90 s (`OPERATOR_ADMISSION_POLICY_TIMEOUT`: the policies are applied in the
  same release and take a moment to be compiled), then exits with the reason, so a cluster that does not enforce them shows as a crash looping operator, never as a
  quiet one. It needs `get` on the policies and their bindings (in its ClusterRole). The variable is on by default; run from a developer's machine, or deployed without the chart, it is set to `false`.
- **The pod rules.** The pods the operator creates (and the templates of the Deployments it makes) must drop ALL capabilities and add only what the device profiles, the
  VPN and the gateway use (`laboratory.operatorCapabilities` in the chart helpers; a Go test keeps the list equal to what the code can add, and the "never" list out of
  it), use the RuntimeDefault seccomp profile, not unmask `/proc`, publish no host port, name no node, run only as the `default`, `vpn` or `gateway` service account,
  and use only `emptyDir`, `projected`, `downwardAPI`, `secret` and `configMap` volumes, and no host network, PID or IPC, no host path and no
  privileged container. The rules about what a pod is made of apply when it is created and to the template of a Deployment or DaemonSet; changing the labels of a
  running pod is judged only by the scope rules.
- Not done: narrowing the operator's Secret permissions in the release namespace to named Secrets (the owner's decision lists the policy check and the pod rules only).

### Lab ceilings (R-7)

- **Devices of a lab, every type counted** (container, switch, hub): at most `limits.lab.maxDevices` (default 32), which can only lower the ceiling of 64 (`names.MaxLabDevices`, also the
  Lab CRD's `maxItems`); the chart refuses a larger value, and the agent clamps one that gets through, so the agent's clean error binds before the CRD's.
- **Interfaces of a device**: 16 on a container device, 48 on a switch or hub, in the agent and as a CEL rule and `maxItems` in the CRD. There are no other caps (connections, VNIs, DHCP ranges).
- `CreateLabs` refuses a spec over them with the numbers. GetFeatures reports the effective device limit.

### Labs on the platform's domain (R-18, option B) and the CRD check

- **The L7 proxy filters what a device's response does to the site.** A cookie that is host-only, or whose `Domain` is exactly the device's own host, passes unchanged; a cookie whose `Domain` is the labs
  base domain or any parent of it is removed; a cookie named like the proxy's session cookie is removed whatever its domain (also in 1xx responses); `Clear-Site-Data`, `Strict-Transport-Security` and
  `Content-Security-Policy` are removed. Requests to a device never carry the grant (cookie, headers, query, `Referer`). The delivery of the grant on `/_auth` is a `POST` whose `Origin` must be one of
  `proxy.l7.platformOrigins`: an attacker's page cannot post its own grant into a victim's browser (login CSRF).
- **The agent and the operator refuse to start on CRDs older than the release** (they read the published OpenAPI schema and look for `Tenant.status.certificateEpoch`), retrying for a minute, then exit
  with `kubectl apply --server-side -f charts/laboratory/crds/` in the message. So Enroll can never burn a token against an old CRD. No extra permission is needed (discovery).

### Lifecycle native gates and admission recovery

**`lifecycle.profile: full`.** One value switches on what a cluster needs to stop and restart labs: `devices.statePersistence.enabled`,
`lifecycle.runtimeObservation.enabled` and the capabilities `perLabStop`, `confirmedRuntime`, `retainedRestart`, `fullGroupStop` and
`requiredSnapshot` (with `lifecycle.requiredSnapshotAvailable`); the default is empty (all as set one by one). A required snapshot is reported
as available only while persistence is confirmed by every ready lab node (the same preflight as `retainedRestart`; otherwise it is false
with the code of the reason). **Required means a snapshot for the devices that keep state**: a lab with a persistent database and an ordinary
web server stops waiting for the snapshot of the database only, the other devices stop without one and never make the request fail; a lab with
writable devices and none that keeps state has nothing to snapshot, and the request is refused. Set `devices.statePersistence.containerdRoot` to the containerd root of the
cluster (`/var/lib/containerd`; `/var/lib/k0s/containerd` is the default). The node-state checks its node for persistence at start (the
containerd root and its snapshotter, the container runtime socket, the snapshot registry through the node-agent's relay) and the node-agent
checks the host cgroup v2 tree and the runtime socket for the observation; neither hangs or exits for a failure: it
switches the feature off in its process, logs it, puts the result in the Node annotations `cybericebox.com/state-persistence` and
`cybericebox.com/runtime-observation` (`ready`, `disabled` or `unavailable: <reason>`) and tells it in a Warning Event on the Node
(`LifecyclePreflightFailed`). The containerd root volume has no hostPath type check, so a wrong path reaches this check. `GetFeatures` reports
persistence and the lifecycle capabilities as available only when every lab node that is ready for pods confirms them, and gives the reason
as a fixed code and a count in `state_persistence.unavailable_reason` and `lifecycle.unavailable_reason`: `<CODE>:<n>/<m>` (CODE one of
`CONTAINERD_ROOT_MISSING`, `SNAPSHOTTER_MISSING`, `RUNTIME_SOCKET_UNAVAILABLE`, `SNAPSHOT_REGISTRY_UNREACHABLE`, `CGROUP_V2_MISSING`,
`PERSISTENCE_DISABLED`, `OBSERVATION_DISABLED`, `NODE_UNCONFIRMED`; n lab nodes do not confirm, m were asked). No node names, paths or error
text leave the cluster; the detail is in the Node annotation (`unavailable: CODE: detail`), the Event and the node-agent log. A node without a
result (an older node-agent) holds them back (`NODE_UNCONFIRMED`), and with no ready node the configured values stand. The persistence check is repeated every 30 s while it fails (the registry of a fresh cluster is often not up yet): when it passes, the snapshot engine starts in the running node-state and the annotation turns `ready`; the other checks (and a changed `containerdRoot`) need a restart of the pod. The annotation `cybericebox.com/state-persistence` is node-state's and `cybericebox.com/runtime-observation` the node-agent's; each one's right to annotate its node is limited by an admission policy (`laboratory-node-state-annotation`, `laboratory-node-agent-label`) to its own annotation (`ready`, `disabled` or `unavailable: CODE: detail`). A node that is ready for pods but whose node-state has not reported yet counts as `NODE_UNCONFIRMED` for a moment after the node starts.

Full group lifecycle completion requires direct UID/revision reads, durable
pre-scale service inventory and node-owned first-success cleanup acknowledgements.
Inventory binds Group UID, operation/revision, Deployment UID, Pod UID, node boot,
container IDs, cgroup paths and owned port keys. Empty API inventory, node loss,
foreign ownership or missing acknowledgements remain `Unknown` and hold capacity.
Configure the native observer only after the final source-image fixture proves
these boundaries. Lifecycle capability flags default false until their independent
native gates pass. No production sizing preset or chart default is reduced here.

Child create/start admission uses one durable pending token on the Group, updated
with the same resourceVersion CAS as group stop. Busy batch items return `FAILED`
with `retryable=true`; independent batch items still return their own result.
Replay the identical admitted operation after an agent crash. If its exact child
write exists, group stop can resolve that token; a never-written operation stays
pending. No TTL silently cancels it, and no moderator recovery endpoint is added.
Administrative recovery of an abandoned never-written operation is outside the
supported producer path.

The local five-peer source `/lab` point used 80Mi/50m for VPN and 32Mi/25m for the
gateway with 13 VPN networks, 65 applied relations and 10 gateway/NAT networks.
The repeat returned 8,200/8,200 during its ramp and 22,489/22,489 during a separate
90s hold (about 249.85pps aggregate). Gateway returned 180,000/180,000 over 180s
at 1000pps. The initial refresh burst lost 6,061 replies out of 295,200 and CPU
throttled. VPN lifetime peak 52.301Mi includes both attempts; gateway lifetime
peak 14.066Mi, with no OOM/max events. Retained flows overlapped up to 16,374.
This is conditional `TESTED_POINT` evidence, not a complete supported traffic
envelope, operator/CNI/OVS/snapshot restore proof or general capacity guarantee.
Raw evidence remains under `local-proof/` in the owner's 2026-10-08 lifecycle
outputs; retain both the successful repeat and failed burst.
