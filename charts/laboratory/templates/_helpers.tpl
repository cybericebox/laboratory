{{/*
Expand the name of the chart.
*/}}
{{- define "laboratory.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "laboratory.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart label.
*/}}
{{- define "laboratory.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "laboratory.labels" -}}
helm.sh/chart: {{ include "laboratory.chart" . }}
{{ include "laboratory.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "laboratory.selectorLabels" -}}
app.kubernetes.io/name: {{ include "laboratory.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Comma-separated names of .Values.imagePullSecrets (a list of `- name: x`): the credentials of the platform's own images. The operator
copies them into the Secret `platform` of the namespace laboratory-upstream, where only the registry gate reads them; no pod of a lab gets them.
*/}}
{{- define "laboratory.pullSecretNames" -}}
{{- $n := list -}}
{{- range .Values.imagePullSecrets -}}
{{- $n = append $n (required "imagePullSecrets entries need a name" .name) -}}
{{- end -}}
{{- join "," $n -}}
{{- end -}}

{{/*
The release tag of an image: the image's own tag when set, else the global image.tag, else the chart appVersion. One release tag
drives every image; the per-image tag stays for pinning another build. Arguments: dict "image" <values .image> "root" $.
*/}}
{{- define "laboratory.tag" -}}
{{- toString (.image.tag | default .root.Values.image.tag | default .root.Chart.AppVersion) -}}
{{- end }}

{{/*
repository:tag of an image. Arguments: dict "image" <values .image> "root" $.
*/}}
{{- define "laboratory.imageRef" -}}
{{- printf "%s:%s" .image.repository (include "laboratory.tag" .) -}}
{{- end }}

{{/*
Constants of the platform that the images share (internal/names): the WireGuard port inside the VPN pods, the ports of the proxy
containers. Not values: they are baked into the images, so nothing has to pass them.
*/}}
{{- define "laboratory.wgPort" -}}51820{{- end }}

{{/*
The UDP port clients connect to, outside the cluster (the port of the LoadBalancer Service): proxy.wg.publicPort.
*/}}
{{- define "laboratory.wgPublicPort" -}}{{ .Values.proxy.wg.publicPort | int }}{{- end }}

{{/*
The WireGuard address advertised to clients (PUBLIC_VPN_ENDPOINT): operator.publicVPNEndpoint, with proxy.wg.publicPort appended when it
names no port.
*/}}
{{- define "laboratory.publicVPNEndpoint" -}}
{{- $endpoint := required "operator.publicVPNEndpoint is required" .Values.operator.publicVPNEndpoint -}}
{{- if regexMatch ":[0-9]+$" $endpoint -}}{{ $endpoint }}{{- else -}}{{ printf "%s:%s" $endpoint (include "laboratory.wgPublicPort" .) }}{{- end -}}
{{- end }}
{{- define "laboratory.l7Port" -}}8443{{- end }}
{{- define "laboratory.l7HealthPort" -}}8081{{- end }}
{{- define "laboratory.wgHealthPort" -}}8082{{- end }}

{{- /* The Prometheus port of the demux (DEMUX_METRICS_ADDR), a constant of the image. */}}
{{- define "laboratory.wgMetricsPort" -}}8083{{- end }}

{{- /* The namespace of the demux: the compile-time constant internal/names.WGNamespace. */}}
{{- define "laboratory.wgNamespace" -}}laboratory-wg{{- end }}

{{- /* The demux modes that run on the host network with BPF capabilities. */}}
{{- define "laboratory.wgHostNetwork" -}}{{- if has .Values.proxy.wg.mode (list "tc" "xdp") -}}true{{- end -}}{{- end }}
{{/*
node-state (the snapshot engine and the CPU throttle monitor, apart from the node-agent) is rendered when one of the two features that
need the container runtime's files and the host cgroups is on: devices.statePersistence.enabled or lifecycle.runtimeObservation.enabled
(and the node-agent is). Empty when not. Call after laboratory.lifecycleProfile (the profile sets both flags).
*/}}
{{- define "laboratory.nodeState.enabled" -}}
{{- include "laboratory.lifecycleProfile" . -}}
{{- if and .Values.nodeAgent.enabled (or .Values.devices.statePersistence.enabled .Values.lifecycle.runtimeObservation.enabled) -}}true{{- end -}}
{{- end }}
{{- define "laboratory.priorityClass.platform" -}}{{ .Values.priorityClasses.platform.name }}{{- end }}
{{- define "laboratory.priorityClass.group" -}}{{ .Values.priorityClasses.group.name }}{{- end }}
{{- define "laboratory.priorityClass.device" -}}{{ .Values.priorityClasses.device.name }}{{- end }}
{{- define "laboratory.priorityClass.reservation" -}}{{ .Values.priorityClasses.reservation.name }}{{- end }}

{{/*
The public host of the management agent: agent.domain, else ctl.<operator.baseDomain>.
*/}}
{{- define "laboratory.agentDomain" -}}
{{- if .Values.agent.domain -}}{{ .Values.agent.domain }}{{- else -}}{{ printf "ctl.%s" (required "operator.baseDomain is required" .Values.operator.baseDomain) }}{{- end -}}
{{- end }}

{{/*
The settings that more than one binary reads, as ONE map under ONE name each (env names of the operator): the operator gets it as its
ConfigMap, the management agent as its env. Each chart value is written here once, so the two can never disagree. A binary reads only the
names it knows. The map is YAML: consumers use `include ... | fromYaml`.
*/}}
{{- /*
lifecycle.profile: full switches on, with ONE value, what a cluster needs to stop and restart labs: the snapshots of device state, the native
runtime observation and the capabilities per-lab stop, confirmed runtime, retained restart and full group stop (not the required snapshot).
It sets the values every template reads, so each template that reads them includes this first; setting twice is harmless. Empty (the
default): the individual values below are used as they are.
*/ -}}
{{- define "laboratory.lifecycleProfile" -}}
{{- $p := .Values.lifecycle.profile | default "" -}}
{{- if eq $p "full" -}}
{{- $_ := set .Values.devices.statePersistence "enabled" true -}}
{{- $_ := set .Values.lifecycle.runtimeObservation "enabled" true -}}
{{- $_ := set .Values.lifecycle.capabilities "perLabStop" true -}}
{{- $_ := set .Values.lifecycle.capabilities "confirmedRuntime" true -}}
{{- $_ := set .Values.lifecycle.capabilities "retainedRestart" true -}}
{{- $_ := set .Values.lifecycle.capabilities "fullGroupStop" true -}}
{{- $_ := set .Values.lifecycle.capabilities "requiredSnapshot" true -}}
{{- $_ := set .Values.lifecycle "requiredSnapshotAvailable" true -}}
{{- else if ne $p "" -}}
{{- fail (printf "lifecycle.profile must be empty or \"full\", got %q" $p) -}}
{{- end -}}
{{- end }}

{{/*
The scrape annotations of a pod whose metrics endpoint is on (dict "metrics" <values block> ): the plain Prometheus convention, for a
Prometheus that finds pods by annotation and needs no ServiceMonitor. Nothing when the endpoint or the annotations are off.
*/}}
{{- define "laboratory.scrapeAnnotations" -}}
{{- if and .metrics.enabled .metrics.scrapeAnnotations }}
prometheus.io/scrape: "true"
prometheus.io/port: {{ .metrics.port | quote }}
prometheus.io/path: /metrics
{{- end }}
{{- end }}

{{/* The namespace of the upstream registry credentials (the Secrets tenant-<name>, lab-<hash>, platform): only the registry gate reads it. */}}
{{- define "laboratory.upstreamNamespace" -}}laboratory-upstream{{- end }}

{{/* The audience of the ServiceAccount tokens the registry gate accepts (the relay of a node, the operator and the agent present one). */}}
{{- define "laboratory.registryGateAudience" -}}laboratory-registry-gate{{- end }}
{{- /* The host:port the nodes pull cache images from: the node-agent's relay, a constant of the images (names.RegistryNodePrefix). */ -}}
{{- define "laboratory.registryNodePrefix" -}}localhost:5035{{- end }}
{{- /* A Kubernetes quantity of bytes ("2Gi", "500M", "1048576") as a plain number of bytes, for a binary that reads an integer. */ -}}
{{- define "laboratory.bytes" -}}
{{- $s := toString . -}}
{{- $bin := dict "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $dec := dict "K" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 -}}
{{- if regexMatch "^[0-9]+$" $s -}}{{ $s }}
{{- else if regexMatch "^[0-9]+(Ki|Mi|Gi|Ti)$" $s -}}{{ mul (int64 (regexFind "^[0-9]+" $s)) (index $bin (regexFind "[A-Za-z]+$" $s)) }}
{{- else if regexMatch "^[0-9]+(K|M|G|T)$" $s -}}{{ mul (int64 (regexFind "^[0-9]+" $s)) (index $dec (regexFind "[A-Za-z]+$" $s)) }}
{{- else -}}{{ fail (printf "%q is not a quantity of bytes (a number, or a number with Ki, Mi, Gi, Ti, K, M, G or T)" $s) }}
{{- end -}}
{{- end }}

{{- define "laboratory.sharedEnv" -}}
{{- include "laboratory.lifecycleProfile" . -}}
RUNTIME_OBSERVATION_ENABLED: {{ .Values.lifecycle.runtimeObservation.enabled | quote }}
REQUIRED_SNAPSHOT_AVAILABLE: {{ .Values.lifecycle.requiredSnapshotAvailable | quote }}
{{- /* The ending notice of reservations: the operator gives it, the agent reports it and computes the end of the groups. */}}
RESERVATION_ENDING_NOTICE_SECONDS: {{ .Values.reservations.endingNoticeSeconds | quote }}
BASE_DOMAIN: {{ required "operator.baseDomain is required" .Values.operator.baseDomain | quote }}
PUBLIC_VPN_ENDPOINT: {{ include "laboratory.publicVPNEndpoint" . | quote }}
{{- /* Without the demux nothing runs on the host network: the VPN pods admit no node addresses. */}}
LAB_NODE_SELECTOR: {{ include "laboratory.labNodeSelector" . | quote }}
LAB_TOLERATIONS: {{ .Values.pools.lab.tolerations | toJson | quote }}
VPN_CPU: {{ .Values.vpn.resources.cpu | quote }}
VPN_MEMORY: {{ .Values.vpn.resources.memory | quote }}
GATEWAY_CPU: {{ .Values.inetGateway.resources.cpu | quote }}
GATEWAY_MEMORY: {{ .Values.inetGateway.resources.memory | quote }}
VPN_BASE_CPU: {{ .Values.vpn.sizing.baseCpu | quote }}
VPN_BASE_MEMORY: {{ .Values.vpn.sizing.baseMemory | quote }}
VPN_PER_USER_CPU: {{ .Values.vpn.sizing.perUserCpu | quote }}
VPN_PER_USER_MEMORY: {{ .Values.vpn.sizing.perUserMemory | quote }}
VPN_MAX_USERS: {{ .Values.vpn.sizing.maxUsers | quote }}
GATEWAY_BASE_CPU: {{ .Values.inetGateway.sizing.baseCpu | quote }}
GATEWAY_BASE_MEMORY: {{ .Values.inetGateway.sizing.baseMemory | quote }}
GATEWAY_PER_LAB_CPU: {{ .Values.inetGateway.sizing.perLabCpu | quote }}
GATEWAY_PER_LAB_MEMORY: {{ .Values.inetGateway.sizing.perLabMemory | quote }}
GATEWAY_MAX_LABS: {{ .Values.inetGateway.sizing.maxLabs | quote }}
SCHEDULER_ENABLED: {{ .Values.scheduler.enabled | quote }}
SCHEDULER_MAX_PODS: {{ .Values.scheduler.maxPods | quote }}
SCHEDULER_PLATFORM_RESERVE_PERCENT: {{ .Values.scheduler.platformReservePercent | quote }}
SCHEDULER_PLATFORM_RESERVE_CPU: {{ .Values.scheduler.platformReserveCpu | quote }}
SCHEDULER_PLATFORM_RESERVE_MEMORY: {{ .Values.scheduler.platformReserveMemory | quote }}
SCHEDULER_PACKING_RESERVE_PERCENT: {{ .Values.scheduler.packingReservePercent | quote }}
SCHEDULER_PACKING_RESERVE_CPU: {{ .Values.scheduler.packingReserveCpu | quote }}
SCHEDULER_PACKING_RESERVE_MEMORY: {{ .Values.scheduler.packingReserveMemory | quote }}
CAPACITY_BUDGET_CPU: {{ .Values.capacity.budget.cpu | quote }}
CAPACITY_BUDGET_MEMORY: {{ .Values.capacity.budget.memory | quote }}
CAPACITY_NODE_TIMEOUT: {{ printf "%ds" (int .Values.capacity.nodeTimeoutSeconds) | quote }}
DEVICE_DEFAULT_CPU: {{ .Values.limits.device.defaultCpu | quote }}
DEVICE_DEFAULT_MEMORY: {{ .Values.limits.device.defaultMemory | quote }}
DEVICE_MAX_CPU: {{ .Values.limits.device.maxCpu | quote }}
DEVICE_MAX_MEMORY: {{ .Values.limits.device.maxMemory | quote }}
PROFILE_LABELS_ENABLED: {{ .Values.profileLabels.enabled | quote }}
MICROVM_ENABLED: {{ .Values.microvm.enabled | quote }}
MICROVM_RUNTIME_CLASS: {{ .Values.microvm.runtimeClassName | quote }}
MICROVM_IMPLEMENTATION_LABEL: {{ .Values.microvm.implementationLabel | quote }}
MICROVM_OVERHEAD_CPU: {{ .Values.microvm.overhead.cpu | quote }}
MICROVM_OVERHEAD_MEMORY: {{ .Values.microvm.overhead.memory | quote }}
VM_ENABLED: {{ .Values.vm.enabled | quote }}
VM_OVERHEAD_CPU: {{ .Values.vm.overhead.cpu | quote }}
VM_OVERHEAD_MEMORY: {{ .Values.vm.overhead.memory | quote }}
VM_DEFAULT_CPUS: {{ .Values.vm.defaultCPUs | quote }}
VM_DEFAULT_MEMORY: {{ .Values.vm.defaultMemory | quote }}
VM_DEFAULT_DISK_SIZE_GI: {{ .Values.vm.defaultDiskSizeGi | quote }}
VM_ALLOW_TCG: {{ .Values.vm.allowTCG | quote }}
VM_SNAPSHOT_MAX_DEPTH: {{ .Values.vm.statePersistence.maxDepth | quote }}
VM_TERMINATION_GRACE_SECONDS: {{ .Values.vm.statePersistence.terminationGraceSeconds | quote }}
VM_EXIT_TIMEOUT: {{ .Values.vm.statePersistence.exitTimeout | quote }}
SCALE_UP_PROFILES: {{ join "," .Values.scaleUpProfiles | quote }}
GROUP_MAX_USERS: {{ .Values.groupLimits.maxUsers | quote }}
GROUP_MAX_LABS: {{ .Values.groupLimits.maxLabs | quote }}
GROUP_DEFAULT_USERS: {{ .Values.groupLimits.defaultUsers | quote }}
GROUP_DEFAULT_LABS: {{ .Values.groupLimits.defaultLabs | quote }}
GROUP_VPN_GATEWAYS_PER_LAB: {{ .Values.groupLimits.vpnGatewaysPerLab | quote }}
GROUP_INTERNET_GATEWAYS_PER_LAB: {{ .Values.groupLimits.internetGatewaysPerLab | quote }}
VPN_FIREWALL: {{ .Values.vpn.firewall | quote }}
MAX_LAB_GATEWAYS: {{ .Values.operator.maxLabGateways | quote }}
{{- /* The address range of the lab networks: the operator takes it, the agent reports it. */}}
LAB_BASE_NETWORK: {{ .Values.operator.labBaseNetwork | quote }}
{{- /* The feature switches of the laboratory: what the operator and the agent refuse when it is off (see "Feature switches" in DEPLOY.md). */}}
VPN_ENABLED: {{ .Values.vpn.enabled | quote }}
INTERNET_ENABLED: {{ .Values.inetGateway.enabled | quote }}
PROXY_L7_ENABLED: {{ and .Values.proxy.enabled .Values.proxy.l7.enabled | quote }}
PROXY_RDP_ENABLED: {{ and .Values.proxy.enabled .Values.proxy.l7.enabled .Values.proxy.rdp.enabled | quote }}
PROXY_VNC_ENABLED: {{ and .Values.proxy.enabled .Values.proxy.l7.enabled .Values.proxy.vnc.enabled | quote }}
CHECKS_ENABLED: {{ .Values.checks.enabled | quote }}
ACTIVITY_REPORTS: {{ .Values.activityReports.enabled | quote }}
TERMINAL_ENABLED: {{ .Values.terminal.enabled | quote }}
CONSOLE_CABLES_ENABLED: {{ .Values.consoleCables.enabled | quote }}
STATE_PERSISTENCE_ENABLED: {{ .Values.devices.statePersistence.enabled | quote }}
STATE_DEBOUNCE: {{ .Values.devices.statePersistence.debounce | quote }}
STATE_EXCLUDE_PATHS: {{ join "," .Values.devices.statePersistence.excludePaths | quote }}
STATE_WRITE_QUOTA: {{ .Values.devices.statePersistence.writeQuota | quote }}
STATE_MAX_FILE_SIZE: {{ .Values.devices.statePersistence.maxFileSize | quote }}
STATE_VM_WRITE_QUOTA: {{ .Values.vm.statePersistence.writeQuota | quote }}
STATE_VM_MAX_FILE_SIZE: {{ default .Values.vm.statePersistence.writeQuota .Values.vm.statePersistence.maxFileBytes | quote }}
STATE_MAX_ENTRIES: {{ .Values.devices.statePersistence.maxEntries | quote }}
STATE_TENANT_QUOTA: {{ .Values.devices.statePersistence.tenantQuota | quote }}
IMAGE_CACHE_ENABLED: {{ .Values.registry.cache.enabled | quote }}
IMAGE_CACHE_PIN_TTL: {{ .Values.registry.cache.pinTTL | quote }}
IMAGE_CACHE_REGISTRIES: {{ include "laboratory.cacheRegistryNames" . | quote }}
IMAGE_CACHE_PLAIN_HTTP_REGISTRIES: {{ include "laboratory.cachePlainHTTPNames" . | quote }}
ALLOWED_REGISTRIES: {{ include "laboratory.allowedRegistries" . | quote }}
{{- end }}

{{- /* What only the operator reads of the settings above (the agent's settings and the operator's are one map except for these). */}}
{{- define "laboratory.operatorOnlyEnv" -}}
WG_DEMUX_MODE: {{ ternary .Values.proxy.wg.mode "userspace" (ne (include "laboratory.wgEnabled" .) "") | quote }}
DEVICE_NO_CPU_LIMIT: {{ .Values.limits.device.noCpuLimit | quote }}
GATEWAY_MAX_CONNECTIONS_PER_LAB: {{ .Values.inetGateway.limits.maxConnectionsPerLab | quote }}
GATEWAY_NEW_CONNECTIONS_PER_SECOND_PER_LAB: {{ .Values.inetGateway.limits.newConnectionsPerSecondPerLab | quote }}
VNI_QUARANTINE: {{ .Values.vni.quarantine | quote }}
VNI_SWEEP_INTERVAL: {{ .Values.vni.sweepInterval | quote }}
EGRESS_MONITOR_ENABLED: {{ .Values.internetEgress.monitor.enabled | quote }}
EGRESS_LOG_DIR: {{ include "laboratory.egressLogDir" . | quote }}
EGRESS_LOG_RETENTION: {{ printf "%dh" (mul (int .Values.internetEgress.log.retentionDays) 24) | quote }}
EGRESS_SIGNAL_HOST_LABS: {{ .Values.internetEgress.monitor.hostLabs | quote }}
EGRESS_SIGNAL_CAP_MINUTES: {{ .Values.internetEgress.monitor.capMinutes | quote }}
EGRESS_DNS_UPSTREAMS: {{ .Values.internetEgress.dns.upstreams | quote }}
EGRESS_DNS_QUERIES_PER_SECOND: {{ .Values.internetEgress.dns.queriesPerSecond | quote }}
EGRESS_HOST_NEW_PER_SECOND: {{ .Values.internetEgress.proxy.hostNewPerSecond | quote }}
EGRESS_HOST_GATEWAY_NEW_PER_SECOND: {{ .Values.internetEgress.proxy.hostGatewayNewPerSecond | quote }}
EGRESS_MAX_CONN_SECONDS: {{ .Values.internetEgress.proxy.maxConnSeconds | quote }}
EGRESS_TUNNEL_SUFFIXES: {{ .Values.internetEgress.proxy.tunnelSuffixes | quote }}
EGRESS_ICMP_PER_SECOND: {{ .Values.internetEgress.icmpPerSecond | quote }}
VNI_RETIRE_FLUSH: {{ .Values.vni.retireFlush | quote }}
LAB_RECONCILE_WORKERS: {{ .Values.operator.workers.lab | quote }}
GROUP_RECONCILE_WORKERS: {{ .Values.operator.workers.group | quote }}
DEVICE_RECONCILE_WORKERS: {{ .Values.operator.workers.device | quote }}
CONNECTION_RECONCILE_WORKERS: {{ .Values.operator.workers.connection | quote }}
API_QPS: {{ .Values.operator.api.qps | quote }}
API_BURST: {{ .Values.operator.api.burst | quote }}
IMAGE_PULL_SECRETS: {{ include "laboratory.pullSecretNames" . | quote }}
IMAGE_CACHE_PIN_CONCURRENCY: {{ .Values.registry.cache.pinConcurrency | quote }}
IMAGE_CACHE_REQUIRE_DIGEST: {{ .Values.registry.cache.requireDigest | quote }}
{{- end }}

{{- /* What only the management agent reads. */}}
{{- define "laboratory.agentOnlyEnv" -}}
LIFECYCLE_REQUIRED_SNAPSHOT_AVAILABLE: {{ .Values.lifecycle.capabilities.requiredSnapshot | quote }}
LIFECYCLE_PER_LAB_STOP_AVAILABLE: {{ .Values.lifecycle.capabilities.perLabStop | quote }}
LIFECYCLE_CONFIRMED_RUNTIME_AVAILABLE: {{ .Values.lifecycle.capabilities.confirmedRuntime | quote }}
LIFECYCLE_RETAINED_RESTART_AVAILABLE: {{ .Values.lifecycle.capabilities.retainedRestart | quote }}
LIFECYCLE_FULL_GROUP_STOP_AVAILABLE: {{ .Values.lifecycle.capabilities.fullGroupStop | quote }}
TERMINAL_MAX_LIFETIME: {{ .Values.terminal.limits.maxLifetime | quote }}
TERMINAL_SERVED: {{ .Values.terminal.enabled | quote }}
CHECKS_MAX_TIME_LIMIT_SECONDS: {{ .Values.checks.maxTimeLimitSeconds | quote }}
CHECKS_MANUAL_COOLDOWN: {{ .Values.checks.manualCooldown | quote }}
{{- end }}

{{/*
The registry host of an image repository: the first path part when it looks like a host (a dot, a port or localhost), docker.io otherwise.
*/}}
{{- define "laboratory.imageHost" -}}
{{- $first := first (splitList "/" .) -}}
{{- if and (contains "/" .) (or (contains "." $first) (contains ":" $first) (eq $first "localhost")) -}}{{ lower $first }}{{- else -}}docker.io{{- end -}}
{{- end }}

{{/*
The registries lab images may come from, comma separated: registry.allowedRegistries plus the registries of the platform's own images
the operator puts in lab namespaces (VPN, gateway, netconfig), so the list can never lock the platform out. "*" alone when the list holds it
(every registry). Docker Hub is always spelled docker.io.
*/}}
{{- define "laboratory.allowedRegistries" -}}
{{- $hub := list "index.docker.io" "registry-1.docker.io" "registry.hub.docker.com" -}}
{{- $list := list -}}
{{- range .Values.registry.allowedRegistries -}}
{{- $e := lower (trim .) -}}
{{- if has $e $hub -}}{{- $e = "docker.io" -}}{{- end -}}
{{- if $e -}}{{- $list = append $list $e -}}{{- end -}}
{{- end -}}
{{- if has "*" $list -}}*{{- else -}}
{{- range list .Values.vpn.image.repository .Values.inetGateway.image.repository .Values.nodeAgent.image.repository -}}
{{- $list = append $list (include "laboratory.imageHost" .) -}}
{{- end -}}
{{- if .Values.vm.enabled -}}{{- $list = append $list (include "laboratory.imageHost" .Values.vm.launcherImage.repository) -}}{{- end -}}
{{- if .Values.capacity.placeholders.enabled -}}
{{- $list = append $list (include "laboratory.imageHost" .Values.capacity.placeholders.image.repository) -}}
{{- end -}}
{{- $list | uniq | sortAlpha | join "," -}}
{{- end -}}
{{- end }}

{{/*
Non-empty when the WireGuard demultiplexer is deployed: the VPN of the laboratory (vpn.enabled) and its demux (proxy.wg.enabled). It does not
depend on the L7 proxy (proxy.enabled).
*/}}
{{- define "laboratory.wgEnabled" -}}
{{- if and .Values.vpn.enabled .Values.proxy.wg.enabled -}}true{{- end -}}
{{- end }}

{{/*
The bandwidth protection settings the operator and the node-agent read (package bandwidth, Settings).
*/}}
{{- define "laboratory.bandwidthEnv" -}}
BANDWIDTH_ENABLED: {{ .Values.bandwidth.enabled | quote }}
BANDWIDTH_DEFAULT_MBIT: {{ .Values.bandwidth.defaultMbit | quote }}
BANDWIDTH_SYSTEM_RESERVE_MBIT: {{ .Values.bandwidth.systemReserveMbit | quote }}
BANDWIDTH_ENTRY_SHARE: {{ .Values.bandwidth.shares.entry | quote }}
BANDWIDTH_INTERNET_SHARE: {{ .Values.bandwidth.shares.internet | quote }}
BANDWIDTH_GENEVE_SHARE: {{ .Values.bandwidth.shares.geneve | quote }}
BANDWIDTH_PARTICIPANT_CAP_MBIT: {{ .Values.bandwidth.caps.participantMbit | quote }}
BANDWIDTH_PARTICIPANT_MIN_KBPS: {{ .Values.bandwidth.caps.participantMinKbps | quote }}
BANDWIDTH_LAB_INTERNET_CAP_MBIT: {{ .Values.bandwidth.caps.labInternetMbit | quote }}
BANDWIDTH_LAB_GENEVE_CAP_MBIT: {{ .Values.bandwidth.caps.labGeneveMbit | quote }}
BANDWIDTH_LAB_UPLOAD_KBPS: {{ .Values.bandwidth.caps.labUploadKbps | quote }}
BANDWIDTH_UPLOAD_TOTAL_MBIT: {{ .Values.bandwidth.caps.uploadTotalMbit | quote }}
BANDWIDTH_GENEVE_OVERHEAD_FACTOR: {{ .Values.bandwidth.geneveOverheadFactor | quote }}
BANDWIDTH_ENTRY_OVERHEAD_FACTOR: {{ .Values.bandwidth.entryOverheadFactor | quote }}
{{- end }}

{{/*
Labels that select the snapshot registry pod.
*/}}
{{- /* The exposure mode of the laboratory (cluster-layout 18.9): closed, partial (default) or open. validate.yaml refuses any other value. */}}
{{- define "laboratory.exposure" -}}{{ .Values.exposure | default "partial" }}{{- end }}

{{- /*
Assert a list of CIDRs is a real allowlist (the rule of the brain chart): at most 64 entries; each is address/prefix, the prefix a decimal integer
without leading zeros, an IPv4 address of four octets up to 255 with a prefix /8 to /32, an IPv6 address whose first group is not zero (no ::/x
wildcard in any spelling, no IPv4-mapped range) with a prefix /32 to /128. So 0.0.0.0/0, ::/0, 0.0.0.0/00 and the split halves 0.0.0.0/1 +
128.0.0.0/1 are refused. Arguments: dict "name" <value path> "list" <[]cidr>.
*/}}
{{- define "laboratory.assertCIDRList" -}}
{{- $name := .name -}}
{{- if gt (len .list) 64 -}}
{{- fail (printf "%s: %d entries, at most 64: an allowlist names its callers, it is never this long" $name (len .list)) -}}
{{- end -}}
{{- range .list -}}
{{- $cidr := toString . -}}
{{- $parts := splitList "/" $cidr -}}
{{- if or (ne (len $parts) 2) (ne (trim $cidr) $cidr) -}}
{{- fail (printf "%s: %q is not a CIDR (address/prefix, e.g. 198.51.100.0/24)" $name $cidr) -}}
{{- end -}}
{{- $addr := lower (index $parts 0) -}}
{{- $p := index $parts 1 -}}
{{- if not (regexMatch "^[1-9][0-9]{0,2}$" $p) -}}
{{- fail (printf "%s: %q is not a CIDR: the prefix must be a decimal number from 1 without leading zeros (/0 is the whole address space)" $name $cidr) -}}
{{- end -}}
{{- $prefix := atoi $p -}}
{{- if contains ":" $addr -}}
{{- if not (regexMatch "^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$" $addr) -}}
{{- fail (printf "%s: %q is not a CIDR: not an IPv6 address" $name $cidr) -}}
{{- end -}}
{{- $first := first (splitList ":" $addr) -}}
{{- if or (eq $first "") (regexMatch "^0+$" $first) -}}
{{- fail (printf "%s: %q is not allowed: an IPv6 entry must not start with :: or a zero group (that is the ::/0 wildcard in any spelling, or the IPv4-mapped range); name the callers' prefix" $name $cidr) -}}
{{- end -}}
{{- if or (lt $prefix 32) (gt $prefix 128) -}}
{{- fail (printf "%s: %q: an IPv6 prefix must be between /32 and /128" $name $cidr) -}}
{{- end -}}
{{- else -}}
{{- if not (regexMatch "^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$" $addr) -}}
{{- fail (printf "%s: %q is not a CIDR: not an IPv4 address (four octets, 0 to 255, no leading zeros)" $name $cidr) -}}
{{- end -}}
{{- if or (lt $prefix 8) (gt $prefix 32) -}}
{{- fail (printf "%s: %q: an IPv4 prefix must be between /8 and /32 (this refuses 0.0.0.0/0 and the split halves 0.0.0.0/1 + 128.0.0.0/1)" $name $cidr) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- /*
Assert one caller entry of a fromEndpoints list (Cilium endpoint labels; the rule of the brain chart): a map that names its namespace with
k8s:io.kubernetes.pod.namespace, a non-empty string without surrounding spaces, and at least one ordinary pod label with a non-empty value. A
namespace-only entry would admit every pod of that namespace, so it is refused. Every other key is a plain pod label: keys with a source prefix
(any:, k8s:, reserved:, ...) or a Cilium or namespace identity label (io.cilium..., io.kubernetes.pod.namespace) are refused, case-insensitively,
because they could widen or retarget the rule. Arguments: dict "name" <value path> "entry" <map>.
*/}}
{{- define "laboratory.assertCallerEndpoint" -}}
{{- $name := .name -}}
{{- $e := .entry -}}
{{- if not (kindIs "map" $e) -}}
{{- fail (printf "%s: an entry must be a map of labels (got %v)" $name $e) -}}
{{- end -}}
{{- $ns := index $e "k8s:io.kubernetes.pod.namespace" -}}
{{- if or (not (kindIs "string" $ns)) (eq (trim (toString $ns)) "") (ne (trim (toString $ns)) (toString $ns)) -}}
{{- fail (printf "%s: every entry names its namespace with k8s:io.kubernetes.pod.namespace, a non-empty name without spaces (got %v)" $name $e) -}}
{{- end -}}
{{- $labels := 0 -}}
{{- range $k, $v := $e -}}
{{- if ne $k "k8s:io.kubernetes.pod.namespace" -}}
{{- $lk := lower $k -}}
{{- if or (regexMatch "^[a-z0-9-]+:" $lk) (hasPrefix "io.cilium" $lk) (hasPrefix "io.kubernetes.pod.namespace" $lk) (contains "cilium.io" $lk) -}}
{{- fail (printf "%s: %q is not allowed: a source-prefixed key (any:, k8s:, reserved:, ...) or a Cilium or namespace identity label could widen or retarget the rule; use plain pod labels (e.g. app: backend)" $name $k) -}}
{{- end -}}
{{- if or (not (kindIs "string" $v)) (eq (trim (toString $v)) "") -}}
{{- fail (printf "%s: the label %q needs a non-empty value" $name $k) -}}
{{- end -}}
{{- $labels = add1 $labels -}}
{{- end -}}
{{- end -}}
{{- if eq $labels 0 -}}
{{- fail (printf "%s: the entry for namespace %q has no pod label: a namespace-only entry would admit every pod of that namespace; add one (e.g. app: backend)" $name $ns) -}}
{{- end -}}
{{- end }}

{{- define "laboratory.registrySelector" -}}
app: laboratory-registry
{{- end }}

{{/*
Comma-separated names of the registries the image cache serves.
*/}}
{{- define "laboratory.cacheRegistryNames" -}}
{{- $names := list -}}
{{- range (include "laboratory.cacheUpstreams" . | fromJsonArray) }}{{ $names = append $names .name }}{{ end -}}
{{- join "," $names -}}
{{- end }}

{{/*
Comma-separated names of the cache's registries whose url is plain http (a registry inside the cluster): the operator's and the agent's tag
resolver ask them over plain http, as the gate does. A name is the host (and port) of the image reference, so "reg.example.com:5000".
*/}}
{{- define "laboratory.cachePlainHTTPNames" -}}
{{- $names := list -}}
{{- range (include "laboratory.cacheUpstreams" . | fromJsonArray) }}{{ if hasPrefix "http://" .url }}{{ $names = append $names .name }}{{ end }}{{ end -}}
{{- join "," $names -}}
{{- end }}

{{/*
Non-empty when the lab registry (zot and its gate) is deployed: registry.cache.enabled or devices.statePersistence.enabled is on.
Everything that depends on it (the node relay, the node-agent, operator and agent settings, the Secrets, the network policies) is
rendered only then. When both are off there is no registry: no Deployment, Service, Secret or policy, and no relay on the nodes. The volume (registry.size) keeps its claim across an upgrade
(helm.sh/resource-policy: keep), so switching a feature off and on again finds its data.
*/}}
{{- define "laboratory.registryEnabled" -}}
{{- if or .Values.registry.cache.enabled .Values.devices.statePersistence.enabled -}}true{{- end -}}
{{- end }}

{{/*
Upstream registries of the image cache as a JSON list of {name, url, authHosts, redirects}: the built-in
ones named in registry.cache.registries, plus registry.cache.extraRegistries. redirects is the list of host patterns a manifest request
to the registry may be redirected to (registry.cache.redirects[<name>]); the gate checks every pattern when it loads the list.
*/}}
{{- define "laboratory.cacheUpstreams" -}}
{{- $known := dict "docker.io" "https://registry-1.docker.io" "ghcr.io" "https://ghcr.io" "quay.io" "https://quay.io" "registry.k8s.io" "https://registry.k8s.io" -}}
{{- $out := list -}}
{{- $redirects := default (dict) .Values.registry.cache.redirects -}}
{{- range .Values.registry.cache.registries -}}
{{- $url := index $known . -}}
{{- if not $url -}}{{- fail (printf "registry.cache.registries: %q is not built in; add it to registry.cache.extraRegistries with its url" .) -}}{{- end -}}
{{- /* The hosts whose token endpoint the registry's challenge may name besides its own (the gate follows no other realm): Docker Hub's token service. */ -}}
{{- $auth := dict "docker.io" (list "auth.docker.io") "ghcr.io" (list "ghcr.io") "quay.io" (list "quay.io") -}}
{{- $out = append $out (dict "name" . "url" $url "authHosts" (default (list) (index $auth .)) "redirects" (default (list) (index $redirects .))) -}}
{{- end -}}
{{- range .Values.registry.cache.extraRegistries -}}
{{- $out = append $out (dict "name" (required "registry.cache.extraRegistries entries need a name" .name) "url" (required "registry.cache.extraRegistries entries need a url" .url) "authHosts" (default (list) .authHosts) "redirects" (default (list) (index $redirects .name))) -}}
{{- end -}}
{{- toJson $out -}}
{{- end }}

{{/*
host:port of the gate's TLS port as the operator and the agent dial it: the Service in the release namespace.
*/}}
{{- define "laboratory.registryServiceAddr" -}}
{{- printf "laboratory-registry.%s.svc:5443" .Release.Namespace -}}
{{- end }}

{{/*
host of registry.gate.address (the internal load balancer the lab nodes dial), without the port.
*/}}
{{- define "laboratory.registryGateHost" -}}
{{- $a := .Values.registry.gate.address | toString -}}
{{- if hasPrefix "[" $a -}}{{ regexFind "^\\[[^\\]]+\\]" $a | trimPrefix "[" | trimSuffix "]" }}{{- else -}}{{ regexReplaceAll ":[0-9]+$" $a "" }}{{- end -}}
{{- end }}

{{/*
The certificate of the registry gate's TLS port, made once per render and cached in .Values._registryTLS: a certificate authority of its own
and a server certificate for the Service names and for the host of registry.gate.address (an IP SAN when it is an address), signed by it. The
nodes, the operator and the agent trust only the authority, which they read from the ConfigMap laboratory-registry-ca (public data); the Secret
holding the key is read by the registry pod only.

The pair is kept across upgrades (read back with lookup) while the names it must cover are the ones it was made for: the Secret carries them in the
annotation laboratory.cybericebox.com/tls-sans. When registry.gate.address (or the release namespace) changes, or the Secret has no such
annotation (made by an earlier version, whose names cannot be read back), a new authority and a new certificate are made, and the pods that mount
the authority roll (laboratory.registryCAChecksum). The authority has no key kept anywhere, so a new certificate always means a new authority.
To rotate on demand, delete the Secret laboratory-registry-tls and upgrade.
*/}}
{{- define "laboratory.registryTLSNames" -}}
{{- $ns := .Release.Namespace -}}
{{- $alt := list "laboratory-registry" (printf "laboratory-registry.%s" $ns) (printf "laboratory-registry.%s.svc" $ns) -}}
{{- $ips := list -}}
{{- $host := include "laboratory.registryGateHost" . -}}
{{- if $host -}}
{{- if regexMatch "^[0-9.]+$|:" $host -}}{{- $ips = append $ips $host -}}{{- else -}}{{- $alt = append $alt $host -}}{{- end -}}
{{- end -}}
{{- toJson (dict "dns" $alt "ips" $ips) -}}
{{- end }}

{{- define "laboratory.registryTLS" -}}
{{- if not (hasKey .Values "_registryTLS") -}}
{{- $ns := .Release.Namespace -}}
{{- $names := include "laboratory.registryTLSNames" . | fromJson -}}
{{- $sans := join "," (concat $names.dns $names.ips) -}}
{{- /* _registryTLSSecret stands for the lookup result in a test (helm template has no cluster to look in). */ -}}
{{- $existing := .Values._registryTLSSecret | default (lookup "v1" "Secret" .Release.Namespace "laboratory-registry-tls") -}}
{{- $keep := false -}}
{{- if and $existing $existing.data (hasKey $existing.data "ca.crt") (hasKey $existing.data "tls.crt") (hasKey $existing.data "tls.key") -}}
{{- $have := dig "metadata" "annotations" "laboratory.cybericebox.com/tls-sans" "" $existing -}}
{{- if eq $have $sans -}}{{- $keep = true -}}{{- end -}}
{{- end -}}
{{- if $keep -}}
{{- $_ := set .Values "_registryTLS" (dict "ca" (index $existing.data "ca.crt" | b64dec) "crt" (index $existing.data "tls.crt" | b64dec) "key" (index $existing.data "tls.key" | b64dec) "sans" $sans) -}}
{{- else -}}
{{- $ca := genCA "laboratory-registry-ca" 3650 -}}
{{- $cert := genSignedCert (printf "laboratory-registry.%s.svc" $ns) $names.ips $names.dns 3650 $ca -}}
{{- $_ := set .Values "_registryTLS" (dict "ca" $ca.Cert "crt" $cert.Cert "key" $cert.Key "sans" $sans) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
A checksum of the registry authority, for the pod annotation of every pod that mounts the ConfigMap laboratory-registry-ca: a pod reads the file
once at start, so a new authority (see laboratory.registryTLS) must roll it. laboratory.registryTLSChecksum adds the server certificate, for the
registry pod, which mounts the Secret.
*/}}
{{- define "laboratory.registryCAChecksum" -}}
{{- include "laboratory.registryTLS" . | trim -}}{{- .Values._registryTLS.ca | sha256sum -}}
{{- end -}}

{{- define "laboratory.registryTLSChecksum" -}}
{{- include "laboratory.registryTLS" . | trim -}}{{- printf "%s%s" .Values._registryTLS.ca .Values._registryTLS.crt | sha256sum -}}
{{- end -}}

{{/*
The credentials inside the registry pod, made once per render and cached in .Values._registryCreds so that the Secret does not change on
every render: the only zot account, gate (the gate container reaches zot on the loopback with it), and the key of the gate's credential hash.
Generated once and kept across upgrades (read back with lookup). There is no reader, writer or platform account: nothing outside the pod
holds a registry password. A registry Secret made by an earlier version is read for gatePassword and gateKey and rewritten without the rest.
*/}}
{{- define "laboratory.registryCreds" -}}
{{- if not (hasKey .Values "_registryCreds") -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace "laboratory-registry" -}}
{{- $gate := randAlphaNum 40 -}}
{{- $gateKey := randAlphaNum 48 -}}
{{- if and $existing $existing.data (hasKey $existing.data "gatePassword") (hasKey $existing.data "gateKey") -}}
{{- $gate = index $existing.data "gatePassword" | b64dec -}}
{{- $gateKey = index $existing.data "gateKey" | b64dec -}}
{{- end -}}
{{- $_ := set .Values "_registryCreds" (dict "gate" $gate "gateKey" $gateKey "htpasswd" (htpasswd "gate" $gate)) -}}
{{- end -}}
{{- end -}}

{{/*
The capabilities the operator may add to a pod (a CEL list literal for the admission policy): the base set of every device, the
additions of the device profiles, and what the VPN and gateway pods need. A Go test keeps this equal to what the code can add.
*/}}
{{/*
The label the operator puts on the pod of a vm-profile device (names.LabelDeviceProfile): the admission policy of the operator's pods reads it.
*/}}
{{- define "laboratory.vmProfileLabel" -}}laboratory.cybericebox.com/device-profile{{- end -}}

{{- define "laboratory.operatorCapabilities" -}}
['AUDIT_WRITE', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'IPC_LOCK', 'KILL', 'LINUX_IMMUTABLE', 'NET_ADMIN', 'NET_BIND_SERVICE', 'NET_RAW', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT', 'SYS_PTRACE']
{{- end -}}

{{/*
The node selector of every lab pod (VPN, gateway, device) as JSON: the lab pool (a constant) plus the node-agent-ready label that the
node-agent sets on its node. Lab pods run only where a ready node-agent serves them (see DEPLOY.md, "Which nodes run labs").
*/}}
{{- define "laboratory.labNodeSelector" -}}
{{- dict "node-restriction.kubernetes.io/cib-pool" "lab" "laboratory.cybericebox.com/node-agent-ready" "true" | toJson -}}
{{- end }}

{{/*
The image pull policy of a container: the explicit one when set, else IfNotPresent (every image has an exact tag, see validate.yaml).
Arguments: dict "policy" <values pullPolicy> "tag" <effective tag>; the tag is not used, it stays so that the callers do not change.
*/}}
{{- define "laboratory.pullPolicy" -}}
{{- if .policy -}}{{ .policy }}{{- else -}}IfNotPresent{{- end -}}
{{- end }}

{{/*
Non-empty when the proxy Deployment may surge a pod during a rollout: proxy.surge (true/false) when set, else when a live install can count
the lab nodes and there are more of them than replicas (the pod anti-affinity is required, so a surge pod needs a lab node of its own; the
nodes of the other pools never take a proxy pod, so they are not counted).
*/}}
{{- define "laboratory.proxySurge" -}}
{{- if kindIs "bool" .Values.proxy.surge -}}
{{- if .Values.proxy.surge -}}true{{- end -}}
{{- else -}}
{{- $lab := 0 -}}
{{- range (lookup "v1" "Node" "" "").items -}}
{{- if eq (index (.metadata.labels | default dict) "node-restriction.kubernetes.io/cib-pool" | default "") "lab" -}}{{- $lab = add1 $lab -}}{{- end -}}
{{- end -}}
{{- if gt $lab (int .Values.proxy.replicas) -}}true{{- end -}}
{{- end -}}
{{- end }}

{{/*
Where a component runs: the constant selector of its pool and the tolerations of the pool (pools.<pool>.tolerations). There is no per-component
override and no fallback: the selector cannot be set by a values file (validate.yaml refuses an attempt). Call:
include "laboratory.pool" (dict "pool" "lab" "root" $) with pool = "lab" or "labControl". A DaemonSet of the lab pool passes daemon=true: its pods
also tolerate the startup taint of a new lab worker (cybericebox.com/node-starting, see DEPLOY.md), because they have to be there for the node to
become usable, which is what removes that taint.
*/}}
{{- define "laboratory.pool" -}}
{{- $name := ternary "lab" "lab-control" (eq .pool "lab") -}}
{{- $tol := (index .root.Values.pools .pool).tolerations -}}
nodeSelector:
  node-restriction.kubernetes.io/cib-pool: {{ $name }}
{{- if or $tol .daemon }}
tolerations:
{{- if $tol }}
{{- toYaml $tol | nindent 2 }}
{{- end }}
{{- if .daemon }}
  - key: cybericebox.com/node-starting
    operator: Exists
    effect: NoSchedule
{{- end }}
{{- end }}
{{- end -}}

{{/*
The labels that select the gateway pods of the groups (any namespace).
*/}}
{{- define "laboratory.gatewayComponentLabels" -}}
laboratory.cybericebox.com/component: gateway
{{- end }}

{{/* Where the operator keeps the egress connection log: its own volume when persistence is on, else the directory given, else none. */}}
{{- define "laboratory.egressLogDir" -}}
{{- if .Values.internetEgress.log.dir -}}
{{- .Values.internetEgress.log.dir -}}
{{- else if and .Values.internetEgress.log.persistence.enabled .Values.internetEgress.monitor.enabled -}}
/var/lib/egress-log
{{- end -}}
{{- end -}}

{{/* Non-empty when the chart makes the volume of the egress connection log. */}}
{{- define "laboratory.egressLogPVC" -}}
{{- if and .Values.internetEgress.monitor.enabled .Values.internetEgress.log.persistence.enabled (not .Values.internetEgress.log.dir) -}}yes{{- end -}}
{{- end -}}

{{- /* The external IP of a public entry Service (proxy.l7.service.externalIPs, proxy.wg.service.externalIPs, agent.service.externalIPs): the
       address of a passthrough load balancer that delivers to the node with its own address and port as the destination (Google; infrastructure
       cluster-layout 18.5, G1), so Cilium serves address:port on the node. An external IP is a frontend on every node of the cluster: at most one
       plain IPv4 address, never the wildcard, a loopback address, link-local 169.254.0.0/16 (the cloud metadata service), multicast 224.0.0.0/4 or
       reserved 240.0.0.0/4 (224.0.0.0/3 with the limited broadcast 255.255.255.255). Called with (dict "name" <value path> "list" <value>). */ -}}
{{- define "laboratory.assertExternalIPs" -}}
{{- $name := .name -}}
{{- if not (kindIs "slice" .list) -}}
{{- fail (printf "%s must be a list of one IPv4 address, e.g. [\"203.0.113.10\"] (got %v)" $name .list) -}}
{{- end -}}
{{- if gt (len .list) 1 -}}
{{- fail (printf "%s: %d addresses, at most one: the address of the entry's load balancer" $name (len .list)) -}}
{{- end -}}
{{- range .list -}}
{{- $ip := toString . -}}
{{- if not (regexMatch "^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])([.](25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$" $ip) -}}
{{- fail (printf "%s: %q is not a plain IPv4 address (a.b.c.d, no prefix, no name, no leading zeros)" $name $ip) -}}
{{- end -}}
{{- $first := atoi (index (splitList "." $ip) 0) -}}
{{- if or (eq $ip "0.0.0.0") (hasPrefix "127." $ip) (hasPrefix "169.254." $ip) (ge $first 224) -}}
{{- fail (printf "%s: %q is not allowed: name the load balancer's own address (not the wildcard, loopback, link-local 169.254/16, multicast or reserved 224/3)" $name $ip) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
registry.gate.hostNetwork: the registry pod (zot and the gate) runs on the network of its node (opt-in; the Google internal load balancer cannot reach
a NodePort served by Cilium, so it forwards the gate's own port to the node). "true" when on, empty when off.
*/}}
{{- define "laboratory.registryHostNet" -}}
{{- if .Values.registry.gate.hostNetwork.enabled -}}true{{- end -}}
{{- end }}

{{/* The gate's TLS port in the pod: 5443, or registry.gate.hostNetwork.port, which is a port of the node itself. */}}
{{- define "laboratory.registryGatePort" -}}
{{- if include "laboratory.registryHostNet" . -}}{{ int .Values.registry.gate.hostNetwork.port }}{{- else -}}5443{{- end -}}
{{- end }}

{{/* The gate's health port: on the node's loopback only with hostNetwork (the kubelet probes 127.0.0.1), else the pod's. */}}
{{- define "laboratory.registryGateHealthPort" -}}
{{- if include "laboratory.registryHostNet" . -}}{{ int .Values.registry.gate.hostNetwork.healthPort }}{{- else -}}5002{{- end -}}
{{- end }}

{{/* The port of zot on the loopback: with hostNetwork the loopback is the node's, so the port is a value. */}}
{{- define "laboratory.registryZotPort" -}}
{{- if include "laboratory.registryHostNet" . -}}{{ int .Values.registry.gate.hostNetwork.zotPort }}{{- else -}}5001{{- end -}}
{{- end }}
