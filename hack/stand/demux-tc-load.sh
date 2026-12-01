#!/usr/bin/env bash
# Stand check 2: the WireGuard demux (proxy.wg.mode tc, or userspace/xdp) under many clients. NOT RUN: written on a machine without a Linux node.
#
# Run it on a LOAD BOX: a Linux machine as root (or with sudo) that reaches the VPN entry of the stand (the public UDP endpoint, or a node address and
# node port), has kubectl for the cluster, wireguard (kernel module and the wg tool), iproute2, iperf3 and python3. It makes N real WireGuard
# clients as network namespaces (wgc1..wgcN, each with its own wireguard interface; the UDP socket stays in the main namespace, so the box needs one
# address only), no platform needed:
#   - G LabGroups (cluster scoped; the operator makes their namespace and a VPN pod each), clients spread evenly; a LabGroupClient per client with spec.publicKey
#     (the operator then holds no private key: status.config comes back with a placeholder and this script puts the key it generated in its place);
#   - one lab per group with a VPN gateway and an iperf3 server device behind it, and an allow-all access policy, so a client can reach a server through
#     the tunnel (skip with --no-iperf);
#   - every client is brought up in parallel (--parallel) and the script measures: handshake success, time to the first handshake (p50/p90/p99/max),
#     then a hold period with all clients idle (keepalive only), then iperf3 from one client and from --iperf-clients clients at once.
# Meanwhile: kubectl top of the demux pods (laboratory-wg, DaemonSet laboratory-proxy-wg) and the VPN pods, and the demux /metrics (port 8083 of each
# pod: mode, sessions, packets by type, fast-path results including dropped_rate and passed_miss) before and after each phase.
#
# To compare modes: run it once, change the chart (helm upgrade --set proxy.wg.mode=userspace|tc|xdp, wait for the demux pods), run it again with the
# same --clients/--groups and --label naming the mode. The script reads the active mode from wg_demux_mode and puts it in the results.
#
# Limits found in the code: a group's client pool is the first block of the lab base network, vpn.clientPrefixLength 23 = about 509 clients per group
# (22: about 1021, 24: about 253); the demux admits globalHandshakeRate 2000/s (burst 4000) and sessionRate 15000 packets/s per session
# (proxy.wg.limits); GROUP_MAX_USERS (default 10) and VPN_MAX_USERS (20) bind only the management agent, never a LabGroup made directly as here, and
# --vpn-cpu/--vpn-mem-mi give the VPN pod the size itself (the operator makes it Guaranteed at exactly that size). Needs metrics-server for CPU and memory.
#
#   sudo -E hack/stand/demux-tc-load.sh --endpoint <host:port> [--clients 200] [--groups 2] [--tenant T] [--label tc] [--parallel 50]
#       [--iperf-clients 5] [--iperf-seconds 10] [--hold 30] [--hs-timeout 30] [--vpn-cpu 500] [--vpn-mem-mi 512] [--image IMG]
#       [--no-iperf] [--out DIR] [--keep] [--dry-run] [--context CTX]
#   --endpoint defaults to the endpoint the LabGroup reports (operator.publicVPNEndpoint). Exit 0 = ran, 1 = a FAIL, 2 = could not run.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
# shellcheck source=lib-wg.sh
. "$HERE/lib-wg.sh"

TENANT=${TENANT:-}
CLIENTS=${CLIENTS:-50}
GROUPS_N=${GROUPS_N:-2}
LABEL=${LABEL:-run}
ENDPOINT=${ENDPOINT:-}
PARALLEL=${PARALLEL:-50}
IPERF_CLIENTS=${IPERF_CLIENTS:-5}
IPERF_SECONDS=${IPERF_SECONDS:-10}
HOLD=${HOLD:-30}
HS_TIMEOUT=${HS_TIMEOUT:-30}
VPN_CPU=${VPN_CPU:-500}
VPN_MEM_MI=${VPN_MEM_MI:-512}
IMAGE=${IMAGE:-nicolaka/netshoot:v0.13}
IPERF=1
DEMUX_NS=${DEMUX_NS:-laboratory-wg}
RUN_ID=${RUN_ID:-$(date +%m%d%H%M%S)}
while [ $# -gt 0 ]; do
  case $1 in
    --clients) CLIENTS=$2; shift 2 ;;
    --groups) GROUPS_N=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --endpoint) ENDPOINT=$2; shift 2 ;;
    --tenant) TENANT=$2; shift 2 ;;
    --parallel) PARALLEL=$2; shift 2 ;;
    --iperf-clients) IPERF_CLIENTS=$2; shift 2 ;;
    --iperf-seconds) IPERF_SECONDS=$2; shift 2 ;;
    --hold) HOLD=$2; shift 2 ;;
    --hs-timeout) HS_TIMEOUT=$2; shift 2 ;;
    --vpn-cpu) VPN_CPU=$2; shift 2 ;;
    --vpn-mem-mi) VPN_MEM_MI=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --no-iperf) IPERF=0; shift ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --context) KUBE_CONTEXT=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) stand_usage "$0"; exit 0 ;;
    *) die "unknown flag $1 (see --help)" ;;
  esac
done
PER_GROUP=$(((CLIENTS + GROUPS_N - 1) / GROUPS_N))
stand_out_init "demux-$LABEL"

group_name() { echo "stand-demux-$RUN_ID-g$1"; }
vpn_group_manifest() { lab_group_manifest "$(group_name "$1")" true "$VPN_CPU" $((VPN_MEM_MI * 1024 * 1024)); }
iperf_lab_manifest() { # <namespace>
  cat <<EOF
apiVersion: $LAB_API/v1alpha1
kind: Lab
metadata:
  name: iperf
  namespace: $1
  labels:
    $TENANT_LABEL: $TENANT
    cybericebox.com/stand-check: "$RUN_ID"
spec:
  gateways:
    - {name: gw, kind: vpn}
  devices:
    - name: srv
      type: container
      image: $IMAGE
      service: {command: [iperf3, -s], user: root}
      interfaces:
        - name: eth0
          addr: {type: static, addressRef: {gateway: gw, host: 10}}
  connections:
    - endpoints: [{device: gw, interface: eth0}, {device: srv, interface: eth0}]
---
apiVersion: $LAB_API/v1alpha1
kind: LabGroupAccessPolicy
metadata:
  name: access-policy
  namespace: $1
spec:
  rules:
    - {action: allow, labNames: [iperf], gatewayNames: [gw]}
EOF
}
if [ "$DRY_RUN" = 1 ]; then
  step "dry run: what would happen"
  echo "label $LABEL, $CLIENTS clients in $GROUPS_N groups ($PER_GROUP per group; a /23 pool holds about 509), endpoint ${ENDPOINT:-<from the LabGroup status>}, out $OUT"
  echo "1. create $GROUPS_N LabGroups with a VPN pod of $VPN_CPU m / $VPN_MEM_MI Mi; wait for status.vpn.registered; iperf lab: $IPERF"
  echo "2. generate $CLIENTS key pairs (private keys in $OUT/secret, mode 0600, never printed), create the LabGroupClients, wait for status.config"
  echo "3. port-forward the demux pods' :8083 and sample kubectl top of $DEMUX_NS and of the VPN pods every 5 s"
  echo "4. bring up the clients ($PARALLEL at a time) as netns wgc1..wgc$CLIENTS; record handshake success and time to first handshake (timeout $HS_TIMEOUT s)"
  echo "5. hold $HOLD s idle; iperf3 one client, then $IPERF_CLIENTS at once for $IPERF_SECONDS s each"
  echo "6. results: $OUT/results.md; cleanup: netns, LabGroups (delete -f), port-forwards"
  step "manifests (group 1, iperf lab, client 1)"
  TENANT=${TENANT:-TENANT} vpn_group_manifest 1
  echo "---"
  TENANT=${TENANT:-TENANT} iperf_lab_manifest "<group namespace>"
  TENANT=${TENANT:-TENANT} wg_client_manifest "<group namespace>" 1 "<public key>"
  exit 0
fi

need kubectl python3 wg ip curl
[ "$IPERF" = 0 ] || need iperf3
SUDO=
if [ "$(id -u)" != 0 ]; then need sudo; SUDO=sudo; fi
stand_trap
stand_tenant
mkdir -p "$OUT/secret" "$OUT/metrics"
chmod 700 "$OUT/secret"
: >"$OUT/clients.tsv"

# ---- 1. groups
step "1. $GROUPS_N groups with a VPN pod each"
k=1
while [ "$k" -le "$GROUPS_N" ]; do
  vpn_group_manifest "$k" | apply_manifest "group-$k"
  k=$((k + 1))
done
k=1
while [ "$k" -le "$GROUPS_N" ]; do
  g=$(group_name "$k")
  wait_until 180 3 test -n "$(group_namespace "$g")" || die "group $g has no namespace after 180 s"
  registered() { [ "$(kc get "labgroups.$LAB_API" "$g" -o jsonpath='{.status.vpn.registered}')" = true ]; }
  if wait_until 300 3 registered; then pass "group $g: VPN pod registered"; else fail "group $g: VPN pod not registered after 300 s"; stand_finish; fi
  k=$((k + 1))
done
if [ -z "$ENDPOINT" ]; then ENDPOINT=$(kc get "labgroups.$LAB_API" "$(group_name 1)" -o jsonpath='{.status.vpn.endpoint}'); fi
[ -n "$ENDPOINT" ] || die "no VPN endpoint: pass --endpoint host:port"
info "VPN endpoint $ENDPOINT"
IPERF_TARGETS=
if [ "$IPERF" = 1 ]; then
  k=1
  while [ "$k" -le "$GROUPS_N" ]; do
    g=$(group_name "$k"); ns=$(group_namespace "$g")
    iperf_lab_manifest "$ns" | apply_manifest "iperf-$k"
    k=$((k + 1))
  done
  k=1
  while [ "$k" -le "$GROUPS_N" ]; do
    g=$(group_name "$k"); ns=$(group_namespace "$g")
    cidr_known() { [ -n "$(kc -n "$ns" get "labs.$LAB_API" iperf -o jsonpath='{.status.gateways[0].cidr}' 2>/dev/null)" ]; }
    iperf_ready() { [ "$(kc -n "$ns" get "labs.$LAB_API" iperf -o jsonpath='{.status.phase}' 2>/dev/null)" = Ready ]; }
    if wait_until 300 5 iperf_ready && cidr_known; then
      cidr=$(kc -n "$ns" get "labs.$LAB_API" iperf -o jsonpath='{.status.gateways[0].cidr}')
      IPERF_TARGETS="$IPERF_TARGETS $k=${cidr%.*}.10"
      pass "group $g: iperf lab Ready, server at ${cidr%.*}.10"
    else
      fail "group $g: iperf lab not Ready after 300 s (throughput phase skips this group)"
    fi
    k=$((k + 1))
  done
fi

# ---- 2. keys and clients
step "2. $CLIENTS key pairs and LabGroupClients"
wg_gen_keys 1 "$CLIENTS"
wg_apply_clients 1 "$CLIENTS"
if wait_until 300 5 wg_configs_ready 1 "$CLIENTS"; then pass "all $CLIENTS LabGroupClients have a config"; else fail "not every LabGroupClient got a config in 300 s (pool of the group full, or the VPN pod not ready?)"; stand_finish; fi

# ---- 3. observation
step "3. observation: demux metrics and top"
demux_pods=$(kc -n "$DEMUX_NS" get pods -l app=laboratory-proxy-wg -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[ -n "$demux_pods" ] || die "no demux pods in $DEMUX_NS (label app=laboratory-proxy-wg)"
scrape() { # <phase label>: demux metrics of every pod into $OUT/metrics/<phase>-<pod>.txt
  local p lp=18083
  for p in $demux_pods; do
    kc -n "$DEMUX_NS" port-forward "pod/$p" "$lp:8083" >/dev/null 2>&1 &
    local pf=$!
    wait_until 10 1 curl -sf -o "$OUT/metrics/$1-$p.txt" "http://127.0.0.1:$lp/metrics" || info "could not scrape $p"
    kill "$pf" >/dev/null 2>&1 || true
    wait "$pf" 2>/dev/null || true
  done
}
scrape before
MODE_ACTIVE=$(cat "$OUT"/metrics/before-*.txt | sed -n 's/^wg_demux_mode{mode="\([a-z]*\)"} 1.*/\1/p' | sort -u | paste -sd, -)
info "active demux mode: ${MODE_ACTIVE:-unknown} (label of this run: $LABEL)"
start_top_sampler "$DEMUX_NS" "$OUT/top-demux.txt" 5 app=laboratory-proxy-wg
k=1
while [ "$k" -le "$GROUPS_N" ]; do
  start_top_sampler "$(group_namespace "$(group_name "$k")")" "$OUT/top-vpn-$k.txt" 5 laboratory.cybericebox.com/component=vpn
  k=$((k + 1))
done

# ---- 4. clients
step "4. bring up $CLIENTS clients, $PARALLEL at a time"
WG_CLIENTS_MAX=$CLIENTS
export OUT SUDO HS_TIMEOUT
at_exit wg_cleanup_netns
T_HS0=$(date +%s)
wg_bring_up 1 "$CLIENTS" "$PARALLEL"
T_HS1=$(date +%s)
ok=$(awk -F'\t' '$3 == "ok"' "$OUT/clients.tsv" | wc -l | tr -d ' ')
awk -F'\t' '$3 == "ok" {print $4}' "$OUT/clients.tsv" >"$OUT/hs-seconds.txt"
HS_Q=$(quantiles "$OUT/hs-seconds.txt")
info "handshakes: $ok of $CLIENTS in $((T_HS1 - T_HS0)) s; n min p50 p90 p99 max = $HS_Q"
if [ "$ok" = "$CLIENTS" ]; then pass "every client handshook"; else fail "$((CLIENTS - ok)) of $CLIENTS clients did not handshake in $HS_TIMEOUT s"; fi
scrape after-handshakes

# ---- 5. hold and throughput
step "5. $HOLD s idle with $ok sessions, then iperf3"
sleep "$HOLD"
T_IDLE_END=$(date +%s)
scrape after-idle
IPERF_SUMMARY="not run"
if [ "$IPERF" = 1 ] && [ -n "$IPERF_TARGETS" ]; then
  iperf_one() { # <client index> <target ip> <outfile>
    $SUDO ip netns exec "wgc$1" iperf3 -c "$2" -t "$IPERF_SECONDS" -J >"$3" 2>&1 || true
  }
  rate() { python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(round(d["end"]["sum_received"]["bits_per_second"] / 1e6, 1))
except Exception:
    print("0")' "$1"; }
  target_of() { local t; for t in $IPERF_TARGETS; do [ "${t%%=*}" = "$1" ] && echo "${t#*=}"; done; }
  first_ok=$(awk -F'\t' '$3 == "ok" {print $1; exit}' "$OUT/clients.tsv")
  g1=$(cat "$OUT/secret/c$first_ok.group")
  if [ -n "$(target_of "$g1")" ]; then
    iperf_one "$first_ok" "$(target_of "$g1")" "$OUT/iperf-single.json"
    single=$(rate "$OUT/iperf-single.json")
    info "iperf3, one client: $single Mbit/s"
    n=0
    pids=
    for i in $(awk -F'\t' '$3 == "ok" {print $1}' "$OUT/clients.tsv" | head -"$IPERF_CLIENTS"); do
      t=$(target_of "$(cat "$OUT/secret/c$i.group")")
      [ -n "$t" ] || continue
      iperf_one "$i" "$t" "$OUT/iperf-$i.json" &
      pids="$pids $!"
      n=$((n + 1))
    done
    # shellcheck disable=SC2086  # a list of process ids; a bare wait would also wait for the top sampler
    wait $pids || true
    total=0
    for i in $(awk -F'\t' '$3 == "ok" {print $1}' "$OUT/clients.tsv" | head -"$IPERF_CLIENTS"); do
      [ -f "$OUT/iperf-$i.json" ] && total=$(python3 -c 'import sys; print(round(float(sys.argv[1]) + float(sys.argv[2]), 1))' "$total" "$(rate "$OUT/iperf-$i.json")")
    done
    info "iperf3, $n clients at once: $total Mbit/s in sum"
    IPERF_SUMMARY="single $single Mbit/s; $n at once $total Mbit/s in sum"
    scrape after-iperf
  else
    info "no iperf target for the group of the first client"
  fi
fi
T_END=$(date +%s)

# ---- 6. results
step "6. results"
drop_of() { metric_sum "$1" 'wg_demux_fastpath_packets_total{result="(dropped_rate|passed_stale)"}'; }
cat_metrics() { cat "$OUT"/metrics/"$1"-*.txt 2>/dev/null || true; }
cat_metrics before >"$OUT/metrics/all-before.txt"; cat_metrics after-iperf >"$OUT/metrics/all-end.txt"; [ -s "$OUT/metrics/all-end.txt" ] || cat_metrics after-idle >"$OUT/metrics/all-end.txt"
sessions=$(metric_sum "$OUT/metrics/all-end.txt" 'wg_demux_sessions')
miss_b=$(metric_sum "$OUT/metrics/all-before.txt" 'wg_demux_fastpath_packets_total{result="passed_miss"}'); miss_e=$(metric_sum "$OUT/metrics/all-end.txt" 'wg_demux_fastpath_packets_total{result="passed_miss"}')
drop_b=$(drop_of "$OUT/metrics/all-before.txt"); drop_e=$(drop_of "$OUT/metrics/all-end.txt")
cpu_hs=$(summarize_top "$OUT/top-demux.txt" 'laboratory-proxy-wg' "$T_HS0" "$T_HS1")
cpu_idle=$(summarize_top "$OUT/top-demux.txt" 'laboratory-proxy-wg' "$T_HS1" "$T_IDLE_END")
cpu_iperf=$(summarize_top "$OUT/top-demux.txt" 'laboratory-proxy-wg' "$T_IDLE_END" "$T_END")
vpn_cpu_peak=$(cat "$OUT"/top-vpn-*.txt | python3 -c '
import sys
best = (0, 0)
for l in sys.stdin:
    f = l.split()
    if len(f) >= 4:
        try:
            best = max(best, (int(f[2].rstrip("m")), int("".join(c for c in f[3] if c.isdigit()))))
        except ValueError:
            pass
print(best[0], best[1])')
{
  echo "# Demux load, label $LABEL, run $RUN_ID (not committed: this is a measurement)"
  echo
  echo "| Value | Result |"
  echo "|---|---|"
  echo "| demux mode (wg_demux_mode) | ${MODE_ACTIVE:-unknown} |"
  echo "| clients / groups | $CLIENTS / $GROUPS_N |"
  echo "| handshake success | $ok of $CLIENTS |"
  echo "| time to first handshake s (n min p50 p90 p99 max) | $HS_Q |"
  echo "| demux CPU m (peak mean) and memory Mi (peak), during the handshake storm | $cpu_hs |"
  echo "| demux CPU / memory, idle with all sessions ($HOLD s) | $cpu_idle |"
  echo "| demux CPU / memory, during iperf3 | $cpu_iperf |"
  echo "| iperf3 | $IPERF_SUMMARY |"
  echo "| demux sessions at the end | $sessions |"
  echo "| fast path dropped_rate + passed_stale during the run | $((drop_e - drop_b)) |"
  echo "| fast path passed_miss during the run | $((miss_e - miss_b)) (packets that matched no session; tc/xdp only) |"
  echo "| VPN pod peak CPU m / memory Mi | $vpn_cpu_peak |"
} >"$OUT/results.md"
cat "$OUT/results.md"
info "also read: kernel drops on the node NIC (ethtool -S, ip -s link, via kubectl debug node), and wg_demux_packets_total{type=transport} in userspace mode, in $OUT/metrics"
stand_finish
