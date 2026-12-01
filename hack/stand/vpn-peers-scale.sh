#!/usr/bin/env bash
# Stand check 3: one VPN server (the VPN pod of one LabGroup) with hundreds of peers. NOT RUN: written on a machine without a Linux node.
#
# Run it on a LOAD BOX like demux-tc-load.sh (Linux, root or sudo, wg, ip with netns, iperf3, python3, kubectl, metrics-server for CPU and memory).
# One LabGroup with a VPN pod (size given by --vpn-cpu/--vpn-mem-mi, generous by default so the limit does not hide the cost), --labs labs with a VPN
# gateway each (lab 1 has an iperf3 server behind it, the others one idle container; every lab adds a firewall relation per client), an allow-all
# access policy. Then, step by step (--steps 10,50,100,250: the number of connected peers after each step; the previous peers stay up):
#   - the new peers are created (LabGroupClient with spec.publicKey, private keys stay on the box) and brought up as network namespaces;
#   - time to first handshake of the new peers (p50/p90/max);
#   - the VPN pod at rest with all peers connected (keepalive only), and with --active peers each sending iperf3 at --rate: CPU and memory by
#     kubectl top over the phase (peak and mean), restarts and OOM of the pod;
#   - the firewall of the pod: VPN_FIREWALL of the pod (iptables or nft), the number of rules (iptables-save lines starting with -A; nft ruleset lines)
#     and what listing them costs; and the cost of the policy: the time from a new revision of the LabGroupAccessPolicy to status.appliedRevision (the
#     VPN process re-applies the whole policy, so this grows with peers x labs x gateways).
# Output: results.md with one row per step next to the sizing model of values.yaml (vpn.sizing: 20m + 6m * peers, 64Mi + 20Mi * peers) and the two
# measurements recorded there (55m / 195Mi with 10 active peers on the local stand; 2-6m / 16-24Mi with 20 connected peers on AWS).
#
# To compare iptables with nft run it twice: helm upgrade --set vpn.firewall=nft (only VPN pods made after the change use it: this script makes a new
# group each time, so no extra step), run again with --label nft. To test sizing: a second run with --vpn-cpu/--vpn-mem-mi set to the formula for the
# largest step shows throttling and OOM.
#
# Limits found in the code: the peers of a group take its client pool, the first block of the lab base network: vpn.clientPrefixLength 23 = about 509
# (22: about 1021, 24: about 253); the script reads it from the laboratory-config ConfigMap and refuses steps above it. GROUP_MAX_USERS (default 10) and
# VPN_MAX_USERS (20) are checked only by the management agent, not by a LabGroup applied directly as here; raise groupLimits.maxUsers and
# vpn.sizing.maxUsers (agent restarts) only when the same test is to be driven through the platform. A VPN gateway and the access rules per
# client x lab x gateway are what the pod pays for, so --labs matters: the platform plans up to 2 VPN gateways per lab (groupLimits.vpnGatewaysPerLab).
#
#   sudo -E hack/stand/vpn-peers-scale.sh --endpoint <host:port> [--steps 10,50,100,250] [--active 10] [--rate 2M] [--hold 30] [--labs 2]
#       [--label iptables] [--tenant T] [--vpn-cpu 2000] [--vpn-mem-mi 2048] [--parallel 50] [--image IMG] [--filler-image IMG]
#       [--out DIR] [--keep] [--dry-run] [--context CTX]
#   Exit 0 = ran, 1 = a FAIL, 2 = could not run.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"
# shellcheck source=lib-wg.sh
. "$HERE/lib-wg.sh"

TENANT=${TENANT:-}
STEPS=${STEPS:-10,50,100,250}
ACTIVE=${ACTIVE:-10}
RATE=${RATE:-2M}
HOLD=${HOLD:-30}
LABS=${LABS:-2}
LABEL=${LABEL:-run}
ENDPOINT=${ENDPOINT:-}
VPN_CPU=${VPN_CPU:-2000}
VPN_MEM_MI=${VPN_MEM_MI:-2048}
PARALLEL=${PARALLEL:-50}
HS_TIMEOUT=${HS_TIMEOUT:-60}
IMAGE=${IMAGE:-nicolaka/netshoot:v0.13}
FILLER_IMAGE=${FILLER_IMAGE:-registry.k8s.io/pause:3.10}
RUN_ID=${RUN_ID:-$(date +%m%d%H%M%S)}
while [ $# -gt 0 ]; do
  case $1 in
    --steps) STEPS=$2; shift 2 ;;
    --active) ACTIVE=$2; shift 2 ;;
    --rate) RATE=$2; shift 2 ;;
    --hold) HOLD=$2; shift 2 ;;
    --labs) LABS=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --endpoint) ENDPOINT=$2; shift 2 ;;
    --tenant) TENANT=$2; shift 2 ;;
    --vpn-cpu) VPN_CPU=$2; shift 2 ;;
    --vpn-mem-mi) VPN_MEM_MI=$2; shift 2 ;;
    --parallel) PARALLEL=$2; shift 2 ;;
    --hs-timeout) HS_TIMEOUT=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --filler-image) FILLER_IMAGE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --context) KUBE_CONTEXT=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) stand_usage "$0"; exit 0 ;;
    *) die "unknown flag $1 (see --help)" ;;
  esac
done
GROUPS_N=1
GROUP="stand-vpn-$RUN_ID"
group_name() { echo "$GROUP"; }
STEP_LIST=$(echo "$STEPS" | tr ',' ' ')
MAX_PEERS=$(echo "$STEP_LIST" | tr ' ' '\n' | sort -n | tail -1)
stand_out_init "vpn-peers-$LABEL"

lab_manifest() { # <namespace> <n>: lab 1 has the iperf3 server, the others an idle container
  local image=$FILLER_IMAGE cmd=
  if [ "$2" = 1 ]; then image=$IMAGE; cmd=', service: {command: [iperf3, -s], user: root}'; fi
  cat <<EOF
---
apiVersion: $LAB_API/v1alpha1
kind: Lab
metadata:
  name: lab$2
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
      image: $image$cmd
      interfaces:
        - name: eth0
          addr: {type: static, addressRef: {gateway: gw, host: 10}}
  connections:
    - endpoints: [{device: gw, interface: eth0}, {device: srv, interface: eth0}]
EOF
}
policy_manifest() { # <namespace>
  local n=1 names=
  while [ "$n" -le "$LABS" ]; do names="$names${names:+, }lab$n"; n=$((n + 1)); done
  cat <<EOF
---
apiVersion: $LAB_API/v1alpha1
kind: LabGroupAccessPolicy
metadata:
  name: access-policy
  namespace: $1
spec:
  operationId: init
  revision: 1
  rules:
    - {action: allow, labNames: [$names], gatewayNames: [gw]}
EOF
}

if [ "$DRY_RUN" = 1 ]; then
  step "dry run: what would happen"
  echo "label $LABEL, steps $STEP_LIST (largest $MAX_PEERS), $ACTIVE active peers at $RATE, hold $HOLD s, $LABS labs, VPN pod $VPN_CPU m / $VPN_MEM_MI Mi, out $OUT"
  echo "1. read vpn.clientPrefixLength from the laboratory-config ConfigMap; refuse steps above the pool (2^(32-prefix) - 3)"
  echo "2. create LabGroup $GROUP (VPN pod), $LABS labs with a VPN gateway, the allow-all policy; wait until they are Ready"
  echo "3. per step: new peers (keys, LabGroupClients, netns), handshake times, idle phase, active phase, firewall rule count, policy apply time x3"
  echo "4. results.md: a row per step next to the values.yaml sizing model; cleanup of netns and CRs on exit"
  step "manifests"
  TENANT=${TENANT:-TENANT} lab_group_manifest "$GROUP" true "$VPN_CPU" $((VPN_MEM_MI * 1024 * 1024))
  TENANT=${TENANT:-TENANT} lab_manifest "<group namespace>" 1
  policy_manifest "<group namespace>"
  exit 0
fi

need kubectl python3 wg ip curl iperf3
SUDO=
if [ "$(id -u)" != 0 ]; then need sudo; SUDO=sudo; fi
stand_trap
stand_tenant
mkdir -p "$OUT/secret"
: >"$OUT/clients.tsv"

prefix=$(kc -n "$NODE_AGENT_NS" get configmap laboratory-config -o jsonpath='{.data.VPN_CLIENT_PREFIX_LENGTH}' 2>/dev/null || true)
pool=$(python3 -c 'import sys; p = int(sys.argv[1] or 23); print(2 ** (32 - p) - 3)' "$prefix")
info "client pool of a group: about $pool peers (vpn.clientPrefixLength ${prefix:-23 by default})"
if [ "$MAX_PEERS" -gt "$pool" ]; then die "the largest step $MAX_PEERS is over the pool $pool: set vpn.clientPrefixLength 22 (about 1021) or lower the steps"; fi
WG_CLIENTS_MAX=$MAX_PEERS
export OUT SUDO HS_TIMEOUT
at_exit wg_cleanup_netns

step "1. group, VPN pod, labs, policy"
lab_group_manifest "$GROUP" true "$VPN_CPU" $((VPN_MEM_MI * 1024 * 1024)) | apply_manifest group
wait_until 180 3 test -n "$(group_namespace "$GROUP")" || die "group $GROUP has no namespace after 180 s"
NS=$(group_namespace "$GROUP")
registered() { [ "$(kc get "labgroups.$LAB_API" "$GROUP" -o jsonpath='{.status.vpn.registered}')" = true ]; }
if wait_until 300 3 registered; then pass "VPN pod of $GROUP registered"; else fail "VPN pod of $GROUP not registered after 300 s"; stand_finish; fi
[ -n "$ENDPOINT" ] || ENDPOINT=$(kc get "labgroups.$LAB_API" "$GROUP" -o jsonpath='{.status.vpn.endpoint}')
[ -n "$ENDPOINT" ] || die "no VPN endpoint: pass --endpoint host:port"
VPN_SEL=laboratory.cybericebox.com/component=vpn
VPN_POD=$(kc -n "$NS" get pods -l "$VPN_SEL" -o jsonpath='{.items[0].metadata.name}')
FW=$(kc -n "$NS" get pod "$VPN_POD" -o jsonpath='{.spec.containers[0].env[?(@.name=="VPN_FIREWALL")].value}')
FW=${FW:-iptables}
info "VPN pod $VPN_POD, firewall $FW, endpoint $ENDPOINT"
n=1
while [ "$n" -le "$LABS" ]; do
  lab_manifest "$NS" "$n" | apply_manifest "lab$n"
  n=$((n + 1))
done
policy_manifest "$NS" | apply_manifest policy
labs_ready() {
  local i=1
  while [ "$i" -le "$LABS" ]; do
    [ "$(kc -n "$NS" get "labs.$LAB_API" "lab$i" -o jsonpath='{.status.phase}' 2>/dev/null)" = Ready ] || return 1
    i=$((i + 1))
  done
}
if wait_until 600 5 labs_ready; then pass "$LABS labs Ready"; else fail "labs not Ready after 600 s"; stand_finish; fi
CIDR=$(kc -n "$NS" get "labs.$LAB_API" lab1 -o jsonpath='{.status.gateways[0].cidr}')
TARGET="${CIDR%.*}.10"
info "iperf3 server at $TARGET"
start_top_sampler "$NS" "$OUT/top-vpn.txt" 5 "$VPN_SEL"

fw_counts() { # prints "<rules> <listing ms>"
  local t0 t1 rules
  t0=$(now_ms)
  if [ "$FW" = nft ]; then rules=$(kc -n "$NS" exec "$VPN_POD" -- nft list ruleset 2>/dev/null | wc -l | tr -d ' ')
  else rules=$(kc -n "$NS" exec "$VPN_POD" -- iptables-save 2>/dev/null | grep -c '^-A' || true); fi
  t1=$(now_ms)
  echo "$rules $((t1 - t0))"
}
REV=1
applied() { [ "$(kc -n "$NS" get "labgroupaccesspolicies.$LAB_API" access-policy -o jsonpath='{.status.appliedRevision}')" = "$REV" ]; }
policy_probe() { # one new revision of the policy; prints the milliseconds until the VPN process has applied it
  local t0 t1
  REV=$((REV + 1))
  t0=$(now_ms)
  kc -n "$NS" patch "labgroupaccesspolicies.$LAB_API" access-policy --type merge -p "{\"spec\":{\"operationId\":\"probe$REV\",\"revision\":$REV}}" >/dev/null
  if wait_until 120 0.2 applied; then t1=$(now_ms); echo $((t1 - t0)); else echo "timeout"; fi
}

PREV=0
: >"$OUT/steps.tsv"
for S in $STEP_LIST; do
  step "step: $S peers connected (adding $((S - PREV)))"
  wg_gen_keys $((PREV + 1)) "$S"
  wg_apply_clients $((PREV + 1)) "$S"
  if ! wait_until 600 5 wg_configs_ready $((PREV + 1)) "$S"; then fail "step $S: not every LabGroupClient got a config in 600 s"; break; fi
  wg_bring_up $((PREV + 1)) "$S" "$PARALLEL"
  T1=$(date +%s)
  awk -F'\t' -v a=$((PREV + 1)) -v b="$S" '$1 >= a && $1 <= b && $3 == "ok" {print $4}' "$OUT/clients.tsv" >"$OUT/hs-$S.txt"
  okn=$(wc -l <"$OUT/hs-$S.txt" | tr -d ' ')
  HSQ=$(quantiles "$OUT/hs-$S.txt")
  if [ "$okn" = "$((S - PREV))" ]; then pass "step $S: all $okn new peers handshook (n min p50 p90 p99 max = $HSQ)"; else fail "step $S: $okn of $((S - PREV)) new peers handshook in $HS_TIMEOUT s"; fi
  sleep "$HOLD"
  T2=$(date +%s)
  # active phase: ACTIVE of the connected peers send iperf3 at RATE
  pids=
  for i in $(awk -F'\t' '$3 == "ok" {print $1}' "$OUT/clients.tsv" | sort -n | head -"$ACTIVE"); do
    $SUDO ip netns exec "wgc$i" iperf3 -c "$TARGET" -t "$HOLD" -b "$RATE" -J >"$OUT/iperf-$S-$i.json" 2>&1 &
    pids="$pids $!"
  done
  # shellcheck disable=SC2086  # a list of process ids; a bare wait would also wait for the top sampler
  wait $pids || true
  T3=$(date +%s)
  sleep 6
  idle=$(summarize_top "$OUT/top-vpn.txt" '.*' "$T1" "$T2")
  act=$(summarize_top "$OUT/top-vpn.txt" '.*' "$T2" "$T3")
  read -r rules listms <<<"$(fw_counts)"
  p1=$(policy_probe); p2=$(policy_probe); p3=$(policy_probe)
  restarts=$(kc -n "$NS" get pod "$VPN_POD" -o jsonpath='{.status.containerStatuses[0].restartCount} {.status.containerStatuses[0].lastState.terminated.reason}')
  info "step $S: idle (cpu peak, mean, mem peak) $idle; active $act; rules $rules (listing $listms ms); policy apply ms $p1 $p2 $p3; restarts '$restarts'"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$S" "$HSQ" "$idle" "$act" "$rules" "$listms" "$p1 $p2 $p3" "$restarts" "$FW" >>"$OUT/steps.tsv"
  PREV=$S
done

step "results"
python3 - "$OUT/steps.tsv" "$ACTIVE" "$RATE" "$LABEL" "$LABS" >"$OUT/results.md" <<'PY'
import sys
rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
active, rate, label, labs = sys.argv[2:6]
print("# VPN peers scale, label %s (a measurement, not committed)\n" % label)
print("%s labs with a VPN gateway, %s active peers at %s.\n" % (labs, active, rate))
print("| Peers | Handshake s (n min p50 p90 p99 max) | Idle CPU m peak/mean, mem Mi | Active CPU m peak/mean, mem Mi | Model m / Mi (20+6n, 64+20n) | Rules | List ms | Policy apply ms (x3) | Restarts, firewall |")
print("|---|---|---|---|---|---|---|---|---|")
for r in rows:
    n = int(r[0])
    print("| %d | %s | %s | %s | %dm / %dMi | %s | %s | %s | %s, %s |" % (n, r[1], r[2], r[3], 20 + 6 * n, 64 + 20 * n, r[4], r[5], r[6], r[7].strip() or "none", r[8]))
print("\nReferences in values.yaml: 55m / 195Mi with 10 active peers (local stand); 2-6m / 16-24Mi with 20 connected peers (AWS, 2026-10-07).")
PY
cat "$OUT/results.md"
stand_finish
