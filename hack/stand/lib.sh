#!/usr/bin/env bash
# Helpers shared by the stand checks in hack/stand/. Sourced by those scripts, never run on its own.
# NOT RUN: written on a machine without a Linux node (like hack/device-access-check.sh); the first run on a real stand may find mistakes.
#
# What a script gets from here: PASS/FAIL/INFO lines (also appended to $OUT/summary.txt), --dry-run, an output directory, a cleanup stack that runs
# on exit (skipped with --keep), kubectl with an optional context, and a way into the Open vSwitch of a node (the "ovs" container of the node-agent pod).
# Nothing here prints a secret: the WireGuard private keys of the load scripts stay in files with mode 0600 under $OUT/secret/ (git-ignored with the
# rest of out/) and are never echoed.

STAND_PASS=0
STAND_FAIL=0
DRY_RUN=${DRY_RUN:-0}
KEEP=${KEEP:-0}
KUBE_CONTEXT=${KUBE_CONTEXT:-}
NODE_AGENT_NS=${NODE_AGENT_NS:-laboratory-system}
OVS_BRIDGE=${OVS_BRIDGE:-br-ovs}
LAB_API=laboratory.cybericebox.com
TENANT_LABEL=laboratory.cybericebox.com/tenant
STAND_CLEANUPS=("")

die() { echo "ERROR $*" >&2; exit 2; }

# usage <script>: prints the header comment of a script (from its second line up to the first line that is not a comment).
stand_usage() { awk 'NR == 1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "$1"; }

say() {
  echo "$*"
  if [ "$DRY_RUN" != 1 ] && [ -n "${OUT:-}" ] && [ -d "$OUT" ]; then echo "$*" >>"$OUT/summary.txt"; fi
}
pass() { STAND_PASS=$((STAND_PASS + 1)); say "PASS  $*"; }
fail() { STAND_FAIL=$((STAND_FAIL + 1)); say "FAIL  $*"; }
info() { say "INFO  $*"; }
step() { say ""; say "== $*"; }

# check <name> <command...>: PASS when the command succeeds, FAIL otherwise.
check() {
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi
}

need() {
  local c
  for c in "$@"; do command -v "$c" >/dev/null 2>&1 || die "$c is required and not in PATH"; done
}

kc() {
  if [ -n "$KUBE_CONTEXT" ]; then kubectl --context "$KUBE_CONTEXT" "$@"; else kubectl "$@"; fi
}

# stand_out_init <name>: the results directory, ./out/stand-<name>-<timestamp> unless OUT is set. out/ is git-ignored. Not made in a dry run.
stand_out_init() {
  : "${OUT:=./out/stand-$1-$(date +%Y%m%d-%H%M%S)}"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi
  mkdir -p "$OUT/manifests"
  : >"$OUT/summary.txt"
}

# at_exit <command>: runs when the script ends, last registered first. --keep (KEEP=1) skips them and says what is left.
at_exit() { STAND_CLEANUPS+=("$1"); }
stand_cleanup() {
  local rc=$? i
  trap - EXIT INT TERM
  if [ "$KEEP" = 1 ]; then
    echo "INFO  --keep: nothing deleted; delete with: kubectl delete -f $OUT/manifests --ignore-not-found" >&2
  else
    i=${#STAND_CLEANUPS[@]}
    while [ "$i" -gt 1 ]; do
      i=$((i - 1))
      eval "${STAND_CLEANUPS[$i]}" || true
    done
  fi
  exit "$rc"
}
stand_trap() { trap stand_cleanup EXIT; trap 'exit 130' INT TERM; }

# stand_finish: the totals; exit status 1 when anything FAILed.
stand_finish() {
  step "result"
  say "passed $STAND_PASS, failed $STAND_FAIL. Results in $OUT"
  if [ "$STAND_FAIL" -gt 0 ]; then exit 1; fi
  exit 0
}

# apply_manifest <name> <yaml on stdin>: writes $OUT/manifests/<name>.yaml, applies it and registers its deletion.
apply_manifest() {
  local f="$OUT/manifests/$1.yaml"
  cat >"$f"
  kc apply -f "$f" >/dev/null
  at_exit "kc delete -f '$f' --ignore-not-found --wait=false >/dev/null 2>&1"
}

# wait_until <timeout s> <interval s> <command...>: true as soon as the command succeeds.
wait_until() {
  local timeout=$1 interval=$2 start
  shift 2
  start=$(date +%s)
  while ! "$@" >/dev/null 2>&1; do
    if [ $(($(date +%s) - start)) -ge "$timeout" ]; then return 1; fi
    sleep "$interval"
  done
}

now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }

# The tenant label every object needs (the management agent stamps it): TENANT, else the first Tenant of the cluster.
stand_tenant() {
  if [ -z "${TENANT:-}" ]; then
    TENANT=$(kc get "tenants.$LAB_API" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
  fi
  [ -n "${TENANT:-}" ] || die "no tenant: pass --tenant (kubectl get tenants.$LAB_API lists them)"
}

# node_agent_pod <node>: the node-agent pod of a node.
node_agent_pod() {
  kc -n "$NODE_AGENT_NS" get pods -l app=node-agent --field-selector "spec.nodeName=$1" -o jsonpath='{.items[0].metadata.name}'
}

# ovs <node> <command...>: runs a command in the "ovs" container of the node-agent pod of the node. That container is the node image, with
# ovs-vsctl, ovs-ofctl and ovs-appctl and the sockets under /run/openvswitch (the node-agent container has none of the OVS tools).
# The node image has no tcpdump and no ovs-tcpdump: counters (dump-ports) and flow counters stand in for a capture.
ovs() {
  local node=$1 pod
  shift
  pod=$(node_agent_pod "$node")
  [ -n "$pod" ] || die "no node-agent pod on node $node (namespace $NODE_AGENT_NS, label app=node-agent)"
  kc -n "$NODE_AGENT_NS" exec "$pod" -c ovs -- "$@"
}

# node_agent_nodes: the nodes that run a node-agent (the lab nodes), one per line.
node_agent_nodes() {
  kc -n "$NODE_AGENT_NS" get pods -l app=node-agent -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u
}

# cpu_millicores <quantity>: "4" -> 4000, "3920m" -> 3920.
cpu_millicores() {
  case "$1" in
    *m) echo "${1%m}" ;;
    *) python3 -c 'import sys; print(int(float(sys.argv[1]) * 1000))' "$1" ;;
  esac
}

# lab_group_manifest <name> <vpn true|false> <vpn cpu millicores> <vpn memory bytes>: a LabGroup without a gateway pod; with a VPN pod when asked.
lab_group_manifest() {
  local name=$1 vpn=$2 cpu=${3:-} mem=${4:-}
  cat <<EOF
apiVersion: $LAB_API/v1alpha1
kind: LabGroup
metadata:
  name: $name
  labels:
    $TENANT_LABEL: $TENANT
    cybericebox.com/stand-check: "${RUN_ID:-manual}"
spec:
  gateway:
    enabled: false
  vpn:
    enabled: $vpn
EOF
  if [ "$vpn" = true ] && [ -n "$cpu" ]; then
    cat <<EOF
    size:
      cpuMillicores: $cpu
      memoryBytes: $mem
EOF
  fi
}

# group_namespace <group>: the namespace the operator made for a LabGroup (empty until it exists).
group_namespace() { kc get "labgroups.$LAB_API" "$1" -o jsonpath='{.status.namespace}' 2>/dev/null; }

# start_top_sampler <namespace> <file> <interval s> [label selector]: appends "<epoch> <pod> <cpu> <memory>" lines of kubectl top (metrics-server needed;
# without it the file stays empty and the script says so at the end). Stops when the script ends.
start_top_sampler() {
  local ns=$1 file=$2 every=$3 sel=${4:-} ts
  : >"$file"
  (
    while :; do
      ts=$(date +%s)
      if [ -n "$sel" ]; then kc -n "$ns" top pod --no-headers -l "$sel" 2>/dev/null; else kc -n "$ns" top pod --no-headers 2>/dev/null; fi | sed "s/^/$ts /" >>"$file"
      sleep "$every"
    done
  ) &
  at_exit "kill $! >/dev/null 2>&1"
}

# port_forward <namespace> <target e.g. pod/x> <local port> <remote port>: kubectl port-forward in the background until the script ends.
port_forward() {
  kc -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 &
  at_exit "kill $! >/dev/null 2>&1"
  wait_until 20 1 curl -s -o /dev/null "http://127.0.0.1:$3/" || wait_until 5 1 nc -z 127.0.0.1 "$3"
}

# metric_sum <file> <regex of the metric name with labels>: the sum of the samples whose line starts with the regex.
metric_sum() { awk -v re="^$2" '$0 ~ re {s += $NF} END {printf "%.0f\n", s}' "$1"; }

# summarize_top <file> <pod name regex> [from epoch] [to epoch]: peak and mean CPU (millicores) and peak memory (Mi) of the sampled pods, "cpu_peak cpu_mean mem_peak".
summarize_top() {
  python3 -c '
import re, sys
cpus, mems = [], []
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) < 4 or not re.match(sys.argv[2], f[1]):
        continue
    if int(f[0]) < int(sys.argv[3]) or int(f[0]) > int(sys.argv[4]):
        continue
    try:
        cpus.append(int(f[2].rstrip("m")))
        mems.append(int(re.sub(r"[^0-9]", "", f[3])))
    except ValueError:
        pass
if not cpus:
    print("0 0 0 (no samples: metrics-server missing?)")
else:
    print(max(cpus), round(sum(cpus) / len(cpus)), max(mems))
' "$1" "$2" "${3:-0}" "${4:-99999999999}"
}

# quantiles <file with one number per line>: "n min p50 p90 p99 max".
quantiles() {
  python3 -c '
import sys
v = sorted(float(x) for x in open(sys.argv[1]) if x.strip())
if not v:
    print("0 - - - - -")
else:
    q = lambda p: v[min(len(v) - 1, int(p * len(v)))]
    print(len(v), v[0], q(0.5), q(0.9), q(0.99), v[-1])
' "$1"
}
