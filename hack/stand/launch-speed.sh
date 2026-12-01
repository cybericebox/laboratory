#!/usr/bin/env bash
# Stand check 4: how fast a burst of labs comes up. NOT RUN: written on a machine without a Linux node.
#
# Creates K labs at once (D container devices each, a tiny image) in one LabGroup (no VPN pod, no gateway pod) and records, per phase:
#   - the time from the single "kubectl apply" to the last lab Ready, and per lab (create -> Ready condition, p50/p90/p99/max);
#   - per device: queue wait (queuedAt -> dispatchedAt) and start (dispatchedAt -> startedAt), from the scheduler's status of each Device;
#   - pods in flight (Devices in scheduling state Starting, polled every --poll s) against the window (SCHEDULER_MAX_PODS of the operator config), and,
#     when operator.metrics.enabled, laboratory_scheduler_slots_used / slots_max / queued_pods every 5 s (port-forward to the operator pod :8080);
#   - the prepull barrier: every ImagePull the scheduler makes, how long until every node says done (the node-agent's own entry timestamps are kept);
#   - the controllers: reconcile counts and mean reconcile time of the lab, device, connection and labgroup controllers during the phase
#     (controller_runtime_reconcile_total and _time_seconds), the queue depth, and laboratory_device_launch_stage_seconds by stage;
#   - with GROUP_RECONCILE_WORKERS (PR labgroup-speed) in the operator ConfigMap, the number of workers is recorded next to it.
# Phases (--phases, default cold,zotwarm,warm) use the SAME image so one image goes through three states:
#   cold     the image is on no node and not in the registry cache (zot): use an image nobody pulled yet (a fresh tag of a small image) for --image;
#   zotwarm  the cache holds it but the nodes do not: needs --evict-cmd, a command run as "<cmd> <node> <image>" that removes the image from the node
#            (for example one that does kubectl debug node/<node> ... crictl rmi); without it this phase is skipped with an INFO line;
#   warm     the nodes hold it (the previous phase pulled it onto the nodes that ran pods; run --prewarm first to put it on all lab nodes).
# The registry cache cannot be switched off on a cluster with lab nodes (the chart refuses registry.cache.enabled=false with nodeAgent.enabled), so
# "cache on/off" is the cold versus the zotwarm phase. To compare scheduler.maxPods or operator.workers.* run the script again after a helm upgrade and
# give --label.
#
# Needs: kubectl, python3, curl; operator.metrics.enabled=true for the metric parts (not required); a tenant. It may run from any machine with kubectl.
# It deletes its labs after each phase and its group at the end (trap).
#
#   hack/stand/launch-speed.sh [--labs 20] [--devices 2] [--image registry.k8s.io/pause:3.10] [--phases cold,zotwarm,warm] [--evict-cmd CMD]
#       [--prewarm] [--label baseline] [--tenant T] [--timeout 900] [--poll 2] [--operator-ns laboratory-system] [--cpu 50m] [--memory 32Mi]
#       [--out DIR] [--keep] [--dry-run] [--context CTX]
#   Exit 0 = ran, 1 = a FAIL (a phase did not finish), 2 = could not run.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"

TENANT=${TENANT:-}
LABS=${LABS:-20}
DEVICES=${DEVICES:-2}
IMAGE=${IMAGE:-registry.k8s.io/pause:3.10}
PHASES=${PHASES:-cold,zotwarm,warm}
EVICT_CMD=${EVICT_CMD:-}
PREWARM=0
LABEL=${LABEL:-baseline}
TIMEOUT=${TIMEOUT:-900}
POLL=${POLL:-2}
CPU=${CPU:-50m}
MEMORY=${MEMORY:-32Mi}
OPERATOR_NS=${OPERATOR_NS:-laboratory-system}
RUN_ID=${RUN_ID:-$(date +%m%d%H%M%S)}
while [ $# -gt 0 ]; do
  case $1 in
    --labs) LABS=$2; shift 2 ;;
    --devices) DEVICES=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --phases) PHASES=$2; shift 2 ;;
    --evict-cmd) EVICT_CMD=$2; shift 2 ;;
    --prewarm) PREWARM=1; shift ;;
    --label) LABEL=$2; shift 2 ;;
    --tenant) TENANT=$2; shift 2 ;;
    --timeout) TIMEOUT=$2; shift 2 ;;
    --poll) POLL=$2; shift 2 ;;
    --cpu) CPU=$2; shift 2 ;;
    --memory) MEMORY=$2; shift 2 ;;
    --operator-ns) OPERATOR_NS=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --context) KUBE_CONTEXT=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) stand_usage "$0"; exit 0 ;;
    *) die "unknown flag $1 (see --help)" ;;
  esac
done
GROUP="stand-launch-$RUN_ID"
PHASE_LIST=$(echo "$PHASES" | tr ',' ' ')
stand_out_init "launch-$LABEL"

labs_manifest() { # <namespace> <phase>: LABS labs of DEVICES devices
  local ns=$1 ph=$2 i=1 d
  while [ "$i" -le "$LABS" ]; do
    cat <<EOF
---
apiVersion: $LAB_API/v1alpha1
kind: Lab
metadata:
  name: $ph-$i
  namespace: $ns
  labels:
    $TENANT_LABEL: $TENANT
    cybericebox.com/stand-check: "$RUN_ID"
spec:
  devices:
EOF
    d=1
    while [ "$d" -le "$DEVICES" ]; do
      cat <<EOF
    - name: d$d
      type: container
      image: $IMAGE
      resources: {cpuRequest: $CPU, memoryRequest: $MEMORY}
EOF
      d=$((d + 1))
    done
    i=$((i + 1))
  done
}

if [ "$DRY_RUN" = 1 ]; then
  step "dry run: what would happen"
  echo "label $LABEL, $LABS labs x $DEVICES devices ($((LABS * DEVICES)) pods per phase), image $IMAGE, phases $PHASE_LIST, evict command '${EVICT_CMD:-none}', prewarm $PREWARM, out $OUT"
  echo "1. read SCHEDULER_MAX_PODS and the worker counts from the laboratory-config ConfigMap of $OPERATOR_NS; port-forward the operator metrics port if enabled"
  echo "2. create LabGroup $GROUP (no VPN, no gateway)"
  echo "3. per phase: [evict the image from the nodes], apply all labs in ONE kubectl apply, poll every $POLL s: Ready labs, Devices Starting, ImagePulls, metrics"
  echo "4. delete the labs and wait until their pods are gone; next phase"
  echo "5. results.md with a row per phase; the group is deleted on exit"
  step "manifests (two labs)"
  LABS=2 TENANT=${TENANT:-TENANT} labs_manifest "<group namespace>" cold
  exit 0
fi

need kubectl python3 curl
stand_trap
stand_tenant
mkdir -p "$OUT/metrics"

step "0. configuration read from the cluster"
cm() { kc -n "$OPERATOR_NS" get configmap laboratory-config -o "jsonpath={.data.$1}" 2>/dev/null || true; }
MAX_PODS=$(cm SCHEDULER_MAX_PODS)
{
  echo "SCHEDULER_MAX_PODS=${MAX_PODS:-unknown}"
  for v in LAB_RECONCILE_WORKERS GROUP_RECONCILE_WORKERS DEVICE_RECONCILE_WORKERS CONNECTION_RECONCILE_WORKERS SCHEDULER_PREPULL SCHEDULER_PREPULL_TIMEOUT; do echo "$v=$(cm "$v")"; done
} | tee "$OUT/config.txt" | while read -r l; do info "$l"; done
OP_POD=$(kc -n "$OPERATOR_NS" get pods -l app=laboratory-controller-manager -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
[ -n "$OP_POD" ] || OP_POD=$(kc -n "$OPERATOR_NS" get pods -o name | sed -n 's|pod/||p' | grep controller-manager | head -1 || true)
METRICS=0
if [ -n "$OP_POD" ]; then
  kc -n "$OPERATOR_NS" port-forward "pod/$OP_POD" 18080:8080 >/dev/null 2>&1 &
  at_exit "kill $! >/dev/null 2>&1"
  if wait_until 15 1 curl -sf -o /dev/null http://127.0.0.1:18080/metrics; then METRICS=1; info "operator metrics reachable through $OP_POD"; fi
fi
[ "$METRICS" = 1 ] || info "operator metrics not reachable (set operator.metrics.enabled=true): slots and reconcile numbers will be missing"
LAB_NODES=$(node_agent_nodes | paste -sd' ' -)
info "lab nodes: $LAB_NODES"

step "1. group"
lab_group_manifest "$GROUP" false | apply_manifest group
wait_until 180 3 test -n "$(group_namespace "$GROUP")" || die "group $GROUP has no namespace after 180 s"
NS=$(group_namespace "$GROUP")

scrape_ops() { # <file>: the interesting lines of the operator metrics, with the epoch in front
  local ts
  ts=$(date +%s)
  curl -sf http://127.0.0.1:18080/metrics 2>/dev/null |
    grep -E '^(laboratory_scheduler_(slots_used|slots_max|queued_pods|queued_objects|prepull_in_progress|dispatched_pods_total)|controller_runtime_reconcile_total|controller_runtime_reconcile_time_seconds_(sum|count)|workqueue_depth|laboratory_device_launch_stage_seconds_(sum|count)|laboratory_lab_ready_seconds_(sum|count)|laboratory_scheduler_prepull_wait_seconds_(sum|count))' |
    sed "s/^/$ts /" >>"$1" || true
}

observe() { # <phase dir>: one poll: ready labs, Starting devices, ImagePulls; appends to timeline.tsv and ip.tsv; prints "<ready> <starting>"
  local pdir=$1 ts
  ts=$(date +%s)
  kc -n "$NS" get "labs.$LAB_API" -o json >"$pdir/labs.json" 2>/dev/null || true
  kc -n "$NS" get "devices.$LAB_API" -o json >"$pdir/devices.json" 2>/dev/null || true
  kc get "imagepulls.$LAB_API" -o json >"$pdir/imagepulls.json" 2>/dev/null || echo '{"items":[]}' >"$pdir/imagepulls.json"
  python3 - "$ts" "$pdir" <<'PY'
import json, sys
ts, pdir = sys.argv[1], sys.argv[2]
def load(n):
    try:
        return json.load(open("%s/%s.json" % (pdir, n)))["items"]
    except Exception:
        return []
labs, devs, ips = load("labs"), load("devices"), load("imagepulls")
ready = sum(1 for l in labs if l.get("status", {}).get("phase") == "Ready")
starting = sum(1 for d in devs if d.get("status", {}).get("scheduling", {}).get("state") == "Starting")
queued = sum(1 for d in devs if d.get("status", {}).get("scheduling", {}).get("state") == "Queued")
with open(pdir + "/timeline.tsv", "a") as f:
    f.write("%s\t%d\t%d\t%d\t%d\n" % (ts, len(labs), ready, starting, queued))
with open(pdir + "/ip.tsv", "a") as f:
    for i in ips:
        nodes = i.get("status", {}).get("nodes", {})
        done = sum(1 for n in nodes.values() if n.get("done"))
        f.write("%s\t%s\t%s\t%d\t%d\t%d\n" % (ts, i["metadata"]["name"], i["metadata"]["creationTimestamp"], done, len(nodes), len(i.get("spec", {}).get("nodes", [])) or len(nodes)))
print(ready, starting)
PY
}

report_phase() { # <phase> <pdir> <t0> <t_last_ready> <ready>
  python3 - "$@" "$MAX_PODS" "$LABS" "$DEVICES" <<'PY' | tee -a "$OUT/results-rows.md"
import json, sys, datetime, collections
ph, pdir, t0, t1, ready, maxpods, labs, devs = sys.argv[1:9]
def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
def q(v, p):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(p * len(v)))], 1) if v else None
def summ(v):
    return "n=%d p50=%s p90=%s p99=%s max=%s" % (len(v), q(v, .5), q(v, .9), q(v, .99), q(v, 1.0)) if v else "no data"
L = json.load(open(pdir + "/labs.json"))["items"]
D = json.load(open(pdir + "/devices.json"))["items"]
lab_ready = []
for l in L:
    for c in l.get("status", {}).get("conditions", []):
        if c["type"] == "Ready" and c["status"] == "True":
            lab_ready.append(ts(c["lastTransitionTime"]) - ts(l["metadata"]["creationTimestamp"]))
qw, st = [], []
for d in D:
    s = d.get("status", {}).get("scheduling", {})
    if s.get("queuedAt") and s.get("dispatchedAt"):
        qw.append(ts(s["dispatchedAt"]) - ts(s["queuedAt"]))
    if s.get("dispatchedAt") and s.get("startedAt"):
        st.append(ts(s["startedAt"]) - ts(s["dispatchedAt"]))
tl = [l.split("\t") for l in open(pdir + "/timeline.tsv")]
peak_start = max([int(r[3]) for r in tl] or [0])
peak_queued = max([int(r[4]) for r in tl] or [0])
# prepull: per ImagePull the first poll where every node was done, minus its creation
first, done_at = {}, {}
for line in open(pdir + "/ip.tsv"):
    t, name, created, done, total, want = line.rstrip("\n").split("\t")
    first.setdefault(name, ts(created))
    if int(done) >= max(int(total), 1) and name not in done_at:
        done_at[name] = int(t) - first[name]
pull = list(done_at.values())
print("\n### Phase %s\n" % ph)
print("| Value | Result |\n|---|---|")
print("| labs / devices per lab / pods | %s / %s / %d |" % (labs, devs, int(labs) * int(devs)))
print("| labs Ready | %s of %s |" % (ready, labs))
print("| apply -> last lab Ready (s) | %d |" % (int(t1) - int(t0)))
print("| lab create -> Ready condition (s) | %s |" % summ(lab_ready))
print("| device queue wait (s) | %s |" % summ(qw))
print("| device dispatched -> started (s) | %s |" % summ(st))
print("| peak pods Starting seen by polling vs window SCHEDULER_MAX_PODS | %d vs %s |" % (peak_start, maxpods))
print("| peak Queued devices | %d |" % peak_queued)
print("| prepull barriers seen (create -> all nodes done, s, poll resolution) | %s |" % (summ(pull) if pull else "none seen (the image was already everywhere, or too fast to poll)"))
try:
    rows = [l.split() for l in open(pdir + "/metrics.tsv")]
except OSError:
    rows = []
if rows:
    def series(prefix):
        out = collections.defaultdict(list)
        for r in rows:
            if r[1].startswith(prefix):
                out[r[1]].append((int(r[0]), float(r[2])))
        return out
    for name in ("laboratory_scheduler_slots_used", "laboratory_scheduler_slots_max", "laboratory_scheduler_queued_pods"):
        s = series(name)
        v = [x[1] for k in s for x in s[k] if k == name]
        if v:
            print("| %s (peak) | %d |" % (name, max(v)))
    tot, cnt = {}, {}
    for k, pts in series("controller_runtime_reconcile_total").items():
        tot[k] = pts[-1][1] - pts[0][1]
    for k in sorted(tot):
        if any(c in k for c in ('controller="lab"', 'controller="device"', 'controller="connection"', 'controller="labgroup"')):
            print("| %s | +%d |" % (k.replace("controller_runtime_reconcile_total", "reconciles"), tot[k]))
    sums, counts = series("controller_runtime_reconcile_time_seconds_sum"), series("controller_runtime_reconcile_time_seconds_count")
    for k in sorted(sums):
        c = k.replace("_sum", "_count")
        if c in counts and any(x in k for x in ('controller="lab"', 'controller="device"', 'controller="connection"', 'controller="labgroup"')):
            ds, dc = sums[k][-1][1] - sums[k][0][1], counts[c][-1][1] - counts[c][0][1]
            if dc > 0:
                print("| mean reconcile time %s | %.3f s over %d |" % (k.split("{")[1].rstrip("}"), ds / dc, dc))
    for k, pts in sorted(series("laboratory_device_launch_stage_seconds_sum").items()):
        c = k.replace("_sum", "_count")
        cs = series("laboratory_device_launch_stage_seconds_count").get(c, [])
        if cs and cs[-1][1] - cs[0][1] > 0:
            print("| launch stage %s mean | %.2f s |" % (k.split("{")[1].rstrip("}"), (pts[-1][1] - pts[0][1]) / (cs[-1][1] - cs[0][1])))
else:
    print("| operator metrics | not collected |")
PY
}

run_phase() { # <phase>
  local ph=$1 pdir="$OUT/$1" t0 tl ready=0 starting=0 last_ready_t k=0 node
  mkdir -p "$pdir"
  : >"$pdir/timeline.tsv"; : >"$pdir/ip.tsv"; : >"$pdir/metrics.tsv"
  step "phase $ph"
  if [ "$ph" = zotwarm ]; then
    if [ -z "$EVICT_CMD" ]; then info "phase zotwarm skipped: no --evict-cmd (a command '<cmd> <node> <image>' that removes the image from a node)"; return 0; fi
    for node in $LAB_NODES; do $EVICT_CMD "$node" "$IMAGE" >"$pdir/evict-$node.txt" 2>&1 || info "evict command failed on $node (see $pdir/evict-$node.txt)"; done
  fi
  if [ "$ph" = warm ] && [ "$PREWARM" = 1 ]; then
    info "--prewarm: an ImagePull of the image on every lab node, as the scheduler does it"
    cat <<EOF | kc apply -f - >/dev/null
apiVersion: $LAB_API/v1alpha1
kind: ImagePull
metadata:
  name: stand-$RUN_ID
  labels: {cybericebox.com/stand-check: "$RUN_ID"}
spec:
  images: ["$IMAGE"]
  nodes: [$(echo "$LAB_NODES" | sed 's/ /, /g')]
  tenant: $TENANT
EOF
    at_exit "kc delete imagepulls.$LAB_API stand-$RUN_ID --ignore-not-found >/dev/null 2>&1"
    prewarm_done() { [ "$(kc get "imagepulls.$LAB_API" "stand-$RUN_ID" -o json | python3 -c 'import json,sys; n = json.load(sys.stdin).get("status", {}).get("nodes", {}); print(len(n) and all(x.get("done") for x in n.values()))')" = True ]; }
    wait_until 600 3 prewarm_done && pass "prewarm: every node holds the image" || fail "prewarm did not finish in 600 s"
  fi
  labs_manifest "$NS" "$ph" >"$OUT/manifests/labs-$ph.yaml"
  [ "$METRICS" = 1 ] && scrape_ops "$pdir/metrics.tsv"
  t0=$(date +%s)
  kc apply -f "$OUT/manifests/labs-$ph.yaml" >/dev/null
  last_ready_t=$t0
  while :; do
    read -r ready starting <<<"$(observe "$pdir")"
    [ "$ready" -gt 0 ] && last_ready_t=$(date +%s)
    k=$((k + 1))
    if [ "$METRICS" = 1 ] && [ $((k % 3)) = 0 ]; then scrape_ops "$pdir/metrics.tsv"; fi
    [ "$ready" -ge "$LABS" ] && break
    if [ $(($(date +%s) - t0)) -ge "$TIMEOUT" ]; then break; fi
    sleep "$POLL"
  done
  tl=$(date +%s)
  [ "$METRICS" = 1 ] && scrape_ops "$pdir/metrics.tsv"
  if [ "$ready" -ge "$LABS" ]; then pass "phase $ph: $LABS labs Ready in $((tl - t0)) s"; else fail "phase $ph: only $ready of $LABS labs Ready after $TIMEOUT s ($starting devices still Starting)"; fi
  report_phase "$ph" "$pdir" "$t0" "$last_ready_t" "$ready" >/dev/null
  info "phase $ph done; the table is in $OUT/results.md"
  kc delete -f "$OUT/manifests/labs-$ph.yaml" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  no_pods() { [ -z "$(kc -n "$NS" get pods -o name 2>/dev/null)" ]; }
  wait_until 300 3 no_pods || info "pods of phase $ph still present after 300 s; the next phase starts anyway"
}

: >"$OUT/results-rows.md"
for ph in $PHASE_LIST; do run_phase "$ph"; done
{
  echo "# Launch speed, label $LABEL, run $RUN_ID (a measurement, not committed)"
  echo
  echo "Window SCHEDULER_MAX_PODS=${MAX_PODS:-unknown}; configuration in config.txt. Lab nodes: $LAB_NODES."
  cat "$OUT/results-rows.md"
} >"$OUT/results.md"
cat "$OUT/results.md"
stand_finish
