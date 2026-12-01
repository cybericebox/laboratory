#!/usr/bin/env bash
# Stand check 5: how long a NEW lab node takes to join, step by step. NOT RUN: written on a machine without a Linux node.
#
# Triggers exactly one scale-up of the lab worker groups (or --nodes N) with a pod that only fits a new lab node, and records when each step happened:
#   trigger (the pod is created) -> Cluster Autoscaler TriggeredScaleUp -> Node object created -> kubelet client CSR created and approved (by the
#   node-lifecycle Deployment, older clusters: the node-cleanup CronJob) -> node Ready -> pool label node-restriction.kubernetes.io/cib-pool=lab
#   (granted by the same component) -> label laboratory.cybericebox.com/node-agent-ready=true (the node-agent) -> startup taint
#   cybericebox.com/node-starting removed (the node-agent) -> every DaemonSet pod on the node Ready (cilium, node-agent with its ovs container, ...)
#   -> the trigger pod scheduled and Running.
# The result is the node join time of THIS cluster: AWS (about 2-3 minutes expected) and GCP (slower) differ, so run it on each. The number sets
# capacity.placeholders.lead (how far ahead the reservation placeholders must be made) for that cluster.
#
# The trigger pod: namespace --namespace (default "default"), image registry.k8s.io/pause:3.10, the node selector of every lab pod
# (cib-pool=lab and node-agent-ready=true, as in the chart's laboratory.labNodeSelector), tolerations copied from a current lab node (its taints
# but the startup taint) or given with --toleration, priority 0 (Cluster Autoscaler ignores pods below its cutoff, -10), and a CPU request of the
# free room of the biggest current lab node plus --margin (default 250m), so it cannot be placed on any node that exists and does fit a new one.
# With --nodes N the pods repel each other (required anti-affinity), so N nodes are asked for.
#
# Timestamps: the API's own times where there are some (creationTimestamp, event time, CSR condition, node Ready transition, pod conditions); the
# pool label, the node-agent-ready label and the startup taint have none, so they are the time the poll first saw the change (resolution --poll).
# Polled times are shifted by the offset between the pod's creationTimestamp and the local clock, so the steps share one clock.
# Delta = time since the previous step of the same node.
#
# Needs: kubectl, python3, openssl; permission to create pods and read nodes, pods, events and CSRs. May run from any machine with kubectl.
# Cleanup: the trigger pods are deleted on exit. The new node is NOT removed: Cluster Autoscaler scales it down by itself after
# scale-down-unneeded-time (10 minutes) once nothing runs on it.
#
#   hack/stand/node-join-timing.sh [--nodes 1] [--cpu 3500m] [--memory 128Mi] [--margin 250m] [--toleration key[=value]:Effect]...
#       [--namespace default] [--priority-class NAME] [--startup-taint cybericebox.com/node-starting] [--timeout 1200] [--poll 5]
#       [--label NAME] [--out DIR] [--keep] [--dry-run] [--context CTX]
#   --cpu/--memory skip the sizing from the current nodes (needed when no lab node exists, together with --toleration).
#   Exit 0 = every node joined and its trigger pod ran, 1 = a FAIL (timeout), 2 = could not run.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"

NODES=${NODES:-1}
CPU=${CPU:-}
MEMORY=${MEMORY:-128Mi}
MARGIN=${MARGIN:-250m}
NAMESPACE=${NAMESPACE:-default}
PRIORITY_CLASS=${PRIORITY_CLASS:-}
STARTUP_TAINT=${STARTUP_TAINT:-cybericebox.com/node-starting}
TIMEOUT=${TIMEOUT:-1200}
POLL=${POLL:-5}
LABEL=${LABEL:-join}
POOL_KEY="node-restriction.kubernetes.io/cib-pool"
READY_KEY="laboratory.cybericebox.com/node-agent-ready"
RUN_ID=${RUN_ID:-$(date +%m%d%H%M%S)}
TOLERATIONS=()
while [ $# -gt 0 ]; do
  case $1 in
    --nodes) NODES=$2; shift 2 ;;
    --cpu) CPU=$2; shift 2 ;;
    --memory) MEMORY=$2; shift 2 ;;
    --margin) MARGIN=$2; shift 2 ;;
    --toleration) TOLERATIONS+=("$2"); shift 2 ;;
    --namespace) NAMESPACE=$2; shift 2 ;;
    --priority-class) PRIORITY_CLASS=$2; shift 2 ;;
    --startup-taint) STARTUP_TAINT=$2; shift 2 ;;
    --timeout) TIMEOUT=$2; shift 2 ;;
    --poll) POLL=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --context) KUBE_CONTEXT=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) stand_usage "$0"; exit 0 ;;
    *) die "unknown flag $1 (see --help)" ;;
  esac
done
case $NODES in '' | *[!0-9]* | 0) die "--nodes must be a positive number" ;; esac
stand_out_init "node-join-$LABEL"

# sizing: reads "kubectl get nodes,pods -A -o json" and prints "<max free cpu m> <max allocatable cpu m> <tolerations json>" for the current lab nodes.
sizing() {
  python3 -c '
import json, sys
def cpu(q):
    q = str(q)
    return int(q[:-1]) if q.endswith("m") else int(float(q) * 1000)
data = json.load(sys.stdin)
pool, ready, startup = sys.argv[1], sys.argv[2], sys.argv[3]
nodes, used = {}, {}
for it in data["items"]:
    if it["kind"] == "Node":
        lab = it["metadata"].get("labels", {})
        if lab.get(pool) == "lab" and lab.get(ready) == "true":
            nodes[it["metadata"]["name"]] = it
    elif it["kind"] == "Pod":
        if it.get("status", {}).get("phase") in ("Succeeded", "Failed"):
            continue
        n = it["spec"].get("nodeName")
        if n:
            used[n] = used.get(n, 0) + sum(cpu(c.get("resources", {}).get("requests", {}).get("cpu", "0")) for c in it["spec"]["containers"])
if not nodes:
    print("none none []")
    sys.exit(0)
free = max(cpu(n["status"]["allocatable"]["cpu"]) - used.get(name, 0) for name, n in nodes.items())
alloc = max(cpu(n["status"]["allocatable"]["cpu"]) for n in nodes.values())
tol, seen = [], set()
for n in nodes.values():
    for t in n["spec"].get("taints", []) or []:
        k = (t["key"], t.get("value", ""), t["effect"])
        if t["key"] == startup or k in seen or t["effect"] == "PreferNoSchedule":
            continue
        seen.add(k)
        e = {"key": t["key"], "effect": t["effect"]}
        if t.get("value"):
            e.update({"operator": "Equal", "value": t["value"]})
        else:
            e["operator"] = "Exists"
        tol.append(e)
print(free, alloc, json.dumps(tol, separators=(",", ":")))
' "$POOL_KEY" "$READY_KEY" "$STARTUP_TAINT"
}

# toleration_json <key[=value]:Effect>: one toleration as JSON.
toleration_json() {
  local spec=$1 kv effect key value
  kv=${spec%:*}
  effect=${spec##*:}
  [ "$kv" != "$spec" ] || die "--toleration needs key[=value]:Effect, got $spec"
  key=${kv%%=*}
  if [ "$kv" = "$key" ]; then
    printf '{"key":"%s","operator":"Exists","effect":"%s"}' "$key" "$effect"
  else
    value=${kv#*=}
    printf '{"key":"%s","operator":"Equal","value":"%s","effect":"%s"}' "$key" "$value" "$effect"
  fi
}

# pods_manifest <cpu> <tolerations json>: NODES pods that repel each other.
pods_manifest() {
  local cpu=$1 tol=$2 i=1
  while [ "$i" -le "$NODES" ]; do
    cat <<EOF
---
apiVersion: v1
kind: Pod
metadata:
  name: node-join-$RUN_ID-$i
  namespace: $NAMESPACE
  labels:
    app: node-join-timing
    cybericebox.com/stand-check: "$RUN_ID"
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
EOF
    if [ -n "$PRIORITY_CLASS" ]; then echo "  priorityClassName: $PRIORITY_CLASS"; fi
    cat <<EOF
  nodeSelector:
    $POOL_KEY: lab
    $READY_KEY: "true"
  tolerations: $tol
  affinity:
    podAntiAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        - topologyKey: kubernetes.io/hostname
          labelSelector:
            matchLabels: {cybericebox.com/stand-check: "$RUN_ID"}
  containers:
    - name: pause
      image: registry.k8s.io/pause:3.10
      resources:
        requests: {cpu: $cpu, memory: $MEMORY}
        limits: {memory: $MEMORY}
EOF
    i=$((i + 1))
  done
}

if [ "$DRY_RUN" = 1 ]; then
  step "dry run: what would happen"
  echo "label $LABEL, $NODES new node(s), namespace $NAMESPACE, memory $MEMORY, margin $MARGIN, timeout $TIMEOUT s, poll $POLL s, out $OUT"
  echo "1. read the lab nodes (labels $POOL_KEY=lab, $READY_KEY=true): free CPU of the biggest one, their taints (as tolerations, without $STARTUP_TAINT)"
  echo "2. note the nodes that exist now; create $NODES pod(s) that request that free CPU plus $MARGIN (they fit no current node, so Cluster Autoscaler adds $NODES)"
  echo "3. poll every $POLL s: the TriggeredScaleUp event, the new Node, its CSRs, Ready, the pool label, $READY_KEY, the startup taint, its DaemonSet pods, the trigger pod"
  echo "4. print the steps with deltas, write node-join.json and node-join.csv, delete the trigger pods (the nodes scale down by themselves after about 10 minutes)"
  step "manifest (cpu and tolerations are read from the cluster at run time)"
  pods_manifest "<free CPU of the biggest lab node + $MARGIN>" '[<taints of the lab nodes as tolerations>]'
  exit 0
fi

need kubectl python3 openssl
stand_trap

step "0. size the trigger pod"
NODES_JSON=$(kc get nodes,pods -A -o json)
read -r FREE ALLOC TOL_JSON < <(printf '%s' "$NODES_JSON" | sizing)
if [ "$FREE" = none ] && [ -z "$CPU" ]; then die "no lab node is labelled $POOL_KEY=lab and $READY_KEY=true: pass --cpu and --toleration"; fi
if [ "${#TOLERATIONS[@]}" -gt 0 ]; then
  TOL_JSON="[$(for t in "${TOLERATIONS[@]}"; do toleration_json "$t"; done | paste -sd, -)]"
elif [ "$FREE" = none ]; then
  TOL_JSON="[]"
fi
if [ -z "$CPU" ]; then
  CPU="$(($(cpu_millicores "$MARGIN") + FREE))m"
  info "biggest free room on a lab node: ${FREE}m of ${ALLOC}m allocatable; trigger pod requests $CPU"
  if [ $((FREE + $(cpu_millicores "$MARGIN"))) -gt $((ALLOC * 9 / 10)) ]; then
    die "the room left on the lab nodes is almost a whole node (${FREE}m free of ${ALLOC}m): a pod of $CPU might not fit a new node either; pass --cpu"
  fi
else
  info "trigger pod requests $CPU (given)"
fi
info "tolerations: $TOL_JSON"
kc get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' >"$OUT/nodes-before.txt"
info "$(wc -l <"$OUT/nodes-before.txt" | tr -d ' ') nodes exist before the trigger"

step "1. trigger"
T_BEFORE=$(now_ms)
# a here-string, not a pipe: the cleanup registered by apply_manifest must stay in this shell
apply_manifest "node-join-$RUN_ID" <<<"$(pods_manifest "$CPU" "$TOL_JSON")"
T_AFTER=$(now_ms)
info "applied $NODES pod(s) node-join-$RUN_ID-* in $NAMESPACE"

step "2. poll (timeout $TIMEOUT s)"
KUBECTL=kubectl
if [ -n "$KUBE_CONTEXT" ]; then KUBECTL="kubectl --context $KUBE_CONTEXT"; fi
export KUBECTL NAMESPACE RUN_ID NODES TIMEOUT POLL OUT T_BEFORE T_AFTER POOL_KEY READY_KEY STARTUP_TAINT
if python3 - <<'PY' | tee -a "$OUT/summary.txt"
import base64, csv, datetime, json, os, shlex, subprocess, sys, time

E = os.environ
KUBECTL = shlex.split(E["KUBECTL"])
NS, RUN, NODES = E["NAMESPACE"], E["RUN_ID"], int(E["NODES"])
TIMEOUT, POLL, OUT = float(E["TIMEOUT"]), float(E["POLL"]), E["OUT"]
POOL_KEY, READY_KEY, STARTUP = E["POOL_KEY"], E["READY_KEY"], E["STARTUP_TAINT"]
LOCAL_APPLY = (int(E["T_BEFORE"]) + int(E["T_AFTER"])) / 2000.0
BEFORE = set(open(os.path.join(OUT, "nodes-before.txt")).read().split())


def kube(*args):
    r = subprocess.run(KUBECTL + list(args), capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


def ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() if s else None


def cond(obj, typ):
    for c in obj.get("status", {}).get("conditions", []) or []:
        if c.get("type") == typ and c.get("status") == "True":
            return ts(c.get("lastTransitionTime") or c.get("lastUpdateTime"))
    return None


class Node:
    def __init__(self, name):
        self.name = name
        self.steps = {}  # label -> (epoch, source)
        self.taint_seen = False
        self.ds_complete = False
        self.pod = None

    def note(self, label, t, source="api"):
        if t is not None and label not in self.steps:
            self.steps[label] = (t, source)


nodes = {}
csr_owner = {}  # csr name -> node name or ""
state = {"scaleup": None, "t0": None, "offset": None, "done": False}


def csr_node(c):
    name = c["metadata"]["name"]
    if name in csr_owner:
        return csr_owner[name]
    user = c["spec"].get("username", "")
    owner = ""
    if user.startswith("system:node:"):
        owner = user[len("system:node:"):]
    else:
        try:
            pem = base64.b64decode(c["spec"]["request"])
            r = subprocess.run(["openssl", "req", "-noout", "-subject", "-nameopt", "compat"], input=pem, capture_output=True)
            out = r.stdout.decode()
            if "system:node:" in out:
                owner = out.split("system:node:")[1].split("/")[0].split(",")[0].strip()
        except Exception:
            owner = ""
    csr_owner[name] = owner
    return owner


def poll():
    now_local = time.time()
    pods = kube("get", "pods", "-n", NS, "-l", "cybericebox.com/stand-check=" + RUN, "-o", "json")
    if not pods or len(pods["items"]) < NODES:
        return
    if state["t0"] is None:
        state["t0"] = min(ts(p["metadata"]["creationTimestamp"]) for p in pods["items"])
        state["offset"] = state["t0"] + 0.5 - LOCAL_APPLY
    t0, obs = state["t0"], now_local + state["offset"]  # obs: a polled time on the cluster's clock
    ev = kube("get", "events", "-n", NS, "--field-selector", "reason=TriggeredScaleUp", "-o", "json")
    names = {p["metadata"]["name"] for p in pods["items"]}
    for e in (ev or {}).get("items", []):
        if e["involvedObject"].get("name") in names:
            t = ts(e.get("eventTime") or e.get("lastTimestamp") or e.get("firstTimestamp") or e["metadata"]["creationTimestamp"])
            if state["scaleup"] is None or t < state["scaleup"]:
                state["scaleup"] = t
    for it in (kube("get", "nodes", "-o", "json") or {}).get("items", []):
        n = it["metadata"]["name"]
        if n in BEFORE or ts(it["metadata"]["creationTimestamp"]) < t0 - 1:
            continue
        nd = nodes.setdefault(n, Node(n))
        nd.note("Node object created", ts(it["metadata"]["creationTimestamp"]))
        nd.note("node Ready", cond(it, "Ready"))
        lab = it["metadata"].get("labels", {})
        if lab.get(POOL_KEY) == "lab":
            nd.note("pool label " + POOL_KEY + "=lab", obs, "polled")
        if lab.get(READY_KEY) == "true":
            nd.note("label " + READY_KEY + "=true", obs, "polled")
        if any(t["key"] == STARTUP for t in it["spec"].get("taints", []) or []):
            nd.taint_seen = True
        elif nd.taint_seen or lab.get(READY_KEY) == "true":
            nd.note("startup taint " + STARTUP + " removed", obs, "polled")
    for c in (kube("get", "csr", "-o", "json") or {}).get("items", []):
        if ts(c["metadata"]["creationTimestamp"]) < t0 - 1:
            continue
        owner = csr_node(c)
        if owner not in nodes:
            continue
        kind = "serving" if "serving" in c["spec"].get("signerName", "") else "client"
        nodes[owner].note("CSR (kubelet " + kind + ") created", ts(c["metadata"]["creationTimestamp"]))
        nodes[owner].note("CSR (kubelet " + kind + ") approved", cond(c, "Approved"))
    by_node = {p["spec"].get("nodeName"): p for p in pods["items"] if p["spec"].get("nodeName")}
    for nd in nodes.values():
        r = kube("get", "pods", "-A", "--field-selector", "spec.nodeName=" + nd.name, "-o", "json")
        ds_ok, ds_n = True, 0
        for p in (r or {}).get("items", []):
            owners = [o for o in p["metadata"].get("ownerReferences", []) or [] if o.get("kind") == "DaemonSet"]
            if not owners:
                continue
            ds_n += 1
            t = cond(p, "Ready")
            if t is None:
                ds_ok = False
            else:
                nd.note("DaemonSet pod Ready: " + owners[0]["name"], t)
        nd.ds_complete = ds_ok and ds_n > 0
        q = by_node.get(nd.name)
        if q:
            nd.note("trigger pod scheduled", cond(q, "PodScheduled"))
            nd.note("trigger pod Running (Ready)", cond(q, "Ready"))
    state["done"] = len(nodes) >= NODES and all(
        nd.ds_complete and "trigger pod Running (Ready)" in nd.steps for nd in nodes.values()
    )


print("polling every %gs for %d new node(s)" % (POLL, NODES), flush=True)
deadline = time.time() + TIMEOUT
while time.time() < deadline:
    poll()
    if state["done"]:
        poll()  # one more pass for DaemonSet pods that appeared last
        break
    time.sleep(POLL)

t0, offset, scaleup, done = state["t0"], state["offset"], state["scaleup"], state["done"]
if t0 is None:
    print("FAIL  the trigger pods were never listed")
    sys.exit(1)

rows, result = [], {"run_id": RUN, "offset_s": round(offset, 2), "nodes": [], "timed_out": not done}
print()
print("clock offset applied to polled steps: %+.1fs (cluster clock minus local clock)" % offset)
for nd in sorted(nodes.values(), key=lambda x: x.name):
    steps = [("trigger (trigger pod created)", t0, "api")]
    if scaleup is not None:
        steps.append(("Cluster Autoscaler TriggeredScaleUp", scaleup, "api"))
    steps += [(k, v[0], v[1]) for k, v in nd.steps.items()]
    steps.sort(key=lambda s: s[1])
    print()
    print("node %s" % nd.name)
    print("%-62s %9s %9s  %s" % ("step", "t+ (s)", "delta (s)", "source"))
    prev, entries = t0, []
    for label, t, src in steps:
        print("%-62s %9.1f %9.1f  %s" % (label, t - t0, t - prev, src))
        entries.append({"step": label, "t_rel_s": round(t - t0, 1), "delta_s": round(t - prev, 1), "source": src})
        rows.append([nd.name, label, round(t - t0, 1), round(t - prev, 1), src])
        prev = t
    result["nodes"].append({"name": nd.name, "steps": entries})
    last = nd.steps.get("trigger pod Running (Ready)")
    if last:
        print("JOIN  node %s: trigger to trigger pod Running %.0fs" % (nd.name, last[0] - t0))
        result.setdefault("join_s", []).append(round(last[0] - t0, 1))
    else:
        print("FAIL  node %s: the trigger pod did not run within the timeout" % nd.name)
if len(nodes) < NODES:
    print("FAIL  only %d of %d new nodes appeared within the timeout" % (len(nodes), NODES))
    result["timed_out"] = True
with open(os.path.join(OUT, "node-join.json"), "w") as f:
    json.dump(result, f, indent=2)
with open(os.path.join(OUT, "node-join.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["node", "step", "t_rel_s", "delta_s", "source"])
    w.writerows(rows)
sys.exit(0 if done and len(nodes) >= NODES else 1)
PY
then
  pass "$NODES new lab node(s) joined and ran the trigger pod; results in $OUT/node-join.json and node-join.csv"
else
  fail "a node did not join in time (see the table above)"
fi
info "the trigger pods are deleted now; the new node(s) go away by themselves after the autoscaler's scale-down-unneeded-time (10 minutes idle)"
stand_finish
