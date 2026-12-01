#!/usr/bin/env bash
# Stand check 1: OVS MAC learning of the lab switch (tables 2, 3, 5 of the node-agent pipeline; PR "ovs-mac-learning"). NOT RUN: written on a machine
# without a Linux node. Run it on a stand with two or more lab nodes whose node-agent has the learning pipeline.
#
# What it does: makes a lab with ONE unmanaged switch and three containers on it, placed so that two share a node and the third is on another node
# (the devices ask for about 40 percent of the CPU of the smaller node, so no node can take all three; a lab prefers one node, the request forbids it).
# Then, with the lab running:
#   1. Flow_Table of table 3 on each node: flow_limit, overflow_policy and groups are set (answers the open question whether OVS accepts groups=metadata).
#   2. After learning, a unicast between two devices does not reach the third: the tx counter of the third device's port does not grow (a positive
#      control first shows the counter does grow for the ARP broadcast), and the Geneve port of the node does not carry the same-node pair's traffic.
#      Both directions: same-node pair with the observer on the other node, and cross-node pair with the observer on the pair's node.
#   3. ovs-ofctl -O OpenFlow13 dump-flows of tables 2, 3 and 5 of each node are saved; t3 holds the learned MACs with idle_timeout=300, and idle_age
#      grows without traffic. With --long it waits 310 s and checks the entries are gone.
#   4. Deleting the pod of a device retires its port: no t3 entry names its MAC afterwards on its node.
#   5. With --overflow-test: fills table 3 with fake entries of two fake VNIs over the limit and checks the eviction takes from the group that has
#      the most entries (the meaning of groups=metadata). It adds and removes flows on the REAL bridge (metadata values above 2^24, which no VNI has).
#
# Needs: kubectl with access to the cluster, python3, a tenant (--tenant, else the first Tenant), node-agent pods labelled app=node-agent in
# NODE_AGENT_NS (default laboratory-system) with the "ovs" container, an image with ping and cat for the devices (default nicolaka/netshoot).
# The node image has no tcpdump: port counters stand in for a capture; --tcpdump also runs tcpdump inside the observer device (netshoot has it).
# The stand should be otherwise idle while it runs (the counters are per port, but the Geneve counter is per node).
#
#   hack/stand/mac-learning-check.sh [--tenant T] [--nodes nodeA,nodeB] [--image IMG] [--device-cpu MILLICORES|auto] [--group EXISTING]
#       [--pings 40] [--tolerance 4] [--long] [--overflow-test] [--tcpdump] [--out DIR] [--keep] [--dry-run] [--context CTX]
#   defaults can also come from the environment (TENANT, NODES, IMAGE, ...). Exit 0 = every check PASSed, 1 = a FAIL, 2 = could not run.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"

TENANT=${TENANT:-}
NODES=${NODES:-}
IMAGE=${IMAGE:-nicolaka/netshoot:v0.13}
DEVICE_CPU=${DEVICE_CPU:-auto}
GROUP=${GROUP:-}
PINGS=${PINGS:-40}
TOL=${TOLERANCE:-4}
EXPECT_LIMIT=${EXPECT_LIMIT:-50000}
LONG=0
OVERFLOW=0
TCPDUMP=0
READY_TIMEOUT=${READY_TIMEOUT:-600}
RUN_ID=${RUN_ID:-$(date +%m%d%H%M%S)}
while [ $# -gt 0 ]; do
  case $1 in
    --tenant) TENANT=$2; shift 2 ;;
    --nodes) NODES=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --device-cpu) DEVICE_CPU=$2; shift 2 ;;
    --group) GROUP=$2; shift 2 ;;
    --pings) PINGS=$2; shift 2 ;;
    --tolerance) TOL=$2; shift 2 ;;
    --long) LONG=1; shift ;;
    --overflow-test) OVERFLOW=1; shift ;;
    --tcpdump) TCPDUMP=1; shift ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --context) KUBE_CONTEXT=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) stand_usage "$0"; exit 0 ;;
    *) die "unknown flag $1 (see --help)" ;;
  esac
done

LAB="mac-$RUN_ID"
GROUP_CREATED=0
if [ -z "$GROUP" ]; then GROUP="stand-mac-$RUN_ID"; GROUP_CREATED=1; fi
IFACE=eth0
SW_NET=10.77.0
stand_out_init mac-learning

lab_manifest() { # <namespace> <cpu millicores>
  local ns=$1 cpu=$2 d i=0
  cat <<EOF
apiVersion: $LAB_API/v1alpha1
kind: Lab
metadata:
  name: $LAB
  namespace: $ns
  labels:
    $TENANT_LABEL: $TENANT
    cybericebox.com/stand-check: "$RUN_ID"
spec:
  devices:
    - name: sw
      type: unmanaged-switch
EOF
  for d in a b c; do
    i=$((i + 1))
    cat <<EOF
    - name: $d
      type: container
      image: $IMAGE
      securityPreset: extended
      service: {command: [/bin/sleep, "86400"], user: root}
      resources: {cpuRequest: "${cpu}m", memoryRequest: 64Mi}
      interfaces:
        - name: $IFACE
          addr: {type: static, ip: "$SW_NET.$i/24"}
EOF
  done
  echo "  connections:"
  i=0
  for d in a b c; do
    i=$((i + 1))
    echo "    - endpoints: [{device: $d, interface: $IFACE}, {device: sw, interface: GigabitEthernet0/$i}]"
  done
}

if [ "$DRY_RUN" = 1 ]; then
  step "dry run: what would happen"
  echo "tenant: ${TENANT:-<first Tenant of the cluster>}   image: $IMAGE   group: $GROUP (created: $GROUP_CREATED)   lab: $LAB   out: $OUT"
  echo "1. two lab nodes from --nodes, else the first two nodes that run a node-agent; device CPU request $DEVICE_CPU (auto = 40% of the smaller node)"
  echo "2. Flow_Table of table 3 on each node: flow_limit=$EXPECT_LIMIT, overflow_policy=evict, groups has metadata"
  echo "3. apply the group (unless --group) and this lab, wait for Ready (up to ${READY_TIMEOUT}s), check 2+1 placement"
  echo "4. ping P->Q with R as observer, then the cross-node pair with the same-node device as observer; tolerance $TOL frames, $PINGS pings"
  echo "5. save dump-flows of tables 2, 3, 5 of each node; idle_timeout=300 and idle_age grow; long mode: $LONG"
  echo "6. delete the pod of a device and check its t3 entries and port are gone; overflow test: $OVERFLOW"
  echo "7. delete the lab and the group (trap), unless --keep"
  step "the lab manifest"
  TENANT=${TENANT:-TENANT} lab_manifest "<group namespace>" 1000
  exit 0
fi

need kubectl python3
stand_trap
stand_tenant

# ---- nodes
if [ -z "$NODES" ]; then NODES=$(node_agent_nodes | head -2 | paste -sd, -); fi
NODE_A=${NODES%%,*}
NODE_B=${NODES##*,}
[ -n "$NODE_A" ] && [ "$NODE_A" != "$NODE_B" ] || die "need two different lab nodes with a node-agent (--nodes a,b); found: ${NODES:-none}"
ALL_NODES=$(node_agent_nodes | paste -sd' ' -)
step "nodes with a node-agent: $ALL_NODES (sizing the devices from $NODE_A and $NODE_B)"
if [ "$DEVICE_CPU" = auto ]; then
  alloc_a=$(cpu_millicores "$(kc get node "$NODE_A" -o jsonpath='{.status.allocatable.cpu}')")
  alloc_b=$(cpu_millicores "$(kc get node "$NODE_B" -o jsonpath='{.status.allocatable.cpu}')")
  smaller=$((alloc_a < alloc_b ? alloc_a : alloc_b))
  DEVICE_CPU=$((smaller * 40 / 100))
  info "device CPU request $DEVICE_CPU m (40% of the smaller node, $smaller m)"
fi

# ---- 1. Flow_Table of table 3
step "1. the bound of the learned-MAC table (Flow_Table of table 3) on each node"
flow_table_check() { # <node>
  local node=$1 uuid vals limit policy groups
  uuid=$(ovs "$node" ovs-vsctl --bare get Bridge "$OVS_BRIDGE" flow_tables 2>&1 | sed -n 's/.*3=\([0-9a-f-]\{36\}\).*/\1/p')
  if [ -z "$uuid" ]; then fail "$node: the bridge has no Flow_Table for table 3 (the node-agent of PR ovs-mac-learning is not deployed, or ensureMACTable did not run)"; return; fi
  vals=$(ovs "$node" ovs-vsctl --bare get Flow_Table "$uuid" flow_limit overflow_policy groups)
  printf '%s\n' "$vals" >"$OUT/flow-table-$node.txt"
  limit=$(sed -n 1p <<<"$vals"); policy=$(sed -n 2p <<<"$vals"); groups=$(sed -n 3p <<<"$vals")
  if [ "$limit" = "$EXPECT_LIMIT" ]; then pass "$node: flow_limit $limit"; else fail "$node: flow_limit is '$limit', expected $EXPECT_LIMIT"; fi
  if [ "$policy" = evict ]; then pass "$node: overflow_policy evict"; else fail "$node: overflow_policy is '$policy'"; fi
  if grep -q metadata <<<"$groups"; then pass "$node: groups $groups (OVSDB accepted groups=metadata)"; else fail "$node: groups is '$groups', expected metadata"; fi
  ovs "$node" ovs-ofctl -O OpenFlow13 dump-tables "$OVS_BRIDGE" >"$OUT/dump-tables-$node.txt" 2>&1 || true
  info "$node: dump-tables saved in $OUT/dump-tables-$node.txt; table 3 should show max=$EXPECT_LIMIT (the limit is applied, not only stored)"
  grep -E '^ *3:' "$OUT/dump-tables-$node.txt" || true
}
for n in $ALL_NODES; do flow_table_check "$n"; done

# ---- 2. the lab
step "2. the lab: one switch, three devices, two nodes"
if [ "$GROUP_CREATED" = 1 ]; then
  lab_group_manifest "$GROUP" false | apply_manifest group
fi
wait_until 120 3 test -n "$(group_namespace "$GROUP")" || die "group $GROUP has no namespace after 120 s"
NS=$(group_namespace "$GROUP")
lab_manifest "$NS" "$DEVICE_CPU" | apply_manifest lab
# shellcheck disable=SC2329  # called by wait_until
ready() { [ "$(kc -n "$NS" get "labs.$LAB_API" "$LAB" -o jsonpath='{.status.phase}')" = Ready ]; }
if wait_until "$READY_TIMEOUT" 5 ready; then pass "lab $LAB Ready in namespace $NS"; else
  fail "lab $LAB not Ready in ${READY_TIMEOUT}s: $(kc -n "$NS" get "labs.$LAB_API" "$LAB" -o jsonpath='{.status.phase} {.status.scheduling.reason} {.status.scheduling.message}')"
  stand_finish
fi
devjson=$(kc -n "$NS" get "devices.$LAB_API" -o json)
dev_field() { # <device> <status field>
  python3 -c '
import json, sys
d = json.load(sys.stdin)
for i in d["items"]:
    if i["spec"].get("labRef") == sys.argv[1] and i["spec"].get("name") == sys.argv[2]:
        print(i.get("status", {}).get(sys.argv[3], ""))
' "$LAB" "$1" "$2" <<<"$devjson"
}
node_a=$(dev_field a nodeName); node_b=$(dev_field b nodeName); node_c=$(dev_field c nodeName)
# shellcheck disable=SC2034  # the pod_* variables are read by pod_of through eval
pod_a=$(dev_field a podName)
# shellcheck disable=SC2034
pod_b=$(dev_field b podName)
# shellcheck disable=SC2034
pod_c=$(dev_field c podName)
info "placement: a on $node_a, b on $node_b, c on $node_c"
# roles: P and Q share a node (the pair), R is on another node (the remote observer of the pair, the remote peer of the cross-node test).
if [ "$node_a" = "$node_b" ] && [ "$node_c" != "$node_a" ]; then P=a; Q=b; R=c
elif [ "$node_a" = "$node_c" ] && [ "$node_b" != "$node_a" ]; then P=a; Q=c; R=b
elif [ "$node_b" = "$node_c" ] && [ "$node_a" != "$node_b" ]; then P=b; Q=c; R=a
else
  fail "placement is not 2+1 (a $node_a, b $node_b, c $node_c): raise --device-cpu so that no node takes three, or add a lab node, then run again"
  stand_finish
fi
pass "placement 2+1: $P and $Q share a node, $R is on another"
node_of() { eval "echo \$node_$1"; }
pod_of() { eval "echo \$pod_$1"; }
NODE_PAIR=$(node_of "$P")
NODE_R=$(node_of "$R")
ip_of() { case $1 in a) echo "$SW_NET.1" ;; b) echo "$SW_NET.2" ;; c) echo "$SW_NET.3" ;; esac; }
dev_exec() { local d=$1; shift; kc -n "$NS" exec "$(pod_of "$d")" -c "$d" -- "$@"; }
mac_of() { dev_exec "$1" cat "/sys/class/net/$IFACE/address" | tr -d '\r\n'; }
# port_of <device>: the OVS port of the device's interface on its node, found by the ifindex of the veth peer, else by the port key hash
port_of() {
  local d=$1 idx name
  idx=$(dev_exec "$d" cat "/sys/class/net/$IFACE/iflink" | tr -d '\r\n')
  name=$(ovs "$(node_of "$d")" ovs-vsctl --bare --columns=name find Interface "ifindex=$idx" | head -1 | tr -d '\r\n')
  if [ -z "$name" ]; then
    name="p$(printf '%s' "$NS/$(pod_of "$d")/$IFACE" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')"
  fi
  echo "$name"
}
tx_of() { # <node> <port>: frames the bridge sent to the port
  ovs "$1" ovs-ofctl -O OpenFlow13 dump-ports "$OVS_BRIDGE" "$2" | sed -n 's/.*tx pkts=\([0-9]*\).*/\1/p' | head -1
}
geneve_tx() { # <node>: frames sent into the Geneve port(s) of the node
  local p total=0 v
  for p in $(ovs "$1" ovs-vsctl --bare --columns=name find Interface type=geneve); do
    v=$(tx_of "$1" "$p"); total=$((total + ${v:-0}))
  done
  echo "$total"
}
port_a=$(port_of a); port_b=$(port_of b); port_c=$(port_of c)
mac_a=$(mac_of a); mac_b=$(mac_of b); mac_c=$(mac_of c)
info "ports: a $port_a, b $port_b, c $port_c; MACs: a $mac_a, b $mac_b, c $mac_c"
VNI=$(python3 -c '
import json, sys
for i in json.load(sys.stdin)["items"]:
    if i["spec"].get("labRef") == sys.argv[1] and i["spec"].get("name") == "sw":
        print(i.get("status", {}).get("vni", ""))' "$LAB" <<<"$devjson")
[ -n "$VNI" ] || die "the switch has no VNI in its status"
VNI_HEX=$(printf '0x%x' "$VNI")
info "VNI of the switch: $VNI ($VNI_HEX)"

dump_tables() { # <label>
  local n t
  for n in $(printf '%s\n' "$NODE_PAIR" "$NODE_R" | sort -u); do
    for t in 2 3 5; do
      ovs "$n" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" "table=$t" >"$OUT/flows-$1-$n-t$t.txt" 2>&1 || true
    done
  done
}

# t2 must hold the learn flows, else the pipeline is the old flood-only one.
if ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=2 | grep -q 'learn('; then pass "table 2 has the learn() flows"; else
  fail "table 2 has no learn() flow: the node-agent on $NODE_PAIR does not run the learning pipeline"; stand_finish
fi

# ---- 3. unicast must not leak to the observer
leak_test() { # <sender> <receiver> <observer> <label>
  local s=$1 r=$2 o=$3 label=$4 node_o port_o before after delta c0 c1 g0 g1 pairnode macs_s macs_r seen tcp_pid=
  node_o=$(node_of "$o"); port_o=$(eval "echo \$port_$o")
  pairnode=$(node_of "$s")
  macs_s=$(eval "echo \$mac_$s"); macs_r=$(eval "echo \$mac_$r")
  c0=$(tx_of "$node_o" "$port_o")
  # warm-up: the first ping floods an ARP request and teaches the switch both MACs
  dev_exec "$s" ping -c 3 -i 0.3 -W 2 "$(ip_of "$r")" >/dev/null 2>&1 || true
  c1=$(tx_of "$node_o" "$port_o")
  if [ "$c1" -gt "$c0" ]; then pass "$label: control: observer $o's counter grew by $((c1 - c0)) during the ARP warm-up (the counter works)"; else info "$label: control: observer $o's counter did not grow during warm-up (ARP cached by an earlier test, or the counter does not work)"; fi
  sleep 1
  before=$(tx_of "$node_o" "$port_o"); g0=$(geneve_tx "$pairnode")
  if [ "$TCPDUMP" = 1 ]; then
    dev_exec "$o" sh -c "timeout $((PINGS / 4 + 5)) tcpdump -nn -e -i $IFACE 'not arp and not ip6 and (ether host $macs_s or ether host $macs_r)' 2>/dev/null | wc -l" >"$OUT/tcpdump-$label.txt" &
    tcp_pid=$!
  fi
  dev_exec "$s" ping -c "$PINGS" -i 0.2 -W 2 -q "$(ip_of "$r")" >"$OUT/ping-$label.txt" 2>&1 || true
  after=$(tx_of "$node_o" "$port_o"); g1=$(geneve_tx "$pairnode")
  delta=$((after - before))
  info "$label: $PINGS pings $s->$r; frames sent to observer $o: $delta (tolerance $TOL); Geneve tx on $pairnode: $((g1 - g0))"
  if [ "$delta" -le "$TOL" ]; then pass "$label: observer $o saw no unicast of $s<->$r ($delta frames)"; else fail "$label: observer $o received $delta frames during the unicast $s->$r (the switch still floods)"; fi
  if [ "$label" = same-node ]; then
    if [ "$((g1 - g0))" -le "$TOL" ]; then pass "$label: the same-node pair did not use the Geneve port of $pairnode"; else fail "$label: $((g1 - g0)) frames went into Geneve on $pairnode during a same-node unicast (is the stand idle?)"; fi
  fi
  if [ -n "$tcp_pid" ]; then
    wait "$tcp_pid" || true
    seen=$(tr -d ' \r\n' <"$OUT/tcpdump-$label.txt" || echo "?")
    if [ "$seen" = 0 ]; then pass "$label: tcpdump in $o saw no frame of $s/$r"; else info "$label: tcpdump in $o counted '$seen' frames of $s/$r (0 expected; tcpdump may be missing)"; fi
  fi
}
step "3. unicast does not reach a third device"
leak_test "$P" "$Q" "$R" same-node
leak_test "$P" "$R" "$Q" cross-node
dump_tables learned

step "4. learned entries (table 3)"
for n in $(printf '%s\n' "$NODE_PAIR" "$NODE_R" | sort -u); do
  f="$OUT/flows-learned-$n-t3.txt"
  count=$(grep -c "metadata=$VNI_HEX" "$f" || true)
  if [ "$count" -ge 2 ]; then pass "$n: $count learned entries for VNI $VNI_HEX in table 3"; else fail "$n: $count learned entries for VNI $VNI_HEX (expected the MACs of the devices that talked)"; fi
  if grep "metadata=$VNI_HEX" "$f" | grep -q 'idle_timeout=300'; then pass "$n: t3 entries have idle_timeout=300"; else fail "$n: no t3 entry with idle_timeout=300"; fi
done
age1=$(grep "metadata=$VNI_HEX" "$OUT/flows-learned-$NODE_PAIR-t3.txt" | sed -n 's/.*idle_age=\([0-9]*\).*/\1/p' | sort -n | tail -1)
sleep 8
ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 >"$OUT/flows-aged-$NODE_PAIR-t3.txt" 2>&1 || true
age2=$(grep "metadata=$VNI_HEX" "$OUT/flows-aged-$NODE_PAIR-t3.txt" | sed -n 's/.*idle_age=\([0-9]*\).*/\1/p' | sort -n | tail -1)
if [ -n "$age1" ] && [ -n "$age2" ] && [ "$age2" -gt "$age1" ]; then pass "idle_age grows without traffic ($age1 -> $age2 s)"; else fail "idle_age did not grow ($age1 -> $age2)"; fi
if [ "$LONG" = 1 ]; then
  info "--long: waiting 310 s for the idle timeout"
  sleep 310
  left=$(ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 | grep -c "metadata=$VNI_HEX" || true)
  if [ "$left" = 0 ]; then pass "all learned entries of the VNI aged out after 310 s"; else fail "$left entries of the VNI are still in table 3 after 310 s"; fi
fi

# ---- 5. a retired port takes its entries with it
step "5. deleting a device pod retires its port and flushes its entries"
dev_exec "$P" ping -c 3 -i 0.3 -W 2 "$(ip_of "$R")" >/dev/null 2>&1 || true
dev_exec "$R" ping -c 3 -i 0.3 -W 2 "$(ip_of "$P")" >/dev/null 2>&1 || true
old_mac=$(mac_of "$R"); old_port=$(port_of "$R"); old_pod=$(pod_of "$R")
n_before=$(ovs "$NODE_R" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 | grep -c "dl_dst=$old_mac" || true)
info "before: $n_before t3 entries for dl_dst=$old_mac on $NODE_R (expected 1 or more)"
kc -n "$NS" delete pod "$old_pod" --wait=false >/dev/null
# shellcheck disable=SC2329  # called by wait_until
gone() { ! ovs "$NODE_R" ovs-vsctl list-ports "$OVS_BRIDGE" | grep -qx "$old_port"; }
if wait_until 120 3 gone; then pass "port $old_port of the deleted pod was removed from the bridge"; else fail "port $old_port is still on the bridge 120 s after its pod was deleted"; fi
sleep 5
n_after=$(ovs "$NODE_R" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 | grep -c "dl_dst=$old_mac" || true)
if [ "$n_after" = 0 ]; then pass "no t3 entry names the old MAC $old_mac on $NODE_R"; else fail "$n_after t3 entries still name the old MAC $old_mac on $NODE_R (the port was retired without flushing its entries; a recycled port number would inherit them)"; fi
rem=$(ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 | grep -c "dl_dst=$old_mac" || true)
info "the other node ($NODE_PAIR) still holds $rem tunnel entries for the old MAC. A port removal does not flush those, only a change of the VTEP set or the idle timeout does: a stale entry sends unicast to the old node for up to 300 s. Record the number."

# ---- 6. overflow
if [ "$OVERFLOW" = 1 ]; then
  step "6. overflow: eviction takes from the VNI with the most entries"
  big=0x7a000001
  small=0x7a000002
  at_exit "ovs '$NODE_PAIR' ovs-ofctl -O OpenFlow13 del-flows '$OVS_BRIDGE' 'table=3,metadata=$big' >/dev/null 2>&1; ovs '$NODE_PAIR' ovs-ofctl -O OpenFlow13 del-flows '$OVS_BRIDGE' 'table=3,metadata=$small' >/dev/null 2>&1"
  total=$((EXPECT_LIMIT + 2000))
  gen() { # <metadata> <count> <seed>: flow lines for ovs-ofctl add-flows
    python3 -c '
import sys
md, n, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i in range(n):
    mac = "02:%02x:%02x:%02x:%02x:%02x" % (seed, (i >> 24) & 255, (i >> 16) & 255, (i >> 8) & 255, i & 255)
    print("table=3,priority=100,metadata=%s,dl_dst=%s,actions=drop" % (md, mac))' "$1" "$2" "$3"
  }
  pod=$(node_agent_pod "$NODE_PAIR")
  gen "$small" 1000 2 | kc -n "$NODE_AGENT_NS" exec -i "$pod" -c ovs -- ovs-ofctl -O OpenFlow13 add-flows "$OVS_BRIDGE" - 2>&1 | tail -2 || true
  gen "$big" "$total" 1 | kc -n "$NODE_AGENT_NS" exec -i "$pod" -c ovs -- ovs-ofctl -O OpenFlow13 add-flows "$OVS_BRIDGE" - 2>&1 | tail -2 || true
  nb=$(ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" "table=3,metadata=$big" | grep -c 'dl_dst' || true)
  nsm=$(ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" "table=3,metadata=$small" | grep -c 'dl_dst' || true)
  all=$(ovs "$NODE_PAIR" ovs-ofctl -O OpenFlow13 dump-flows "$OVS_BRIDGE" table=3 | grep -c 'dl_dst' || true)
  info "after adding $((total + 1000)) fake entries: table 3 has $all (big fake VNI $nb, small fake VNI $nsm)"
  if [ "$all" -le "$EXPECT_LIMIT" ]; then pass "table 3 never grows past the flow limit ($all <= $EXPECT_LIMIT)"; else fail "table 3 holds $all entries, over the limit $EXPECT_LIMIT"; fi
  if [ "$nsm" = 1000 ]; then pass "the small group lost nothing; the eviction took from the big one"; else fail "the small fake VNI lost entries ($nsm of 1000): eviction is not grouped by metadata"; fi
  info "the real entries of the stand are in the same table: they were evicted too if their VNI had the most entries; look at the pings of the lab after this test"
fi

stand_finish
