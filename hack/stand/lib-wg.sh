#!/usr/bin/env bash
# WireGuard client helpers of the load checks (demux-tc-load.sh, vpn-peers-scale.sh). Sourced after lib.sh, never run on its own.
# NOT RUN: written on a machine without a Linux node. Needs, on the load box: wg, ip (iproute2 with netns), python3, root or sudo ($SUDO).
# A client is a network namespace wgc<i> holding a wireguard interface wgc<i>; the UDP socket stays in the main namespace, so the box needs one address.
# Private keys live in $OUT/secret/c<i>.key (mode 0600, never printed). The caller defines group_name <k> (the LabGroup of group k), GROUPS_N,
# WG_CLIENTS_MAX, HS_TIMEOUT, ENDPOINT, and exports OUT, SUDO and HS_TIMEOUT.

wg_client_manifest() { # <namespace> <index> <public key>
  cat <<EOF
---
apiVersion: $LAB_API/v1alpha1
kind: LabGroupClient
metadata:
  name: c$2
  namespace: $1
spec:
  publicKey: $3
EOF
}

# wg_gen_keys <from> <to>: key pairs of clients from..to; client i belongs to group (i-1) mod GROUPS_N + 1.
wg_gen_keys() {
  local i=$1
  mkdir -p "$OUT/secret"
  chmod 700 "$OUT/secret"
  while [ "$i" -le "$2" ]; do
    (umask 077; wg genkey >"$OUT/secret/c$i.key"; wg pubkey <"$OUT/secret/c$i.key" >"$OUT/secret/c$i.pub")
    echo $(((i - 1) % GROUPS_N + 1)) >"$OUT/secret/c$i.group"
    i=$((i + 1))
  done
}

# wg_apply_clients <from> <to>: LabGroupClient objects for clients from..to, applied and deleted again at exit.
wg_apply_clients() {
  local k ns i f
  for k in $(seq 1 "$GROUPS_N"); do
    ns=$(group_namespace "$(group_name "$k")")
    f="$OUT/manifests/clients-$k-$1-$2.yaml"
    : >"$f"
    i=$1
    while [ "$i" -le "$2" ]; do
      if [ "$(cat "$OUT/secret/c$i.group")" = "$k" ]; then wg_client_manifest "$ns" "$i" "$(cat "$OUT/secret/c$i.pub")" >>"$f"; fi
      i=$((i + 1))
    done
    if [ -s "$f" ]; then
      kc apply -f "$f" >/dev/null
      at_exit "kc delete -f '$f' --ignore-not-found --wait=false >/dev/null 2>&1"
    fi
  done
}

# wg_collect_args: reads the finished status.config of every LabGroupClient of every group into $OUT/secret/c<i>.args (address, server key, endpoint,
# allowed IPs, tab separated; no private key). ENDPOINT, when set, replaces the endpoint of the config.
wg_collect_args() {
  local k ns
  for k in $(seq 1 "$GROUPS_N"); do
    ns=$(group_namespace "$(group_name "$k")")
    kc -n "$ns" get "labgroupclients.$LAB_API" -o json | python3 -c '
import json, os, sys
out, endpoint = sys.argv[1], sys.argv[2]
for it in json.load(sys.stdin)["items"]:
    cfg = it.get("status", {}).get("config", "")
    if not cfg:
        continue
    f = {}
    for line in cfg.splitlines():
        if "=" in line and not line.startswith("["):
            key, val = line.split("=", 1)
            f[key.strip()] = val.strip()
    idx = it["metadata"]["name"][1:]
    fd = os.open(os.path.join(out, "c%s.args" % idx), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as w:
        w.write("\t".join([f.get("Address", ""), f.get("PublicKey", ""), endpoint or f.get("Endpoint", ""), f.get("AllowedIPs", "")]) + "\n")' "$OUT/secret" "${ENDPOINT:-}"
  done
}

# wg_configs_ready <from> <to>: true when every client from..to has its args file (collects first).
wg_configs_ready() {
  local i=$1
  wg_collect_args
  while [ "$i" -le "$2" ]; do
    [ -s "$OUT/secret/c$i.args" ] || return 1
    i=$((i + 1))
  done
}

# client_up <index>: brings the client up and appends "<index> <group> ok|fail <seconds to the first handshake>" (tab separated) to $OUT/clients.tsv.
client_up() {
  local i=$1 n="wgc$1" addr spub ep allowed t0 t1 hs r
  IFS=$'\t' read -r addr spub ep allowed <"$OUT/secret/c$i.args"
  $SUDO ip netns add "$n"
  $SUDO ip link add "$n" type wireguard
  $SUDO ip link set "$n" netns "$n"
  $SUDO ip -n "$n" link set lo up
  t0=$(date +%s.%N)
  $SUDO ip netns exec "$n" wg set "$n" private-key "$OUT/secret/c$i.key" peer "$spub" endpoint "$ep" allowed-ips "$allowed" persistent-keepalive 15
  $SUDO ip -n "$n" addr add "$addr" dev "$n"
  $SUDO ip -n "$n" link set "$n" up
  for r in ${allowed//,/ }; do $SUDO ip -n "$n" route add "$r" dev "$n" 2>/dev/null || true; done
  # the tunnel starts with traffic: one ping towards an allowed address makes the first handshake (the keepalive would do it in 15 s)
  while :; do
    hs=$($SUDO ip netns exec "$n" wg show "$n" latest-handshakes | awk '{print $2}')
    t1=$(date +%s.%N)
    if [ -n "$hs" ] && [ "$hs" != 0 ]; then
      printf '%s\t%s\tok\t%s\n' "$i" "$(cat "$OUT/secret/c$i.group")" "$(python3 -c 'import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 2))' "$t0" "$t1")" >>"$OUT/clients.tsv"
      return 0
    fi
    if python3 -c 'import sys; sys.exit(0 if float(sys.argv[2]) - float(sys.argv[1]) > float(sys.argv[3]) else 1)' "$t0" "$t1" "$HS_TIMEOUT"; then
      printf '%s\t%s\tfail\t%s\n' "$i" "$(cat "$OUT/secret/c$i.group")" "$HS_TIMEOUT" >>"$OUT/clients.tsv"
      return 0
    fi
    $SUDO ip netns exec "$n" ping -c 1 -W 1 -q "$(python3 -c 'import sys; print(sys.argv[1].split(",")[0].split("/")[0])' "$allowed")" >/dev/null 2>&1 || true
    sleep 0.3
  done
}
export -f client_up

# wg_bring_up <from> <to> <parallel>: client_up for from..to, <parallel> at a time.
wg_bring_up() { seq "$1" "$2" | xargs -P "$3" -I{} bash -c 'client_up {}'; }

wg_cleanup_netns() {
  local i=1
  while [ "$i" -le "${WG_CLIENTS_MAX:-0}" ]; do
    $SUDO ip netns del "wgc$i" >/dev/null 2>&1 || true
    i=$((i + 1))
  done
}
