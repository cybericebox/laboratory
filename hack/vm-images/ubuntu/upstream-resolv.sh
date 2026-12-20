#!/bin/sh
# Prints a resolv.conf with the REAL upstream resolvers of the machine it runs on, for the package install inside virt-customize (the guest's own
# resolv.conf is a link to the systemd-resolved stub, which does not run there, and the appliance's built-in DNS address is not served on every
# libguestfs network backend). The servers come from, in this order: /run/systemd/resolve/resolv.conf (what systemd-resolved really uses), then
# /etc/resolv.conf, each without loopback stubs (127.x, ::1); if neither has one: 8.8.8.8 and 1.1.1.1. A public fallback is always the last line.
# Usage: upstream-resolv.sh [file ...]   (the files to read instead of the two defaults; for the tests)
set -eu

if [ "$#" -eq 0 ]; then
  set -- /run/systemd/resolve/resolv.conf /etc/resolv.conf
fi

servers=""
for f in "$@"; do
  [ -r "$f" ] || continue
  found=$(awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 != "::1" && $2 != "" { print $2 }' "$f" | head -n 3)
  if [ -n "$found" ]; then
    servers=$found
    break
  fi
done
if [ -z "$servers" ]; then
  servers="8.8.8.8
1.1.1.1"
else
  servers="$servers
8.8.8.8"
fi
printf '%s\n' "$servers" | awk '!seen[$0]++ { print "nameserver " $0 }'
