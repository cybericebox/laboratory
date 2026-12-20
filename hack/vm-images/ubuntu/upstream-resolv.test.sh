#!/bin/sh
# Test of upstream-resolv.sh. Run: sh hack/vm-images/ubuntu/upstream-resolv.test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

printf 'nameserver 127.0.0.53\noptions edns0\n' > "$tmp/stub"
printf 'nameserver 169.254.169.254\nsearch c.internal\n' > "$tmp/real"
printf 'nameserver 10.1.1.1\nnameserver 8.8.8.8\n' > "$tmp/etc"

[ "$(sh "$here/upstream-resolv.sh" "$tmp/real" "$tmp/etc")" = "nameserver 169.254.169.254
nameserver 8.8.8.8" ] || fail "the first file with a real server wins, with the public fallback"
[ "$(sh "$here/upstream-resolv.sh" "$tmp/stub" "$tmp/etc")" = "nameserver 10.1.1.1
nameserver 8.8.8.8" ] || fail "a loopback stub is skipped, a duplicate of the fallback is dropped"
[ "$(sh "$here/upstream-resolv.sh" "$tmp/stub" "$tmp/missing")" = "nameserver 8.8.8.8
nameserver 1.1.1.1" ] || fail "only a stub and a missing file: the public servers"
echo ok
