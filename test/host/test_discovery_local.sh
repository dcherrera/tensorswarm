#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_discovery_local.sh — finding peers without the DHT, on one machine: LSD (BEP 14) multicast on a private group
# port, and PEX (BEP 11) from a rate-capped seeder that passes on a faster peer.
# Usage: test/host/test_discovery_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + $$ % 20000))
LSD_PORT=$((BASE + 9))   # not 6771: stays apart from real LSD traffic on the LAN
failures=0
checks=0
pids=""

stop_started() { for pid in $pids; do [ "$pid" -gt 0 ] && kill "$pid" 2>/dev/null; done; }
trap stop_started EXIT

check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
has() { grep -q "$2" "$1"; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }

SOURCE="$WORK/source.bin"
head -c $((16 * 1024 * 1024)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
ROOT=$("$TSWARM" record "$SOURCE" | sed -n 's/^root //p')

# --- LSD: a getter with no peer address and no DHT finds the seeder on the LAN ------------------------------------
"$TSWARM" seed "$SOURCE" --listen "$BASE" --no-dht --lsd-port "$LSD_PORT" --state-dir "$WORK/s1" > "$WORK/lsd_seed.log" 2>&1 &
pids="$pids $!"
sleep 1
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/lsd.out" --no-dht --lsd-port "$LSD_PORT" --no-seed --state-dir "$WORK/g1" \
    > "$WORK/lsd.log" 2>&1
check "lsd: the seeder found by LAN multicast alone" has "$WORK/lsd.log" "lsd: K_file: [12] peers on the LAN"   # IPv4 and IPv6
check "lsd: verified from the LAN peer" has "$WORK/lsd.log" "verified: $SIZE bytes from peers"
check "lsd: bytes equal" cmp -s "$SOURCE" "$WORK/lsd.out"
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/no_lsd.out" --no-dht --no-lsd --no-seed --state-dir "$WORK/g1" > "$WORK/no_lsd.log" 2>&1
check "lsd off: nothing found, refused" [ $? -ne 0 ]

# --- PEX: a slow seeder tells a new getter about a fast peer, which the getter adds mid-download ------------------
SLOW=$((BASE + 1)); FAST=$((BASE + 2))
"$TSWARM" seed "$SOURCE" --listen "$SLOW" --no-dht --no-lsd --max-upload-rate 512K --state-dir "$WORK/s2" > "$WORK/slow.log" 2>&1 &
pids="$pids $!"
sleep 1
# the fast peer: fetches from the slow seeder + a file:// web seed (so the seeder learns its listen port; --web-race so
# the web seed need not wait for the slow peer), then seeds
"$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/fast.out" --peer "127.0.0.1:$SLOW" --web "file://$SOURCE" --web-race \
    --web-protocols =file --no-dht --no-lsd --listen "$FAST" --state-dir "$WORK/g2" > "$WORK/fast.log" 2>&1 &
pids="$pids $!"
for i in 1 2 3 4 5 6 7 8 9 10; do has "$WORK/fast.log" "seeding 1 files" && break; sleep 1; done
start=$(now)
"$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/pex.out" --peer "127.0.0.1:$SLOW" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/g3" > "$WORK/pex.log" 2>&1
elapsed=$(perl -e "printf '%.1f', $(now) - $start")
echo "pex: 16 MiB in $elapsed s (the slow seeder alone: 32 s)"
check "pex: the fast peer learned from the slow seeder's PEX" has "$WORK/pex.log" "peer 127.0.0.1:$FAST from PEX added as a source"
check "pex: verified" cmp -s "$SOURCE" "$WORK/pex.out"
check "pex: well under the slow seeder's 32 s ($elapsed s)" perl -e "exit !($elapsed < 16)"

echo "test_discovery_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
