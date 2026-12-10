#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_dht_local.sh — discovery end to end on loopback: two DHT nodes, a seeder that announces, a downloader that
# finds it from sha256 alone (no --peer, no web seed). No public DHT traffic (--no-public-bootstrap).
# Usage: test/host/test_dht_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((20000 + $$ % 15000))
NODE1=$BASE
NODE2=$((BASE + 1))
SEED_PORT=$((BASE + 2))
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

SOURCE="$WORK/source.bin"
head -c $((9 * 1024 * 1024 + 4321)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
ROOT=$("$TSWARM" record "$SOURCE" | sed -n 's/^root //p')
LOCAL="--no-public-bootstrap --dht-node 127.0.0.1:$NODE1 --no-lsd"

"$TSWARM" dht node --listen "$NODE1" --no-public-bootstrap --state-dir "$WORK/node1" > "$WORK/node1.log" 2>&1 & pids="$pids $!"
"$TSWARM" dht node --listen "$NODE2" $LOCAL --state-dir "$WORK/node2" > "$WORK/node2.log" 2>&1 & pids="$pids $!"
sleep 1
"$TSWARM" seed "$SOURCE" --listen "$SEED_PORT" $LOCAL --dht-node 127.0.0.1:$NODE2 --state-dir "$WORK/seed" \
    > "$WORK/seed.log" 2>&1 & pids="$pids $!"
waited=0
while ! grep -q "announced K_v2" "$WORK/seed.log" && [ $waited -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
check "seeder announced under K_file" grep -q "announced K_file to [1-9]" "$WORK/seed.log"
check "seeder announced under K_v2" grep -q "announced K_v2 to [1-9]" "$WORK/seed.log"

get() {   # get <name> <args...>
    name=$1; shift
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$name.out" --no-seed --no-lsd --state-dir "$WORK/get" "$@" > "$WORK/$name.log" 2>&1
}
same_as_source() { [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d' ' -f1)" = "$SHA" ]; }

get by_sha $LOCAL
check "sha256 only: verified file" same_as_source "$WORK/by_sha.out"
check "sha256 only: one peer found under K_file" grep -q "K_file: 1 peers" "$WORK/by_sha.log"
check "sha256 only: root claimed by the peer" grep -q "root claimed by peers" "$WORK/by_sha.log"
check "dht.dat saved" [ -s "$WORK/get/dht.dat" ]

get with_root $LOCAL --root "$ROOT"
check "with root: verified file" same_as_source "$WORK/with_root.out"
check "with root: peer found under K_v2" grep -q "K_v2: 1 peers" "$WORK/with_root.log"

get saved_nodes --no-public-bootstrap
check "bootstrap from dht.dat alone: verified file" same_as_source "$WORK/saved_nodes.out"

get no_dht --no-dht --no-lsd
check "no DHT, no source: fails" [ ! -f "$WORK/no_dht.out" ]

echo "test_dht_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
