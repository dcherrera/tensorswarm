#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_utp_local.sh — uTP (BEP 29) end to end on one machine: `get --utp-only` from a seeder whose uTP runs on its own
# UDP socket, and from one whose uTP shares the DHT's socket on the listen port; a seeder with --no-utp is unreachable
# over uTP.
# Usage: test/host/test_utp_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + ($$ + 11000) % 20000))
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
has() { grep -q -- "$2" "$1"; }
lacks() { ! grep -q -- "$2" "$1"; }

SOURCE="$WORK/source.bin"
head -c $((12 * 1024 * 1024 + 777)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)

get_utp() {   # get_utp <name> <port>
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$1.out" --peer "127.0.0.1:$2" --utp-only --no-dht --no-lsd --no-seed \
        --state-dir "$WORK/g_$1" > "$WORK/$1.log" 2>&1
}

# --- own socket: the seeder has no DHT, so its uTP engine binds the listen port itself ---------------------------
"$TSWARM" seed "$SOURCE" --listen "$BASE" --no-dht --no-lsd --state-dir "$WORK/s1" > "$WORK/own_seed.log" 2>&1 &
pids="$pids $!"
sleep 1
get_utp own "$BASE"
check "own socket: exit 0" [ $? -eq 0 ]
check "own socket: every byte from the peer" has "$WORK/own.log" "verified: $SIZE bytes from peers"
check "own socket: bytes equal" cmp -s "$SOURCE" "$WORK/own.out"
check "own socket: uTP started" lacks "$WORK/own_seed.log" "uTP unavailable"

# --- shared socket: the seeder's DHT node owns UDP on the listen port and hands uTP packets over ------------------
SHARED=$((BASE + 1))
"$TSWARM" seed "$SOURCE" --listen "$SHARED" --no-public-bootstrap --no-lsd --state-dir "$WORK/s2" > "$WORK/shared_seed.log" 2>&1 &
pids="$pids $!"
sleep 1
get_utp shared "$SHARED"
check "shared socket: exit 0" [ $? -eq 0 ]
check "shared socket: bytes equal" cmp -s "$SOURCE" "$WORK/shared.out"
check "shared socket: uTP started" lacks "$WORK/shared_seed.log" "uTP unavailable"

# --- a seeder without uTP: a uTP-only getter cannot reach it (TCP would) ------------------------------------------
NO_UTP=$((BASE + 2))
"$TSWARM" seed "$SOURCE" --listen "$NO_UTP" --no-dht --no-lsd --no-utp --state-dir "$WORK/s3" > "$WORK/no_utp_seed.log" 2>&1 &
pids="$pids $!"
sleep 1
get_utp none "$NO_UTP"
check "no uTP: refused" [ $? -ne 0 ]
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/tcp.out" --peer "127.0.0.1:$NO_UTP" --no-dht --no-lsd --no-seed --state-dir "$WORK/g_tcp" \
    > "$WORK/tcp.log" 2>&1
check "no uTP: the same seeder over TCP works" cmp -s "$SOURCE" "$WORK/tcp.out"

echo "test_utp_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
