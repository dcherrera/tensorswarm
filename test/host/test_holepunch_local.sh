#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_holepunch_local.sh — BEP 55 on one machine. Seeder B plays a host behind a port-restricted NAT
# (--test-unreachable: no TCP listener, uTP SYNs from endpoints it has not contacted are dropped) and links to relay R.
# A getter that fetches from R learns B by PEX, cannot reach it directly, asks R to introduce it, B punches, and the
# getter downloads from B over uTP.
# Usage: test/host/test_holepunch_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + ($$ + 17000) % 20000))
RELAY=$BASE
TARGET=$((BASE + 1))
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
wait_for() { for i in $(seq 1 40); do has "$1" "$2" && return 0; sleep 0.5; done; return 1; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }

SOURCE="$WORK/source.bin"
head -c $((16 * 1024 * 1024)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
ROOT=$("$TSWARM" record "$SOURCE" | sed -n 's/^root //p')

"$TSWARM" seed "$SOURCE" --listen "$RELAY" --no-dht --no-lsd --max-upload-rate 512K --state-dir "$WORK/r" > "$WORK/relay.log" 2>&1 &
pids="$pids $!"
sleep 0.5
"$TSWARM" seed "$SOURCE" --listen "$TARGET" --no-dht --no-lsd --test-unreachable --relay "127.0.0.1:$RELAY" --state-dir "$WORK/b" \
    > "$WORK/target.log" 2>&1 &
pids="$pids $!"
check "target: linked to the relay" wait_for "$WORK/target.log" "relay 127.0.0.1:$RELAY: linked"

"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/direct.out" --peer "127.0.0.1:$TARGET" --no-dht --no-lsd --no-seed --state-dir "$WORK/g1" \
    > "$WORK/direct.log" 2>&1
check "control: the target cannot be reached directly (TCP refused, uTP SYN dropped)" [ $? -ne 0 ]

start=$(now)
"$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/punched.out" --peer "127.0.0.1:$RELAY" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/g2" > "$WORK/punched.log" 2>&1
check "getter: exit 0" [ $? -eq 0 ]
elapsed=$(perl -e "printf '%.1f', $(now) - $start")
echo "holepunch: 16 MiB in $elapsed s (the rate-capped relay alone: 32 s)"
check "getter: the target added through the relay" has "$WORK/punched.log" "peer 127.0.0.1:$TARGET from PEX added as a source (holepunch via 127.0.0.1:$RELAY)"
check "target: punched towards the getter" has "$WORK/target.log" "punching to 127.0.0.1:"
check "getter: bytes equal" cmp -s "$SOURCE" "$WORK/punched.out"
check "getter: well under the relay's 32 s ($elapsed s)" perl -e "exit !($elapsed < 26)"

echo "test_holepunch_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
