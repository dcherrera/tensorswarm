#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_privacy_local.sh — privacy modes and the first-use notice (spec §12) on one machine: a LAN seeder found by LSD
# on a test port, a file:// web seed. web contacts no peer (not even one given or on the LAN); leech downloads and
# exits without seeding; seed refuses leech / web; the notice shows once per state dir.
# Usage: test/host/test_privacy_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + $$ % 20000))
SEED_PORT=$BASE
LSD_PORT=$((BASE + 1))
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
head -c $((9 * 1024 * 1024 + 99)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
"$TSWARM" seed "$SOURCE" --listen "$SEED_PORT" --no-dht --lsd-port "$LSD_PORT" --state-dir "$WORK/seeder" \
    > "$WORK/seed.log" 2>&1 & pids="$pids $!"
sleep 2

get() {   # get <name> <args...>: discovery limited to the test LSD port; output $WORK/<name>.out, log $WORK/<name>.log
    name=$1; shift
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$name.out" --no-dht --lsd-port "$LSD_PORT" --web-protocols =file \
        --state-dir "$WORK/state_$name" "$@" > "$WORK/$name.log" 2>&1
}
verified() { [ "$(shasum -a 256 "$WORK/$1.out" 2>/dev/null | cut -d' ' -f1)" = "$SHA" ]; }

# seed mode (default): the notice shows on first use only; the LAN seeder is found by LSD
get notice --no-seed
check "seed: verified from the LAN peer" has "$WORK/notice.log" "verified: $SIZE bytes from peers"
check "first use: notice shown" has "$WORK/notice.log" "tswarm: first use"
rm -f "$WORK/notice.out"
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/notice.out" --no-dht --lsd-port "$LSD_PORT" --no-seed --state-dir "$WORK/state_notice" \
    > "$WORK/notice2.log" 2>&1
check "second use: notice not shown" lacks "$WORK/notice2.log" "first use"

# web: no peer contacted (the one given, the LAN seeder), web seed only, no notice
get web --mode web --peer "127.0.0.1:$SEED_PORT" --web "file://$SOURCE"
check "web: verified" verified web
check "web: nothing from peers" has "$WORK/web.log" "verified: 0 bytes from peers, $SIZE from web seeds"
check "web: the given peer not contacted" has "$WORK/web.log" "1 peer(s) not contacted"
check "web: no LAN lookup" lacks "$WORK/web.log" "lsd:"
check "web: no notice (no peer sees us)" lacks "$WORK/web.log" "first use"
get web_none --mode web
check "web without a web seed: refused" has "$WORK/web_none.log" "needs a web seed"
check "web without a web seed: no file" [ ! -f "$WORK/web_none.out" ]
"$TSWARM" get "tswarm:m/$SHA" -o "$WORK/web_model" --mode web --no-dht --state-dir "$WORK/state_model" > "$WORK/web_model.log" 2>&1
check "web, model by link: refused (manifests come from peers)" has "$WORK/web_model.log" "needs --manifest-file"

# leech: downloads (no --no-seed given) and exits instead of seeding (peer given: LSD answers a key once per 10 s)
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/leech.out" --no-dht --no-lsd --mode leech --peer "127.0.0.1:$SEED_PORT" \
    --state-dir "$WORK/state_leech" > "$WORK/leech.log" 2>&1 &
leech_pid=$!
waited=0
while kill -0 "$leech_pid" 2>/dev/null && [ $waited -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
leech_alive=0
if kill -0 "$leech_pid" 2>/dev/null; then leech_alive=1; [ "$leech_pid" -gt 0 ] && kill "$leech_pid"; fi
check "leech: exits by itself (30 s)" [ $leech_alive -eq 0 ]
check "leech: verified from the peer" has "$WORK/leech.log" "verified: $SIZE bytes from peers"
check "leech: exits without seeding" lacks "$WORK/leech.log" "seeding"

# seed refuses the modes that never serve
"$TSWARM" seed "$SOURCE" --listen $((BASE + 2)) --no-dht --no-lsd --mode leech --state-dir "$WORK/state_refuse" > "$WORK/refuse.log" 2>&1 &
refuse_pid=$!
waited=0
while kill -0 "$refuse_pid" 2>/dev/null && [ $waited -lt 100 ]; do sleep 0.1; waited=$((waited + 1)); done
if kill -0 "$refuse_pid" 2>/dev/null; then [ "$refuse_pid" -gt 0 ] && kill "$refuse_pid"; refuse_status=0; else wait "$refuse_pid"; refuse_status=$?; fi
check "seed --mode leech: refused" [ $refuse_status -ne 0 ]
check "seed --mode leech: says why" has "$WORK/refuse.log" "never serves"
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/bad.out" --mode stealth > "$WORK/bad_mode.log" 2>&1
check "unknown mode: usage error" [ $? -eq 2 ]

echo "test_privacy_local: $checks checks, $failures failures"
[ $failures -eq 0 ]
