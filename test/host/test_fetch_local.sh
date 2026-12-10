#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_fetch_local.sh — end-to-end fetch on one machine: a real seeder, a byte-flipping proxy and a file:// web seed.
# Usage: test/host/test_fetch_local.sh <tswarm> <tsw_test_flip_proxy> <work-dir>
set -u
TSWARM=$1
PROXY=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + $$ % 20000))
SEED_PORT=$BASE
FLIP_PORT=$((BASE + 1))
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
head -c $((41 * 1024 * 1024 + 777)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
ROOT=$("$TSWARM" record "$SOURCE" | sed -n 's/^root //p')
OTHER_ROOT=$(head -c 5000000 /dev/urandom > "$WORK/other.bin"; "$TSWARM" record "$WORK/other.bin" | sed -n 's/^root //p')
WEB="file://$SOURCE"

"$TSWARM" seed "$SOURCE" --listen "$SEED_PORT" > "$WORK/seed.log" 2>&1 & pids="$pids $!"
"$PROXY" "$FLIP_PORT" "$SEED_PORT" 300 > "$WORK/proxy.log" 2>&1 & pids="$pids $!"
sleep 2

get() {   # get <name> <args...>: runs tswarm get, output to $WORK/<name>.out, log to $WORK/<name>.log
    name=$1; shift
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$name.out" --web-protocols =file "$@" > "$WORK/$name.log" 2>&1
}
same_as_source() { [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d' ' -f1)" = "$SHA" ]; }
log_has() { grep -q "$2" "$WORK/$1.log"; }
bytes_from() { sed -n "s/.*: \([0-9]*\) bytes from peers, \([0-9]*\) from web seeds.*/\\$2/p" "$WORK/$1.log"; }

get both --peer 127.0.0.1:$SEED_PORT --web "$WEB"
check "peer + web: verified file" same_as_source "$WORK/both.out"
check "peer + web: peer supplied bytes" [ "$(bytes_from both 1)" -gt 0 ]
check "peer + web: web seed supplied bytes" [ "$(bytes_from both 2)" -gt 0 ]
check "peer + web: root claimed by peer" log_has both "root claimed by peers"

get peer_only --peer 127.0.0.1:$SEED_PORT --root "$ROOT"
check "peer only, root given: verified file" same_as_source "$WORK/peer_only.out"

get web_only --web "$WEB"
check "web only: verified file" same_as_source "$WORK/web_only.out"

get flipped --peer 127.0.0.1:$FLIP_PORT --root "$ROOT"
check "flipping peer alone: fails" [ ! -f "$WORK/flipped.out" ]
check "flipping peer alone: bad piece caught" log_has flipped "failed verification; source dropped, nothing written"
get flipped --peer 127.0.0.1:$SEED_PORT --root "$ROOT"
check "resume after the bad peer: verified file" same_as_source "$WORK/flipped.out"
check "resume after the bad peer: earlier pieces reused" sh -c "! grep -q ' 0 pieces reused' '$WORK/flipped.log'"

get flipped_web --peer 127.0.0.1:$FLIP_PORT --web "$WEB"
check "flipping peer + web: verified file" same_as_source "$WORK/flipped_web.out"
check "flipping peer + web: one source dropped" log_has flipped_web "1 sources dropped"

get wrong_root --peer 127.0.0.1:$SEED_PORT --root "$OTHER_ROOT"
check "wrong root: fails" [ ! -f "$WORK/wrong_root.out" ]
check "wrong root: peer refused" log_has wrong_root "describes a different file"

"$TSWARM" get "$SHA" --size $((SIZE - 1)) -o "$WORK/wrong_size.out" --peer 127.0.0.1:$SEED_PORT > "$WORK/wrong_size.log" 2>&1
check "wrong size: fails" [ ! -f "$WORK/wrong_size.out" ]

echo "test_fetch_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
