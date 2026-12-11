#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_fetch_local.sh — end-to-end fetch on one machine: a real seeder, a byte-flipping proxy and a file:// web seed.
# Usage: test/host/test_fetch_local.sh <tswarm> <tsw_test_flip_proxy> <work-dir> <tsw_test_impersonate_proxy>
set -u
TSWARM=$1
PROXY=$2
WORK=$3
IMPERSONATE=$4
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + $$ % 20000))
SEED_PORT=$BASE
FLIP_PORT=$((BASE + 1))
SLOW_PORT=$((BASE + 2))
IMPOSTOR_SEED_PORT=$((BASE + 3))
IMPOSTOR_PORT=$((BASE + 4))
EARLY_FLIP_PORT=$((BASE + 5))
STEADY_PORT=$((BASE + 6))
TRICKLE_PORT=$((BASE + 7))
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

"$TSWARM" seed "$SOURCE" --listen "$SEED_PORT" --no-dht --no-lsd > "$WORK/seed.log" 2>&1 & pids="$pids $!"
"$PROXY" "$FLIP_PORT" "$SEED_PORT" 300 > "$WORK/proxy.log" 2>&1 & pids="$pids $!"
"$PROXY" "$SLOW_PORT" "$SEED_PORT" 0 4 > "$WORK/slow_proxy.log" 2>&1 & pids="$pids $!"
"$PROXY" "$EARLY_FLIP_PORT" "$SEED_PORT" 2 > "$WORK/early_proxy.log" 2>&1 & pids="$pids $!"   # flips before a fast web seed can finish
sleep 2

get() {   # get <name> <args...>: runs tswarm get, output to $WORK/<name>.out, log to $WORK/<name>.log
    name=$1; shift
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$name.out" --web-protocols =file --no-dht --no-lsd --no-seed --state-dir "$WORK/state" "$@" \
        > "$WORK/$name.log" 2>&1
}
same_as_source() { [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d' ' -f1)" = "$SHA" ]; }
log_has() { grep -q "$2" "$WORK/$1.log"; }
bytes_from() { sed -n "s/.*: \([0-9]*\) bytes from peers, \([0-9]*\) from web seeds.*/\\$2/p" "$WORK/$1.log"; }

PIECE=4194304
get both --peer 127.0.0.1:$SEED_PORT --web "$WEB"
check "peer + web: verified file" same_as_source "$WORK/both.out"
check "peer + web: peer supplied bytes" [ "$(bytes_from both 1)" -gt 0 ]
check "peer + web, peers first: web seed only in the endgame (<= 1 piece)" [ "$(bytes_from both 2)" -le $PIECE ]
check "peer + web: root claimed by peer" log_has both "root claimed by peers"

get race --peer 127.0.0.1:$SEED_PORT --web "$WEB" --web-race
check "peer + web, --web-race: verified file" same_as_source "$WORK/race.out"
check "peer + web, --web-race: peer supplied bytes" [ "$(bytes_from race 1)" -gt 0 ]
check "peer + web, --web-race: web seed supplied more than the endgame" [ "$(bytes_from race 2)" -gt $PIECE ]

# Peers first against the floor (spec §7): a peer capped at 1.5 MB/s stays over the 1 MB/s default floor, so the web
# seed waits (endgame only); a peer capped at 400 kB/s is under it, so after the first 10 s window the web seed helps.
"$TSWARM" seed "$SOURCE" --listen "$TRICKLE_PORT" --max-upload-rate 400K --no-dht --no-lsd > "$WORK/trickle_seed.log" 2>&1 & pids="$pids $!"
SMALL_SIZE=$((21 * 1024 * 1024))
head -c "$SMALL_SIZE" "$SOURCE" > "$WORK/small.bin"
SMALL_SHA=$(shasum -a 256 "$WORK/small.bin" | cut -d' ' -f1)
"$TSWARM" seed "$WORK/small.bin" --listen "$STEADY_PORT" --max-upload-rate 1500K --no-dht --no-lsd > "$WORK/steady_seed.log" 2>&1 & pids="$pids $!"
sleep 1
"$TSWARM" get "$SMALL_SHA" --size "$SMALL_SIZE" -o "$WORK/held.out" --peer 127.0.0.1:$STEADY_PORT --web "file://$WORK/small.bin" \
    --web-protocols =file --no-dht --no-lsd --no-seed --state-dir "$WORK/state" > "$WORK/held.log" 2>&1
check "peer over the floor: verified file" [ "$(shasum -a 256 "$WORK/held.out" 2>/dev/null | cut -d' ' -f1)" = "$SMALL_SHA" ]
check "peer over the floor: web seed only in the endgame (<= 1 piece)" [ "$(bytes_from held 2)" -le $PIECE ]
check "peer over the floor: web seeds never told to help" sh -c "! grep -q 'web seeds help' '$WORK/held.log'"
get assisted --peer 127.0.0.1:$TRICKLE_PORT --web "$WEB"
check "peer under the floor: verified file" same_as_source "$WORK/assisted.out"
check "peer under the floor: web seeds help" log_has assisted "web seeds help"
check "peer under the floor: web seed carried most bytes" [ "$(bytes_from assisted 2)" -gt "$(bytes_from assisted 1)" ]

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

get flipped_web --peer 127.0.0.1:$EARLY_FLIP_PORT --web "$WEB"
check "flipping peer + web: verified file" same_as_source "$WORK/flipped_web.out"
check "flipping peer + web: one source dropped" log_has flipped_web "1 sources dropped"

get wrong_root --peer 127.0.0.1:$SEED_PORT --root "$OTHER_ROOT"
check "wrong root: fails" [ ! -f "$WORK/wrong_root.out" ]
check "wrong root: peer refused" log_has wrong_root "describes a different file"

"$TSWARM" get "$SHA" --size $((SIZE - 1)) -o "$WORK/wrong_size.out" --peer 127.0.0.1:$SEED_PORT --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/state" > "$WORK/wrong_size.log" 2>&1
check "wrong size: fails" [ ! -f "$WORK/wrong_size.out" ]

# Kill -9 mid-download (pieces in flight through a slowed proxy), then resume from the `.part` state.
pieces_done() { if [ -f "$1" ]; then tail -c +49 "$1" | od -An -tu1 | tr -s " " "\n" | grep -c "^1$"; else echo 0; fi; }
"$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/killed.out" --no-seed --root "$ROOT" --peer 127.0.0.1:$SLOW_PORT --no-dht --no-lsd \
    --state-dir "$WORK/state" > "$WORK/killed_first.log" 2>&1 &
killed_pid=$!
waited=0
while [ "$(pieces_done "$WORK/killed.out.part.state")" -lt 2 ] && [ $waited -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
[ "$killed_pid" -gt 0 ] && kill -9 "$killed_pid"
wait "$killed_pid" 2>/dev/null
killed_pieces=$(pieces_done "$WORK/killed.out.part.state")
check "kill mid-download: no final file" [ ! -f "$WORK/killed.out" ]
check "kill mid-download: some but not all pieces recorded" [ "$killed_pieces" -ge 2 -a "$killed_pieces" -lt 11 ]
get killed --peer 127.0.0.1:$SEED_PORT --root "$ROOT"
check "resume after kill: verified file" same_as_source "$WORK/killed.out"
check "resume after kill: recorded pieces reused" log_has killed " $killed_pieces pieces reused"

# Several parallel ranges per web seed.
get web_streams --web "$WEB" --web-streams 6
check "web seed, 6 streams: verified file" same_as_source "$WORK/web_streams.out"

# A peer that claims the root of other bytes (same size) is refused by the web-seed spot check; the download goes on
# from the web seed, the root is blacklisted and refused next time without a spot check (spec §6.2).
head -c "$SIZE" /dev/urandom > "$WORK/impostor.bin"
IMPOSTOR_SHA=$(shasum -a 256 "$WORK/impostor.bin" | cut -d' ' -f1)
IMPOSTOR_ROOT=$("$TSWARM" record "$WORK/impostor.bin" | sed -n 's/^root //p')
"$TSWARM" seed "$WORK/impostor.bin" --listen "$IMPOSTOR_SEED_PORT" --no-dht --no-lsd > "$WORK/impostor_seed.log" 2>&1 & pids="$pids $!"
"$IMPERSONATE" "$IMPOSTOR_PORT" "$IMPOSTOR_SEED_PORT" "$IMPOSTOR_SHA" "$SHA" > "$WORK/impersonate.log" 2>&1 & pids="$pids $!"
sleep 2
get impostor --peer 127.0.0.1:$IMPOSTOR_PORT --web "$WEB"
check "false claimed root: spot check refuses it" log_has impostor "does not match the web seed (spot check)"
check "false claimed root: verified from the web seed" same_as_source "$WORK/impostor.out"
check "false claimed root: no bytes from the peer" [ "$(bytes_from impostor 1)" -eq 0 ]
check "false claimed root: blacklisted" grep -q "$IMPOSTOR_ROOT" "$WORK/state/bad_roots"
get impostor_again --peer 127.0.0.1:$IMPOSTOR_PORT --web "$WEB"
check "blacklisted root: peer refused without a spot check" sh -c "! grep -q 'spot check' '$WORK/impostor_again.log'"
check "blacklisted root: verified from the web seed" same_as_source "$WORK/impostor_again.out"

echo "test_fetch_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
