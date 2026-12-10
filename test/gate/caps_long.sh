#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# caps_long.sh — Phase 4 gate: upload and download caps held within 5 % over a long run, on one machine. A seeder
# capped at RATE serves SECONDS worth of bytes to an uncapped getter; an uncapped seeder serves a getter capped at
# RATE; both run at once on different ports. Default 256 KiB/s for 600 s (150 MiB each way).
# Usage: test/gate/caps_long.sh <tswarm> <work-dir> [rate-KiB/s] [seconds]
set -u
TSWARM=$1
WORK=$2
RATE_KIB=${3:-256}
SECONDS_WANTED=${4:-600}
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + ($$ + 19000) % 20000))
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }

SOURCE="$WORK/source.bin"
head -c $((RATE_KIB * 1024 * SECONDS_WANTED)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)

run_one() {   # run_one <name> <port> <seed-cap-args> -- <get-cap-args>
    name=$1; port=$2; seed_cap=$3; get_cap=$4
    "$TSWARM" seed "$SOURCE" --listen "$port" --no-dht --no-lsd $seed_cap --state-dir "$WORK/s_$name" > "$WORK/$name.seed.log" 2>&1 &
    seed_pid=$!
    sleep 1
    start=$(now)
    "$TSWARM" get "$SHA" --size "$SIZE" -o "$WORK/$name.out" --peer "127.0.0.1:$port" --no-dht --no-lsd --no-seed $get_cap \
        --state-dir "$WORK/g_$name" > "$WORK/$name.get.log" 2>&1
    status=$?
    elapsed=$(perl -e "printf '%.1f', $(now) - $start")
    ok=$(perl -e "print(($status == 0 && $elapsed >= $SECONDS_WANTED * 0.95 && $elapsed <= $SECONDS_WANTED * 1.05) ? 'PASS' : 'FAIL')")
    cmp -s "$SOURCE" "$WORK/$name.out" || ok=FAIL
    echo "$name cap ${RATE_KIB} KiB/s: $SIZE bytes in $elapsed s (target $SECONDS_WANTED s ± 5 %): $ok" | tee "$WORK/$name.result"
    rm -f "$WORK/$name.out"
    [ "$seed_pid" -gt 0 ] && kill "$seed_pid" 2>/dev/null
}

run_one upload "$BASE" "--max-upload-rate ${RATE_KIB}K" "" &
run_one download "$((BASE + 1))" "" "--max-download-rate ${RATE_KIB}K" &
wait
rm -f "$SOURCE"
! grep -q FAIL "$WORK"/*.result
