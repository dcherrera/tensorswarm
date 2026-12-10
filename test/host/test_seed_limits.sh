#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_seed_limits.sh — seeding policy end to end on one machine (spec §9, §18.4 "DoS on seeder"): connection flood and
# slow-loris against the seeder, upload and download rate caps (±5 %), upload slots with a choked downloader, ratio
# stop, `get` seeding after its download, monthly cap and active hours.
# Usage: test/host/test_seed_limits.sh <tswarm> <tsw_test_flood> <work-dir>
set -u
TSWARM=$1
FLOOD=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((20000 + $$ % 20000))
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
wait_bounded() {   # wait_bounded <pid> <seconds>: the pid's exit status, or 124 after stopping it at the limit
    waited=0
    while kill -0 "$1" 2>/dev/null && [ "$waited" -lt "$2" ]; do sleep 1; waited=$((waited + 1)); done
    if kill -0 "$1" 2>/dev/null; then kill "$1"; wait "$1" 2>/dev/null; return 124; fi
    wait "$1"
}
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
within() {   # within <measured s> <expected s> <low %> <high %>
    perl -e 'exit !($ARGV[0] >= $ARGV[1] * (1 - $ARGV[2] / 100) && $ARGV[0] <= $ARGV[1] * (1 + $ARGV[3] / 100))' "$@"
}

SOURCE="$WORK/source.bin"
head -c $((16 * 1024 * 1024)) /dev/urandom > "$SOURCE"
SIZE=$(wc -c < "$SOURCE" | tr -d ' ')
SHA=$(shasum -a 256 "$SOURCE" | cut -d' ' -f1)
ROOT=$("$TSWARM" record "$SOURCE" | sed -n 's/^root //p')

get() {   # get <name> <port> <args...>
    name=$1; port=$2; shift 2
    "$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/$name.out" --peer "127.0.0.1:$port" --no-dht --no-lsd \
        --state-dir "$WORK/state" "$@" > "$WORK/$name.log" 2>&1
}
seed() {   # seed <name> <port> <args...> (background)
    name=$1; port=$2; shift 2
    "$TSWARM" seed "$SOURCE" --listen "$port" --no-dht --no-lsd --state-dir "$WORK/state_$name" "$@" > "$WORK/$name.seed.log" 2>&1 &
    pids="$pids $!"
}

# --- connection flood: one IP holds at most --max-connections-per-ip; others still get in -----------------------
P=$BASE
seed flood "$P" --max-connections 12 --max-connections-per-ip 4
sleep 1
"$FLOOD" "$P" 60 idle 2 > "$WORK/flood_idle.txt"
check "flood: one IP keeps at most 4 of 60 connections" has "$WORK/flood_idle.txt" "open [0-4]$"
"$FLOOD" "$P" 60 idle 10 > "$WORK/flood_hold.txt" & flood_pid=$!
sleep 2
"$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/flood_get.out" --peer "[::1]:$P" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/state" > "$WORK/flood_get.log" 2>&1
check "flood: a peer from another address downloads during the flood" cmp -s "$SOURCE" "$WORK/flood_get.out"
wait_bounded "$flood_pid" 30

# --- slow-loris: a handshake trickled one byte per second is cut at the 10 s handshake deadline --------------------
"$FLOOD" "$P" 4 trickle 13 > "$WORK/loris.txt"
check "slow-loris: trickled handshakes closed by the deadline" has "$WORK/loris.txt" "connected 4 open 0$"

# --- upload rate cap: 16 MiB at 4 MiB/s takes 4 s (±5 %) ----------------------------------------------------------
P=$((BASE + 1))
seed upload "$P" --max-upload-rate 4M
sleep 1
start=$(now); get upload_rate "$P" --no-seed; end=$(now)
elapsed=$(perl -e "printf '%.3f', $end - $start")
echo "upload cap 4 MiB/s: 16 MiB in $elapsed s"
check "upload cap: file intact" cmp -s "$SOURCE" "$WORK/upload_rate.out"
check "upload cap: 16 MiB at 4 MiB/s within 5 % of 4 s ($elapsed s)" within "$elapsed" 4 5 5

# --- download rate cap on the getter ---------------------------------------------------------------------------
P=$((BASE + 2))
seed plain "$P"
sleep 1
start=$(now); get download_rate "$P" --no-seed --max-download-rate 4M; end=$(now)
elapsed=$(perl -e "printf '%.3f', $end - $start")
echo "download cap 4 MiB/s: 16 MiB in $elapsed s"
check "download cap: 16 MiB at 4 MiB/s within 5 % of 4 s ($elapsed s)" within "$elapsed" 4 5 5

# --- upload slots: 1 regular + 1 optimistic, 3 downloaders; the third waits choked, then finishes ------------------
P=$((BASE + 3))
seed slots "$P" --upload-slots 1 --max-upload-rate 4M   # two served take ~8 s: the third waits choked past its open
sleep 1
for n in 1 2 3; do get "slot$n" "$P" --no-seed & eval "slot_pid$n=\$!"; done
wait_bounded "$slot_pid1" 60; wait_bounded "$slot_pid2" 60; wait_bounded "$slot_pid3" 60
for n in 1 2 3; do check "slots: downloader $n verified" cmp -s "$SOURCE" "$WORK/slot$n.out"; done

# --- ratio: `seed --seed-ratio 1` exits after uploading the file once ---------------------------------------------
P=$((BASE + 4))
"$TSWARM" seed "$SOURCE" --listen "$P" --no-dht --no-lsd --state-dir "$WORK/state_ratio" --seed-ratio 1 > "$WORK/ratio.seed.log" 2>&1 &
ratio_pid=$!; pids="$pids $ratio_pid"
sleep 1
get ratio "$P" --no-seed
sleep 2
check "ratio: the seeder stopped by itself after one full upload" sh -c "! kill -0 $ratio_pid 2>/dev/null"
check "ratio: seeder says done" has "$WORK/ratio.seed.log" "seeding done: $SIZE bytes uploaded, 1 of 1 files"

# --- get seeds what it downloaded (default on), until its ratio --------------------------------------------------
P=$((BASE + 5)); P2=$((BASE + 6))
seed origin "$P"
sleep 1
get leech "$P" --listen "$P2" & leech_pid=$!   # default: seed until ratio 1.0
for i in 1 2 3 4 5 6 7 8 9 10; do has "$WORK/leech.log" "seeding 1 files" && break; sleep 1; done
"$TSWARM" get "$SHA" --size "$SIZE" --root "$ROOT" -o "$WORK/second.out" --peer "127.0.0.1:$P2" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/state" > "$WORK/second.log" 2>&1
check "get seeding: a second peer downloads from the first getter" cmp -s "$SOURCE" "$WORK/second.out"
wait_bounded "$leech_pid" 30; leech_status=$?
check "get seeding: the first getter stops at its ratio and exits 0" [ "$leech_status" -eq 0 ]
check "get seeding: default ratio 1.0 reached" has "$WORK/leech.log" "until ratio 1.00"

# --- monthly cap and active hours: a paused seeder gives nothing; the web seed carries the file --------------------
P=$((BASE + 7))
mkdir -p "$WORK/state_monthly"
printf '%s 999999999\n' "$(date +%Y%m)" > "$WORK/state_monthly/upload_month"
seed monthly "$P" --monthly-upload 1M
sleep 1
get monthly "$P" --no-seed --web "file://$SOURCE" --web-protocols =file
check "monthly cap: file from the web seed" cmp -s "$SOURCE" "$WORK/monthly.out"
check "monthly cap: no bytes from the capped seeder" has "$WORK/monthly.log" "verified: 0 bytes from peers"
P=$((BASE + 8))
hour=$(date +%H | sed 's/^0//')
seed hours "$P" --seed-hours "$(( (hour + 2) % 24 ))-$(( (hour + 3) % 24 ))"
sleep 1
get hours "$P" --no-seed --web "file://$SOURCE" --web-protocols =file
check "active hours: no bytes from a seeder outside its hours" has "$WORK/hours.log" "verified: 0 bytes from peers"

echo "test_seed_limits: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
