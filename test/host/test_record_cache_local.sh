#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_record_cache_local.sh — `tswarm seed` restarts without re-reading unchanged files (record cache), and a file
# that changed is hashed again (its new record is served, not the cached one).
# Usage: test/host/test_record_cache_local.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
PORT=$((40000 + $$ % 20000))
failures=0
checks=0
check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }

# seed_once <name> [options]: starts tswarm seed, waits for it to serve, stops it; prints the seconds it took
seed_once() {
    name=$1; shift
    start=$(now)
    "$TSWARM" seed "$WORK/model.bin" --listen "$PORT" --no-dht --no-lsd --state-dir "$WORK/state" "$@" > "$WORK/$name.log" 2>&1 &
    pid=$!
    waited=0
    while ! grep -q "seeding 1 files" "$WORK/$name.log" 2>/dev/null && [ $waited -lt 600 ]; do sleep 0.05; waited=$((waited + 1)); done
    end=$(now)
    [ "$pid" -gt 0 ] && kill "$pid"
    wait "$pid" 2>/dev/null
    perl -e "printf '%.3f', $end - $start"
}

head -c $((256 * 1024 * 1024)) /dev/urandom > "$WORK/model.bin"
first_sha=$(shasum -a 256 "$WORK/model.bin" | cut -d' ' -f1)
first=$(seed_once first)
second=$(seed_once second)
uncached=$(seed_once uncached --no-record-cache)
echo "seed start, 256 MiB: hashed $first s, from the cache $second s, --no-record-cache $uncached s"
check "first start: record of the file" grep -q "sha256 $first_sha" "$WORK/first.log"
check "restart: same record" grep -q "sha256 $first_sha" "$WORK/second.log"
check "restart: entry in the cache" [ "$(ls "$WORK/state/records" | wc -l | tr -d ' ')" -eq 1 ]
check "restart from the cache: under a third of the hashed start" perl -e "exit !($second * 3 < $first)"
check "--no-record-cache: hashed again" perl -e "exit !($second * 3 < $uncached)"

head -c $((256 * 1024 * 1024)) /dev/urandom > "$WORK/model.bin"   # same size, new bytes (new mtime and ctime)
changed_sha=$(shasum -a 256 "$WORK/model.bin" | cut -d' ' -f1)
seed_once changed > /dev/null
check "changed file: its new record is served" grep -q "sha256 $changed_sha" "$WORK/changed.log"

rm -f "$WORK/model.bin"
echo "test_record_cache_local: $checks checks, $failures failures"
[ $failures -eq 0 ]
