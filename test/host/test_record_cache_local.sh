#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_record_cache_local.sh — `tswarm seed` restarts without re-reading unchanged files (record cache), and a file
# that changed is hashed again (its new record is served, not the cached one); `get` writes the entry for a file it
# checked against a trusted layer, so the seeder that follows does not read it again.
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

# seed_once <name> [options]: starts tswarm seed on $SEED_FILE (default model.bin) with state $SEED_STATE (default state),
# waits for it to serve, stops it; prints the seconds it took
seed_once() {
    name=$1; shift
    start=$(now)
    "$TSWARM" seed "${SEED_FILE:-$WORK/model.bin}" --listen "$PORT" --no-dht --no-lsd --state-dir "${SEED_STATE:-$WORK/state}" "$@" > "$WORK/$name.log" 2>&1 &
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

# get writes the entry for what it fetched (checked against a trusted layer), so the seeder that follows reads nothing.
records_in() { ls "$1/records" 2>/dev/null | wc -l | tr -d ' '; }
root=$("$TSWARM" record "$WORK/model.bin" | sed -n 's/^root //p')
"$TSWARM" seed "$WORK/model.bin" --listen $((PORT + 1)) --no-dht --no-lsd --state-dir "$WORK/state" > "$WORK/source.log" 2>&1 &
source_pid=$!
waited=0
while ! grep -q "seeding 1 files" "$WORK/source.log" 2>/dev/null && [ $waited -lt 600 ]; do sleep 0.05; waited=$((waited + 1)); done
fetch() {   # fetch <name> [options]: get model.bin from the seeder into <name>.bin, state in <name>_state
    name=$1; shift
    "$TSWARM" get "$changed_sha" --size $((256 * 1024 * 1024)) -o "$WORK/$name.bin" --peer 127.0.0.1:$((PORT + 1)) \
        --no-dht --no-lsd --no-seed --state-dir "$WORK/${name}_state" "$@" > "$WORK/$name.get.log" 2>&1
}
fetch fetched --root "$root"
check "get with a root: fetched" grep -q "^verified" "$WORK/fetched.get.log"
check "get with a root: one entry in its record cache" [ "$(records_in "$WORK/fetched_state")" -eq 1 ]
fetch uncached_get --root "$root" --no-record-cache
check "get --no-record-cache: no entry" [ "$(records_in "$WORK/uncached_get_state")" -eq 0 ]
kill "$source_pid"; wait "$source_pid" 2>/dev/null
"$TSWARM" get "$changed_sha" --size $((256 * 1024 * 1024)) -o "$WORK/web.bin" --web "file://$WORK/model.bin" --web-protocols =file \
    --no-dht --no-lsd --no-seed --state-dir "$WORK/web_state" > "$WORK/web.get.log" 2>&1
check "get from a web seed alone, no root: fetched" grep -q "^verified" "$WORK/web.get.log"
check "get from a web seed alone, no root: no entry (no trusted layer)" [ "$(records_in "$WORK/web_state")" -eq 0 ]
after_get=$(SEED_FILE="$WORK/fetched.bin" SEED_STATE="$WORK/fetched_state" seed_once after_get)
after_web=$(SEED_FILE="$WORK/web.bin" SEED_STATE="$WORK/web_state" seed_once after_web)
echo "seed start after get, 256 MiB: entry written by get $after_get s, none (web, no root) $after_web s"
check "seed after get: the fetched file's record" grep -q "sha256 $changed_sha" "$WORK/after_get.log"
check "seed after get: from the entry get wrote, under a third of a hashed start" perl -e "exit !($after_get * 3 < $after_web)"
check "seed after get: still one entry (the hit was not re-stored under a new key)" [ "$(records_in "$WORK/fetched_state")" -eq 1 ]
rm -f "$WORK/fetched.bin" "$WORK/uncached_get.bin" "$WORK/web.bin"

rm -f "$WORK/model.bin"
echo "test_record_cache_local: $checks checks, $failures failures"
[ $failures -eq 0 ]
