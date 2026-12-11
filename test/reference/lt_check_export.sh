#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# lt_check_export.sh — checks `tswarm export-torrent` in a stock v2 client (libtorrent 2.x, Homebrew), Phase 8: for
# several sizes, libtorrent accepts the torrent, finds the file complete, and downloads it from a `tswarm seed`;
# a copy with one flipped byte must not check complete. Not part of `make test` (needs libtorrent).
# Usage: test/reference/lt_check_export.sh <tswarm>   (from the repo root)
set -u
TSWARM=$1
WORK=build/lt_check_export
rm -rf "$WORK"; mkdir -p "$WORK"
TOOL=build/libtorrent_reference/lt_check_torrent
mkdir -p build/libtorrent_reference
c++ -std=c++17 -O1 test/reference/lt_check_torrent.cpp $(pkg-config --cflags --libs libtorrent-rasterbar) \
    -I"$(brew --prefix boost)/include" -I"$(brew --prefix openssl)/include" -o "$TOOL" || exit 1
PORT=$((40000 + $$ % 20000))
failures=0
checks=0
check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@" > "$WORK/last.log" 2>&1; then echo "ok   $description"; else failures=$((failures + 1)); echo "FAIL $description"; cat "$WORK/last.log"; fi
}
for size in 1 16384 4194304 4194305 9437189; do
    file="$WORK/$size.bin"
    head -c "$size" /dev/urandom > "$file"
    sha=$(shasum -a 256 "$file" | cut -d' ' -f1)
    "$TSWARM" export-torrent "$file" -o "$WORK/$size.torrent" --web "https://example.com/$size.bin" > "$WORK/$size.export.log" || exit 1
    mkdir -p "$WORK/have_$size" "$WORK/flip_$size" "$WORK/get_$size"
    cp "$file" "$WORK/have_$size/$sha"
    check "$size B: libtorrent checks the file complete" "$TOOL" verify "$WORK/$size.torrent" "$WORK/have_$size"
    cp "$file" "$WORK/flip_$size/$sha"
    printf '\377' | dd of="$WORK/flip_$size/$sha" bs=1 seek=$((size / 2)) conv=notrunc 2>/dev/null
    cmp -s "$file" "$WORK/flip_$size/$sha" || check "$size B: a flipped byte does not check complete" sh -c "! '$TOOL' verify '$WORK/$size.torrent' '$WORK/flip_$size'"
    "$TSWARM" seed "$file" --listen "$PORT" --no-dht --no-lsd --state-dir "$WORK/state" > "$WORK/seed_$size.log" 2>&1 &
    seed_pid=$!
    sleep 1
    check "$size B: libtorrent downloads it from tswarm seed" "$TOOL" download "$WORK/$size.torrent" "$WORK/get_$size" "127.0.0.1:$PORT" 60
    check "$size B: downloaded bytes equal" cmp -s "$file" "$WORK/get_$size/$sha"
    [ "$seed_pid" -gt 0 ] && kill "$seed_pid"
    wait "$seed_pid" 2>/dev/null
    PORT=$((PORT + 1))
done
echo "lt_check_export: $checks checks, $failures failures"
[ $failures -eq 0 ]
