#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# lt_check_magnet.sh — magnet gate (spec §20.1): a stock v2 client (libtorrent 2.x, Homebrew) given only the
# `tswarm magnet` link and our seeder as its one peer (no DHT) fetches the info dict over BEP 9, the piece layer
# over BEP 52 hash requests with proofs, then the file, byte-equal. A magnet with a wrong infohash gets nothing.
# Sizes cover one block, one piece, 2 / 3 / 6 pieces (proofs inside the range); LT_BIG=1 adds 514 pieces (2 GiB,
# an uncle hash above the 512-hash range; needs ~4 GiB free in build/). Not part of `make test` (needs libtorrent).
# Usage: test/reference/lt_check_magnet.sh <tswarm>   (from the repo root)
set -u
TSWARM=$1
WORK=build/lt_check_magnet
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
sizes="1 16384 4194304 4194305 9437189 20971523"
[ "${LT_BIG:-0}" = 1 ] && sizes="$sizes 2151677953"
for size in $sizes; do
    file="$WORK/$size.bin"
    if [ "$size" -gt 100000000 ]; then
        { head -c 1048576 /dev/urandom; dd if=/dev/zero bs=1048576 count=$((size / 1048576 - 1)) 2>/dev/null; head -c $((size % 1048576)) /dev/urandom; } > "$file"
    else
        head -c "$size" /dev/urandom > "$file"
    fi
    sha=$(shasum -a 256 "$file" | cut -d" " -f1)
    magnet=$("$TSWARM" magnet "$file" --peer "127.0.0.1:$PORT") || exit 1
    "$TSWARM" seed "$file" --listen "$PORT" --no-dht --no-lsd --state-dir "$WORK/state" > "$WORK/seed_$size.log" 2>&1 &
    seed_pid=$!
    sleep 1
    mkdir -p "$WORK/get_$size" "$WORK/wrong_$size"
    seconds=60; [ "$size" -gt 100000000 ] && seconds=600
    check "$size B: libtorrent fetches it by magnet alone" "$TOOL" magnet "$magnet" "$WORK/get_$size" "127.0.0.1:$PORT" "$seconds"
    check "$size B: downloaded bytes equal" cmp -s "$file" "$WORK/get_$size/$sha"
    rm -f "$WORK/get_$size/$sha"
    if [ "$size" = 1 ]; then   # one hex digit of the infohash changed: the seeder holds no such torrent
        wrong=$(printf '%s' "$magnet" | sed 's/urn:btmh:1220\(.\)/urn:btmh:1220X\1/; s/1220X0/12201/; s/1220X[^0]/12200/')
        check "a wrong infohash gets no metadata" sh -c "! '$TOOL' magnet '$wrong' '$WORK/wrong_$size' '127.0.0.1:$PORT' 10"
    fi
    [ "$seed_pid" -gt 0 ] && kill "$seed_pid"
    wait "$seed_pid" 2>/dev/null
    rm -f "$file"
    PORT=$((PORT + 1))
done
echo "lt_check_magnet: $checks checks, $failures failures"
[ $failures -eq 0 ]
