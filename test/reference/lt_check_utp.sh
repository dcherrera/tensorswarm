#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# lt_check_utp.sh — uTP interop gate (BEP 29): a stock v2 client (libtorrent 2.x, Homebrew) with TCP turned off
# downloads a file from `tswarm seed` over uTP alone, byte-equal, and no TCP connection is made. Loopback only, no
# DHT or LSD on either side (the seeder binds its UDP listen port itself). Sizes: one block, one piece, 3 pieces,
# ~20 MiB, by torrent file; 3 pieces again by magnet (BEP 9 metadata and BEP 52 hashes over uTP). LT_BIG=1 adds
# 256 MiB. Controls: a seeder with --no-utp gives the uTP-only client nothing, yet serves it once TCP is back on.
# Not part of `make test` (needs libtorrent).
# Usage: test/reference/lt_check_utp.sh <tswarm>   (from the repo root)
set -u
TSWARM=$1
WORK=build/lt_check_utp
rm -rf "$WORK"; mkdir -p "$WORK"
TOOL=build/libtorrent_reference/lt_check_torrent
mkdir -p build/libtorrent_reference
c++ -std=c++17 -O1 test/reference/lt_check_torrent.cpp $(pkg-config --cflags --libs libtorrent-rasterbar) \
    -I"$(brew --prefix boost)/include" -I"$(brew --prefix openssl)/include" -o "$TOOL" || exit 1
PORT=$((40000 + $$ % 20000))
failures=0
checks=0
seed_pid=0
check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@" > "$WORK/last.log" 2>&1; then echo "ok   $description$(sed -n 's/.*\(, connections .*\)/\1/p' "$WORK/last.log")"
    else failures=$((failures + 1)); echo "FAIL $description"; cat "$WORK/last.log"; fi
}
start_seed() {   # start_seed <file> <extra option...>
    file=$1; shift
    "$TSWARM" seed "$file" --listen "$PORT" --no-dht --no-lsd --state-dir "$WORK/state" "$@" > "$WORK/seed_$PORT.log" 2>&1 &
    seed_pid=$!
    sleep 1
}
stop_seed() {
    [ "$seed_pid" -gt 0 ] && kill "$seed_pid"
    wait "$seed_pid" 2>/dev/null
    seed_pid=0
    PORT=$((PORT + 1))
}
trap 'stop_seed' INT TERM
sizes="16384 4194304 12582912 20971523"
[ "${LT_BIG:-0}" = 1 ] && sizes="$sizes 268435459"
for size in $sizes; do
    file="$WORK/$size.bin"
    head -c "$size" /dev/urandom > "$file"
    sha=$(shasum -a 256 "$file" | cut -d' ' -f1)
    "$TSWARM" export-torrent "$file" -o "$WORK/$size.torrent" > "$WORK/$size.export.log" || exit 1
    mkdir -p "$WORK/get_$size" "$WORK/magnet_$size"
    seconds=60; [ "$size" -gt 100000000 ] && seconds=600
    start_seed "$file"
    check "$size B: libtorrent downloads it over uTP only" "$TOOL" --utp-only download "$WORK/$size.torrent" "$WORK/get_$size" "127.0.0.1:$PORT" "$seconds"
    check "$size B: downloaded bytes equal" cmp -s "$file" "$WORK/get_$size/$sha"
    if [ "$size" = 12582912 ]; then
        magnet=$("$TSWARM" magnet "$file" --peer "127.0.0.1:$PORT") || exit 1
        check "$size B: libtorrent fetches it by magnet over uTP only" "$TOOL" --utp-only magnet "$magnet" "$WORK/magnet_$size" "127.0.0.1:$PORT" "$seconds"
        check "$size B: magnet download bytes equal" cmp -s "$file" "$WORK/magnet_$size/$sha"
    fi
    stop_seed
    rm -f "$file" "$WORK/get_$size/$sha" "$WORK/magnet_$size/$sha"
done
file="$WORK/control.bin"   # the controls: the gate must be able to fail
head -c 4194305 /dev/urandom > "$file"
"$TSWARM" export-torrent "$file" -o "$WORK/control.torrent" > "$WORK/control.export.log" || exit 1
mkdir -p "$WORK/control_utp" "$WORK/control_tcp"
start_seed "$file" --no-utp
check "a seeder with --no-utp gives the uTP-only client nothing" sh -c "! '$TOOL' --utp-only download '$WORK/control.torrent' '$WORK/control_utp' '127.0.0.1:$PORT' 10"
check "the same seeder serves the client over TCP" "$TOOL" download "$WORK/control.torrent" "$WORK/control_tcp" "127.0.0.1:$PORT" 60
stop_seed
echo "lt_check_utp: $checks checks, $failures failures"
[ $failures -eq 0 ]
