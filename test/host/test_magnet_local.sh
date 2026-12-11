#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_magnet_local.sh — magnet links (spec §20.1) on one machine: `tswarm magnet` for a file, a tswarm:f/ link and a
# manifest (infohash = `tswarm record`'s, dn / ws percent-encoded, refusals); then a seeder serves the info dict over
# BEP 9 and the piece layer with proofs over BEP 52 to a client holding only the magnet (tsw_test_metadata_client).
# The stock-client gate is test/reference/lt_check_magnet.sh (libtorrent; not in CI).
# Usage: test/host/test_magnet_local.sh <tswarm> <tsw_test_metadata_client> <work-dir>
set -u
TSWARM=$1
CLIENT=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK/model/sub"; WORK=$(cd "$WORK" && pwd)
PORT=$((40000 + $$ % 20000))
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

head -c 9437189 /dev/urandom > "$WORK/big.bin"
printf 'x' > "$WORK/a b&c.bin"
: > "$WORK/empty.bin"
field() { "$TSWARM" record "$1" | sed -n "s/^$2 //p"; }
INFOHASH=$(field "$WORK/big.bin" infohash_v2)
SHA=$(field "$WORK/big.bin" sha256)
ROOT=$(field "$WORK/big.bin" root)

# a plain file: the canonical torrent's infohash, base name, size; web seeds and peers
"$TSWARM" magnet "$WORK/big.bin" --web "https://example.com/m/big.bin?x=1" --peer 127.0.0.1:6881 > "$WORK/file.out"
check "file magnet" [ "$(cat "$WORK/file.out")" = "magnet:?xt=urn:btmh:1220$INFOHASH&dn=big.bin&xl=9437189&ws=https%3A%2F%2Fexample.com%2Fm%2Fbig.bin%3Fx%3D1&x.pe=127.0.0.1:6881" ]
"$TSWARM" magnet "$WORK/a b&c.bin" > "$WORK/name.out"
check "dn percent-encoded" has "$WORK/name.out" "&dn=a%20b%26c.bin&xl=1\$"
check "one line per file" [ "$("$TSWARM" magnet "$WORK/big.bin" "$WORK/a b&c.bin" | wc -l | tr -d ' ')" = 2 ]

# a tswarm:f/ link with its root gives the same infohash; without the root there is none
"$TSWARM" magnet "tswarm:f/$SHA?s=9437189&r=$ROOT" > "$WORK/link.out"
check "link magnet" [ "$(cat "$WORK/link.out")" = "magnet:?xt=urn:btmh:1220$INFOHASH&dn=$SHA&xl=9437189" ]
check "link without root refused" sh -c "! '$TSWARM' magnet 'tswarm:f/$SHA?s=9437189' 2> '$WORK/noroot.err'"
check "  says why" has "$WORK/noroot.err" "has no root"

# refusals: empty file, http web seed, odd peer, nothing given
check "empty file refused" sh -c "! '$TSWARM' magnet '$WORK/empty.bin' 2>/dev/null"
"$TSWARM" magnet "$WORK/big.bin" --web http://example.com/x > /dev/null 2>&1
check "http web seed refused (usage)" [ $? -eq 2 ]
"$TSWARM" magnet "$WORK/big.bin" --peer 'a b:1' > /dev/null 2>&1
check "bad peer refused (usage)" [ $? -eq 2 ]
"$TSWARM" magnet > /dev/null 2>&1
check "no target (usage)" [ $? -eq 2 ]

# a manifest: one magnet per file with a root, dn = its path; the empty file is skipped with a note
cp "$WORK/big.bin" "$WORK/model/model.safetensors"
printf '{"a":1}' > "$WORK/model/sub/config.json"
: > "$WORK/model/sub/tokenizer.json"
printf 'MIT' > "$WORK/model/LICENSE"
"$TSWARM" manifest build "$WORK/model" --licence MIT --licence-file LICENSE -o "$WORK/model.tswm" > "$WORK/build.log" 2>&1
check "manifest built" [ -s "$WORK/model.tswm" ]
"$TSWARM" magnet --manifest-file "$WORK/model.tswm" > "$WORK/manifest.out" 2> "$WORK/manifest.err"
check "manifest magnets exit 0" [ $? -eq 0 ]
check "  three files (empty one skipped)" [ "$(wc -l < "$WORK/manifest.out" | tr -d ' ')" = 3 ]
check "  weights by infohash" has "$WORK/manifest.out" "urn:btmh:1220$INFOHASH&dn=model.safetensors&xl=9437189"
check "  path in dn" has "$WORK/manifest.out" "&dn=sub%2Fconfig.json&xl=7"
check "  empty file noted" has "$WORK/manifest.err" "tokenizer.json is empty"

# the seeder answers a magnet-only client: info dict over BEP 9, piece layer with proofs over BEP 52
for file in "$WORK/big.bin" "$WORK/a b&c.bin"; do
    "$TSWARM" seed "$file" --listen "$PORT" --no-dht --no-lsd --state-dir "$WORK/seeder" > "$WORK/seed_$PORT.log" 2>&1 &
    seed_pid=$!; pids="$pids $seed_pid"
    sleep 1
    check "metadata client vs seeder ($(basename "$file"))" "$CLIENT" "$PORT" "$file"
    kill "$seed_pid" 2>/dev/null; wait "$seed_pid" 2>/dev/null
    PORT=$((PORT + 1))
done

echo "test_magnet_local: $checks checks, $failures failures"
[ $failures -eq 0 ]
