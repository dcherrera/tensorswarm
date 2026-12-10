#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_merkle_reference.sh — independent check of `tswarm record`: recomputes the BEP 52 root with openssl + xxd
# (16 KiB leaves, zero leaf hashes padding to a power of two) and sha256 with shasum, on random files of edge sizes.
# Usage: test/host/test_merkle_reference.sh <path-to-tswarm> <fixture-dir>
set -eu
TSWARM=$1
WORK=$2
mkdir -p "$WORK"
failures=0
checks=0

hash_hex_pair() { printf '%s%s' "$1" "$2" | xxd -r -p | openssl dgst -sha256 -binary | xxd -p -c 32; }

reference_root() {
    rm -rf "$WORK/blocks"; mkdir "$WORK/blocks"
    split -b 16384 -a 6 "$1" "$WORK/blocks/b."
    for block in "$WORK"/blocks/b.*; do openssl dgst -sha256 -binary "$block" | xxd -p -c 32; done > "$WORK/layer"
    pad=0000000000000000000000000000000000000000000000000000000000000000
    while [ "$(wc -l < "$WORK/layer")" -gt 1 ]; do
        : > "$WORK/next"
        set -- $(cat "$WORK/layer")
        while [ $# -gt 0 ]; do
            left=$1; shift
            if [ $# -gt 0 ]; then right=$1; shift; else right=$pad; fi
            hash_hex_pair "$left" "$right" >> "$WORK/next"
        done
        mv "$WORK/next" "$WORK/layer"
        pad=$(hash_hex_pair "$pad" "$pad")
    done
    cat "$WORK/layer"
}

for size in 1 16384 16385 49157 4194304 4194305 9437307; do
    file="$WORK/random_$size.bin"
    head -c "$size" /dev/urandom > "$file"
    out=$("$TSWARM" record "$file")
    got_root=$(printf '%s\n' "$out" | sed -n 's/^root //p')
    got_sha=$(printf '%s\n' "$out" | sed -n 's/^sha256 //p')
    want_root=$(reference_root "$file")
    want_sha=$(shasum -a 256 "$file" | cut -d' ' -f1)
    checks=$((checks + 2))
    [ "$got_root" = "$want_root" ] || { failures=$((failures + 1)); echo "FAIL root size=$size got=$got_root want=$want_root"; }
    [ "$got_sha" = "$want_sha" ] || { failures=$((failures + 1)); echo "FAIL sha256 size=$size"; }
done
rm -rf "$WORK/blocks" "$WORK/layer"
echo "test_merkle_reference: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
