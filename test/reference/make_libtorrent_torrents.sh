#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# make_libtorrent_torrents.sh — run once on a machine with libtorrent-rasterbar 2.x (Homebrew): writes a v2 .torrent
# made by libtorrent for each pattern size (test/host/tsw_test_pattern.h) into test/reference/libtorrent/. Each file
# is named by its sha256 (our canonical torrent's name). test_libtorrent_roots checks them on every `make test`.
# Usage: test/reference/make_libtorrent_torrents.sh   (from the repo root)
set -eu
OUT=test/reference/libtorrent
WORK=build/libtorrent_reference
mkdir -p "$WORK/files" "$OUT"
c++ -std=c++17 -O1 test/reference/make_v2_torrent.cpp $(pkg-config --cflags --libs libtorrent-rasterbar) \
    -I"$(brew --prefix boost)/include" -I"$(brew --prefix openssl)/include" -o "$WORK/make_v2_torrent"
cc -O1 test/host/tsw_test_pattern_file.c -o "$WORK/tsw_test_pattern_file"
SIZES=$(sed -n '/tsw_test_pattern_sizes\[\]/,/};/p' test/host/tsw_test_pattern.h | sed '1d;$d' | tr -c '0-9' ' ')
for bytes in $SIZES; do
    "$WORK/tsw_test_pattern_file" "$bytes" "$WORK/pattern"
    sha=$(shasum -a 256 "$WORK/pattern" | cut -d' ' -f1)
    mv "$WORK/pattern" "$WORK/files/$sha"
    "$WORK/make_v2_torrent" "$WORK/files/$sha" "$OUT/$bytes.torrent"
    rm -f "$WORK/files/$sha"
    echo "$bytes $sha"
done
