#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase8_export_mutations.sh — proves the export-torrent tests can fail: each mutation breaks one rule in a copy of the tree under
# build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays green.
# Usage: test/mutation/phase8_export_mutations.sh   (from the repo root; about a minute)
set -u
ROOT=$(pwd)
MUT="$ROOT/build/mut"
survived=0

mutate() {   # mutate <description> <file> <perl substitution> <test command run in the copy>
    description=$1; file=$2; substitution=$3; test_command=$4
    rm -rf "$MUT"; mkdir -p "$MUT"
    (cd "$ROOT" && tar cf - --exclude ./build --exclude ./third_party/foundry . ) | (cd "$MUT" && tar xf -)
    mkdir -p "$MUT/third_party"; ln -s "$ROOT/third_party/foundry" "$MUT/third_party/foundry"
    perl -0pi -e "$substitution" "$MUT/$file"
    if cmp -s "$ROOT/$file" "$MUT/$file"; then echo "BROKEN MUTATION (no change): $description"; survived=$((survived + 1)); return; fi
    if (cd "$MUT" && eval "$test_command") > "$MUT.log" 2>&1; then
        echo "SURVIVED: $description"; survived=$((survived + 1))
    else
        echo "red: $description"
    fi
}


REFERENCE="make build/test_libtorrent_roots >/dev/null && build/test_libtorrent_roots test/reference/libtorrent"
mutate "no piece layers" src/record/tsw_torrent_file.c 's/if \(pieces > 1\) \{   \/\* BEP 52/if (0) {   \/* BEP 52/' "$REFERENCE"
mutate "piece layer keyed by the sha256" src/record/tsw_torrent_file.c 's/tsw_bencode_write_string\(&writer, record->pieces_root, 32\);/tsw_bencode_write_string(\&writer, record->sha256, 32);/' "$REFERENCE"
mutate "info dict not the canonical one" src/record/tsw_torrent_file.c 's/if \(tsw_file_record_encode_info_dict\(record, output\) != 0\) return -1;/tsw_bencode_begin_dict(\&writer); tsw_bencode_end(\&writer);/' "$REFERENCE"
mutate "web seeds dropped" src/record/tsw_torrent_file.c 's/if \(web_count > 0\) \{/if (0) {/' "$REFERENCE"
mutate "layer length not checked" src/record/tsw_torrent_file.c 's/ \|\| piece_layer_length != pieces \* 32//' "$REFERENCE"

rm -rf "$MUT"
[ $survived -eq 0 ]
