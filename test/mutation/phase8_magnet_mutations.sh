#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase8_magnet_mutations.sh — proves the magnet-link tests can fail: each mutation breaks one rule in a copy of the
# tree under build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays
# green. LT=1 also runs the libtorrent gate (test/reference/lt_check_magnet.sh, Mac with Homebrew libtorrent) against
# two seeder mutations (LT_ONLY=1: only those). A seeder that refuses proofs is not one: libtorrent then checks the
# whole downloaded file against the root and still completes; wrong hashes it does notice.
# Usage: test/mutation/phase8_magnet_mutations.sh   (from the repo root; a few minutes)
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

WIRE="make build/test_wire >/dev/null && build/test_wire"
TREE="make build/test_piece_tree >/dev/null && build/test_piece_tree"
LINK="make build/test_link_json >/dev/null && build/test_link_json"
LOCAL="make build/tswarm build/tsw_test_metadata_client >/dev/null && \
       sh test/host/test_magnet_local.sh build/tswarm build/tsw_test_metadata_client build/test_magnet_local"
LT_GATE="make build/tswarm >/dev/null && sh test/reference/lt_check_magnet.sh build/tswarm"

if [ "${LT_ONLY:-0}" != 1 ]; then

mutate "seeder ignores ut_metadata requests" src/transfer/tsw_seeder.c 's/return answer_metadata_request\(connection, message\);/return 0;/' "$LOCAL"
mutate "info dict piece shifted by a byte" src/transfer/tsw_seeder.c 's/reply.data = info.bytes \+ start;/reply.data = info.bytes + start + 1; reply.data_length--;/' "$LOCAL"
mutate "no reject past the info dict" src/transfer/tsw_seeder.c 's/reply.type = TSW_METADATA_REJECT;/reply.type = TSW_METADATA_DATA;/' "$LOCAL"
mutate "proof layers refused (old seeder)" src/hash/tsw_piece_tree.c 's/proof_layers >= tree->height\)/proof_layers != 0)/' "$LOCAL"
mutate "handshake without metadata_size" src/wire/tsw_extended_handshake.c 's/if \(record\) \{\n        tsw_bencode_write_key\(&writer, "metadata_size"\);/if (0) {\n        tsw_bencode_write_key(\&writer, "metadata_size");/' "$WIRE"
mutate "metadata_size not capped" src/wire/tsw_extended_handshake.c 's/"metadata_size", 1, TSW_METADATA_MAX_SIZE\)/"metadata_size", 1, INT64_MAX)/' "$WIRE"
mutate "request may carry bytes" src/wire/tsw_metadata_message.c 's/return consumed == length \? 0 : -1;/return 0;/' "$WIRE"
mutate "data length not exact" src/wire/tsw_metadata_message.c 's/if \(trailing_length != expected\) return -1;/if (trailing_length < expected) return -1;/' "$WIRE"
mutate "uncle from the wrong side" src/hash/tsw_piece_tree.c 's/\(index >> height\) \^ 1u/(index >> height)/' "$TREE"
mutate "one uncle short" src/hash/tsw_piece_tree.c 's/proof_layers \+ 1 - subtree_height : 0/proof_layers - subtree_height : 0/' "$TREE"
mutate "zero padding leaves" src/hash/tsw_piece_tree.c 's/tsw_merkle_padding_hash\(piece_level, padding\);/memset(padding, 0, 32);/' "$TREE"
mutate "dn not percent-encoded" src/manifest/tsw_link.c 's/append_encoded\(out, capacity, &used, name, NULL\)/append_encoded(out, capacity, \&used, name, "\/& ")/' "$LINK"
mutate "magnet names the sha256, not the infohash" src/cli/tswarm_magnet_command.c 's/tsw_link_format_magnet\(infohash,/tsw_link_format_magnet(record->sha256,/' "$LOCAL"
fi
if [ "${LT:-0}" = 1 ] || [ "${LT_ONLY:-0}" = 1 ]; then
    mutate "lt: seeder ignores ut_metadata requests" src/transfer/tsw_seeder.c 's/return answer_metadata_request\(connection, message\);/return 0;/' "$LT_GATE"
    mutate "lt: wrong padding hashes in the layer answer" src/hash/tsw_piece_tree.c 's/tsw_merkle_padding_hash\(piece_level, padding\);/memset(padding, 0, 32);/' "$LT_GATE"
fi

rm -rf "$MUT"
[ $survived -eq 0 ]
