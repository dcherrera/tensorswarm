#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase3_record_cache_mutations.sh — proves the record-cache tests can fail: each mutation breaks one rule in a copy of the tree under
# build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays green.
# Usage: test/mutation/phase3_record_cache_mutations.sh   (from the repo root; a few minutes)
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


UNIT="make build/test_record_cache >/dev/null && build/test_record_cache build"
LOCAL="make all >/dev/null && sh test/host/test_record_cache_local.sh build/tswarm build/test_record_cache_local"
mutate "entry used after the file changed (unit)" src/record/tsw_record_cache.c 's/if \(get_u64\(entry \+ 8 \+ 8 \* i\) != fields\[i\]\) return -1;/(void)fields;/' "$UNIT"
mutate "entry used after the file changed (seed)" src/record/tsw_record_cache.c 's/if \(get_u64\(entry \+ 8 \+ 8 \* i\) != fields\[i\]\) return -1;/(void)fields;/' "$LOCAL"
mutate "entry checksum not checked" src/record/tsw_record_cache.c 's/return memcmp\(digest, entry \+ length - 32, 32\) == 0 \? 0 : -1;/(void)digest; return 0;/' "$UNIT"
mutate "layer not checked against the root" src/record/tsw_record_cache.c 's/if \(layer_length > 0 && !tsw_merkle_piece_layer_matches_root/if (0 \&\& !tsw_merkle_piece_layer_matches_root/' "$UNIT"
mutate "entries never written" src/transfer/tsw_seeder.c 's/tsw_record_cache_store\(cache_dir, &after, &served->record, layer->bytes, layer->length\) != 0\)/0)/' "$LOCAL"

rm -rf "$MUT"
[ $survived -eq 0 ]
