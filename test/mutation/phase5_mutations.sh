#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase5_mutations.sh — proves the Phase 5 tests can fail: each mutation breaks one rule in a copy of the tree under
# build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays green.
# Usage: test/mutation/phase5_mutations.sh   (from the repo root; takes a few minutes)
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

UNIT="make build/test_publisher >/dev/null && build/test_publisher build"
mutate "ML-DSA-65 result ignored" src/publisher/tsw_signature_object.c 's/all_verify &= tsw_mldsa65_verify\(/(void)tsw_mldsa65_verify(/' "$UNIT"
mutate "Ed25519 result ignored" src/publisher/tsw_signature_object.c 's/all_verify &= tsw_ed25519_verify\(/(void)tsw_ed25519_verify(/' "$UNIT"
mutate "required algorithm set not enforced" src/publisher/tsw_signature_object.c \
    's/if \(\(signature->algorithms & TSW_ALGORITHMS_REQUIRED\) != TSW_ALGORITHMS_REQUIRED\) return -1;//' "$UNIT"
mutate "no domain tag in the signed message" src/publisher/tsw_signature_object.c 's/memcpy\(message \+ used, tag, strlen\(tag\) \+ 1\);/memcpy(message + used, "x", 2);/' "$UNIT"
mutate "body and signature algorithm lists not compared" src/publisher/tsw_release_record.c 's/ && signature.algorithms == release->algorithms//' "$UNIT"
mutate "record name not bound" src/publisher/tsw_release_record.c 's/ && strcmp\(release->name, name\) == 0//' "$UNIT"
mutate "older record accepted (replay)" src/publisher/tsw_release_store.c 's/stored.seq >= candidate.seq/stored.seq > candidate.seq + 1000/' "$UNIT"
mutate "group/world-readable key accepted" src/publisher/tsw_key_file.c 's/if \(info.st_mode & \(S_IRWXG \| S_IRWXO\)\)/if (0)/' "$UNIT"
mutate "unknown algorithm id indexes the table (fuzz)" src/publisher/tsw_signature_object.c 's/if \(index <= previous\) return -1;/if (index >= 0 && index <= previous) return -1;/' \
    "make build/fuzz_signature >/dev/null && build/fuzz_signature 100000"
mutate "resolve trusts an unverified record" src/publisher/tsw_release_store.c \
    's/if \(tsw_release_verify\(bytes, length, key_set, name, &candidate\) != 0\) return -1;/if (tsw_release_parse(bytes, length, \&candidate, \&(tsw_signature_object){0}) != 0) return -1;/' \
    "make all build/tsw_test_flip_proxy >/dev/null && sh test/host/test_publisher_local.sh build/tswarm build/tsw_test_flip_proxy build/test_publisher_local"

rm -rf "$MUT"
[ $survived -eq 0 ]
