#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase7_peers_first_mutations.sh — proves the peers-first web seed tests (spec §7) can fail: each mutation breaks one
# rule in a copy of the tree under build/mut/ and the named test must go red. Exits non-zero if any stays green.
# Usage: test/mutation/phase7_peers_first_mutations.sh   (from the repo root; a few minutes)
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

PICKER="make build/test_piece_picker >/dev/null && build/test_piece_picker build"
FETCH="make all build/tsw_test_flip_proxy build/tsw_test_impersonate_proxy >/dev/null && sh test/host/test_fetch_local.sh build/tswarm build/tsw_test_flip_proxy build/test_fetch build/tsw_test_impersonate_proxy"
mutate "web seeds never wait for peers (unit)" src/transfer/tsw_piece_picker.c 's/if \(!me->is_peer && !web_assist && serving_peer_has\(sources, source_count, piece\)\) continue;//' "$PICKER"
mutate "web seeds never wait for peers (e2e)" src/transfer/tsw_piece_picker.c 's/if \(!me->is_peer && !web_assist && serving_peer_has\(sources, source_count, piece\)\) continue;//' "$FETCH"
mutate "choked peers count as serving" src/transfer/tsw_piece_picker.c 's/sources\[i\].is_peer && sources\[i\].serving && /sources[i].is_peer \&\& /' "$PICKER"
mutate "no endgame" src/transfer/tsw_piece_picker.c 's/return picker->todo_count == 0 && holders == 1/return 0 \&\& holders == 1/' "$PICKER"
mutate "web streams double each other in the endgame" src/transfer/tsw_piece_picker.c 's/\(is_peer \|\| picker->peer_holders\[piece\] == 1\)/1/' "$PICKER"
mutate "second copy also counts as done" src/transfer/tsw_piece_picker.c 's/if \(picker->state\[piece\] == TSW_PIECE_DONE\) return 0;//' "$PICKER"
mutate "release ignores the other holder" src/transfer/tsw_piece_picker.c 's/ \|\| picker->peer_holders\[piece\] \+ picker->web_holders\[piece\] > 0\) return;/) return;/' "$PICKER"
mutate "floor never lets web seeds help (unit)" src/transfer/tsw_piece_picker.c 's/\(windows > 1 \|\| peer_floor->window_bytes < needed\)/0/' "$PICKER"
mutate "floor never lets web seeds help (e2e)" src/transfer/tsw_piece_picker.c 's/\(windows > 1 \|\| peer_floor->window_bytes < needed\)/0/' "$FETCH"
mutate "floor always lets web seeds help (e2e)" src/transfer/tsw_fetch.c 's/int web_assist = job->web_race \|\| tsw_peer_floor_web_assist/int web_assist = 1 || tsw_peer_floor_web_assist/' "$FETCH"
mutate "--web-race ignored" src/transfer/tsw_fetch.c 's/job->web_race = job->request->web_race;//' "$FETCH"

rm -rf "$MUT"
[ $survived -eq 0 ]
