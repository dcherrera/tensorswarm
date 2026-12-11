#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase8_magnet_ui_mutations.sh — proves the "Copy magnet link" tests can fail (daemon endpoint, UI): each mutation
# breaks one rule in a copy of the tree under build/mut/ and the named test must go red. Prints one line per
# mutation; exits non-zero if any stays green. UI=1 adds the UI mutation (native
# autotest, needs SDL3; the browser check only sees the download finish).
# Usage: test/mutation/phase8_magnet_ui_mutations.sh   (from the repo root; a few minutes)
set -u
ROOT=$(pwd)
MUT="$ROOT/build/mut"
survived=0

mutate() {   # mutate <description> <file> <perl substitution> <test command run in the copy>
    description=$1; file=$2; substitution=$3; test_command=$4
    rm -rf "$MUT"; mkdir -p "$MUT"
    (cd "$ROOT" && tar cf - --exclude ./build --exclude ./third_party/foundry --exclude ./third_party/elimgui . ) | (cd "$MUT" && tar xf -)
    mkdir -p "$MUT/third_party"; ln -s "$ROOT/third_party/foundry" "$MUT/third_party/foundry"
    rm -rf "$MUT/third_party/elimgui"; ln -s "$ROOT/third_party/elimgui" "$MUT/third_party/elimgui"
    perl -0pi -e "$substitution" "$MUT/$file"
    if cmp -s "$ROOT/$file" "$MUT/$file"; then echo "BROKEN MUTATION (no change): $description"; survived=$((survived + 1)); return; fi
    if (cd "$MUT" && eval "$test_command") > "$MUT.log" 2>&1; then
        echo "SURVIVED: $description"; survived=$((survived + 1))
    else
        echo "red: $description"
    fi
}

DAEMON="make build/test_daemon >/dev/null && build/test_daemon build"
mutate "magnets route missing" src/daemon/tswarmd_api.c 's/return get_magnets\(daemon, target, body, writer\);/return reply_error(body, 404, "no such route");/' "$DAEMON"
mutate "magnets before the download is done" src/daemon/tswarmd_magnets.c 's/if \(job->state != TSWARMD_DONE\) \{/if (0) {/' "$DAEMON"
mutate "record cache not read" src/daemon/tswarmd_magnets.c 's/int hit = tsw_record_cache_load\(cache_dir, &status, record, &layer\) == 0;/int hit = 0;/' "$DAEMON"
mutate "cached record of other bytes used" src/daemon/tswarmd_magnets.c 's/ && memcmp\(record->sha256, sha256, 32\) == 0 \? 0 : -1;/ ? 0 : -1;/' "$DAEMON"
mutate "root from the link ignored" src/daemon/tswarmd_magnets.c 's/if \(!link.has_root && cached_record/if (cached_record/' "$DAEMON"
if [ "${UI:-0}" = 1 ]; then
    mutate "ui: magnets reply not read" ui/tswarm_ui.c 's/else if \(request_id == REQUEST_MAGNETS\) copy_magnets\(&document\);//' "make ui-native test-ui"
fi

rm -rf "$MUT"
[ $survived -eq 0 ]
