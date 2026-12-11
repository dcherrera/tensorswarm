#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase8_privacy_mutations.sh — proves the privacy-mode tests (spec §12) can fail: each mutation breaks one rule in a copy of the tree under
# build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays green.
# Usage: test/mutation/phase8_privacy_mutations.sh   (from the repo root; a few minutes)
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


PRIVACY="make all >/dev/null && sh test/host/test_privacy_local.sh build/tswarm build/test_privacy_local"
DAEMON="make build/test_daemon >/dev/null && build/test_daemon build"
mutate "web mode still contacts given peers" src/cli/tswarm_main.c 's/        request.peer_count = 0;\n        if \(request.web_count == 0\)/        if (request.web_count == 0)/' "$PRIVACY"
mutate "web mode keeps LAN discovery" src/cli/tswarm_privacy.c 's/    dht->lsd_enabled = 0;\n//' "$PRIVACY"
mutate "leech mode seeds after the download" src/cli/tswarm_privacy.c 's/    \*no_seed = 1;\n//' "$PRIVACY"
mutate "seed accepts --mode leech" src/cli/tswarm_seed_options.c 's/if \(options->mode == TSWARM_MODE_SEED\) return 0;/return 0;/' "$PRIVACY"
mutate "notice shown every time" src/cli/tswarm_privacy.c 's/O_CREAT \| O_EXCL \| O_NOFOLLOW/O_CREAT | O_NOFOLLOW/' "$PRIVACY"
mutate "daemon children not told the mode" src/daemon/tswarmd_jobs.c 's/if \(settings->mode != TSWARMD_MODE_SEED\) \{/if (0) {/' "$DAEMON"
mutate "daemon seeds in leech mode" src/daemon/tswarmd_seeding.c 's/ && daemon->settings.mode == TSWARMD_MODE_SEED//' "$DAEMON"
mutate "daemon mode not saved" src/daemon/tswarmd_store.c 's/    tsw_json_key\(writer, "mode"\);.*\n//' "$DAEMON"

rm -rf "$MUT"
[ $survived -eq 0 ]
