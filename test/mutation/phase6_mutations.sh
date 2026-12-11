#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase6_mutations.sh — proves the Phase 6 tests can fail: each mutation breaks one rule in a copy of the tree under
# build/mut/ and the named test must go red. Prints one line per mutation; exits non-zero if any stays green.
# Usage: test/mutation/phase6_mutations.sh   (from the repo root; a few minutes)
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

CONTROL="make build/test_control >/dev/null && build/test_control build"
DAEMON="make build/test_daemon >/dev/null && build/test_daemon build"
LOCAL="make all build/tsw_test_flood >/dev/null && sh test/host/test_daemon_local.sh build/tswarm build/tswarmd build/tsw_test_flood build/test_daemon_local"
mutate "token compared by prefix only" src/control/tsw_control_auth.c 's/for \(int i = 0; i < TSW_CONTROL_TOKEN_HEX; i\+\+\)/for (int i = 0; i < 8; i++)/' "$CONTROL"
mutate "Host not checked (DNS rebinding)" src/control/tsw_control_auth.c 's/!host_allowed\(policy, request->host\)/0/' "$CONTROL"
mutate "Origin not checked (CSRF)" src/control/tsw_control_auth.c 's/request->has_origin && !origin_allowed/0 \&\& !origin_allowed/' "$CONTROL"
mutate "form POSTs accepted" src/control/tsw_control_auth.c 's/return TSW_CONTROL_NOT_JSON;/return TSW_CONTROL_ALLOWED;/' "$CONTROL"
mutate "remote peers accepted" src/control/tsw_control_auth.c 's/if \(!peer_is_loopback && !policy->lan_host\)/if (0)/' "$CONTROL"
mutate "world-readable token accepted" src/control/tsw_control_auth.c 's/if \(status.st_mode & 077\)/if (0)/' "$CONTROL"
mutate "duplicate Host accepted" src/control/tsw_control_request.c 's/if \(\*present \|\| length/if (length/' "$CONTROL"
mutate "Transfer-Encoding accepted" src/control/tsw_control_request.c 's/return 501;/return 0;/' "$CONTROL"
# (ASan cannot see this overflow: it stays inside the request struct; the unit test's 513-byte Host does.)
mutate "kept header length not bounded" src/control/tsw_control_request.c 's/if \(\*present \|\| length > TSW_CONTROL_REQUEST_MAX_VALUE\) return 400;/if (*present) return 400;/' "$CONTROL"
mutate "request target length not bounded" src/control/tsw_control_request.c 's/if \(target_length > TSW_CONTROL_REQUEST_MAX_TARGET\) return 414;//' "$CONTROL"
mutate "body length not checked against the bytes received (fuzz)" src/control/tsw_control_request.c \
    's/if \(length - request->head_length < request->content_length\) return 0;//' "make build/fuzz_control >/dev/null && build/fuzz_control 200000"
mutate "head scan reads past the input (fuzz)" src/control/tsw_control_request.c 's/bytes\[i\] == .\\r. && i \+ 1 < length && /bytes[i] == 13 \&\& /' \
    "make build/fuzz_control >/dev/null && build/fuzz_control 200000"
mutate "download starts before the licence is accepted" src/daemon/tswarmd_jobs.c 's/job->state = TSWARMD_AWAITING_ACCEPT;/job->state = TSWARMD_QUEUED;/' "$DAEMON"
mutate "manifest without a licence accepted" src/daemon/tswarmd_jobs.c 's/if \(succeeded && job->licence\[0\] && stat/if (succeeded \&\& stat/' "$DAEMON"
mutate "output name keeps slashes" src/daemon/tswarmd_jobs.c "s/if \\(kept == '\\/' \\|\\| kept == ' '\\) kept = '_';/if (kept == ' ') kept = '_';/" "$DAEMON"
mutate "settings partially applied" src/daemon/tswarmd_store.c 's/apply_setting\(&updated, document/apply_setting(settings, document/' "$DAEMON"
mutate "slow clients never cut off" src/daemon/tswarmd_server.c 's/if \(client->fd >= 0 && now >= client->deadline_ms\) close_connection\(client\);/(void)now;/' "$LOCAL"
mutate "connection cap raised past the test's 32" src/daemon/tswarmd_server.h 's/MAX_CONNECTIONS 32/MAX_CONNECTIONS 128/' "$LOCAL"

UI="make all ui-web ui-native >/dev/null && sh test/host/test_ui_local.sh build/tswarm build/tswarmd build/ui build/tswarm-ui build/test_ui_local"
if command -v pkg-config > /dev/null && pkg-config --exists sdl3; then
    mutate "WASM UI sends no token" ui/web/tswarm_ui.js "s/const headers = \\{ Authorization: 'Bearer ' \\+ token \\};/const headers = {};/" "$UI"
    mutate "UI never accepts the licence" ui/tswarm_ui.c 's/job_action\(download->id, "accept"\);\n        if \(strcmp\(download->state, "done"\)/(void)0;\n        if (strcmp(download->state, "done")/' "$UI"
else
    echo "skipped: UI mutations (no SDL3)"
fi

rm -rf "$MUT"
[ $survived -eq 0 ]
