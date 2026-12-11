#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_ui_local.sh — the Phase 6 gate on one machine (spec §14.1): tswarmd serves the WASM UI; a model is added and
# fetched from that UI in a headless browser (Chrome, Chromium or Brave, a throwaway profile, no window), and from the
# native UI (tswarm-ui --hidden); both walk the UI's own Add and Accept paths (--autotest / #autotest=). The API is
# not reachable from a LAN address by default. A missing browser or native build is reported as SKIPPED.
# TSWARM_BROWSER picks the browser; TSWARM_BROWSER_FLAGS adds flags (CI: --no-sandbox).
# Usage: test/host/test_ui_local.sh <tswarm> <tswarmd> <ui-dir> <tswarm-ui or -> <work-dir>
set -u
TSWARM=$1
TSWARMD=$2
UI_DIR=$(cd "$3" && pwd)
NATIVE=$4
WORK=$5
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + ($$ + 1000) % 15000))
SEED_PORT=$BASE
DPORT=$((BASE + 1))
failures=0
checks=0
skipped=""
pids=""

stop_started() { for pid in $pids; do [ "$pid" -gt 0 ] && kill "$pid" 2>/dev/null; done; }
trap stop_started EXIT

check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
has() { grep -q -- "$2" "$1"; }

MODEL="$WORK/model"
mkdir -p "$MODEL"
head -c $((6 * 1024 * 1024 + 99)) /dev/urandom > "$MODEL/model.safetensors"
printf '{"model_type":"tiny"}' > "$MODEL/config.json"
printf 'MIT\n' > "$MODEL/LICENSE"
"$TSWARM" manifest build "$MODEL" --licence MIT --name ui/model -o "$WORK/model.tswm" > "$WORK/build.log" 2>&1
ID=$(sed -n 's/^manifest //p' "$WORK/build.log")
LINK="tswarm:m/$ID?p=127.0.0.1:$SEED_PORT"
"$TSWARM" seed "$MODEL" --manifest "$WORK/model.tswm" --listen "$SEED_PORT" --no-dht --no-lsd > "$WORK/seed.log" 2>&1 & pids="$pids $!"
"$TSWARMD" --port "$DPORT" --state-dir "$WORK/state" --downloads "$WORK/dl" --ui-dir "$UI_DIR" --no-seed --no-dht --no-lsd \
    --no-public-bootstrap > "$WORK/daemon.log" 2>&1 & pids="$pids $!"
waited=0
while [ ! -f "$WORK/state/tswarmd.port" ] && [ $waited -lt 50 ]; do sleep 0.1; waited=$((waited + 1)); done
TOKEN=$(cat "$WORK/state/token")
URL="http://127.0.0.1:$DPORT"

curl -s -o "$WORK/index.html" "$URL/"
check "UI page served" has "$WORK/index.html" "tswarm_ui.js"
check "UI wasm served as application/wasm" sh -c "curl -s -D - -o /dev/null '$URL/tswarm_ui.wasm' | grep -qi 'Content-Type: application/wasm'"
LAN_IP=$( (ipconfig getifaddr en0 || hostname -I | cut -d' ' -f1) 2>/dev/null | head -1)
if [ -n "$LAN_IP" ]; then
    check "API from a LAN address: not reachable by default" \
        [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Authorization: Bearer $TOKEN" "http://$LAN_IP:$DPORT/api/status")" = 000 ]
else
    skipped="$skipped lan-address"
fi

# done_count <output dir>: the model is in place there
model_in() { cmp -s "$MODEL/model.safetensors" "$1/model.safetensors" && cmp -s "$MODEL/config.json" "$1/config.json"; }
jobs_done() { curl -s -H "Authorization: Bearer $TOKEN" "$URL/api/downloads" | grep -o '"state":"done"' | wc -l | tr -d ' '; }
wait_done() {   # wait_done <count> <tenths>
    waited=0
    while [ "$(jobs_done)" -lt "$1" ] && [ $waited -lt "$2" ]; do sleep 0.1; waited=$((waited + 1)); done
    [ "$(jobs_done)" -ge "$1" ]
}

BROWSER=${TSWARM_BROWSER:-}
for candidate in google-chrome chromium chromium-browser "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
                 "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"; do
    [ -z "$BROWSER" ] && { command -v "$candidate" > /dev/null 2>&1 || [ -x "$candidate" ]; } && BROWSER=$candidate
done
if [ -n "$BROWSER" ]; then
    ENCODED=$(printf '%s' "$LINK" | sed 's/:/%3A/g; s/?/%3F/g; s/=/%3D/g; s/&/%26/g')
    # shellcheck disable=SC2086
    "$BROWSER" ${TSWARM_BROWSER_FLAGS:-} --headless=new --disable-gpu --no-first-run --no-default-browser-check --disable-extensions \
        --user-data-dir="$WORK/browser" "$URL/#token=$TOKEN&autotest=$ENCODED" > "$WORK/browser.log" 2>&1 & browser_pid=$!
    pids="$pids $browser_pid"
    check "browser (WASM UI): model added, licence accepted, fetched" wait_done 1 1200
    kill "$browser_pid" 2>/dev/null
    check "browser (WASM UI): files byte-equal" model_in "$WORK/dl/ui_model"
else
    skipped="$skipped browser"
fi

if [ "$NATIVE" != "-" ] && [ -x "$NATIVE" ]; then
    "$NATIVE" --state-dir "$WORK/state" --autotest "$LINK" --hidden > "$WORK/native.log" 2>&1
    check "native UI: autotest exit 0" [ $? -eq 0 ]
    check "native UI: model fetched" wait_done 2 50
    NATIVE_OUT=$(ls -d "$WORK"/dl/ui_model-* 2>/dev/null | head -1)
    check "native UI: files byte-equal" model_in "${NATIVE_OUT:-$WORK/dl/missing}"
else
    skipped="$skipped native"
fi

echo "test_ui_local: $checks checks, $failures failures${skipped:+, SKIPPED:$skipped}"
[ "$failures" -eq 0 ]
