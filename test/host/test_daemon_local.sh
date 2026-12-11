#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_daemon_local.sh — tswarmd on loopback (spec §14.1, §18.4): the token, Host, Origin, Sec-Fetch-Site and JSON
# checks; static UI files; a model added by link, its licence shown before anything is fetched, accepted, downloaded
# from a peer and then seeded by the daemon; `tswarm get <link>` without -o; pause / resume / remove; downloads kept
# across a restart; the connection cap and the request deadline. No public DHT, no LSD.
# Usage: test/host/test_daemon_local.sh <tswarm> <tswarmd> <tsw_test_flood> <work-dir>
set -u
TSWARM=$1
TSWARMD=$2
FLOOD=$3
WORK=$4
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((45000 + ($$ + 3000) % 15000))
SEED_PORT=$BASE
DPORT=$((BASE + 1))
DSEED=$((BASE + 2))
failures=0
checks=0
pids=""
daemon_pid=0

stop_started() { for pid in $pids $daemon_pid; do [ "$pid" -gt 0 ] && kill "$pid" 2>/dev/null; done; }
trap stop_started EXIT

check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
has() { grep -q -- "$2" "$1"; }
lacks() { ! grep -q -- "$2" "$1"; }

MODEL="$WORK/model"
mkdir -p "$MODEL/sub"
head -c $((9 * 1024 * 1024 + 4321)) /dev/urandom > "$MODEL/model.safetensors"
printf '{"model_type":"tiny"}' > "$MODEL/config.json"
printf 'Apache License 2.0\n' > "$MODEL/LICENSE"
head -c 30000 /dev/urandom > "$MODEL/sub/tokenizer.json"
"$TSWARM" manifest build "$MODEL" --licence Apache-2.0 --name test/model -o "$WORK/model.tswm" > "$WORK/build.log" 2>&1
ID=$(sed -n 's/^manifest //p' "$WORK/build.log")
SHA=$(shasum -a 256 "$MODEL/model.safetensors" | cut -d' ' -f1)
SIZE=$(wc -c < "$MODEL/model.safetensors" | tr -d ' ')
"$TSWARM" seed "$MODEL" --manifest "$WORK/model.tswm" --listen "$SEED_PORT" --no-dht --no-lsd > "$WORK/seed.log" 2>&1 & pids="$pids $!"

mkdir -p "$WORK/ui"
printf '<!doctype html><title>t</title>' > "$WORK/ui/index.html"
start_daemon() {
    "$TSWARMD" --port "$DPORT" --state-dir "$WORK/state" --downloads "$WORK/dl" --ui-dir "$WORK/ui" --listen "$DSEED" \
        --no-dht --no-lsd --no-public-bootstrap >> "$WORK/daemon.log" 2>&1 & daemon_pid=$!
    waited=0
    while [ ! -f "$WORK/state/tswarmd.port" ] && [ $waited -lt 50 ]; do sleep 0.1; waited=$((waited + 1)); done
}
start_daemon
TOKEN=$(cat "$WORK/state/token")
URL="http://127.0.0.1:$DPORT"

code() {   # code <curl args...>: the HTTP status, body in $WORK/out, headers in $WORK/headers
    curl -s --path-as-is -o "$WORK/out" -D "$WORK/headers" -w '%{http_code}' "$@"
}
api() { code -H "Authorization: Bearer $TOKEN" "$@"; }
post() { path=$1; shift; api -H 'Content-Type: application/json' -d "$@" "$URL$path"; }
field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$WORK/out" | head -1; }
job_state() { api "$URL/api/downloads" > /dev/null; sed -n "s/.*{\"id\":$1,\"state\":\"\\([^\"]*\\)\".*/\\1/p" "$WORK/out"; }
wait_state() {   # wait_state <id> <state> [tenths of a second]
    waited=0
    while [ "$(job_state "$1")" != "$2" ] && [ $waited -lt "${3:-300}" ]; do sleep 0.1; waited=$((waited + 1)); done
    [ "$(job_state "$1")" = "$2" ]
}

# --- who may use the API ---------------------------------------------------------------------------------------
check "token file is user-only" [ "$(ls -l "$WORK/state/token" | cut -c1-10)" = "-rw-------" ]
check "no token: 401" [ "$(code "$URL/api/status")" = 401 ]
check "wrong token: 401" [ "$(code -H "Authorization: Bearer $(printf '%064d' 0)" "$URL/api/status")" = 401 ]
check "token plus a byte: 401" [ "$(code -H "Authorization: Bearer ${TOKEN}0" "$URL/api/status")" = 401 ]
check "token: 200" [ "$(api "$URL/api/status")" = 200 ]
check "rebinding Host: 403" [ "$(api -H "Host: evil.example:$DPORT" "$URL/api/status")" = 403 ]
check "Host with another port: 403" [ "$(api -H "Host: localhost:$((DPORT + 9))" "$URL/api/status")" = 403 ]
raw() { printf "$1" | nc -w 3 127.0.0.1 "$DPORT" | head -1 | tr -d '\r'; }
check "two Host headers: 400" [ "$(raw "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:$DPORT\r\nHost: evil.example:$DPORT\r\nAuthorization: Bearer $TOKEN\r\n\r\n")" = "HTTP/1.1 400 Bad Request" ]
check "bare LF line endings: 400" [ "$(raw "GET /api/status HTTP/1.1\nHost: 127.0.0.1:$DPORT\n\n")" = "HTTP/1.1 400 Bad Request" ]
check "localhost Host: 200" [ "$(api -H "Host: localhost:$DPORT" "$URL/api/status")" = 200 ]
check "cross-site Origin: 403" [ "$(api -H 'Origin: http://evil.example' "$URL/api/status")" = 403 ]
check "null Origin: 403" [ "$(api -H 'Origin: null' "$URL/api/status")" = 403 ]
check "same Origin: 200" [ "$(api -H "Origin: http://127.0.0.1:$DPORT" "$URL/api/status")" = 200 ]
check "Sec-Fetch-Site cross-site: 403" [ "$(api -H 'Sec-Fetch-Site: cross-site' "$URL/api/status")" = 403 ]
check "form-encoded POST (CSRF): 415" [ "$(api -d 'link=x' "$URL/api/downloads")" = 415 ]
check "form POST without the token: 401" [ "$(code -d 'link=x' "$URL/api/downloads")" = 401 ]
preflight=$(code -X OPTIONS -H 'Origin: http://evil.example' -H 'Access-Control-Request-Method: POST' "$URL/api/downloads")
refused() { [ "$1" = 403 ] || [ "$1" = 405 ]; }
check "preflight: refused" refused "$preflight"
check "no CORS headers ever" lacks "$WORK/headers" "Access-Control"
check "chunked body: 501" [ "$(api -H 'Content-Type: application/json' -H 'Transfer-Encoding: chunked' -d '{}' "$URL/api/downloads")" = 501 ]
head -c 70000 /dev/zero | tr '\0' ' ' > "$WORK/big.json"
check "body over 64 KiB: 413" [ "$(api -H 'Content-Type: application/json' --data-binary "@$WORK/big.json" "$URL/api/downloads")" = 413 ]
check "UI page without the token: 200" [ "$(code "$URL/")" = 200 ]
check "UI page with a rebinding Host: 403" [ "$(code -H "Host: evil.example:$DPORT" "$URL/")" = 403 ]
check "files outside the UI list: 404" [ "$(code "$URL/../state/token")" = 404 ]
check "security headers" has "$WORK/headers" "X-Frame-Options: DENY"
check "bad link: 400" [ "$(post /api/downloads '{"link":"http://example.com/x"}')" = 400 ]
check "file link without size: 400" [ "$(post /api/downloads "{\"link\":\"tswarm:f/$SHA\"}")" = 400 ]
check "unknown setting: 400" [ "$(post /api/settings '{"run":"rm -rf"}')" = 400 ]

# --- a model: licence first, then the download, then the daemon seeds it -----------------------------------------
check "add model: 201" [ "$(post /api/downloads "{\"link\":\"tswarm:m/$ID?p=127.0.0.1:$SEED_PORT\"}")" = 201 ]
MODEL_JOB=$(sed -n 's/^{"id":\([0-9]*\),.*/\1/p' "$WORK/out")
check "model: waits for the licence to be accepted" wait_state "$MODEL_JOB" awaiting-accept
check "model: licence shown" [ "$(field licence)" = "Apache-2.0 (file LICENSE)" ]
check "model: nothing fetched before accepting" [ ! -e "$WORK/dl/test_model/model.safetensors" ]
check "accept: 200" [ "$(post "/api/downloads/$MODEL_JOB/accept" '{}')" = 200 ]
check "accept twice: 409" [ "$(post "/api/downloads/$MODEL_JOB/accept" '{}')" = 409 ]
check "model: done" wait_state "$MODEL_JOB" done
for f in model.safetensors config.json LICENSE sub/tokenizer.json; do
    check "model: $f byte-equal" cmp -s "$MODEL/$f" "$WORK/dl/test_model/$f"
done
waited=0
while ! (api "$URL/api/status" > /dev/null; has "$WORK/out" '"running":true,"files":4') && [ $waited -lt 100 ]; do sleep 0.1; waited=$((waited + 1)); done
check "seeding: the daemon serves the model's 4 files" has "$WORK/out" '"running":true,"files":4'
"$TSWARM" get "tswarm:m/$ID?p=127.0.0.1:$DSEED" -o "$WORK/from_daemon" --no-dht --no-lsd --no-seed --state-dir "$WORK/client" \
    > "$WORK/from_daemon.log" 2>&1
check "seeding: a peer fetches the model from the daemon" cmp -s "$MODEL/model.safetensors" "$WORK/from_daemon/model.safetensors"

# --- magnet links of a finished download (the UI's "Copy magnet link") ---------------------------------------------
check "magnets: 200" [ "$(api "$URL/api/downloads/$MODEL_JOB/magnets")" = 200 ]
cp "$WORK/out" "$WORK/magnets.json"
"$TSWARM" magnet --manifest-file "$WORK/model.tswm" > "$WORK/magnets.expected"
check "magnets: one per file" [ "$(grep -o 'magnet:?' "$WORK/magnets.json" | wc -l | tr -d ' ')" = 4 ]
check "magnets: none missing" has "$WORK/magnets.json" '"missing":0'
while read -r magnet; do check "magnets: same as tswarm magnet (${magnet##*dn=})" grep -qF "\"$magnet\"" "$WORK/magnets.json"; done < "$WORK/magnets.expected"
check "magnets: unknown download 404" [ "$(api "$URL/api/downloads/999/magnets")" = 404 ]
check "magnets: POST is not a route" [ "$(post "/api/downloads/$MODEL_JOB/magnets" '{}')" = 404 ]

# --- the CLI hands a download to the daemon ----------------------------------------------------------------------
"$TSWARM" get "tswarm:f/$SHA?s=$SIZE&p=127.0.0.1:$SEED_PORT" --state-dir "$WORK/state" > "$WORK/cli_get.log" 2>&1
check "get without -o: through the daemon" has "$WORK/cli_get.log" "verified: in $WORK/dl/"
check "get without -o: file byte-equal" cmp -s "$MODEL/model.safetensors" "$(sed -n 's/^verified: in //p' "$WORK/cli_get.log")"
api "$URL/api/downloads" > /dev/null
CLI_JOB=$(tr '}' '\n' < "$WORK/out" | grep '"model":false' | grep '"state":"done"' | sed -n 's/.*"id":\([0-9]*\),.*/\1/p' | head -n 1)
INFOHASH=$("$TSWARM" record "$MODEL/model.safetensors" | sed -n 's/^infohash_v2 //p')
waited=0   # a link without a root: the magnet comes from the record the daemon's seeder caches once it serves the file
while ! (api "$URL/api/downloads/$CLI_JOB/magnets" > /dev/null; has "$WORK/out" "urn:btmh:1220$INFOHASH") && [ $waited -lt 150 ]; do sleep 0.1; waited=$((waited + 1)); done
check "magnets: single file by the seeder's cached record" has "$WORK/out" "urn:btmh:1220$INFOHASH&dn=.*&xl=$SIZE"
"$TSWARM" get "tswarm:f/$SHA?s=$SIZE" --state-dir "$WORK/nobody" > "$WORK/cli_none.log" 2>&1
check "get without -o and no daemon: refused" has "$WORK/cli_none.log" "no tswarmd running"

# --- pause, resume, remove ---------------------------------------------------------------------------------------
check "slow downloads: 200" [ "$(post /api/settings '{"download_rate":1000000}')" = 200 ]
post /api/downloads "{\"link\":\"tswarm:f/$SHA?s=$SIZE&p=127.0.0.1:$SEED_PORT\"}" > /dev/null
SLOW=$(sed -n 's/^{"id":\([0-9]*\),.*/\1/p' "$WORK/out")
SLOW_OUT=$(field output)
check "slow: downloading" wait_state "$SLOW" downloading
check "pause: 200" [ "$(post "/api/downloads/$SLOW/pause" '{}')" = 200 ]
check "pause: paused" wait_state "$SLOW" paused
check "pause: progress kept in .part" [ -s "$SLOW_OUT.part" ]
check "resume: 200" [ "$(post "/api/downloads/$SLOW/resume" '{}')" = 200 ]
check "resume: downloading again" wait_state "$SLOW" downloading
check "remove: 200" [ "$(post "/api/downloads/$SLOW/remove" '{}')" = 200 ]
sleep 0.5
check "remove: gone from the list" [ -z "$(job_state "$SLOW")" ]
check "remove: unknown id now: 404" [ "$(post "/api/downloads/$SLOW/pause" '{}')" = 404 ]
check "settings back: 200" [ "$(post /api/settings '{"download_rate":0}')" = 200 ]

# --- restart keeps the downloads ---------------------------------------------------------------------------------
kill "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=0
check "stopped: port file removed" [ ! -f "$WORK/state/tswarmd.port" ]
start_daemon
check "restart: model still done" wait_state "$MODEL_JOB" done 50
check "restart: same token" [ "$(cat "$WORK/state/token")" = "$TOKEN" ]
chmod 644 "$WORK/state/token"
"$TSWARMD" --port $((DPORT + 5)) --state-dir "$WORK/state" --downloads "$WORK/dl" > "$WORK/daemon_badtoken.log" 2>&1
check "world-readable token: daemon refuses to start" has "$WORK/daemon_badtoken.log" "readable or writable by others"
chmod 600 "$WORK/state/token"

# --- connection flood and slow clients ---------------------------------------------------------------------------
"$FLOOD" "$DPORT" 60 idle 2 > "$WORK/flood_idle.txt"
check "flood: at most 32 connections held" has "$WORK/flood_idle.txt" "open \([0-9]\|[12][0-9]\|3[0-2]\)$"
"$FLOOD" "$DPORT" 10 trickle 8 > "$WORK/flood_trickle.txt"
check "slow clients: cut off by the deadline" has "$WORK/flood_trickle.txt" "open 0$"
check "after the flood: API answers" [ "$(api "$URL/api/status")" = 200 ]

echo "test_daemon_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
