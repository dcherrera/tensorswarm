#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_model_local.sh — whole models on one machine: `seed <dir> --manifest`, `get tswarm:m/` from a peer (manifest
# by tsw_get, then every file), from web seeds, a corrupted manifest, symlinks and hostile paths in the output,
# file links and magnet links; a model over uTP only.
# Usage: test/host/test_model_local.sh <tswarm> <tsw_test_flip_proxy> <work-dir>
set -u
TSWARM=$1
PROXY=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + ($$ + 7000) % 20000))
SEED_PORT=$BASE
FLIP_PORT=$((BASE + 1))
failures=0
checks=0
pids=""

stop_started() { for pid in $pids; do [ "$pid" -gt 0 ] && kill "$pid" 2>/dev/null; done; }
trap stop_started EXIT

check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
has() { grep -q -- "$2" "$1"; }
lacks() { ! grep -q -- "$2" "$1"; }
same_tree() {   # every manifest file of the model is byte-equal under $1
    for f in model.safetensors config.json LICENSE sub/tokenizer.json empty.txt; do cmp -s "$WORK/model/$f" "$1/$f" || return 1; done
}

MODEL="$WORK/model"
mkdir -p "$MODEL/sub"
head -c $((9 * 1024 * 1024 + 4321)) /dev/urandom > "$MODEL/model.safetensors"
printf '{"model_type":"tiny"}' > "$MODEL/config.json"
printf 'Apache License 2.0\n' > "$MODEL/LICENSE"
head -c 30000 /dev/urandom > "$MODEL/sub/tokenizer.json"
: > "$MODEL/empty.txt"
"$TSWARM" manifest build "$MODEL" --licence Apache-2.0 --name test/model -o "$WORK/model.tswm" > "$WORK/build.log" 2>&1
ID=$(sed -n 's/^manifest //p' "$WORK/build.log")
OTHER_ID=$(printf '%064d' 7)

"$TSWARM" seed "$MODEL" --manifest "$WORK/model.tswm" --listen "$SEED_PORT" --no-dht --no-lsd > "$WORK/seed.log" 2>&1 & pids="$pids $!"
"$PROXY" "$FLIP_PORT" "$SEED_PORT" -1 > "$WORK/proxy.log" 2>&1 & pids="$pids $!"
sleep 2
check "seed: four files served (empty file needs no serving)" has "$WORK/seed.log" "seeding 4 files"

get_model() {   # get_model <name> <args...>
    name=$1; shift
    "$TSWARM" get "$@" -o "$WORK/$name" --no-dht --no-lsd --no-seed --state-dir "$WORK/state" > "$WORK/$name.log" 2>&1
}

get_model peer "tswarm:m/$ID?p=127.0.0.1:$SEED_PORT"
check "peer: exit 0" [ $? -eq 0 ]
check "peer: manifest fetched with tsw_get" has "$WORK/peer.log" "manifest from 127.0.0.1:$SEED_PORT"
check "peer: licence shown before download" has "$WORK/peer.log" "licence Apache-2.0 (file LICENSE)"
check "peer: every file byte-equal" same_tree "$WORK/peer"
check "peer: model bytes came from the peer" has "$WORK/peer.log" "verified model.safetensors: [1-9][0-9]* bytes from peers"

get_model utp "tswarm:m/$ID?p=127.0.0.1:$SEED_PORT" --utp-only
check "utp: exit 0 (manifest and files over uTP only)" [ $? -eq 0 ]
check "utp: manifest fetched over uTP" has "$WORK/utp.log" "manifest from 127.0.0.1:$SEED_PORT"
check "utp: every file byte-equal" same_tree "$WORK/utp"

get_model peer "tswarm:m/$ID" --peer "127.0.0.1:$SEED_PORT"
check "again: files already in place are verified, not fetched" has "$WORK/peer.log" "verified model.safetensors (already in place)"

get_model web --manifest-file "$WORK/model.tswm" --web-base "file://$MODEL" --web-protocols =file
check "web: manifest file + web seeds only" [ $? -eq 0 ]
check "web: every file byte-equal" same_tree "$WORK/web"

get_model flipped "tswarm:m/$ID" --peer "127.0.0.1:$FLIP_PORT" --peer "127.0.0.1:$SEED_PORT"
check "corrupted manifest: dropped" has "$WORK/flipped.log" "manifest from 127.0.0.1:$FLIP_PORT: wrong bytes"
check "corrupted manifest: fetched from the honest peer" has "$WORK/flipped.log" "manifest from 127.0.0.1:$SEED_PORT ("
check "corrupted manifest: model still verified" same_tree "$WORK/flipped"

get_model unknown "tswarm:m/$OTHER_ID" --peer "127.0.0.1:$SEED_PORT"
check "unknown manifest: refused" [ $? -ne 0 ]
check "unknown manifest: reason" has "$WORK/unknown.log" "no peer served the manifest"

get_model wrongfile "tswarm:m/$OTHER_ID" --manifest-file "$WORK/model.tswm" --web-base "file://$MODEL" --web-protocols =file
check "manifest file that is not the link's id: refused" has "$WORK/wrongfile.log" "is not the manifest the link names"

mkdir -p "$WORK/symlinked" "$WORK/elsewhere"
ln -s "$WORK/elsewhere" "$WORK/symlinked/sub"
get_model symlinked --manifest-file "$WORK/model.tswm" --web-base "file://$MODEL" --web-protocols =file
check "symlinked directory in the output: refused" [ $? -ne 0 ]
check "symlinked directory: reason" has "$WORK/symlinked.log" "sub/tokenizer.json: a directory on the way"
check "symlinked directory: nothing written through it" [ -z "$(ls -A "$WORK/elsewhere")" ]
check "symlinked directory: other files still fetched" cmp -s "$MODEL/config.json" "$WORK/symlinked/config.json"

mkdir -p "$WORK/linkfile"
ln -s "$WORK/elsewhere/config.json" "$WORK/linkfile/config.json"
get_model linkfile --manifest-file "$WORK/model.tswm" --web-base "file://$MODEL" --web-protocols =file
check "symlinked file in the output: refused, target untouched" [ ! -e "$WORK/elsewhere/config.json" ]

A=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
for p in ../evil.json /tmp/evil.json sub/../../evil.json evil.py; do
    printf 'd3:algd4:hash6:sha2564:tree5:bep52e5:filesld4:path%d:%s4:role5:other4:root32:%s6:sha25632:%s4:sizei1eee7:licenced4:spdx3:MITe11:tensorswarmi1ee' \
        "${#p}" "$p" "$A" "$A" > "$WORK/hostile.tswm"
    get_model hostile --manifest-file "$WORK/hostile.tswm" --web-base "file://$MODEL" --web-protocols =file
    check "hostile path $p: refused" [ $? -ne 0 ]
done
check "hostile paths: nothing written outside" [ ! -e "$WORK/evil.json" ]

SHA=$(shasum -a 256 "$MODEL/model.safetensors" | cut -d' ' -f1)
SIZE=$(wc -c < "$MODEL/model.safetensors" | tr -d ' ')
"$TSWARM" record "$MODEL/model.safetensors" > "$WORK/record.txt"
ROOT=$(sed -n 's/^root //p' "$WORK/record.txt")
INFOHASH=$(sed -n 's/^infohash_v2 //p' "$WORK/record.txt")
"$TSWARM" get "tswarm:f/$SHA?s=$SIZE&r=$ROOT&p=127.0.0.1:$SEED_PORT" -o "$WORK/link.out" --no-dht --no-lsd --no-seed --state-dir "$WORK/state" > "$WORK/link.log" 2>&1
check "file link: verified, root given" has "$WORK/link.log" "verified: .* root given"
"$TSWARM" get "magnet:?xt=urn:btmh:1220$INFOHASH&xl=$SIZE&dn=test&x.pe=127.0.0.1:$SEED_PORT" -o "$WORK/magnet.out" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/state" > "$WORK/magnet.log" 2>&1
check "magnet: record anchored by the infohash, verified" has "$WORK/magnet.log" "verified: .* root given"
check "magnet: bytes equal" cmp -s "$MODEL/model.safetensors" "$WORK/magnet.out"
"$TSWARM" get "magnet:?xt=urn:btmh:1220$(printf '%064d' 3)&xl=$SIZE&x.pe=127.0.0.1:$SEED_PORT" -o "$WORK/magnet_bad.out" --no-dht --no-lsd --no-seed \
    --state-dir "$WORK/state" > "$WORK/magnet_bad.log" 2>&1
check "magnet for a file the peer does not hold: refused" [ $? -ne 0 ]

cp -R "$MODEL" "$WORK/changed"
printf 'x' >> "$WORK/changed/config.json"
"$TSWARM" seed "$WORK/changed" --manifest "$WORK/model.tswm" --listen $((BASE + 2)) --no-dht --no-lsd > "$WORK/changed_seed.log" 2>&1 & pids="$pids $!"
sleep 2
check "seed: a file that differs from the manifest is not served" has "$WORK/changed_seed.log" "differs config.json"

echo "test_model_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
