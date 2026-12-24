#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_ingot_local.sh — the Ingot transfer form on one machine: manifest with an Ingot form, the .ingot fetched from a
# peer or web seed and decoded while it downloads, the rebuilt file checked against the original's sha256, fallback to
# the original when the form is wrong, and encoder determinism (same input → same .ingot bytes).
# Usage: test/host/test_ingot_local.sh <tswarm> <ingot> <tsw_test_safetensors> <work-dir>
set -u
TSWARM=$1
INGOT=$2
MAKE_SAFETENSORS=$3
WORK=$4
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + ($$ + 13000) % 20000))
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
sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }

MODEL="$WORK/model"
mkdir -p "$MODEL"
"$MAKE_SAFETENSORS" "$MODEL/model.safetensors" 1536 2048 7      # 6 MiB: two 4 MiB pieces of .ingot
printf '{"model_type":"tiny"}' > "$MODEL/config.json"
printf 'Apache License 2.0\n' > "$MODEL/LICENSE"
"$INGOT" encode "$MODEL/model.safetensors" "$MODEL/model.safetensors.ingot" > "$WORK/encode1.log" 2>&1
"$INGOT" encode "$MODEL/model.safetensors" "$WORK/again.ingot" > "$WORK/encode2.log" 2>&1
check "encoder is deterministic (same input, same .ingot bytes)" [ "$(sha_of "$MODEL/model.safetensors.ingot")" = "$(sha_of "$WORK/again.ingot")" ]
check "the Ingot form is smaller" [ "$(wc -c < "$MODEL/model.safetensors.ingot")" -lt "$(wc -c < "$MODEL/model.safetensors")" ]

"$TSWARM" manifest build "$MODEL" --licence Apache-2.0 -o "$WORK/model.tswm" --ingot > "$WORK/build.log" 2>&1
check "build --ingot: accepted" [ $? -eq 0 ]
ID=$(sed -n 's/^manifest //p' "$WORK/build.log")
"$TSWARM" manifest show "$WORK/model.tswm" > "$WORK/show.log" 2>&1
check "build --ingot: model.safetensors carries an Ingot form" has "$WORK/show.log" "file model.safetensors weights .* ingot"
check "build --ingot: the .ingot is not a file of its own" [ "$(grep -c '^file ' "$WORK/show.log")" -eq 3 ]

"$TSWARM" seed "$MODEL" --manifest "$WORK/model.tswm" --listen "$BASE" --no-dht --no-lsd > "$WORK/seed.log" 2>&1 & pids="$pids $!"
sleep 3
check "seed: the .ingot is served too" has "$WORK/seed.log" "serving model.safetensors.ingot"

get_model() {   # get_model <name> <args...>
    name=$1; shift
    "$TSWARM" get "$@" -o "$WORK/$name" --no-dht --no-lsd --no-seed --state-dir "$WORK/state" > "$WORK/$name.log" 2>&1
}

get_model peer "tswarm:m/$ID" --peer "127.0.0.1:$BASE"
check "peer: exit 0" [ $? -eq 0 ]
check "peer: fetched through the Ingot form" has "$WORK/peer.log" "verified model.safetensors via its Ingot form"
check "peer: rebuilt file = original" cmp -s "$MODEL/model.safetensors" "$WORK/peer/model.safetensors"
check "peer: the .ingot is deleted after decoding" [ ! -e "$WORK/peer/model.safetensors.ingot" ]
check "peer: no decode leftovers" [ -z "$(ls "$WORK/peer" | grep -E 'decode|part')" ]

get_model keep "tswarm:m/$ID" --peer "127.0.0.1:$BASE" --keep-ingot
check "--keep-ingot: the .ingot stays, byte-equal" cmp -s "$MODEL/model.safetensors.ingot" "$WORK/keep/model.safetensors.ingot"

# Record cache entries `get` writes: one per file checked against its root, the .ingot only when it is kept.
records_in() { ls "$1/records" 2>/dev/null | wc -l | tr -d ' '; }
for name in cache_drop cache_keep; do
    [ $name = cache_keep ] && keep=--keep-ingot || keep=
    "$TSWARM" get "tswarm:m/$ID" --peer "127.0.0.1:$BASE" $keep -o "$WORK/$name" --no-dht --no-lsd --no-seed \
        --state-dir "$WORK/${name}_state" > "$WORK/$name.log" 2>&1
done
check "record cache: config + LICENSE, not the deleted .ingot" [ "$(records_in "$WORK/cache_drop_state")" -eq 2 ]
check "record cache: --keep-ingot adds the kept .ingot" [ "$(records_in "$WORK/cache_keep_state")" -eq 3 ]

get_model original "tswarm:m/$ID" --peer "127.0.0.1:$BASE" --no-ingot
check "--no-ingot: the original is fetched" has "$WORK/original.log" "verified model.safetensors: [1-9][0-9]* bytes from peers"
check "--no-ingot: file = original" cmp -s "$MODEL/model.safetensors" "$WORK/original/model.safetensors"

get_model web --manifest-file "$WORK/model.tswm" --ingot-web-base "file://$MODEL" --web-base "file://$MODEL" --web-protocols =file
check "web: Ingot form from a web seed" has "$WORK/web.log" "via its Ingot form (.*): 0 bytes from peers"
check "web: rebuilt file = original" cmp -s "$MODEL/model.safetensors" "$WORK/web/model.safetensors"

# A wrong Ingot form: a valid .ingot of another file, listed (self-consistently) as this file's form.
WRONG="$WORK/wrong"
mkdir -p "$WRONG"
cp "$MODEL/model.safetensors" "$MODEL/config.json" "$MODEL/LICENSE" "$WRONG/"
"$MAKE_SAFETENSORS" "$WORK/other.safetensors" 1536 2048 99
"$INGOT" encode "$WORK/other.safetensors" "$WRONG/model.safetensors.ingot" > /dev/null 2>&1
"$TSWARM" manifest build "$WRONG" --licence Apache-2.0 -o "$WORK/wrong.tswm" --ingot > /dev/null 2>&1
get_model wrongform --manifest-file "$WORK/wrong.tswm" --ingot-web-base "file://$WRONG" --web-base "file://$WRONG" --web-protocols =file
check "wrong Ingot form: caught at its header" has "$WORK/wrongform.log" "header does not fit its record or the original"
check "wrong Ingot form: fell back to the original" has "$WORK/wrongform.log" "fetching the original"
check "wrong Ingot form: final file = original" cmp -s "$MODEL/model.safetensors" "$WORK/wrongform/model.safetensors"
check "wrong Ingot form: nothing of it left behind" [ -z "$(ls "$WORK/wrongform" | grep -E 'ingot|decode|part')" ]

echo "test_ingot_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
