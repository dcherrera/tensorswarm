#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# phase3_gate.sh — Phase 3 gate on the bank host: a multi-file model by tswarm:m/<id> from a peer + Hugging Face
# (originals), then again through the Ingot form; every file's sha256 checked against the manifest (= HF's); then the
# Ingot encoder run here on the same file, to compare its bytes with the Mac's encoding.
# Usage: phase3_gate.sh <manifest id> <peer host:port> <out dir> <tensorswarm checkout>   (prints GATE_DONE)
set -u
ID=$1; PEER=$2; OUT=$3; REPO=$4
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
echo "user $(id -un), out $OUT"
cd "$REPO" || exit 1
rm -rf "$OUT"; mkdir -p "$OUT"
for run in original ingot; do
    extra=""; [ "$run" = original ] && extra="--no-ingot"
    start=$(date +%s)
    /usr/bin/time -v build/tswarm get "tswarm:m/$ID?p=$PEER" -o "$OUT/$run" --no-dht --no-seed --state-dir "$OUT/state" $extra \
        > "$OUT/$run.log" 2>&1
    echo "$run: exit $? in $(( $(date +%s) - start )) s, $(grep 'Maximum resident' "$OUT/$run.log")"
    (cd "$OUT/$run" && sha256sum * | sort -k2) > "$OUT/$run.sha256"
    grep -E "^manifest from|^verified" "$OUT/$run.log"   # the job scratch dir is not readable afterwards
    cat "$OUT/$run.sha256"
done
echo "sha256 files equal across runs: $(cmp -s "$OUT/original.sha256" "$OUT/ingot.sha256" && echo yes || echo NO)"
start=$(date +%s)
/usr/bin/time -v build/ingot encode "$OUT/original/model.safetensors" "$OUT/model.safetensors.ingot" > "$OUT/encode.log" 2>&1
echo "encode: exit $? in $(( $(date +%s) - start )) s, $(grep 'Maximum resident' "$OUT/encode.log")"
echo "bank ingot sha256 $(sha256sum "$OUT/model.safetensors.ingot" | cut -d' ' -f1)"
rm -f "$OUT/model.safetensors.ingot"
echo GATE_DONE
