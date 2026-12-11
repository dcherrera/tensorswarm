#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# long_fuzz.sh — long coverage-guided runs of every fuzz target (Phase 8): each target built with libFuzzer + ASan +
# UBSan, started from its seed inputs, run for SECONDS. Corpora grow in build/fuzz-corpus/<target> (kept between
# runs), crashes land in build/fuzz-artifacts/<target>/. One line per target; exits non-zero if any target crashed.
# Usage: test/fuzz/long_fuzz.sh [SECONDS per target, default 600] [target...]   (from the repo root)
#        LIBFUZZER_CC: a clang with libFuzzer (default: Homebrew LLVM's when present, else clang).
set -u
SECONDS_PER_TARGET=${1:-600}
[ $# -gt 0 ] && shift
TARGETS=${*:-"bencode wire_message dht manifest link json tsw_get metadata ingot lsd pex utp natpmp upnp holepunch control key_set release signature"}
if [ -z "${LIBFUZZER_CC:-}" ]; then
    if [ -x /opt/homebrew/opt/llvm/bin/clang ]; then LIBFUZZER_CC=/opt/homebrew/opt/llvm/bin/clang; else LIBFUZZER_CC=clang; fi
fi
# Homebrew clang on macOS needs the SDK for system headers (it ignores SDKROOT).
if [ "$(uname)" = Darwin ] && command -v xcrun > /dev/null; then LIBFUZZER_CC="$LIBFUZZER_CC -isysroot $(xcrun --show-sdk-path)"; fi
LONG=build/libfuzzer
crashed=0
for target in $TARGETS; do
    corpus=build/fuzz-corpus/$target
    artifacts=build/fuzz-artifacts/$target
    mkdir -p "$corpus" "$artifacts"
    if ! make "build/fuzz_$target" > /dev/null || ! "build/fuzz_$target" --write-seeds "$corpus"; then
        echo "$target: cannot build the seed writer"; crashed=1; continue
    fi
    if ! make BUILD=$LONG CC="$LIBFUZZER_CC" FUZZ_DRIVER= FUZZ_ENGINE=-fsanitize=fuzzer "$LONG/fuzz_$target" > "$LONG.$target.build.log" 2>&1; then
        echo "$target: libFuzzer build failed ($LONG.$target.build.log)"; crashed=1; continue
    fi
    log=$artifacts/run.log
    "$LONG/fuzz_$target" -max_total_time="$SECONDS_PER_TARGET" -max_len=8192 -rss_limit_mb=2048 -timeout=10 \
        -print_final_stats=1 -artifact_prefix="$artifacts/" "$corpus" > "$log" 2>&1
    status=$?
    runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log")
    coverage=$(grep -o 'cov: [0-9]*' "$log" | tail -1)
    files=$(ls "$corpus" | wc -l | tr -d ' ')
    if [ $status -eq 0 ]; then
        echo "$target: ${runs:-?} runs in ${SECONDS_PER_TARGET} s, ${coverage:-cov: ?}, corpus $files, no crash"
    else
        echo "$target: CRASH (exit $status), see $log and $artifacts/"; crashed=1
    fi
done
[ $crashed -eq 0 ]
