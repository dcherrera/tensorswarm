#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# bank_build.sh — check out a bundled branch on the bank host (no remote there) and build tswarm + the ingot encoder.
# Usage: bank_build.sh <tensorswarm bundle> <foundry bundle> <branch>   (in ~/tsw/tensorswarm; prints BUILD_DONE)
set -u
cd "$HOME/tsw/tensorswarm" || exit 1
git fetch -q "$1" HEAD && git checkout -q -B "$3" FETCH_HEAD
rm -rf third_party/foundry && git clone -q "$2" third_party/foundry
make -j2 CFLAGS="-O2 -g -Werror"; echo "make=$?"
make -j2 build/ingot build/tsw_test_safetensors; echo "ingot=$?"
echo BUILD_DONE
