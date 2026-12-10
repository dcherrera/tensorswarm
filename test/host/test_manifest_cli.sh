#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_manifest_cli.sh — `tswarm manifest build | from-hf | show` end to end, against a fake Hugging Face tree
# served through file:// (same API paths and JSON shapes as huggingface.co).
# Usage: test/host/test_manifest_cli.sh <tswarm> <work-dir>
set -u
TSWARM=$1
WORK=$2
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
failures=0
checks=0

check() {   # check <description> <command...>
    description=$1; shift
    checks=$((checks + 1))
    if "$@"; then :; else failures=$((failures + 1)); echo "FAIL $description"; fi
}
sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
size_of() { wc -c < "$1" | tr -d ' '; }
has() { grep -q -- "$2" "$1"; }
lacks() { ! grep -q -- "$2" "$1"; }

COMMIT=0123456789abcdef0123456789abcdef01234567
HF="$WORK/hf"

# fake_repo <name> <info-json>: a repo with config.json + LICENSE (plain), model.safetensors (LFS, 40 KiB),
# pytorch_model.bin (LFS), modeling.py and .gitattributes.
fake_repo() {
    name=$1; info=$2
    mkdir -p "$HF/api/models/testorg/$name/revision" "$HF/api/models/testorg/$name/tree" "$HF/testorg/$name/resolve/$COMMIT"
    printf '%s' "$info" > "$HF/api/models/testorg/$name/revision/main"
    resolve="$HF/testorg/$name/resolve/$COMMIT"
    printf '{"model_type":"tiny"}\n' > "$resolve/config.json"
    printf 'MIT License\n\nPermission is hereby granted...\n' > "$resolve/LICENSE"
    printf 'import os\n' > "$resolve/modeling.py"
    printf '*.safetensors filter=lfs\n' > "$resolve/.gitattributes"
    printf '[' > "$HF/api/models/testorg/$name/tree/$COMMIT"
    for f in config.json LICENSE modeling.py .gitattributes; do
        printf '{"type":"file","oid":"abc","size":%s,"path":"%s"},' "$(size_of "$resolve/$f")" "$f" >> "$HF/api/models/testorg/$name/tree/$COMMIT"
    done
    printf '{"type":"directory","oid":"d","size":0,"path":"sub"},' >> "$HF/api/models/testorg/$name/tree/$COMMIT"
    printf '{"type":"file","oid":"x","size":%s,"lfs":{"oid":"%s","size":%s,"pointerSize":134},"path":"model.safetensors"},' \
        "$MODEL_SIZE" "$MODEL_SHA" "$MODEL_SIZE" >> "$HF/api/models/testorg/$name/tree/$COMMIT"
    printf '{"type":"file","oid":"y","size":9,"lfs":{"oid":"%s","size":9,"pointerSize":134},"path":"pytorch_model.bin"}]' \
        "$MODEL_SHA" >> "$HF/api/models/testorg/$name/tree/$COMMIT"
}

mkdir -p "$WORK/local"
head -c 40960 /dev/urandom > "$WORK/local/model.safetensors"
MODEL_SHA=$(sha_of "$WORK/local/model.safetensors")
MODEL_SIZE=$(size_of "$WORK/local/model.safetensors")
MODEL_ROOT=$("$TSWARM" record "$WORK/local/model.safetensors" | sed -n 's/^root //p')
OPEN_INFO="{\"sha\":\"$COMMIT\",\"gated\":false,\"private\":false,\"tags\":[\"license:mit\"]}"
fake_repo tiny "$OPEN_INFO"
fake_repo gated "{\"sha\":\"$COMMIT\",\"gated\":\"manual\",\"cardData\":{\"license\":\"apache-2.0\"}}"
fake_repo nolicence "{\"sha\":\"$COMMIT\",\"gated\":false}"

from_hf() {   # from_hf <log-name> <repo> [args...]
    log=$1; repo=$2; shift 2
    "$TSWARM" manifest from-hf "testorg/$repo" --hf-base "file://$HF" --web-protocols =file "$@" > "$WORK/$log.log" 2>&1
}

from_hf tiny tiny --local "$WORK/local" -o "$WORK/tiny.tswm"
check "from-hf: open repo accepted" [ $? -eq 0 ]
"$TSWARM" manifest show "$WORK/tiny.tswm" > "$WORK/tiny.show" 2>&1
check "from-hf: licence mapped to SPDX, licence file picked" has "$WORK/tiny.show" "licence MIT (file LICENSE)"
check "from-hf: source recorded" has "$WORK/tiny.show" "source huggingface.co/testorg/tiny @ $COMMIT"
check "from-hf: LFS sha256 from the tree, root from the local copy" \
    has "$WORK/tiny.show" "file model.safetensors weights $MODEL_SIZE sha256 $MODEL_SHA root $MODEL_ROOT"
check "from-hf: plain files hashed" has "$WORK/tiny.show" \
    "file config.json config 22 sha256 $(sha_of "$HF/testorg/tiny/resolve/$COMMIT/config.json")"
check "from-hf: pickle skipped" has "$WORK/tiny.log" "skipped pytorch_model.bin (file type not allowed)"
check "from-hf: code skipped" lacks "$WORK/tiny.show" "modeling.py"
check "from-hf: .gitattributes skipped" lacks "$WORK/tiny.show" "gitattributes"

from_hf noroot tiny -o "$WORK/noroot.tswm"
"$TSWARM" manifest show "$WORK/noroot.tswm" > "$WORK/noroot.show" 2>&1
check "from-hf without --local: large LFS file has no root" has "$WORK/noroot.show" "sha256 $MODEL_SHA root -"

from_hf gated gated -o "$WORK/gated.tswm"
check "from-hf: gated repo refused" [ $? -ne 0 ]
check "from-hf: gated reason printed" has "$WORK/gated.log" "gated on Hugging Face"
check "from-hf: nothing written for a gated repo" [ ! -e "$WORK/gated.tswm" ]
from_hf nolicence nolicence -o "$WORK/nolicence.tswm"
check "from-hf: repo without a licence refused" [ $? -ne 0 ]
check "from-hf: no-licence reason printed" has "$WORK/nolicence.log" "names no licence"

cp "$WORK/local/model.safetensors" "$WORK/other.safetensors"
mkdir -p "$WORK/local_bad"; head -c 40960 /dev/urandom > "$WORK/local_bad/model.safetensors"
from_hf localbad tiny --local "$WORK/local_bad" -o "$WORK/localbad.tswm"
check "from-hf: a local copy that differs from HF is refused" [ $? -ne 0 ]

printf '{"model_type":"changed"}\n' > "$HF/testorg/tiny/resolve/$COMMIT/config.json"
from_hf sizechange tiny -o "$WORK/sizechange.tswm"
check "from-hf: plain file whose size differs from the tree is refused" [ $? -ne 0 ]

# build from a local directory
mkdir -p "$WORK/model/sub" "$WORK/model/.cache"
cp "$WORK/local/model.safetensors" "$WORK/model/"
printf '{}' > "$WORK/model/config.json"
printf 'Apache License 2.0\n' > "$WORK/model/LICENSE"
printf 'x' > "$WORK/model/sub/tokenizer.json"
printf 'print(1)\n' > "$WORK/model/evil.py"
printf 'hidden' > "$WORK/model/.cache/x.json"
: > "$WORK/model/empty.txt"
"$TSWARM" manifest build "$WORK/model" --licence Apache-2.0 --name test/model -o "$WORK/model.tswm" > "$WORK/build.log" 2>&1
check "build: accepted" [ $? -eq 0 ]
"$TSWARM" manifest show "$WORK/model.tswm" > "$WORK/model.show" 2>&1
check "build: five files (code and hidden skipped)" [ "$(grep -c '^file ' "$WORK/model.show")" -eq 5 ]
check "build: code skipped and said so" has "$WORK/build.log" "skipped evil.py"
check "build: subdirectory kept" has "$WORK/model.show" "file sub/tokenizer.json tokenizer 1"
check "build: empty file kept" has "$WORK/model.show" "file empty.txt other 0 sha256 e3b0c442"
check "build: root computed" has "$WORK/model.show" "root $MODEL_ROOT"

ID=$(sed -n 's/^manifest //p' "$WORK/model.show")
check "manifest id = sha256 of the file" [ "$ID" = "$(sha_of "$WORK/model.tswm")" ]
{ printf 'tensorswarm-manifest-v1'; printf '%s' "$ID" | xxd -r -p; } > "$WORK/kman.bin"
KMAN=$(openssl dgst -sha256 "$WORK/kman.bin" | sed 's/.*= //' | cut -c1-40)
check "K_man matches an independent openssl computation" has "$WORK/model.show" "dht key $KMAN"

"$TSWARM" manifest build "$WORK/model" --licence Apache-2.0 --licence-file NOPE -o "$WORK/nope.tswm" > "$WORK/nope.log" 2>&1
check "build: licence file not in the manifest is refused" [ $? -ne 0 ]
"$TSWARM" manifest build "$WORK/model" --licence 'Apache 2.0;rm' -o "$WORK/bad.tswm" > "$WORK/bad.log" 2>&1
check "build: bad licence text refused" [ $? -ne 0 ]

cp "$WORK/model.tswm" "$WORK/tampered.tswm"
printf 'X' | dd of="$WORK/tampered.tswm" bs=1 seek=40 conv=notrunc 2>/dev/null
"$TSWARM" manifest show "$WORK/tampered.tswm" > "$WORK/tampered.log" 2>&1
tampered_status=$?
check "show: a changed byte is refused or changes the id" sh -c "[ $tampered_status -ne 0 ] || ! grep -q $ID $WORK/tampered.log"

echo "test_manifest_cli: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
