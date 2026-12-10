#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_publisher_local.sh — publisher names on one machine (Phase 5 gate): keygen, publish, a name resolving to its
# newest manifest after an update from peers only (by address and through a local DHT), an old record replayed, a
# holder that corrupts records, key file permissions, and `get tswarm:k/`.
# Usage: test/host/test_publisher_local.sh <tswarm> <tsw_test_flip_proxy> <work-dir>
set -u
TSWARM=$1
PROXY=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((40000 + ($$ + 11000) % 20000))
PORT_A=$BASE; PORT_B=$((BASE + 1)); FLIP_PORT=$((BASE + 2)); NODE1=$((BASE + 3)); NODE2=$((BASE + 4)); PORT_C=$((BASE + 5))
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
wait_for() {   # wait_for <file> <text>: up to 30 s
    waited=0
    while ! grep -q -- "$2" "$1" 2>/dev/null && [ $waited -lt 300 ]; do sleep 0.1; waited=$((waited + 1)); done
}

make_model() {   # make_model <dir> <bytes>
    mkdir -p "$1"
    head -c "$2" /dev/urandom > "$1/model.safetensors"
    printf 'Apache License 2.0\n' > "$1/LICENSE"
    "$TSWARM" manifest build "$1" --licence Apache-2.0 --name test/named -o "$1.tswm" > "$1.build.log" 2>&1
    sed -n 's/^manifest //p' "$1.build.log"
}
V1=$(make_model "$WORK/v1" 300000)
V2=$(make_model "$WORK/v2" 500000)

"$TSWARM" keygen -o "$WORK/keys" > "$WORK/keygen.log" 2>&1
check "keygen: exit 0" [ $? -eq 0 ]
KEYSET=$(sed -n 's/^key set //p' "$WORK/keygen.log")
check "keygen: secret key mode 0600" [ "$(ls -l "$WORK/keys/publisher.key" | cut -c1-10)" = "-rw-------" ]
"$TSWARM" keygen -o "$WORK/keys" > "$WORK/keygen2.log" 2>&1
check "keygen: never overwrites a key" [ $? -ne 0 ]
NAME="tswarm:k/$KEYSET/tiny-model"

chmod 644 "$WORK/keys/publisher.key"
"$TSWARM" publish "$WORK/v1.tswm" --key "$WORK/keys" --name tiny-model --state-dir "$WORK/pub" > "$WORK/open.log" 2>&1
check "publish: world-readable key refused" [ $? -ne 0 ]
check "publish: says why" has "$WORK/open.log" "readable by others"
chmod 600 "$WORK/keys/publisher.key"

"$TSWARM" publish "$WORK/v1.tswm" --key "$WORK/keys" --name tiny-model --seq 10 --state-dir "$WORK/pub" > "$WORK/pub1.log" 2>&1
check "publish v1: exit 0" [ $? -eq 0 ]
check "publish v1: link printed" has "$WORK/pub1.log" "link $NAME"

LOCAL="--no-dht --no-lsd"
"$TSWARM" seed "$WORK/v1" --manifest "$WORK/v1.tswm" --listen "$PORT_A" $LOCAL --state-dir "$WORK/pub" > "$WORK/seedA.log" 2>&1 & pids="$pids $!"
wait_for "$WORK/seedA.log" "seeding"
check "seed A: serves the v1 release next to its manifest" has "$WORK/seedA.log" "release tiny-model seq 10"

resolve() {   # resolve <log> <state> <args...>
    log=$1; state=$2; shift 2
    "$TSWARM" resolve "$NAME" "$@" --state-dir "$WORK/$state" > "$WORK/$log.log" 2>&1
}
resolve c1 client $LOCAL --peer "127.0.0.1:$PORT_A"
check "resolve before the update: v1" has "$WORK/c1.log" "seq 10 manifest $V1"

"$TSWARM" publish "$WORK/v1.tswm" --key "$WORK/keys" --name tiny-model --seq 9 --state-dir "$WORK/pub" > "$WORK/lower.log" 2>&1
check "publish: a seq not above the stored one is refused" [ $? -ne 0 ]
"$TSWARM" publish "$WORK/v2.tswm" --key "$WORK/keys" --name tiny-model --state-dir "$WORK/pub" > "$WORK/pub2.log" 2>&1
check "publish v2 (default seq): exit 0" [ $? -eq 0 ]

"$TSWARM" dht node --listen "$NODE1" --no-public-bootstrap --state-dir "$WORK/node1" > "$WORK/node1.log" 2>&1 & pids="$pids $!"
"$TSWARM" dht node --listen "$NODE2" --no-public-bootstrap --dht-node "127.0.0.1:$NODE1" --no-lsd --state-dir "$WORK/node2" \
    > "$WORK/node2.log" 2>&1 & pids="$pids $!"
sleep 1
"$TSWARM" seed "$WORK/v2" --manifest "$WORK/v2.tswm" --listen "$PORT_B" --no-lsd --no-public-bootstrap --dht-node "127.0.0.1:$NODE1" \
    --dht-node "127.0.0.1:$NODE2" --state-dir "$WORK/pub" > "$WORK/seedB.log" 2>&1 & pids="$pids $!"
"$PROXY" "$FLIP_PORT" "$PORT_B" -1 > "$WORK/proxy.log" 2>&1 & pids="$pids $!"
wait_for "$WORK/seedB.log" "announced K_pub"
check "seed B: announces K_pub" has "$WORK/seedB.log" "announced K_pub"

resolve c2 client $LOCAL --peer "127.0.0.1:$PORT_A" --peer "127.0.0.1:$PORT_B"
check "after the update: newest manifest (v2) from peers" has "$WORK/c2.log" "manifest $V2"
resolve c3 client $LOCAL --peer "127.0.0.1:$PORT_A"
check "old record replayed by a stale holder: v2 kept" has "$WORK/c3.log" "manifest $V2"
resolve fresh fresh $LOCAL --peer "127.0.0.1:$PORT_A"
check "a fresh client that meets only the stale holder sees v1 (withheld, not forged)" has "$WORK/fresh.log" "manifest $V1"
resolve dht dht --no-lsd --no-public-bootstrap --dht-node "127.0.0.1:$NODE1"
check "through the DHT alone (K_pub): v2" has "$WORK/dht.log" "manifest $V2"
resolve flipped flipped $LOCAL --peer "127.0.0.1:$PORT_B" --peer "127.0.0.1:$FLIP_PORT"
check "corrupted record from a holder: rejected" has "$WORK/flipped.log" "127.0.0.1:$FLIP_PORT sent a release record that does not verify"
check "corrupted record: v2 from the honest holder" has "$WORK/flipped.log" "manifest $V2 .*1 rejected"
resolve onlybad onlybad $LOCAL --peer "127.0.0.1:$FLIP_PORT"
check "only a corrupting holder: no release" [ $? -ne 0 ]

"$TSWARM" keygen -o "$WORK/other" > "$WORK/other.log" 2>&1
OTHER=$(sed -n 's/^key set //p' "$WORK/other.log")
"$TSWARM" resolve "tswarm:k/$OTHER/tiny-model" $LOCAL --peer "127.0.0.1:$PORT_B" --state-dir "$WORK/client" > "$WORK/wrongkey.log" 2>&1
check "another publisher's key set: nothing resolves" [ $? -ne 0 ]
"$TSWARM" resolve "tswarm:k/$KEYSET/../x" $LOCAL --state-dir "$WORK/client" > "$WORK/badname.log" 2>&1
check "bad name in a link: refused" [ $? -eq 2 ]

"$TSWARM" get "$NAME" -o "$WORK/got" $LOCAL --no-seed --peer "127.0.0.1:$PORT_A" --peer "127.0.0.1:$PORT_B" --state-dir "$WORK/getter" > "$WORK/get.log" 2>&1
check "get tswarm:k/: exit 0" [ $? -eq 0 ]
check "get tswarm:k/: the v2 model, byte-equal" cmp -s "$WORK/v2/model.safetensors" "$WORK/got/model.safetensors"

"$TSWARM" seed "$WORK/v1" --manifest "$WORK/v1.tswm" --listen "$PORT_C" $LOCAL --state-dir "$WORK/pub" > "$WORK/seedC.log" 2>&1 & pids="$pids $!"
wait_for "$WORK/seedC.log" "seeding"
check "a seeder of an older manifest does not serve the newer name's record" sh -c "! grep -q 'release tiny-model' '$WORK/seedC.log'"

echo "test_publisher_local: $checks checks, $failures failures"
[ $failures -eq 0 ]
