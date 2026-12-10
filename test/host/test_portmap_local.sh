#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# test_portmap_local.sh — `--map-port` against a fake home gateway on loopback: PCP, NAT-PMP (after PCP is refused as
# an unsupported version), UPnP IGD (after PCP / NAT-PMP get no answer), a UPnP gateway that takes only permanent
# leases, and one whose SSDP answer points at another host (refused). Mappings are deleted when the seeder stops;
# without --map-port nothing is contacted.
# Usage: test/host/test_portmap_local.sh <tswarm> <tsw_test_fake_gateway> <work-dir>
set -u
TSWARM=$1
FAKE=$2
WORK=$3
rm -rf "$WORK"; mkdir -p "$WORK"; WORK=$(cd "$WORK" && pwd)
BASE=$((30000 + ($$ + 13000) % 20000))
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
wait_for() { for i in $(seq 1 40); do has "$1" "$2" && return 0; sleep 0.5; done; return 1; }

SOURCE="$WORK/source.bin"
head -c 100000 /dev/urandom > "$SOURCE"
round=0

# run_case <mode> [--map-port]: a fake gateway in <mode>, a seeder against it, then SIGTERM to the seeder
run_case() {
    mode=$1; shift
    round=$((round + 1))
    port=$((BASE + round * 10)); natpmp=$((port + 1)); ssdp=$((port + 2)); http=$((port + 3))
    "$FAKE" "$mode" "$natpmp" "$ssdp" "$http" "$WORK/$mode.gateway" > /dev/null 2>&1 &
    fake=$!
    pids="$pids $fake"
    sleep 0.3
    "$TSWARM" seed "$SOURCE" --listen "$port" --no-dht --no-lsd --nat-gateway "127.0.0.1:$natpmp" --upnp-ssdp "127.0.0.1:$ssdp" \
        --state-dir "$WORK/state_$mode" "$@" > "$WORK/$mode.log" 2>&1 &
    seeder=$!
    pids="$pids $seeder"
    if [ "$#" -gt 0 ]; then wait_for "$WORK/$mode.log" "port mapping:"; else wait_for "$WORK/$mode.log" "seeding 1 files"; fi
    [ "$seeder" -gt 0 ] && kill -TERM "$seeder"
    wait "$seeder" 2>/dev/null
    seed_status=$?
    [ "$fake" -gt 0 ] && kill "$fake" 2>/dev/null
    wait "$fake" 2>/dev/null
}

run_case pcp --map-port
check "pcp: mapped, external address and port from the gateway" has "$WORK/pcp.log" "port mapping: PCP, external 203.0.113.7 TCP $((port + 1000)), UDP $((port + 1000))"
check "pcp: TCP and UDP requested" has "$WORK/pcp.gateway" "pcp map udp $port lifetime 7200"
check "pcp: deleted on SIGTERM" has "$WORK/pcp.gateway" "pcp map tcp $port lifetime 0"
check "pcp: UDP deleted too" has "$WORK/pcp.gateway" "pcp map udp $port lifetime 0"
check "pcp: clean exit on SIGTERM" [ "$seed_status" -eq 0 ]

run_case natpmp --map-port
check "nat-pmp: mapped after PCP was refused" has "$WORK/natpmp.log" "port mapping: NAT-PMP, external 203.0.113.7 TCP $port, UDP $port"
check "nat-pmp: deleted on SIGTERM" has "$WORK/natpmp.gateway" "natpmp map tcp $port lifetime 0"

run_case upnp --map-port
check "upnp: mapped (chunked description, SOAP)" has "$WORK/upnp.log" "port mapping: UPnP, external 203.0.113.7 TCP $port, UDP $port"
check "upnp: lease asked for" has "$WORK/upnp.gateway" "upnp add UDP $port lease 3600"
check "upnp: deleted on SIGTERM" has "$WORK/upnp.gateway" "upnp delete TCP $port"

run_case upnp725 --map-port
check "upnp, permanent leases only: mapped with lease 0" has "$WORK/upnp725.log" "port mapping: UPnP"
check "upnp, permanent leases only: retried with lease 0" has "$WORK/upnp725.gateway" "upnp add TCP $port lease 0"

run_case hostile --map-port
check "hostile SSDP: searched" has "$WORK/hostile.gateway" "ssdp search"
check "hostile SSDP: a description on another host is refused" has "$WORK/hostile.log" "port mapping: none"

run_case pcp
check "no --map-port: the gateway is never contacted" [ ! -s "$WORK/pcp.gateway" ]
check "no --map-port: no mapping line" lacks "$WORK/pcp.log" "port mapping"

echo "test_portmap_local: $checks checks, $failures failures"
[ "$failures" -eq 0 ]
