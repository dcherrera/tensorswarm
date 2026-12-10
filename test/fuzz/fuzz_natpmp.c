/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_natpmp.c
 * @brief Fuzz target: gateway replies to PCP and NAT-PMP requests (RFC 6887, 6886). An accepted mapping answers our
 *        request (same protocol and internal port; PCP: same nonce) and carries the method that produced it.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/nat/tsw_natpmp.h"

#include <stdlib.h>
#include <string.h>

#define PCP_REPLY "\x02\x81\x00\x00\x00\x00\x1c\x20\x00\x00\x00\x05" "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
                  "\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab" "\x06\x00\x00\x00\x1a\xe1\x1f\x90" \
                  "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xcb\x00\x71\x07"
#define NATPMP_REPLY "\x00\x82\x00\x00\x00\x00\x01\x00\x1a\xe1\x1a\xe1\x00\x00\x1c\x20"
#define ADDRESS_REPLY "\x00\x80\x00\x00\x00\x00\x00\x05\xc6\x33\x64\x01"
const char *const tsw_fuzz_seeds[] = { PCP_REPLY, NATPMP_REPLY, ADDRESS_REPLY };
const size_t tsw_fuzz_seed_lengths[] = { sizeof PCP_REPLY - 1, sizeof NATPMP_REPLY - 1, sizeof ADDRESS_REPLY - 1 };
const size_t tsw_fuzz_seed_count = 3;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_port_mapping request = { .protocol = TSW_MAP_TCP, .internal_port = 6881, .external_port = 6881, .lifetime = 7200 }, result;
    memset(request.nonce, 0xab, sizeof request.nonce);
    int code;
    int parsed = tsw_pcp_parse_map(data, size, &request, &result, &code);
    if (parsed == 0 && (result.method != 1 || result.internal_port != 6881 || result.protocol != TSW_MAP_TCP ||
                        memcmp(result.nonce, request.nonce, 12) != 0)) abort();
    if (parsed == 2 && code == 0) abort();
    parsed = tsw_natpmp_parse_map(data, size, &request, &result, &code);
    if (parsed == 0 && (result.method != 2 || result.internal_port != 6881 || size != TSW_NATPMP_REPLY_SIZE)) abort();
    uint8_t ip[4];
    if (tsw_natpmp_parse_address(data, size, ip, &code) == 0 && size != 12) abort();
    return 0;
}
