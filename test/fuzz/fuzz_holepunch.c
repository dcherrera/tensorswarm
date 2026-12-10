/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_holepunch.c
 * @brief Fuzz target: `ut_holepunch` payloads (BEP 55). An accepted message re-encodes to the same bytes, and a
 *        rendezvous fed to a relay with two members yields only a connect or an error.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/transfer/tsw_relay.h"
#include "../../src/wire/tsw_holepunch_message.h"

#include <stdlib.h>
#include <string.h>

#define RENDEZVOUS "\x00\x00\x0a\x00\x00\x02\x1a\xe2\x00\x00\x00\x00"
#define ERROR6     "\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x03"
const char *const tsw_fuzz_seeds[] = { RENDEZVOUS, ERROR6 };
const size_t tsw_fuzz_seed_lengths[] = { sizeof RENDEZVOUS - 1, sizeof ERROR6 - 1 };
const size_t tsw_fuzz_seed_count = 2;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_holepunch_message message, reply;
    if (tsw_holepunch_parse(data, size, &message) != 0) return 0;
    uint8_t again[TSW_HOLEPUNCH_MAX_SIZE];
    int length = tsw_holepunch_encode(&message, again, sizeof again);
    if (length < 0 || (size_t)length != size || memcmp(again, data, size) != 0) abort();
    static const uint8_t ip_a[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1 };
    static const uint8_t ip_b[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2 };
    tsw_relay *relay = tsw_relay_new(4);
    int a = tsw_relay_join(relay, -1, ip_a, 40000, 6881, 1);
    tsw_relay_join(relay, -1, ip_b, 51000, 6882, 1);
    if (tsw_relay_rendezvous(relay, a, &message, &reply, 1000) == 1 &&
        reply.type != TSW_HOLEPUNCH_CONNECT && reply.type != TSW_HOLEPUNCH_ERROR) abort();
    tsw_relay_free(relay);
    return 0;
}
