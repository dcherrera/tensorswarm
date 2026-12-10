/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_holepunch.c
 * @brief Tests for BEP 55: `ut_holepunch` byte layout and refusals, and the relay registry (target found by its
 *        UDP endpoint or its `p`, connect to both sides, each error code, the rate limit, the outbox bound).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/transfer/tsw_relay.h"
#include "../../src/wire/tsw_holepunch_message.h"
#include "tsw_test_check.h"

#include <string.h>

static void test_codec(void) {
    tsw_holepunch_message message = { .type = TSW_HOLEPUNCH_CONNECT, .ip = { 10, 0, 0, 7 }, .port = 6881, .error_code = 0 }, parsed;
    uint8_t bytes[TSW_HOLEPUNCH_MAX_SIZE];
    TSW_CHECK(tsw_holepunch_encode(&message, bytes, sizeof bytes) == 12);
    static const uint8_t expected[12] = { 1, 0, 10, 0, 0, 7, 0x1a, 0xe1, 0, 0, 0, 0 };
    TSW_CHECK(memcmp(bytes, expected, 12) == 0);
    TSW_CHECK(tsw_holepunch_parse(bytes, 12, &parsed) == 0 && parsed.type == 1 && parsed.port == 6881 && parsed.ip[3] == 7);
    message = (tsw_holepunch_message){ .type = TSW_HOLEPUNCH_ERROR, .is_v6 = 1, .port = 1, .error_code = 3 };
    message.ip[15] = 1;
    TSW_CHECK(tsw_holepunch_encode(&message, bytes, sizeof bytes) == 24);
    TSW_CHECK(tsw_holepunch_parse(bytes, 24, &parsed) == 0 && parsed.is_v6 && parsed.error_code == 3 && parsed.ip[15] == 1);
    TSW_CHECK(tsw_holepunch_parse(bytes, 23, &parsed) != 0);         /* length for the address type */
    TSW_CHECK(tsw_holepunch_parse(expected, 24, &parsed) != 0);
    uint8_t bad[12];
    memcpy(bad, expected, 12);
    bad[0] = 3;
    TSW_CHECK(tsw_holepunch_parse(bad, 12, &parsed) != 0);           /* unknown type */
    bad[0] = 1;
    bad[1] = 2;
    TSW_CHECK(tsw_holepunch_parse(bad, 12, &parsed) != 0);           /* unknown address type */
    bad[1] = 0;
    bad[6] = bad[7] = 0;
    TSW_CHECK(tsw_holepunch_parse(bad, 12, &parsed) != 0);           /* port 0 */
    TSW_CHECK(tsw_holepunch_encode(&message, bytes, 12) < 0);        /* capacity */
}

static const uint8_t ip_a[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1 };
static const uint8_t ip_b[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2 };

static tsw_holepunch_message rendezvous_for(uint8_t last_byte, uint16_t port) {
    tsw_holepunch_message message = { .type = TSW_HOLEPUNCH_RENDEZVOUS, .ip = { 10, 0, 0, last_byte }, .port = port };
    return message;
}

static void test_relay(void) {
    tsw_relay *relay = tsw_relay_new(8);
    int a = tsw_relay_join(relay, -1, ip_a, 40000, 6881, 1);     /* a getter: UDP endpoint 40000 */
    int b = tsw_relay_join(relay, -1, ip_b, 51000, 6882, 1);     /* a NATed seeder: `p` 6882, seen from UDP 51000 */
    TSW_CHECK(a >= 0 && b >= 0 && a != b);
    tsw_holepunch_message reply, queued, request = rendezvous_for(2, 6882);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 10000) == 1);
    TSW_CHECK(reply.type == TSW_HOLEPUNCH_CONNECT && reply.ip[3] == 2 && reply.port == 51000);   /* where to punch */
    TSW_CHECK(tsw_relay_take(relay, b, &queued) == 1 && queued.type == TSW_HOLEPUNCH_CONNECT && queued.ip[3] == 1 && queued.port == 40000);
    TSW_CHECK(tsw_relay_take(relay, b, &queued) == 0 && tsw_relay_take(relay, a, &queued) == 0);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 11000) == 0);                     /* within 2 s: dropped */
    request = rendezvous_for(2, 51000);                                                           /* by its UDP endpoint */
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 12000) == 1 && reply.type == TSW_HOLEPUNCH_CONNECT);
    request = rendezvous_for(2, 7000);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 14000) == 1 && reply.type == TSW_HOLEPUNCH_ERROR &&
              reply.error_code == TSW_HOLEPUNCH_NOT_CONNECTED);
    request = rendezvous_for(1, 40000);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 16000) == 1 && reply.error_code == TSW_HOLEPUNCH_NO_SELF);
    request = rendezvous_for(0, 6882);
    request.ip[0] = 0;
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 18000) == 1 && reply.error_code == TSW_HOLEPUNCH_NO_SUCH_PEER);
    tsw_relay_join(relay, b, ip_b, 51000, 6882, 0);                                               /* b without holepunch */
    request = rendezvous_for(2, 6882);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 20000) == 1 && reply.error_code == TSW_HOLEPUNCH_NO_SUPPORT);
    tsw_relay_join(relay, b, ip_b, 51000, 6882, 1);
    for (int i = 0; i < 2; i++) tsw_relay_take(relay, b, &queued);
    for (int i = 0; i < TSW_RELAY_OUTBOX; i++)
        TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 22000 + 2000 * i) == 1 && reply.type == TSW_HOLEPUNCH_CONNECT);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 40000) == 1 && reply.error_code == TSW_HOLEPUNCH_NOT_CONNECTED);   /* full */
    tsw_relay_leave(relay, b);
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 50000) == 1 && reply.error_code == TSW_HOLEPUNCH_NOT_CONNECTED);
    TSW_CHECK(tsw_relay_take(relay, b, &queued) == 0);
    request.type = TSW_HOLEPUNCH_CONNECT;
    TSW_CHECK(tsw_relay_rendezvous(relay, a, &request, &reply, 60000) == 0);                     /* only rendezvous */
    int unknown = tsw_relay_join(relay, -1, ip_b, 0, 0, 1);
    request = rendezvous_for(1, 40000);
    TSW_CHECK(tsw_relay_rendezvous(relay, unknown, &request, &reply, 70000) == 1 && reply.error_code == TSW_HOLEPUNCH_NO_SUCH_PEER);
    tsw_relay_free(relay);
}

int main(void) {
    test_codec();
    test_relay();
    return TSW_TEST_REPORT("test_holepunch");
}
