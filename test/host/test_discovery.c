/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_discovery.c
 * @brief Unit tests for the LAN and peer-exchange codecs: BEP 14 announces and BEP 11 `ut_pex` bodies, including the
 *        limits enforced on untrusted input; and the shared pool of learned peers.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_test_check.h"
#include "../../src/net/tsw_lsd_message.h"
#include "../../src/transfer/tsw_peer_pool.h"
#include "../../src/wire/tsw_pex_message.h"

#include <stdio.h>
#include <string.h>

static int parse_text(const char *text, tsw_lsd_announce *announce) {
    return tsw_lsd_parse((const uint8_t *)text, strlen(text), announce);
}

static void test_lsd(void) {
    tsw_lsd_announce announce = { .port = 6881, .key_count = 2 }, parsed;
    memset(announce.keys[0], 0x11, 20);
    memset(announce.keys[1], 0xab, 20);
    snprintf(announce.cookie, sizeof announce.cookie, "c00k1e");
    char packet[TSW_LSD_MAX_PACKET + 1];
    int length = tsw_lsd_encode("239.192.152.143:6771", &announce, packet, sizeof packet);
    TSW_CHECK(length > 0 && strncmp(packet, "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: 6881\r\n", 62) == 0);
    TSW_CHECK(strstr(packet, "Infohash: abababababababababababababababababababab\r\n") != NULL);
    TSW_CHECK(tsw_lsd_parse((const uint8_t *)packet, (size_t)length, &parsed) == 0);
    TSW_CHECK(parsed.port == 6881 && parsed.key_count == 2 && memcmp(parsed.keys, announce.keys, 40) == 0);
    TSW_CHECK(strcmp(parsed.cookie, "c00k1e") == 0);
    /* another client's spelling: lower-case names, upper-case hex, one blank line */
    TSW_CHECK(parse_text("BT-SEARCH * HTTP/1.1\r\nhost: x\r\nport: 51413\r\ninfohash: ABABABABABABABABABABABABABABABABABABABAB\r\n\r\n", &parsed) == 0);
    TSW_CHECK(parsed.port == 51413 && parsed.keys[0][0] == 0xab && parsed.cookie[0] == '\0');
    const char *bad[] = {
        "BT-SEARCH * HTTP/1.1\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",              /* no port */
        "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\n\r\n",                                                       /* no key */
        "BT-SEARCH * HTTP/1.1\r\nPort: 0\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",
        "BT-SEARCH * HTTP/1.1\r\nPort: 70000\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",
        "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 000000000000000000000000000000000000000\r\n\r\n",  /* 39 hex */
        "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 000000000000000000000000000000000000000g\r\n\r\n",
        "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 0000000000000000000000000000000000000000\r\n",     /* unterminated */
        "M-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",
        "BT-SEARCH * HTTP/1.1\r\nPort 6881\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",  /* no colon */
        "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\ncookie: a b\r\nInfohash: 0000000000000000000000000000000000000000\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) TSW_CHECK(parse_text(bad[i], &parsed) == -1);
    char big[TSW_LSD_MAX_PACKET + 64];
    int used = snprintf(big, sizeof big, "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\n");
    for (int i = 0; i < 20; i++) used += snprintf(big + used, sizeof big - (size_t)used, "Infohash: %040d\r\n", i);
    snprintf(big + used, sizeof big - (size_t)used, "\r\n");
    TSW_CHECK(parse_text(big, &parsed) == 0 && parsed.key_count == TSW_LSD_MAX_KEYS);   /* extra keys ignored */
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    memcpy(big, "BT-SEARCH * HTTP/1.1\r\n", 22);
    TSW_CHECK(parse_text(big, &parsed) == -1);                                       /* over 1400 bytes */
    announce.key_count = 0;
    TSW_CHECK(tsw_lsd_encode("h", &announce, packet, sizeof packet) == -1);
}

static void test_pex(void) {
    static tsw_pex_message message, decoded;
    memset(&message, 0, sizeof message);
    tsw_pex_peer v4 = { .ip = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 7 }, .port = 6881, .flags = TSW_PEX_FLAG_SEED };
    tsw_pex_peer v6 = { .ip = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 }, .is_v6 = 1, .port = 51413, .flags = TSW_PEX_FLAG_REACHABLE };
    message.added[message.added_count++] = v4;
    message.added[message.added_count++] = v6;
    message.dropped[message.dropped_count++] = v4;
    tsw_byte_buffer out;
    tsw_byte_buffer_init(&out);
    TSW_CHECK(tsw_pex_encode(&message, &out) == 0);
    TSW_CHECK(tsw_pex_decode(out.bytes, out.length, &decoded) == 0);
    TSW_CHECK(decoded.added_count == 2 && decoded.dropped_count == 1);
    TSW_CHECK(decoded.added[0].port == 6881 && !decoded.added[0].is_v6 && decoded.added[0].ip[15] == 7 && decoded.added[0].flags == TSW_PEX_FLAG_SEED);
    TSW_CHECK(decoded.added[1].is_v6 && decoded.added[1].port == 51413 && decoded.added[1].flags == TSW_PEX_FLAG_REACHABLE);
    TSW_CHECK(decoded.dropped[0].port == 6881);
    tsw_byte_buffer_free(&out);
    const char *odd = "d5:added5:abcdee";                  /* 5 bytes: not a multiple of 6 */
    TSW_CHECK(tsw_pex_decode((const uint8_t *)odd, strlen(odd), &decoded) == -1);
    static const char port0[] = "d5:added6:\x01\x02\x03\x04\x00\x00" "e";
    TSW_CHECK(tsw_pex_decode((const uint8_t *)port0, sizeof port0 - 1, &decoded) == 0 && decoded.added_count == 0);
    static const char flags_short[] = "d5:added6:\x01\x02\x03\x04\x00\x05" "7:added.f0:" "e";
    TSW_CHECK(tsw_pex_decode((const uint8_t *)flags_short, sizeof flags_short - 1, &decoded) == 0 && decoded.added_count == 1 &&
              decoded.added[0].flags == 0);
    char many[16 + 60 * 6];
    int used = snprintf(many, sizeof many, "d5:added360:");
    for (int i = 0; i < 60; i++) memcpy(many + used + i * 6, "\x0a\x00\x00\x01\x00\x01", 6);
    many[used + 360] = 'e';
    TSW_CHECK(tsw_pex_decode((const uint8_t *)many, (size_t)used + 361, &decoded) == 0 && decoded.added_count == TSW_PEX_MAX_PER_LIST);
    TSW_CHECK(tsw_pex_decode((const uint8_t *)"le", 2, &decoded) == -1);
}

static void test_pool(void) {
    static tsw_peer_pool pool;
    tsw_peer_pool_init(&pool);
    char endpoint[128];
    tsw_peer_pool_add(&pool, "10.0.0.1:6881", 1);           /* a source already in use */
    tsw_peer_pool_add(&pool, "10.0.0.2:6881", 0);
    tsw_peer_pool_add(&pool, "10.0.0.1:6881", 0);           /* known: not handed out again */
    char relay[128];
    TSW_CHECK(tsw_peer_pool_take(&pool, endpoint, relay) == 1 && strcmp(endpoint, "10.0.0.2:6881") == 0 && relay[0] == '\0');
    TSW_CHECK(tsw_peer_pool_take(&pool, endpoint, relay) == 0);
    tsw_peer_pool_add_via(&pool, "10.0.0.3:6881", "10.0.0.1:6881");
    TSW_CHECK(tsw_peer_pool_take(&pool, endpoint, relay) == 1 && strcmp(relay, "10.0.0.1:6881") == 0);
    for (int i = 0; i < 2 * TSW_PEER_POOL_MAX; i++) {
        snprintf(endpoint, sizeof endpoint, "10.1.%d.%d:1", i / 250, i % 250);
        tsw_peer_pool_add(&pool, endpoint, 0);
    }
    TSW_CHECK(pool.count == TSW_PEER_POOL_MAX);
    tsw_peer_pool_destroy(&pool);
}

int main(void) {
    test_lsd();
    test_pex();
    test_pool();
    return TSW_TEST_REPORT("test_discovery");
}
