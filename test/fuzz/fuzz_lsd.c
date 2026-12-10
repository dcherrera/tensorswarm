/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_lsd.c
 * @brief Fuzz target: BEP 14 announce datagrams. An accepted announce has a port, 1..16 keys and a printable cookie,
 *        and re-encodes and re-parses to the same values.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/net/tsw_lsd_message.h"

#include <stdlib.h>
#include <string.h>

#define ANNOUNCE "BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: 6881\r\n" \
                 "Infohash: 0123456789abcdef0123456789abcdef01234567\r\ncookie: 0011aabb\r\n\r\n\r\n"
#define TWO_KEYS "BT-SEARCH * HTTP/1.1\r\nhost: [ff15::efc0:988f]:6771\r\nport: 51413\r\n" \
                 "infohash: 0123456789ABCDEF0123456789ABCDEF01234567\r\nInfohash: ffffffffffffffffffffffffffffffffffffffff\r\n\r\n"
#define MANY_KEYS "BT-SEARCH * HTTP/1.1\r\nHost: x\r\nPort: 1\r\n" \
    "Infohash: 0000000000000000000000000000000000000001\r\n" "Infohash: 0000000000000000000000000000000000000002\r\n" "Infohash: 0000000000000000000000000000000000000003\r\n" "Infohash: 0000000000000000000000000000000000000004\r\n" "Infohash: 0000000000000000000000000000000000000005\r\n" "Infohash: 0000000000000000000000000000000000000006\r\n" "Infohash: 0000000000000000000000000000000000000007\r\n" "Infohash: 0000000000000000000000000000000000000008\r\n" "Infohash: 0000000000000000000000000000000000000009\r\n" "Infohash: 000000000000000000000000000000000000000a\r\n" "Infohash: 000000000000000000000000000000000000000b\r\n" "Infohash: 000000000000000000000000000000000000000c\r\n" "Infohash: 000000000000000000000000000000000000000d\r\n" "Infohash: 000000000000000000000000000000000000000e\r\n" "Infohash: 000000000000000000000000000000000000000f\r\n" "Infohash: 0000000000000000000000000000000000000010\r\n" "Infohash: 0000000000000000000000000000000000000011\r\n" "\r\n"   /* one past the key cap */
const char *const tsw_fuzz_seeds[] = { ANNOUNCE, TWO_KEYS, MANY_KEYS };
const size_t tsw_fuzz_seed_lengths[] = { sizeof ANNOUNCE - 1, sizeof TWO_KEYS - 1, sizeof MANY_KEYS - 1 };
const size_t tsw_fuzz_seed_count = 3;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_lsd_announce announce, again;
    if (tsw_lsd_parse(data, size, &announce) != 0) return 0;
    if (announce.port == 0 || announce.key_count < 1 || announce.key_count > TSW_LSD_MAX_KEYS) abort();
    if (strlen(announce.cookie) > TSW_LSD_COOKIE_LENGTH) abort();
    char packet[TSW_LSD_MAX_PACKET + 1];
    int length = tsw_lsd_encode("239.192.152.143:6771", &announce, packet, sizeof packet);
    if (length <= 0 || tsw_lsd_parse((const uint8_t *)packet, (size_t)length, &again) != 0) abort();
    if (again.port != announce.port || again.key_count != announce.key_count ||
        memcmp(again.keys, announce.keys, (size_t)announce.key_count * 20) != 0 || strcmp(again.cookie, announce.cookie) != 0) abort();
    return 0;
}
