/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_node_id.c
 * @brief Implementation of DHT id distance and BEP 42 node ids.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_node_id.h"

#include <string.h>

uint32_t tsw_dht_crc32c(const uint8_t *data, unsigned length) {
    uint32_t crc = 0xffffffffu;
    for (unsigned i = 0; i < length; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return ~crc;
}

/* crc32c of the masked IP with r in its top bits (BEP 42). */
static uint32_t masked_ip_crc(const tsw_dht_address *address, uint8_t r) {
    static const uint8_t v4_mask[4] = { 0x03, 0x0f, 0x3f, 0xff };
    static const uint8_t v6_mask[8] = { 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff };
    uint8_t masked[8];
    unsigned octets = address->family == 4 ? 4 : 8;
    const uint8_t *mask = address->family == 4 ? v4_mask : v6_mask;
    for (unsigned i = 0; i < octets; i++) masked[i] = address->ip[i] & mask[i];
    masked[0] |= (uint8_t)((r & 0x07) << 5);
    return tsw_dht_crc32c(masked, octets);
}

void tsw_dht_node_id_for_ip(const tsw_dht_address *external, const uint8_t random_bytes[TSW_DHT_ID_SIZE],
                            uint8_t id[TSW_DHT_ID_SIZE]) {
    memcpy(id, random_bytes, TSW_DHT_ID_SIZE);
    uint8_t r = random_bytes[19] & 0x07;
    uint32_t crc = masked_ip_crc(external, r);
    id[0] = (uint8_t)(crc >> 24);
    id[1] = (uint8_t)(crc >> 16);
    id[2] = (uint8_t)(((crc >> 8) & 0xf8) | (random_bytes[2] & 0x07));
    id[19] = random_bytes[19];
}

int tsw_dht_node_id_matches_ip(const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address) {
    if (tsw_dht_address_is_local(address)) return 1;
    uint32_t crc = masked_ip_crc(address, id[19]);
    return id[0] == (uint8_t)(crc >> 24) && id[1] == (uint8_t)(crc >> 16) && (id[2] & 0xf8) == ((crc >> 8) & 0xf8);
}

int tsw_dht_id_compare_distance(const uint8_t target[TSW_DHT_ID_SIZE], const uint8_t a[TSW_DHT_ID_SIZE],
                                const uint8_t b[TSW_DHT_ID_SIZE]) {
    for (int i = 0; i < TSW_DHT_ID_SIZE; i++) {
        uint8_t distance_a = a[i] ^ target[i], distance_b = b[i] ^ target[i];
        if (distance_a != distance_b) return distance_a < distance_b ? -1 : 1;
    }
    return 0;
}

int tsw_dht_id_common_prefix_bits(const uint8_t a[TSW_DHT_ID_SIZE], const uint8_t b[TSW_DHT_ID_SIZE]) {
    for (int i = 0; i < TSW_DHT_ID_SIZE; i++) {
        uint8_t difference = a[i] ^ b[i];
        if (!difference) continue;
        int bits = i * 8;
        while (!(difference & 0x80)) {
            difference <<= 1;
            bits++;
        }
        return bits;
    }
    return TSW_DHT_ID_SIZE * 8;
}
