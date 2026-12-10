/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_node_id.h
 * @brief 160-bit DHT ids: XOR distance, and BEP 42 (node id tied to the external IP through CRC32C) generation and
 *        checks, which limit where a Sybil attacker can place nodes.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_NODE_ID_H
#define TSW_DHT_NODE_ID_H

#include <stdint.h>

#include "tsw_dht_address.h"

#define TSW_DHT_ID_SIZE 20

/** CRC32C (Castagnoli), as BEP 42 uses it. */
uint32_t tsw_dht_crc32c(const uint8_t *data, unsigned length);

/** BEP 42 id for an external IP; `random_bytes` (20) supplies r and the free bits. */
void tsw_dht_node_id_for_ip(const tsw_dht_address *external, const uint8_t random_bytes[TSW_DHT_ID_SIZE],
                            uint8_t id[TSW_DHT_ID_SIZE]);

/** @return 1 when id satisfies BEP 42 for address (local addresses always do), else 0. */
int tsw_dht_node_id_matches_ip(const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address);

/** Compares XOR distances to target: <0 when a is closer, 0 equal, >0 when b is closer. */
int tsw_dht_id_compare_distance(const uint8_t target[TSW_DHT_ID_SIZE], const uint8_t a[TSW_DHT_ID_SIZE],
                                const uint8_t b[TSW_DHT_ID_SIZE]);

/** Number of leading bits a and b share (160 when equal). */
int tsw_dht_id_common_prefix_bits(const uint8_t a[TSW_DHT_ID_SIZE], const uint8_t b[TSW_DHT_ID_SIZE]);

#endif
