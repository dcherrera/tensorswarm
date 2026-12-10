/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_routing_table.c
 * @brief Implementation of the DHT routing table.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_routing_table.h"

#include <stdlib.h>
#include <string.h>

void tsw_dht_table_init(tsw_dht_routing_table *table, const uint8_t own_id[TSW_DHT_ID_SIZE], int family, int64_t now_ms) {
    memset(table, 0, sizeof *table);
    memcpy(table->own_id, own_id, TSW_DHT_ID_SIZE);
    table->family = family;
    for (int i = 0; i < TSW_DHT_BUCKET_COUNT; i++) table->bucket_changed_ms[i] = now_ms;
}

static int is_bad(const tsw_dht_node *node) {
    return node->failures >= TSW_DHT_BAD_FAILURES;
}

static tsw_dht_node *find_by_id(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE]) {
    int bucket = tsw_dht_id_common_prefix_bits(table->own_id, id);
    if (bucket >= TSW_DHT_BUCKET_COUNT) return NULL;
    for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
        tsw_dht_node *node = &table->buckets[bucket][i];
        if (node->in_use && memcmp(node->id, id, TSW_DHT_ID_SIZE) == 0) return node;
    }
    return NULL;
}

/* Another entry already holds this public IP (or this exact local endpoint). */
static int address_taken(const tsw_dht_routing_table *table, const tsw_dht_address *address) {
    int local = tsw_dht_address_is_local(address);
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
            const tsw_dht_node *node = &table->buckets[b][i];
            if (!node->in_use || node->address.family != address->family) continue;
            if (local ? tsw_dht_address_equal(&node->address, address)
                      : memcmp(node->address.ip, address->ip, address->family == 4 ? 4 : 16) == 0) return 1;
        }
    return 0;
}

/* Slot for a newcomer in a full bucket: a bad node, else (newcomer BEP 42-compliant) a non-compliant one. */
static tsw_dht_node *replaceable_slot(tsw_dht_node *bucket, int newcomer_matches_ip) {
    tsw_dht_node *candidate = NULL;
    for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
        if (!bucket[i].in_use || is_bad(&bucket[i])) return &bucket[i];
        if (newcomer_matches_ip && !bucket[i].id_matches_ip &&
            (!candidate || bucket[i].last_seen_ms < candidate->last_seen_ms)) candidate = &bucket[i];
    }
    return candidate;
}

int tsw_dht_table_heard(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address,
                        int64_t now_ms) {
    if (address->family != table->family) return 0;
    int bucket_index = tsw_dht_id_common_prefix_bits(table->own_id, id);
    if (bucket_index >= TSW_DHT_BUCKET_COUNT) return 0;
    tsw_dht_node *node = find_by_id(table, id);
    if (node) {
        if (!tsw_dht_address_equal(&node->address, address)) return 0;   /* an id never moves to a new address */
        node->last_seen_ms = now_ms;
        node->failures = 0;
        table->bucket_changed_ms[bucket_index] = now_ms;
        return 1;
    }
    if (address_taken(table, address)) return 0;
    int matches = tsw_dht_node_id_matches_ip(id, address);
    node = replaceable_slot(table->buckets[bucket_index], matches);
    if (!node) return 0;
    memset(node, 0, sizeof *node);
    node->in_use = 1;
    memcpy(node->id, id, TSW_DHT_ID_SIZE);
    node->address = *address;
    node->last_seen_ms = now_ms;
    node->id_matches_ip = matches;
    table->bucket_changed_ms[bucket_index] = now_ms;
    return 1;
}

void tsw_dht_table_failed(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address) {
    tsw_dht_node *node = find_by_id(table, id);
    if (node && tsw_dht_address_equal(&node->address, address)) node->failures++;
}

void tsw_dht_table_queried(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], int64_t now_ms) {
    tsw_dht_node *node = find_by_id(table, id);
    if (node) node->last_queried_ms = now_ms;
}

int tsw_dht_table_closest(const tsw_dht_routing_table *table, const uint8_t target[TSW_DHT_ID_SIZE], tsw_dht_node *out, int max) {
    int count = 0;
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
            const tsw_dht_node *node = &table->buckets[b][i];
            if (!node->in_use || is_bad(node)) continue;
            int position = count < max ? count : max;          /* insertion sort into the best `max` */
            while (position > 0 && tsw_dht_id_compare_distance(target, node->id, out[position - 1].id) < 0) {
                if (position < max) out[position] = out[position - 1];
                position--;
            }
            if (position < max) out[position] = *node;
            if (count < max) count++;
        }
    return count;
}

int tsw_dht_table_spread(const tsw_dht_routing_table *table, tsw_dht_node *out, int max) {
    int count = 0;
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT && count < max; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
            const tsw_dht_node *node = &table->buckets[b][i];
            if (!node->in_use || is_bad(node)) continue;
            out[count++] = *node;
            break;
        }
    return count;
}

int tsw_dht_table_has_room(const tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE]) {
    int bucket = tsw_dht_id_common_prefix_bits(table->own_id, id);
    if (bucket >= TSW_DHT_BUCKET_COUNT) return 0;
    int room = 0;
    for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
        const tsw_dht_node *node = &table->buckets[bucket][i];
        if (node->in_use && memcmp(node->id, id, TSW_DHT_ID_SIZE) == 0) return 0;
        if (!node->in_use || is_bad(node)) room = 1;
    }
    return room;
}

int tsw_dht_table_count(const tsw_dht_routing_table *table) {
    int count = 0;
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++)
            count += table->buckets[b][i].in_use && !is_bad(&table->buckets[b][i]);
    return count;
}

int tsw_dht_table_pick_questionable(const tsw_dht_routing_table *table, int64_t now_ms, tsw_dht_node *out) {
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++) {
            const tsw_dht_node *node = &table->buckets[b][i];
            if (node->in_use && !is_bad(node) && now_ms - node->last_seen_ms > TSW_DHT_GOOD_MS &&
                now_ms - node->last_queried_ms > 60 * 1000) {
                *out = *node;
                return 1;
            }
        }
    return 0;
}

static int deepest_used_bucket(const tsw_dht_routing_table *table) {
    for (int b = TSW_DHT_BUCKET_COUNT - 1; b >= 0; b--)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++)
            if (table->buckets[b][i].in_use) return b;
    return 0;
}

int tsw_dht_table_pick_stale(tsw_dht_routing_table *table, int64_t now_ms, const uint8_t random_bytes[TSW_DHT_ID_SIZE],
                             uint8_t target[TSW_DHT_ID_SIZE]) {
    int deepest = deepest_used_bucket(table);
    for (int b = 0; b <= deepest + 1 && b < TSW_DHT_BUCKET_COUNT; b++) {
        if (now_ms - table->bucket_changed_ms[b] <= TSW_DHT_GOOD_MS) continue;
        /* Share our first b bits, differ at bit b, random after. */
        memcpy(target, random_bytes, TSW_DHT_ID_SIZE);
        for (int bit = 0; bit <= b; bit++) {
            uint8_t mask = (uint8_t)(0x80 >> (bit % 8));
            int own_bit = (table->own_id[bit / 8] & mask) != 0;
            int want = bit < b ? own_bit : !own_bit;
            target[bit / 8] = (uint8_t)(want ? target[bit / 8] | mask : target[bit / 8] & ~mask);
        }
        table->bucket_changed_ms[b] = now_ms;   /* one refresh per bucket per period */
        return 1;
    }
    return 0;
}

void tsw_dht_table_rebuild(tsw_dht_routing_table *table, const uint8_t new_own_id[TSW_DHT_ID_SIZE], int64_t now_ms) {
    tsw_dht_routing_table *old = malloc(sizeof *old);
    if (!old) return;
    memcpy(old, table, sizeof *old);
    tsw_dht_table_init(table, new_own_id, old->family, now_ms);
    for (int b = 0; b < TSW_DHT_BUCKET_COUNT; b++)
        for (int i = 0; i < TSW_DHT_BUCKET_SIZE; i++)
            if (old->buckets[b][i].in_use && !is_bad(&old->buckets[b][i]))
                tsw_dht_table_heard(table, old->buckets[b][i].id, &old->buckets[b][i].address, old->buckets[b][i].last_seen_ms);
    free(old);
}
