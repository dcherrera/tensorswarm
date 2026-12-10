/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_routing_table.h
 * @brief Kademlia routing table for one address family (BEP 5): one bucket of 8 per shared-prefix length with our
 *        id (the split-bucket tree, flattened). Hardening: one node per public IP, a node's address never moves to a
 *        new id, BEP 42-compliant nodes replace non-compliant ones in a full bucket.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_ROUTING_TABLE_H
#define TSW_DHT_ROUTING_TABLE_H

#include <stdint.h>

#include "tsw_dht_address.h"
#include "tsw_dht_node_id.h"

#define TSW_DHT_BUCKET_SIZE      8
#define TSW_DHT_BUCKET_COUNT     160
#define TSW_DHT_GOOD_MS          (15 * 60 * 1000)   /* BEP 5: heard from in the last 15 minutes */
#define TSW_DHT_BAD_FAILURES     2                  /* unanswered queries in a row before a node is replaceable */

typedef struct {
    int             in_use;
    uint8_t         id[TSW_DHT_ID_SIZE];
    tsw_dht_address address;
    int64_t         last_seen_ms;      /* last response, or query from it */
    int64_t         last_queried_ms;
    int             failures;          /* consecutive unanswered queries */
    int             id_matches_ip;     /* BEP 42 */
} tsw_dht_node;

typedef struct {
    uint8_t      own_id[TSW_DHT_ID_SIZE];
    int          family;
    tsw_dht_node buckets[TSW_DHT_BUCKET_COUNT][TSW_DHT_BUCKET_SIZE];
    int64_t      bucket_changed_ms[TSW_DHT_BUCKET_COUNT];
} tsw_dht_routing_table;

void tsw_dht_table_init(tsw_dht_routing_table *table, const uint8_t own_id[TSW_DHT_ID_SIZE], int family, int64_t now_ms);

/** Records a node that answered us. @return 1 added or refreshed, 0 refused (full bucket, conflict, own id). */
int tsw_dht_table_heard(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address,
                        int64_t now_ms);

/** A query to this node went unanswered. */
void tsw_dht_table_failed(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address);

/** Marks a query sent to the node (for ping pacing). */
void tsw_dht_table_queried(tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE], int64_t now_ms);

/** Up to max nodes closest to target, not bad, closest first. @return count. */
int tsw_dht_table_closest(const tsw_dht_routing_table *table, const uint8_t target[TSW_DHT_ID_SIZE], tsw_dht_node *out, int max);

/** One node from each of up to max different non-empty buckets, far buckets first (lookup seeds from several
 *  regions of the table, so one poisoned region cannot steer every lookup). @return count. */
int tsw_dht_table_spread(const tsw_dht_routing_table *table, tsw_dht_node *out, int max);

/** 1 when id is not in the table and its bucket has a free or bad slot (worth pinging to verify). */
int tsw_dht_table_has_room(const tsw_dht_routing_table *table, const uint8_t id[TSW_DHT_ID_SIZE]);

/** Nodes that are not bad. */
int tsw_dht_table_count(const tsw_dht_routing_table *table);

/** A questionable node (not heard from in 15 min, not queried in the last minute) to ping. @return 1 found. */
int tsw_dht_table_pick_questionable(const tsw_dht_routing_table *table, int64_t now_ms, tsw_dht_node *out);

/** A bucket not changed for 15 minutes: writes a random id inside it (from random_bytes) to look up. @return 1 found. */
int tsw_dht_table_pick_stale(tsw_dht_routing_table *table, int64_t now_ms, const uint8_t random_bytes[TSW_DHT_ID_SIZE],
                             uint8_t target[TSW_DHT_ID_SIZE]);

/** Changes our id and re-files every node (some may not fit). */
void tsw_dht_table_rebuild(tsw_dht_routing_table *table, const uint8_t new_own_id[TSW_DHT_ID_SIZE], int64_t now_ms);

#endif
