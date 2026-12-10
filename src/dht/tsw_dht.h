/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht.h
 * @brief A Mainline DHT node (BEP 5, 32, 42, 43) without I/O: the caller hands it received packets and the time, and
 *        it sends through a callback. Serves queries (unless read-only), runs get_peers lookups on IPv4 and IPv6,
 *        announces to the closest token holders, bootstraps from routers it never stores, learns its external
 *        address by votes and re-keys its id to BEP 42. tsw_dht_runner drives it over UDP; tests drive it in memory.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_H
#define TSW_DHT_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_dht_lookup.h"
#include "tsw_dht_routing_table.h"

#define TSW_DHT_MAX_LOOKUPS        16
#define TSW_DHT_QUERY_TIMEOUT_MS   2000
#define TSW_DHT_LOOKUP_DEADLINE_MS 45000
#define TSW_DHT_FAMILY_V4          1
#define TSW_DHT_FAMILY_V6          2

typedef int (*tsw_dht_send_function)(void *context, const tsw_dht_address *to, const uint8_t *packet, size_t length);
typedef int (*tsw_dht_random_function)(void *context, void *bytes, size_t length);

typedef struct {
    int                     families;          /* TSW_DHT_FAMILY_V4 | TSW_DHT_FAMILY_V6 */
    int                     read_only;         /* BEP 43: answer no queries, send ro=1 */
    int                     enforce_bep42;     /* announces and end condition use id-checked nodes only */
    int                     max_responses_per_second;   /* 0: 200 */
    tsw_dht_send_function   send;
    void                   *send_context;
    tsw_dht_random_function random;
    void                   *random_context;
} tsw_dht_config;

typedef struct {
    int             nodes_v4, nodes_v6;
    uint64_t        packets_in, packets_out, bytes_in, bytes_out;
    uint64_t        packets_malformed, queries_answered, queries_refused;
    int             has_external;
    tsw_dht_address external;
    int             id_matches_external;
    int             announces_sent, announces_acknowledged;
} tsw_dht_stats;

typedef struct tsw_dht tsw_dht;

/** @param initial_id NULL for a random id. @return the node, or NULL (out of memory, no randomness). */
tsw_dht *tsw_dht_new(const tsw_dht_config *config, const uint8_t *initial_id, int64_t now_ms);
void     tsw_dht_free(tsw_dht *dht);

const uint8_t *tsw_dht_own_id(const tsw_dht *dht);

void tsw_dht_receive(tsw_dht *dht, const uint8_t *packet, size_t length, const tsw_dht_address *from, int64_t now_ms);

/** Timeouts, lookup progress, announces, bucket refresh, pings. Call at least every 100 ms. */
void tsw_dht_tick(tsw_dht *dht, int64_t now_ms);

/** Asks a router for nodes near our id; routers are never stored (BEP 5). */
void tsw_dht_bootstrap(tsw_dht *dht, const tsw_dht_address *router, int64_t now_ms);

/** Pings a node remembered from an earlier run; it joins the table if it answers. */
void tsw_dht_ping(tsw_dht *dht, const tsw_dht_address *address, int64_t now_ms);

/**
 * Starts a get_peers lookup for key on every enabled family; with announce_port > 0 (and not read-only) announces
 * to the closest token holders when it ends. @return a handle, or -1 when all lookup slots are busy.
 */
int  tsw_dht_lookup_start(tsw_dht *dht, const uint8_t key[TSW_DHT_ID_SIZE], uint16_t announce_port, int64_t now_ms);
int  tsw_dht_lookup_done(const tsw_dht *dht, int handle);
/** Peers found so far (both families), those reported by BEP 42-checked nodes first. @return count. */
int  tsw_dht_lookup_peers(const tsw_dht *dht, int handle, tsw_dht_found_peer *out, int max);
/** Queries sent, responses, responses from BEP 42-checked ids, announces sent (both families). */
void tsw_dht_lookup_counts(const tsw_dht *dht, int handle, int *queries, int *responses, int *checked, int *announces);
void tsw_dht_lookup_release(tsw_dht *dht, int handle);

/** 1 while bootstrap pings or the self lookup that fills the table are still running. */
int tsw_dht_bootstrapping(const tsw_dht *dht);

void tsw_dht_get_stats(const tsw_dht *dht, tsw_dht_stats *stats);

/** Good nodes of one family (4 or 6) for saving. @return count. */
int tsw_dht_export_nodes(const tsw_dht *dht, int family, tsw_dht_node *out, int max);

#endif
