/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_lookup.h
 * @brief One iterative Kademlia lookup (find_node or get_peers, BEP 5) as a state machine without I/O: the caller
 *        sends the queries it hands out and feeds back responses and timeouts. Hardening (spec §11, §18.4): a hard
 *        cap on queries, at most TSW_DHT_LOOKUP_MAX_PER_NETWORK candidates from one /24 (/48), peers deduplicated and
 *        capped, and with BEP 42 enforcement only id-checked nodes count toward the end condition or get announces.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_LOOKUP_H
#define TSW_DHT_LOOKUP_H

#include <stdint.h>

#include "tsw_dht_message.h"

#define TSW_DHT_LOOKUP_K               8
#define TSW_DHT_LOOKUP_ALPHA           8
#define TSW_DHT_LOOKUP_MAX_CANDIDATES  64
#define TSW_DHT_LOOKUP_MAX_QUERIES     96
#define TSW_DHT_LOOKUP_MAX_PER_NETWORK 2
#define TSW_DHT_LOOKUP_MAX_UNCHECKED   16    /* with BEP 42 enforcement: candidates whose id fails the check */
#define TSW_DHT_LOOKUP_MAX_PEERS       200
#define TSW_DHT_LOOKUP_PEERS_PER_REPLY 32
#define TSW_DHT_LOOKUP_UNCHECKED_PEERS 8     /* per reply from a responder whose id fails BEP 42 (when enforcing) */

typedef enum { TSW_LOOKUP_NEW, TSW_LOOKUP_IN_FLIGHT, TSW_LOOKUP_RESPONDED, TSW_LOOKUP_FAILED } tsw_dht_lookup_state;

typedef struct {
    uint8_t              id[TSW_DHT_ID_SIZE];
    tsw_dht_address      address;
    tsw_dht_lookup_state state;
    int                  id_matches_ip;
    uint8_t              token[TSW_DHT_MAX_TOKEN];
    size_t               token_length;
} tsw_dht_candidate;

typedef struct {
    tsw_dht_address address;
    int             reports;          /* distinct responders that listed it */
    int             checked_reports;  /* of those, responders whose id passed BEP 42 */
} tsw_dht_found_peer;

typedef struct {
    uint8_t            target[TSW_DHT_ID_SIZE];
    int                family;
    tsw_dht_method     method;            /* TSW_DHT_FIND_NODE or TSW_DHT_GET_PEERS */
    int                enforce_bep42;
    tsw_dht_candidate  candidates[TSW_DHT_LOOKUP_MAX_CANDIDATES];   /* closest first */
    int                candidate_count;
    int                queries_sent;
    int                in_flight;
    int                responses;
    int                checked_responses; /* from responders whose id passed BEP 42 */
    tsw_dht_found_peer peers[TSW_DHT_LOOKUP_MAX_PEERS];
    int                peer_count;
    int                peers_dropped;     /* over the per-reply or total cap */
    int                unchecked_peers;   /* peers first reported by unchecked responders: at most half the list */
    int                candidates_refused;/* per-network cap */
} tsw_dht_lookup;

void tsw_dht_lookup_init(tsw_dht_lookup *lookup, const uint8_t target[TSW_DHT_ID_SIZE], int family, tsw_dht_method method,
                         int enforce_bep42);

/** Offers a node (from the routing table or a response). @return 1 added, 0 refused or already known. */
int tsw_dht_lookup_add(tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address);

/** Next candidate to query (marked in flight), or -1 when none should be sent now. */
int tsw_dht_lookup_next(tsw_dht_lookup *lookup);

/** Feeds the response of candidate `index` (its nodes, values and token). */
void tsw_dht_lookup_response(tsw_dht_lookup *lookup, int index, const tsw_dht_message *message);

/** Candidate `index` did not answer in time. */
void tsw_dht_lookup_timeout(tsw_dht_lookup *lookup, int index);

/** Index of the candidate at address with id, or -1. */
int tsw_dht_lookup_find(const tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address);

/** 1 when the K closest counted nodes have answered and nothing closer is pending, or the query cap is spent. */
int tsw_dht_lookup_finished(const tsw_dht_lookup *lookup);

/** Indices of up to K closest responders with a token (id-checked when enforcing): announce targets. @return count. */
int tsw_dht_lookup_store_set(const tsw_dht_lookup *lookup, int *indices, int max);

#endif
