/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_lookup.c
 * @brief Implementation of the iterative DHT lookup state machine.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_lookup.h"

#include <string.h>

void tsw_dht_lookup_init(tsw_dht_lookup *lookup, const uint8_t target[TSW_DHT_ID_SIZE], int family, tsw_dht_method method,
                         int enforce_bep42) {
    memset(lookup, 0, sizeof *lookup);
    memcpy(lookup->target, target, TSW_DHT_ID_SIZE);
    lookup->family = family;
    lookup->method = method;
    lookup->enforce_bep42 = enforce_bep42;
}

/* Counts toward the end condition and may receive announces. */
static int counted(const tsw_dht_lookup *lookup, const tsw_dht_candidate *candidate) {
    return !lookup->enforce_bep42 || candidate->id_matches_ip;
}

int tsw_dht_lookup_find(const tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address) {
    for (int i = 0; i < lookup->candidate_count; i++)
        if (memcmp(lookup->candidates[i].id, id, TSW_DHT_ID_SIZE) == 0 && tsw_dht_address_equal(&lookup->candidates[i].address, address))
            return i;
    return -1;
}

static int known(const tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address) {
    for (int i = 0; i < lookup->candidate_count; i++)
        if (memcmp(lookup->candidates[i].id, id, TSW_DHT_ID_SIZE) == 0 || tsw_dht_address_equal(&lookup->candidates[i].address, address))
            return 1;
    return 0;
}

static int network_full(const tsw_dht_lookup *lookup, const tsw_dht_address *address) {
    if (tsw_dht_address_is_local(address)) return 0;
    int same = 0;
    for (int i = 0; i < lookup->candidate_count; i++)
        same += tsw_dht_address_same_network(&lookup->candidates[i].address, address);
    return same >= TSW_DHT_LOOKUP_MAX_PER_NETWORK;
}

/* Unchecked ids may hold at most TSW_DHT_LOOKUP_MAX_UNCHECKED slots, so Sybils cannot crowd out checked nodes: a
 * closer newcomer replaces the farthest unchecked candidate that is not awaited. @return 1 when there is room. */
static int make_room_for_unchecked(tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE]) {
    int unchecked = 0, farthest = -1;
    for (int i = 0; i < lookup->candidate_count; i++) {
        if (lookup->candidates[i].id_matches_ip) continue;
        unchecked++;
        if (lookup->candidates[i].state != TSW_LOOKUP_IN_FLIGHT) farthest = i;
    }
    if (unchecked < TSW_DHT_LOOKUP_MAX_UNCHECKED) return 1;
    if (farthest < 0 || tsw_dht_id_compare_distance(lookup->target, id, lookup->candidates[farthest].id) >= 0) return 0;
    memmove(&lookup->candidates[farthest], &lookup->candidates[farthest + 1],
            (size_t)(lookup->candidate_count - farthest - 1) * sizeof lookup->candidates[0]);
    lookup->candidate_count--;
    return 1;
}

int tsw_dht_lookup_add(tsw_dht_lookup *lookup, const uint8_t id[TSW_DHT_ID_SIZE], const tsw_dht_address *address) {
    if (address->family != lookup->family || known(lookup, id, address)) return 0;
    if (network_full(lookup, address)) {
        lookup->candidates_refused++;
        return 0;
    }
    if (lookup->enforce_bep42 && !tsw_dht_node_id_matches_ip(id, address) && !make_room_for_unchecked(lookup, id)) {
        lookup->candidates_refused++;
        return 0;
    }
    int position = lookup->candidate_count;
    while (position > 0 && tsw_dht_id_compare_distance(lookup->target, id, lookup->candidates[position - 1].id) < 0) position--;
    if (lookup->candidate_count == TSW_DHT_LOOKUP_MAX_CANDIDATES) {
        int last = TSW_DHT_LOOKUP_MAX_CANDIDATES - 1;   /* drop the farthest candidate that is not awaited */
        while (last >= position && lookup->candidates[last].state == TSW_LOOKUP_IN_FLIGHT) last--;
        if (last < position) return 0;
        memmove(&lookup->candidates[last], &lookup->candidates[last + 1],
                (size_t)(lookup->candidate_count - last - 1) * sizeof lookup->candidates[0]);
        lookup->candidate_count--;
    }
    memmove(&lookup->candidates[position + 1], &lookup->candidates[position],
            (size_t)(lookup->candidate_count - position) * sizeof lookup->candidates[0]);
    tsw_dht_candidate *candidate = &lookup->candidates[position];
    memset(candidate, 0, sizeof *candidate);
    memcpy(candidate->id, id, TSW_DHT_ID_SIZE);
    candidate->address = *address;
    candidate->id_matches_ip = tsw_dht_node_id_matches_ip(id, address);
    lookup->candidate_count++;
    return 1;
}

/* Position past which nothing more needs asking: the K-th counted responder. */
static int horizon(const tsw_dht_lookup *lookup) {
    int counted_responders = 0;
    for (int i = 0; i < lookup->candidate_count; i++) {
        const tsw_dht_candidate *candidate = &lookup->candidates[i];
        if (candidate->state == TSW_LOOKUP_RESPONDED && counted(lookup, candidate) && ++counted_responders == TSW_DHT_LOOKUP_K)
            return i;
    }
    return lookup->candidate_count;
}

int tsw_dht_lookup_next(tsw_dht_lookup *lookup) {
    if (lookup->in_flight >= TSW_DHT_LOOKUP_ALPHA || lookup->queries_sent >= TSW_DHT_LOOKUP_MAX_QUERIES) return -1;
    int limit = horizon(lookup);
    for (int i = 0; i < lookup->candidate_count && i < limit; i++) {
        if (lookup->candidates[i].state != TSW_LOOKUP_NEW) continue;
        lookup->candidates[i].state = TSW_LOOKUP_IN_FLIGHT;
        lookup->in_flight++;
        lookup->queries_sent++;
        return i;
    }
    return -1;
}

static void add_peer(tsw_dht_lookup *lookup, const tsw_dht_address *address, int checked) {
    for (int i = 0; i < lookup->peer_count; i++)
        if (tsw_dht_address_equal(&lookup->peers[i].address, address)) {
            lookup->peers[i].reports++;
            lookup->peers[i].checked_reports += checked;
            return;
        }
    if (lookup->peer_count == TSW_DHT_LOOKUP_MAX_PEERS || (!checked && lookup->unchecked_peers >= TSW_DHT_LOOKUP_MAX_PEERS / 2)) {
        lookup->peers_dropped++;
        return;
    }
    lookup->unchecked_peers += !checked;
    lookup->peers[lookup->peer_count].address = *address;
    lookup->peers[lookup->peer_count].reports = 1;
    lookup->peers[lookup->peer_count].checked_reports = checked;
    lookup->peer_count++;
}

static void add_compact_nodes(tsw_dht_lookup *lookup, const uint8_t *nodes, size_t length, size_t entry) {
    for (size_t offset = 0; nodes && offset + entry <= length; offset += entry) {
        tsw_dht_address address;
        if (tsw_dht_address_from_compact(nodes + offset + TSW_DHT_ID_SIZE, entry - TSW_DHT_ID_SIZE, &address) == 0)
            tsw_dht_lookup_add(lookup, nodes + offset, &address);
    }
}

void tsw_dht_lookup_response(tsw_dht_lookup *lookup, int index, const tsw_dht_message *message) {
    if (index < 0 || index >= lookup->candidate_count || lookup->candidates[index].state != TSW_LOOKUP_IN_FLIGHT) return;
    tsw_dht_candidate *candidate = &lookup->candidates[index];
    candidate->state = TSW_LOOKUP_RESPONDED;
    lookup->in_flight--;
    lookup->responses++;
    lookup->checked_responses += candidate->id_matches_ip;
    if (message->token_length) {
        memcpy(candidate->token, message->token, message->token_length);
        candidate->token_length = message->token_length;
    }
    int checked = counted(lookup, candidate);
    int value_count = message->value_count, cap = checked ? TSW_DHT_LOOKUP_PEERS_PER_REPLY : TSW_DHT_LOOKUP_UNCHECKED_PEERS;
    if (value_count > cap) {
        lookup->peers_dropped += value_count - cap;
        value_count = cap;
    }
    if (lookup->method == TSW_DHT_GET_PEERS)
        for (int i = 0; i < value_count; i++)
            if (message->values[i].family == lookup->family) add_peer(lookup, &message->values[i], checked);
    /* Adding nodes may shift indices; candidate is not used after this point. */
    if (lookup->family == 4) add_compact_nodes(lookup, message->nodes, message->nodes_length, TSW_DHT_COMPACT_NODE_V4);
    else add_compact_nodes(lookup, message->nodes6, message->nodes6_length, TSW_DHT_COMPACT_NODE_V6);
}

void tsw_dht_lookup_timeout(tsw_dht_lookup *lookup, int index) {
    if (index < 0 || index >= lookup->candidate_count || lookup->candidates[index].state != TSW_LOOKUP_IN_FLIGHT) return;
    lookup->candidates[index].state = TSW_LOOKUP_FAILED;
    lookup->in_flight--;
}

int tsw_dht_lookup_finished(const tsw_dht_lookup *lookup) {
    if (lookup->in_flight > 0) return 0;
    if (lookup->queries_sent >= TSW_DHT_LOOKUP_MAX_QUERIES) return 1;
    int limit = horizon(lookup);
    for (int i = 0; i < lookup->candidate_count && i < limit; i++)
        if (lookup->candidates[i].state == TSW_LOOKUP_NEW) return 0;
    return 1;
}

int tsw_dht_lookup_store_set(const tsw_dht_lookup *lookup, int *indices, int max) {
    int count = 0;
    for (int i = 0; i < lookup->candidate_count && count < max && count < TSW_DHT_LOOKUP_K; i++) {
        const tsw_dht_candidate *candidate = &lookup->candidates[i];
        if (candidate->state == TSW_LOOKUP_RESPONDED && candidate->token_length && counted(lookup, candidate)) indices[count++] = i;
    }
    return count;
}
