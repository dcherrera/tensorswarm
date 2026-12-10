/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht.c
 * @brief Implementation of the I/O-free Mainline DHT node: transactions, serving queries, lookups and announces,
 *        bootstrap, external-address votes and BEP 42 re-keying.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht.h"
#include "tsw_dht_peer_store.h"

#include <stdlib.h>
#include <string.h>

#define MAX_TRANSACTIONS      512
#define TRANSACTION_ID_SIZE   4
#define EXTERNAL_VOTES        16
#define EXTERNAL_QUORUM       3       /* votes from distinct /24 networks before we believe an address */
#define MAINTENANCE_PERIOD_MS 5000
#define SPARSE_TABLE_NODES    32      /* below this a self lookup runs to fill the table */
#define MAX_ROUTERS           16
#define VALUES_V4_PER_REPLY   40      /* keeps a get_peers reply under 1024 bytes */
#define VALUES_V6_PER_REPLY   20
#define VERIFY_PINGS_PER_SECOND 10   /* pings to unknown nodes that queried us */

typedef enum { PURPOSE_LOOKUP, PURPOSE_ANNOUNCE, PURPOSE_BOOTSTRAP, PURPOSE_PING } transaction_purpose;

typedef struct {
    int                 in_use;
    transaction_purpose purpose;
    uint8_t             check[2];
    tsw_dht_address     address;
    int                 has_id;
    uint8_t             id[TSW_DHT_ID_SIZE];
    int                 lookup_handle;
    int                 family_index;
    int64_t             sent_ms;
} transaction;

typedef struct {
    int            in_use;
    int            internal;            /* the self lookup that fills the table; released when done */
    tsw_dht_method method;
    uint8_t        key[TSW_DHT_ID_SIZE];
    uint16_t       announce_port;
    int            seeded;
    int            search_done[2];
    int            announces_pending;
    int            announces_sent;
    int            done;
    int64_t        started_ms;
    tsw_dht_lookup searches[2];         /* [0] IPv4, [1] IPv6 */
} lookup_slot;

typedef struct {
    tsw_dht_address voted;
    tsw_dht_address voter;
} external_vote;

struct tsw_dht {
    tsw_dht_config        config;
    uint8_t               own_id[TSW_DHT_ID_SIZE];
    tsw_dht_routing_table tables[2];
    tsw_dht_peer_store    store;
    transaction           transactions[MAX_TRANSACTIONS];
    lookup_slot           lookups[TSW_DHT_MAX_LOOKUPS];
    int                   maintenance_handle;
    external_vote         votes[EXTERNAL_VOTES];
    int                   vote_count;
    tsw_dht_address       routers[MAX_ROUTERS];
    int                   router_count;
    tsw_dht_stats         stats;
    int64_t               last_maintenance_ms;
    int64_t               response_window_ms;
    int                   responses_in_window;
    int64_t               verify_window_ms;
    int                   verify_pings_in_window;
};

static int family_index(int family) {
    return family == 4 ? 0 : 1;
}

static int family_enabled(const tsw_dht *dht, int index) {
    return (dht->config.families & (index == 0 ? TSW_DHT_FAMILY_V4 : TSW_DHT_FAMILY_V6)) != 0;
}

static void random_bytes(tsw_dht *dht, void *bytes, size_t length) {
    if (dht->config.random(dht->config.random_context, bytes, length) != 0) memset(bytes, 0x5a, length);
}

static void send_packet(tsw_dht *dht, const tsw_dht_address *to, const tsw_byte_buffer *packet) {
    if (packet->out_of_memory || !family_enabled(dht, family_index(to->family))) return;
    dht->stats.packets_out++;
    dht->stats.bytes_out += packet->length;
    dht->config.send(dht->config.send_context, to, packet->bytes, packet->length);
}

tsw_dht *tsw_dht_new(const tsw_dht_config *config, const uint8_t *initial_id, int64_t now_ms) {
    tsw_dht *dht = calloc(1, sizeof *dht);
    if (!dht) return NULL;
    dht->config = *config;
    if (dht->config.max_responses_per_second <= 0) dht->config.max_responses_per_second = 200;
    uint8_t secret[32];
    if (config->random(config->random_context, secret, sizeof secret) != 0) {
        free(dht);
        return NULL;
    }
    if (initial_id) memcpy(dht->own_id, initial_id, TSW_DHT_ID_SIZE);
    else random_bytes(dht, dht->own_id, TSW_DHT_ID_SIZE);
    tsw_dht_table_init(&dht->tables[0], dht->own_id, 4, now_ms);
    tsw_dht_table_init(&dht->tables[1], dht->own_id, 6, now_ms);
    tsw_dht_store_init(&dht->store, secret, now_ms);
    dht->maintenance_handle = -1;
    dht->last_maintenance_ms = now_ms - MAINTENANCE_PERIOD_MS;
    return dht;
}

void tsw_dht_free(tsw_dht *dht) {
    free(dht);
}

const uint8_t *tsw_dht_own_id(const tsw_dht *dht) {
    return dht->own_id;
}

/* Sends a query and records its transaction. @return 0, or -1 (no free transaction, encode failure). */
static int send_query(tsw_dht *dht, const tsw_dht_query *query, transaction_purpose purpose, const tsw_dht_address *to,
                      const uint8_t *expected_id, int lookup_handle, int64_t now_ms) {
    int slot = -1;
    for (int i = 0; i < MAX_TRANSACTIONS && slot < 0; i++)
        if (!dht->transactions[i].in_use) slot = i;
    if (slot < 0) return -1;
    transaction *t = &dht->transactions[slot];
    memset(t, 0, sizeof *t);
    random_bytes(dht, t->check, 2);
    uint8_t transaction_id[TRANSACTION_ID_SIZE] = { (uint8_t)(slot >> 8), (uint8_t)slot, t->check[0], t->check[1] };
    tsw_dht_query full = *query;
    full.transaction = transaction_id;
    full.transaction_length = TRANSACTION_ID_SIZE;
    full.own_id = dht->own_id;
    full.read_only = dht->config.read_only;
    tsw_byte_buffer packet;
    tsw_byte_buffer_init(&packet);
    int encoded = tsw_dht_encode_query(&full, &packet);
    if (encoded == 0) send_packet(dht, to, &packet);
    tsw_byte_buffer_free(&packet);
    if (encoded != 0) return -1;
    t->in_use = 1;
    t->purpose = purpose;
    t->address = *to;
    t->has_id = expected_id != NULL;
    if (expected_id) memcpy(t->id, expected_id, TSW_DHT_ID_SIZE);
    t->lookup_handle = lookup_handle;
    t->family_index = family_index(to->family);
    t->sent_ms = now_ms;
    if (expected_id) tsw_dht_table_queried(&dht->tables[t->family_index], expected_id, now_ms);
    return 0;
}

static int is_router(const tsw_dht *dht, const tsw_dht_address *address) {
    for (int i = 0; i < dht->router_count; i++)
        if (tsw_dht_address_equal(&dht->routers[i], address)) return 1;
    return 0;
}

/* ---- lookups ---- */

static int start_slot(tsw_dht *dht, const uint8_t key[TSW_DHT_ID_SIZE], tsw_dht_method method, uint16_t announce_port,
                      int internal, int64_t now_ms) {
    for (int handle = 0; handle < TSW_DHT_MAX_LOOKUPS; handle++) {
        lookup_slot *slot = &dht->lookups[handle];
        if (slot->in_use) continue;
        memset(slot, 0, sizeof *slot);
        slot->in_use = 1;
        slot->internal = internal;
        slot->method = method;
        memcpy(slot->key, key, TSW_DHT_ID_SIZE);
        slot->announce_port = dht->config.read_only ? 0 : announce_port;
        slot->started_ms = now_ms;
        for (int f = 0; f < 2; f++) tsw_dht_lookup_init(&slot->searches[f], key, f == 0 ? 4 : 6, method, dht->config.enforce_bep42);
        return handle;
    }
    return -1;
}

static void seed_slot(tsw_dht *dht, lookup_slot *slot) {
    tsw_dht_node nodes[2 * TSW_DHT_LOOKUP_K];
    for (int f = 0; f < 2; f++) {
        if (!family_enabled(dht, f)) continue;
        int count = tsw_dht_table_closest(&dht->tables[f], slot->key, nodes, TSW_DHT_LOOKUP_K);
        count += tsw_dht_table_spread(&dht->tables[f], nodes + count, TSW_DHT_LOOKUP_K);
        for (int i = 0; i < count; i++) tsw_dht_lookup_add(&slot->searches[f], nodes[i].id, &nodes[i].address);
        if (slot->searches[f].candidate_count > 0) slot->seeded = 1;
    }
}

static void send_announces(tsw_dht *dht, int handle, int f, int64_t now_ms) {
    lookup_slot *slot = &dht->lookups[handle];
    int indices[TSW_DHT_LOOKUP_K];
    int count = tsw_dht_lookup_store_set(&slot->searches[f], indices, TSW_DHT_LOOKUP_K);
    for (int i = 0; i < count; i++) {
        const tsw_dht_candidate *candidate = &slot->searches[f].candidates[indices[i]];
        tsw_dht_query query = { .method = TSW_DHT_ANNOUNCE_PEER, .target = slot->key, .token = candidate->token,
                                .token_length = candidate->token_length, .port = slot->announce_port };
        if (send_query(dht, &query, PURPOSE_ANNOUNCE, &candidate->address, candidate->id, handle, now_ms) == 0) {
            slot->announces_pending++;
            slot->announces_sent++;
            dht->stats.announces_sent++;
        }
    }
}

static void progress_slot(tsw_dht *dht, int handle, int64_t now_ms) {
    lookup_slot *slot = &dht->lookups[handle];
    if (!slot->seeded) seed_slot(dht, slot);
    int all_done = 1;
    for (int f = 0; f < 2; f++) {
        if (!family_enabled(dht, f) || slot->search_done[f]) continue;
        tsw_dht_lookup *search = &slot->searches[f];
        int index;
        while ((index = tsw_dht_lookup_next(search)) >= 0) {
            tsw_dht_query query = { .method = slot->method, .target = slot->key };
            const tsw_dht_candidate *candidate = &search->candidates[index];
            if (send_query(dht, &query, PURPOSE_LOOKUP, &candidate->address, candidate->id, handle, now_ms) != 0)
                tsw_dht_lookup_timeout(search, index);
        }
        if (slot->seeded && tsw_dht_lookup_finished(search)) {
            slot->search_done[f] = 1;
            if (slot->announce_port) send_announces(dht, handle, f, now_ms);
        } else {
            all_done = 0;
        }
    }
    if ((all_done && slot->announces_pending == 0) || now_ms - slot->started_ms > TSW_DHT_LOOKUP_DEADLINE_MS) slot->done = 1;
    if (!slot->seeded && !slot->internal && !tsw_dht_bootstrapping(dht) && now_ms - slot->started_ms > TSW_DHT_QUERY_TIMEOUT_MS)
        slot->done = 1;   /* nothing to ask and nothing coming */
    if (slot->done && slot->internal) {
        slot->in_use = 0;
        if (dht->maintenance_handle == handle) dht->maintenance_handle = -1;
    }
}

int tsw_dht_lookup_start(tsw_dht *dht, const uint8_t key[TSW_DHT_ID_SIZE], uint16_t announce_port, int64_t now_ms) {
    int handle = start_slot(dht, key, TSW_DHT_GET_PEERS, announce_port, 0, now_ms);
    if (handle >= 0) progress_slot(dht, handle, now_ms);
    return handle;
}

int tsw_dht_lookup_done(const tsw_dht *dht, int handle) {
    return handle < 0 || handle >= TSW_DHT_MAX_LOOKUPS || !dht->lookups[handle].in_use || dht->lookups[handle].done;
}

/* Peers vouched for by BEP 42-checked nodes first, then by how many nodes listed them. */
static int peer_ranks_higher(const tsw_dht_found_peer *a, const tsw_dht_found_peer *b) {
    if (a->checked_reports != b->checked_reports) return a->checked_reports > b->checked_reports;
    return a->reports > b->reports;
}

int tsw_dht_lookup_peers(const tsw_dht *dht, int handle, tsw_dht_found_peer *out, int max) {
    if (handle < 0 || handle >= TSW_DHT_MAX_LOOKUPS || !dht->lookups[handle].in_use) return 0;
    int count = 0;
    for (int f = 0; f < 2; f++) {
        const tsw_dht_lookup *search = &dht->lookups[handle].searches[f];
        for (int i = 0; i < search->peer_count && count < max; i++) {
            int position = count++;
            while (position > 0 && peer_ranks_higher(&search->peers[i], &out[position - 1])) {
                out[position] = out[position - 1];
                position--;
            }
            out[position] = search->peers[i];
        }
    }
    return count;
}

void tsw_dht_lookup_counts(const tsw_dht *dht, int handle, int *queries, int *responses, int *checked, int *announces) {
    *queries = *responses = *checked = *announces = 0;
    if (handle < 0 || handle >= TSW_DHT_MAX_LOOKUPS || !dht->lookups[handle].in_use) return;
    for (int f = 0; f < 2; f++) {
        *queries += dht->lookups[handle].searches[f].queries_sent;
        *responses += dht->lookups[handle].searches[f].responses;
        *checked += dht->lookups[handle].searches[f].checked_responses;
    }
    *announces = dht->lookups[handle].announces_sent;
}

void tsw_dht_lookup_release(tsw_dht *dht, int handle) {
    if (handle >= 0 && handle < TSW_DHT_MAX_LOOKUPS && !dht->lookups[handle].internal) dht->lookups[handle].in_use = 0;
}

/* Nodes from a bootstrap or ping reply feed the self lookup, started when the table is sparse. */
static void feed_maintenance(tsw_dht *dht, const tsw_dht_message *message, int64_t now_ms) {
    if (dht->maintenance_handle < 0) {
        if (tsw_dht_table_count(&dht->tables[0]) + tsw_dht_table_count(&dht->tables[1]) >= SPARSE_TABLE_NODES) return;
        dht->maintenance_handle = start_slot(dht, dht->own_id, TSW_DHT_FIND_NODE, 0, 1, now_ms);
        if (dht->maintenance_handle < 0) return;
    }
    lookup_slot *slot = &dht->lookups[dht->maintenance_handle];
    const uint8_t *lists[2] = { message->nodes, message->nodes6 };
    size_t lengths[2] = { message->nodes_length, message->nodes6_length };
    size_t entries[2] = { TSW_DHT_COMPACT_NODE_V4, TSW_DHT_COMPACT_NODE_V6 };
    for (int f = 0; f < 2; f++)
        for (size_t offset = 0; lists[f] && offset + entries[f] <= lengths[f]; offset += entries[f]) {
            tsw_dht_address address;
            if (tsw_dht_address_from_compact(lists[f] + offset + TSW_DHT_ID_SIZE, entries[f] - TSW_DHT_ID_SIZE, &address) == 0 &&
                tsw_dht_lookup_add(&slot->searches[f], lists[f] + offset, &address)) slot->seeded = 1;
        }
}

/* ---- replies ---- */

static void vote_external(tsw_dht *dht, const tsw_dht_address *voter, const tsw_dht_address *voted, int64_t now_ms) {
    if (tsw_dht_address_is_local(voter) || tsw_dht_address_is_local(voted) || voted->family != 4) return;
    int recorded = 0;
    for (int i = 0; i < dht->vote_count && !recorded; i++)
        if (tsw_dht_address_same_network(&dht->votes[i].voter, voter)) {
            dht->votes[i].voted = *voted;   /* one vote per network, the latest */
            recorded = 1;
        }
    if (!recorded && dht->vote_count < EXTERNAL_VOTES) dht->votes[dht->vote_count++] = (external_vote){ *voted, *voter };
    else if (!recorded) dht->votes[now_ms % EXTERNAL_VOTES] = (external_vote){ *voted, *voter };
    int agreeing = 0;
    for (int i = 0; i < dht->vote_count; i++) agreeing += memcmp(dht->votes[i].voted.ip, voted->ip, 4) == 0;
    if (agreeing < EXTERNAL_QUORUM) return;
    if (dht->stats.has_external && memcmp(dht->stats.external.ip, voted->ip, 4) == 0) return;
    dht->stats.has_external = 1;
    dht->stats.external = *voted;
    if (!tsw_dht_node_id_matches_ip(dht->own_id, voted)) {
        uint8_t random[TSW_DHT_ID_SIZE];
        random_bytes(dht, random, sizeof random);
        tsw_dht_node_id_for_ip(voted, random, dht->own_id);
        tsw_dht_table_rebuild(&dht->tables[0], dht->own_id, now_ms);
        tsw_dht_table_rebuild(&dht->tables[1], dht->own_id, now_ms);
    }
}

static void transaction_failed(tsw_dht *dht, const transaction *t) {
    if (t->has_id) tsw_dht_table_failed(&dht->tables[t->family_index], t->id, &t->address);
    lookup_slot *slot = (t->lookup_handle >= 0 && t->lookup_handle < TSW_DHT_MAX_LOOKUPS) ? &dht->lookups[t->lookup_handle] : NULL;
    if (!slot || !slot->in_use) return;
    if (t->purpose == PURPOSE_LOOKUP) {
        tsw_dht_lookup *search = &slot->searches[t->family_index];
        tsw_dht_lookup_timeout(search, tsw_dht_lookup_find(search, t->id, &t->address));
    }
    if (t->purpose == PURPOSE_ANNOUNCE && slot->announces_pending > 0) slot->announces_pending--;
}

static void handle_reply(tsw_dht *dht, const tsw_dht_message *message, const tsw_dht_address *from, int64_t now_ms) {
    if (message->transaction_length != TRANSACTION_ID_SIZE) return;
    int slot_index = message->transaction[0] << 8 | message->transaction[1];
    if (slot_index >= MAX_TRANSACTIONS) return;
    transaction *stored = &dht->transactions[slot_index];
    if (!stored->in_use || memcmp(stored->check, message->transaction + 2, 2) != 0 || !tsw_dht_address_equal(&stored->address, from))
        return;
    transaction t = *stored;
    stored->in_use = 0;
    if (message->kind == TSW_DHT_ERROR || (t.has_id && memcmp(t.id, message->id, TSW_DHT_ID_SIZE) != 0)) {
        transaction_failed(dht, &t);
        return;
    }
    if (message->has_external) vote_external(dht, from, &message->external, now_ms);
    if (!is_router(dht, from)) tsw_dht_table_heard(&dht->tables[t.family_index], message->id, from, now_ms);
    lookup_slot *slot = (t.lookup_handle >= 0 && t.lookup_handle < TSW_DHT_MAX_LOOKUPS) ? &dht->lookups[t.lookup_handle] : NULL;
    if (t.purpose == PURPOSE_LOOKUP && slot && slot->in_use) {
        tsw_dht_lookup *search = &slot->searches[t.family_index];
        tsw_dht_lookup_response(search, tsw_dht_lookup_find(search, t.id, from), message);
    } else if (t.purpose == PURPOSE_ANNOUNCE && slot && slot->in_use) {
        if (slot->announces_pending > 0) slot->announces_pending--;
        dht->stats.announces_acknowledged++;
    } else if (t.purpose == PURPOSE_BOOTSTRAP || t.purpose == PURPOSE_PING) {
        feed_maintenance(dht, message, now_ms);
    }
}

/* ---- queries from others ---- */

static size_t closest_compact(const tsw_dht *dht, int f, const uint8_t target[TSW_DHT_ID_SIZE], uint8_t *out) {
    tsw_dht_node nodes[TSW_DHT_LOOKUP_K];
    int count = tsw_dht_table_closest(&dht->tables[f], target, nodes, TSW_DHT_LOOKUP_K);
    size_t length = 0;
    for (int i = 0; i < count; i++) {
        memcpy(out + length, nodes[i].id, TSW_DHT_ID_SIZE);
        length += TSW_DHT_ID_SIZE + tsw_dht_address_to_compact(&nodes[i].address, out + length + TSW_DHT_ID_SIZE);
    }
    return length;
}

static void answer_query(tsw_dht *dht, const tsw_dht_message *message, const tsw_dht_address *from, int64_t now_ms) {
    uint8_t nodes[TSW_DHT_LOOKUP_K * TSW_DHT_COMPACT_NODE_V4], nodes6[TSW_DHT_LOOKUP_K * TSW_DHT_COMPACT_NODE_V6];
    uint8_t token[TSW_DHT_TOKEN_SIZE];
    tsw_dht_address values[VALUES_V4_PER_REPLY];
    tsw_dht_response response = { .transaction = message->transaction, .transaction_length = message->transaction_length,
                                  .own_id = dht->own_id, .requester = from };
    if (message->method == TSW_DHT_FIND_NODE || message->method == TSW_DHT_GET_PEERS) {
        int want_v4 = message->want_v4 || message->want_v6 ? message->want_v4 : from->family == 4;
        int want_v6 = message->want_v4 || message->want_v6 ? message->want_v6 : from->family == 6;
        if (message->method == TSW_DHT_GET_PEERS) {
            tsw_dht_store_token(&dht->store, from, token);
            response.token = token;
            response.token_length = sizeof token;
            response.values = values;
            response.value_count = tsw_dht_store_get(&dht->store, message->target, from->family, values,
                                                     from->family == 4 ? VALUES_V4_PER_REPLY : VALUES_V6_PER_REPLY);
            if (response.value_count > 0) want_v4 = from->family == 4, want_v6 = from->family == 6;
        }
        if (want_v4) response.nodes = nodes, response.nodes_length = closest_compact(dht, 0, message->target, nodes);
        if (want_v6) response.nodes6 = nodes6, response.nodes6_length = closest_compact(dht, 1, message->target, nodes6);
    }
    tsw_byte_buffer packet;
    tsw_byte_buffer_init(&packet);
    if (message->method == TSW_DHT_ANNOUNCE_PEER) {
        if (tsw_dht_store_token_valid(&dht->store, from, message->token, message->token_length)) {
            tsw_dht_address peer = *from;
            if (!message->implied_port) peer.port = message->port;
            tsw_dht_store_add(&dht->store, message->target, &peer, now_ms);
        } else {
            tsw_dht_encode_error(message->transaction, message->transaction_length, 203, "bad token", &packet);
        }
    } else if (message->method == TSW_DHT_METHOD_UNKNOWN) {
        tsw_dht_encode_error(message->transaction, message->transaction_length, 204, "method unknown", &packet);
    }
    if (packet.length == 0) tsw_dht_encode_response(&response, &packet);
    send_packet(dht, from, &packet);
    tsw_byte_buffer_free(&packet);
    dht->stats.queries_answered++;
}

/* A node that queried us (not read-only) joins the table only after it answers our ping (BEP 43; no spoofed entries). */
static void verify_querier(tsw_dht *dht, const tsw_dht_message *message, const tsw_dht_address *from, int64_t now_ms) {
    int f = family_index(from->family);
    if (message->read_only || !tsw_dht_table_has_room(&dht->tables[f], message->id)) return;
    if (now_ms - dht->verify_window_ms >= 1000) {
        dht->verify_window_ms = now_ms;
        dht->verify_pings_in_window = 0;
    }
    if (dht->verify_pings_in_window++ >= VERIFY_PINGS_PER_SECOND) return;
    tsw_dht_query query = { .method = TSW_DHT_PING };
    send_query(dht, &query, PURPOSE_PING, from, message->id, -1, now_ms);
}

static void handle_query(tsw_dht *dht, const tsw_dht_message *message, const tsw_dht_address *from, int64_t now_ms) {
    if (dht->config.read_only) return;   /* BEP 43 */
    if (now_ms - dht->response_window_ms >= 1000) {
        dht->response_window_ms = now_ms;
        dht->responses_in_window = 0;
    }
    if (dht->responses_in_window >= dht->config.max_responses_per_second) {
        dht->stats.queries_refused++;
        return;
    }
    dht->responses_in_window++;
    answer_query(dht, message, from, now_ms);
    verify_querier(dht, message, from, now_ms);
}

void tsw_dht_receive(tsw_dht *dht, const uint8_t *packet, size_t length, const tsw_dht_address *from, int64_t now_ms) {
    dht->stats.packets_in++;
    dht->stats.bytes_in += length;
    if (!family_enabled(dht, family_index(from->family))) return;
    tsw_dht_message *message = malloc(sizeof *message);
    if (!message) return;
    if (tsw_dht_message_parse(packet, length, message) != 0) dht->stats.packets_malformed++;
    else if (message->kind == TSW_DHT_QUERY) handle_query(dht, message, from, now_ms);
    else handle_reply(dht, message, from, now_ms);
    free(message);
}

/* ---- maintenance ---- */

void tsw_dht_bootstrap(tsw_dht *dht, const tsw_dht_address *router, int64_t now_ms) {
    if (!is_router(dht, router) && dht->router_count < MAX_ROUTERS) dht->routers[dht->router_count++] = *router;
    tsw_dht_query query = { .method = TSW_DHT_FIND_NODE, .target = dht->own_id,
                            .want_v4 = family_enabled(dht, 0), .want_v6 = family_enabled(dht, 1) };
    send_query(dht, &query, PURPOSE_BOOTSTRAP, router, NULL, -1, now_ms);
}

void tsw_dht_ping(tsw_dht *dht, const tsw_dht_address *address, int64_t now_ms) {
    tsw_dht_query query = { .method = TSW_DHT_FIND_NODE, .target = dht->own_id };   /* a ping that also returns nodes */
    send_query(dht, &query, PURPOSE_PING, address, NULL, -1, now_ms);
}

static void maintain_table(tsw_dht *dht, int64_t now_ms) {
    if (now_ms - dht->last_maintenance_ms < MAINTENANCE_PERIOD_MS) return;
    dht->last_maintenance_ms = now_ms;
    uint8_t fresh[32];
    random_bytes(dht, fresh, sizeof fresh);
    tsw_dht_store_maintain(&dht->store, fresh, now_ms);
    if (dht->maintenance_handle < 0 && tsw_dht_table_count(&dht->tables[0]) + tsw_dht_table_count(&dht->tables[1]) < SPARSE_TABLE_NODES)
        dht->maintenance_handle = start_slot(dht, dht->own_id, TSW_DHT_FIND_NODE, 0, 1, now_ms);
    for (int f = 0; f < 2; f++) {
        if (!family_enabled(dht, f)) continue;
        tsw_dht_node node;
        if (tsw_dht_table_pick_questionable(&dht->tables[f], now_ms, &node)) {
            tsw_dht_query query = { .method = TSW_DHT_PING };
            send_query(dht, &query, PURPOSE_PING, &node.address, node.id, -1, now_ms);
        }
        uint8_t target[TSW_DHT_ID_SIZE];
        tsw_dht_node closest;
        if (tsw_dht_table_pick_stale(&dht->tables[f], now_ms, fresh, target) &&
            tsw_dht_table_closest(&dht->tables[f], target, &closest, 1) == 1) {
            tsw_dht_query query = { .method = TSW_DHT_FIND_NODE, .target = target };
            send_query(dht, &query, PURPOSE_PING, &closest.address, closest.id, -1, now_ms);
        }
    }
}

void tsw_dht_tick(tsw_dht *dht, int64_t now_ms) {
    for (int i = 0; i < MAX_TRANSACTIONS; i++) {
        transaction *t = &dht->transactions[i];
        if (!t->in_use || now_ms - t->sent_ms < TSW_DHT_QUERY_TIMEOUT_MS) continue;
        transaction expired = *t;
        t->in_use = 0;
        transaction_failed(dht, &expired);
    }
    for (int handle = 0; handle < TSW_DHT_MAX_LOOKUPS; handle++)
        if (dht->lookups[handle].in_use && !dht->lookups[handle].done) progress_slot(dht, handle, now_ms);
    maintain_table(dht, now_ms);
}

void tsw_dht_get_stats(const tsw_dht *dht, tsw_dht_stats *stats) {
    *stats = dht->stats;
    stats->nodes_v4 = tsw_dht_table_count(&dht->tables[0]);
    stats->nodes_v6 = tsw_dht_table_count(&dht->tables[1]);
    stats->id_matches_external = dht->stats.has_external && tsw_dht_node_id_matches_ip(dht->own_id, &dht->stats.external);
}

int tsw_dht_export_nodes(const tsw_dht *dht, int family, tsw_dht_node *out, int max) {
    return tsw_dht_table_closest(&dht->tables[family_index(family)], dht->own_id, out, max);
}

int tsw_dht_bootstrapping(const tsw_dht *dht) {
    if (dht->maintenance_handle >= 0) return 1;
    for (int i = 0; i < MAX_TRANSACTIONS; i++)
        if (dht->transactions[i].in_use && (dht->transactions[i].purpose == PURPOSE_BOOTSTRAP || dht->transactions[i].purpose == PURPOSE_PING))
            return 1;
    return 0;
}
