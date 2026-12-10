/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_peer_store.c
 * @brief Implementation of the DHT announce store and write tokens.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_dht_peer_store.h"
#include "../hash/tsw_sha256.h"

#include <string.h>

void tsw_dht_store_init(tsw_dht_peer_store *store, const uint8_t secret[32], int64_t now_ms) {
    memset(store, 0, sizeof *store);
    memcpy(store->secret, secret, 32);
    memcpy(store->previous_secret, secret, 32);
    store->secret_changed_ms = now_ms;
}

static void drop_expired(tsw_dht_stored_key *entry, int64_t now_ms) {
    int kept = 0;
    for (int i = 0; i < entry->peer_count; i++)
        if (now_ms - entry->peers[i].announced_ms < TSW_DHT_STORE_TTL_MS) entry->peers[kept++] = entry->peers[i];
    entry->peer_count = kept;
    if (kept == 0) entry->in_use = 0;
}

void tsw_dht_store_maintain(tsw_dht_peer_store *store, const uint8_t fresh_secret[32], int64_t now_ms) {
    if (now_ms - store->secret_changed_ms >= TSW_DHT_TOKEN_ROTATE_MS) {
        memcpy(store->previous_secret, store->secret, 32);
        memcpy(store->secret, fresh_secret, 32);
        store->secret_changed_ms = now_ms;
    }
    for (int i = 0; i < TSW_DHT_STORE_KEYS; i++)
        if (store->keys[i].in_use) drop_expired(&store->keys[i], now_ms);
}

static void token_for(const uint8_t secret[32], const tsw_dht_address *requester, uint8_t token[TSW_DHT_TOKEN_SIZE]) {
    uint8_t digest[32];
    tsw_sha256_context context;
    tsw_sha256_init(&context);
    tsw_sha256_update(&context, secret, 32);
    tsw_sha256_update(&context, requester->ip, requester->family == 4 ? 4 : 16);
    tsw_sha256_final(&context, digest);
    memcpy(token, digest, TSW_DHT_TOKEN_SIZE);
}

void tsw_dht_store_token(const tsw_dht_peer_store *store, const tsw_dht_address *requester, uint8_t token[TSW_DHT_TOKEN_SIZE]) {
    token_for(store->secret, requester, token);
}

/* Constant-time comparison (CODING.md: secrets). */
static int same_bytes(const uint8_t *a, const uint8_t *b, size_t length) {
    uint8_t difference = 0;
    for (size_t i = 0; i < length; i++) difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}

int tsw_dht_store_token_valid(const tsw_dht_peer_store *store, const tsw_dht_address *requester, const uint8_t *token,
                              size_t token_length) {
    if (token_length != TSW_DHT_TOKEN_SIZE) return 0;
    uint8_t current[TSW_DHT_TOKEN_SIZE], previous[TSW_DHT_TOKEN_SIZE];
    token_for(store->secret, requester, current);
    token_for(store->previous_secret, requester, previous);
    return same_bytes(current, token, TSW_DHT_TOKEN_SIZE) | same_bytes(previous, token, TSW_DHT_TOKEN_SIZE);
}

static int64_t newest_announce(const tsw_dht_stored_key *entry) {
    int64_t newest = 0;
    for (int i = 0; i < entry->peer_count; i++)
        if (entry->peers[i].announced_ms > newest) newest = entry->peers[i].announced_ms;
    return newest;
}

static tsw_dht_stored_key *slot_for_key(tsw_dht_peer_store *store, const uint8_t key[TSW_DHT_ID_SIZE]) {
    tsw_dht_stored_key *free_slot = NULL, *stalest = NULL;
    for (int i = 0; i < TSW_DHT_STORE_KEYS; i++) {
        tsw_dht_stored_key *entry = &store->keys[i];
        if (entry->in_use && memcmp(entry->key, key, TSW_DHT_ID_SIZE) == 0) return entry;
        if (!entry->in_use && !free_slot) free_slot = entry;
        if (entry->in_use && (!stalest || newest_announce(entry) < newest_announce(stalest))) stalest = entry;
    }
    tsw_dht_stored_key *entry = free_slot ? free_slot : stalest;
    memset(entry, 0, sizeof *entry);
    entry->in_use = 1;
    memcpy(entry->key, key, TSW_DHT_ID_SIZE);
    return entry;
}

void tsw_dht_store_add(tsw_dht_peer_store *store, const uint8_t key[TSW_DHT_ID_SIZE], const tsw_dht_address *peer,
                       int64_t now_ms) {
    tsw_dht_stored_key *entry = slot_for_key(store, key);
    int target = entry->peer_count, stalest = 0;
    for (int i = 0; i < entry->peer_count; i++) {
        if (tsw_dht_address_equal(&entry->peers[i].address, peer)) target = i;
        if (entry->peers[i].announced_ms < entry->peers[stalest].announced_ms) stalest = i;
    }
    if (target == TSW_DHT_STORE_PEERS_PER_KEY) target = stalest;
    else if (target == entry->peer_count) entry->peer_count++;
    entry->peers[target].address = *peer;
    entry->peers[target].announced_ms = now_ms;
}

int tsw_dht_store_get(const tsw_dht_peer_store *store, const uint8_t key[TSW_DHT_ID_SIZE], int family, tsw_dht_address *out,
                      int max) {
    for (int i = 0; i < TSW_DHT_STORE_KEYS; i++) {
        const tsw_dht_stored_key *entry = &store->keys[i];
        if (!entry->in_use || memcmp(entry->key, key, TSW_DHT_ID_SIZE) != 0) continue;
        int count = 0;
        for (int p = 0; p < entry->peer_count && count < max; p++)
            if (entry->peers[p].address.family == family) out[count++] = entry->peers[p].address;
        return count;
    }
    return 0;
}
