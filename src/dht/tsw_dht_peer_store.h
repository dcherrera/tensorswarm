/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_dht_peer_store.h
 * @brief What a full DHT node keeps for others (BEP 5): peers announced per key, fixed caps, expiry after 30 minutes;
 *        and write tokens = SHA-256(secret ‖ requester IP) truncated, secret rotated every 5 minutes, the previous one
 *        still accepted (BEP 5: tokens valid up to 10 minutes).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_DHT_PEER_STORE_H
#define TSW_DHT_PEER_STORE_H

#include <stddef.h>
#include <stdint.h>

#include "tsw_dht_address.h"
#include "tsw_dht_node_id.h"

#define TSW_DHT_STORE_KEYS         256
#define TSW_DHT_STORE_PEERS_PER_KEY 32
#define TSW_DHT_STORE_TTL_MS       (30 * 60 * 1000)
#define TSW_DHT_TOKEN_SIZE         8
#define TSW_DHT_TOKEN_ROTATE_MS    (5 * 60 * 1000)

typedef struct {
    tsw_dht_address address;
    int64_t         announced_ms;
} tsw_dht_stored_peer;

typedef struct {
    int                 in_use;
    uint8_t             key[TSW_DHT_ID_SIZE];
    tsw_dht_stored_peer peers[TSW_DHT_STORE_PEERS_PER_KEY];
    int                 peer_count;
} tsw_dht_stored_key;

typedef struct {
    tsw_dht_stored_key keys[TSW_DHT_STORE_KEYS];
    uint8_t            secret[32];
    uint8_t            previous_secret[32];
    int64_t            secret_changed_ms;
} tsw_dht_peer_store;

/** @param secret 32 random bytes. */
void tsw_dht_store_init(tsw_dht_peer_store *store, const uint8_t secret[32], int64_t now_ms);

/** Rotates the token secret when due (`fresh_secret`: 32 new random bytes) and drops expired peers. */
void tsw_dht_store_maintain(tsw_dht_peer_store *store, const uint8_t fresh_secret[32], int64_t now_ms);

void tsw_dht_store_token(const tsw_dht_peer_store *store, const tsw_dht_address *requester, uint8_t token[TSW_DHT_TOKEN_SIZE]);

/** @return 1 when token was issued to this requester's IP by the current or previous secret. */
int tsw_dht_store_token_valid(const tsw_dht_peer_store *store, const tsw_dht_address *requester, const uint8_t *token,
                              size_t token_length);

/** Stores (or refreshes) a peer. Full store: the stalest key is replaced; full key: the stalest peer. */
void tsw_dht_store_add(tsw_dht_peer_store *store, const uint8_t key[TSW_DHT_ID_SIZE], const tsw_dht_address *peer,
                       int64_t now_ms);

/** Up to max peers of `family` stored under key. @return count. */
int tsw_dht_store_get(const tsw_dht_peer_store *store, const uint8_t key[TSW_DHT_ID_SIZE], int family, tsw_dht_address *out,
                      int max);

#endif
