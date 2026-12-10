/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_pool.c
 * @brief Implementation of the shared pool of learned peer addresses.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_peer_pool.h"

#include <stdio.h>
#include <string.h>

void tsw_peer_pool_init(tsw_peer_pool *pool) {
    memset(pool, 0, sizeof *pool);
    pthread_mutex_init(&pool->lock, NULL);
}

void tsw_peer_pool_destroy(tsw_peer_pool *pool) {
    pthread_mutex_destroy(&pool->lock);
}

static void add_entry(tsw_peer_pool *pool, const char *endpoint, const char *relay, int known_only) {
    if (strlen(endpoint) >= sizeof pool->endpoints[0] || strlen(relay) >= sizeof pool->relays[0]) return;
    pthread_mutex_lock(&pool->lock);
    int known = 0;
    for (int i = 0; i < pool->count && !known; i++) known = strcmp(pool->endpoints[i], endpoint) == 0;
    if (!known && pool->count < TSW_PEER_POOL_MAX) {
        snprintf(pool->endpoints[pool->count], sizeof pool->endpoints[0], "%s", endpoint);
        snprintf(pool->relays[pool->count], sizeof pool->relays[0], "%s", relay);
        pool->handed_out[pool->count++] = known_only;
    }
    pthread_mutex_unlock(&pool->lock);
}

void tsw_peer_pool_add(tsw_peer_pool *pool, const char *endpoint, int known_only) { add_entry(pool, endpoint, "", known_only); }

void tsw_peer_pool_add_via(tsw_peer_pool *pool, const char *endpoint, const char *relay) { add_entry(pool, endpoint, relay, 0); }

int tsw_peer_pool_take(tsw_peer_pool *pool, char endpoint[128], char relay[128]) {
    pthread_mutex_lock(&pool->lock);
    int found = 0;
    for (int i = 0; i < pool->count && !found; i++)
        if (!pool->handed_out[i]) {
            pool->handed_out[i] = 1;
            snprintf(endpoint, 128, "%s", pool->endpoints[i]);
            snprintf(relay, 128, "%s", pool->relays[i]);
            found = 1;
        }
    pthread_mutex_unlock(&pool->lock);
    return found;
}
