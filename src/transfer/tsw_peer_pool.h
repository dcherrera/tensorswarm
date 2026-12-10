/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_pool.h
 * @brief Peer addresses learned during a download (PEX, BEP 11), shared between the connections that hear them and
 *        the fetch that opens them. Bounded; each address is handed out once.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_PEER_POOL_H
#define TSW_PEER_POOL_H

#include <pthread.h>

#define TSW_PEER_POOL_MAX 128

typedef struct {
    pthread_mutex_t lock;
    char            endpoints[TSW_PEER_POOL_MAX][128];
    char            relays[TSW_PEER_POOL_MAX][128];   /* the peer that told us about it (BEP 55 relay), "" when none */
    int             handed_out[TSW_PEER_POOL_MAX];
    int             count;
} tsw_peer_pool;

void tsw_peer_pool_init(tsw_peer_pool *pool);
void tsw_peer_pool_destroy(tsw_peer_pool *pool);

/** Adds an address unless it is already known. known_only: mark it handed out (a source we already use). */
void tsw_peer_pool_add(tsw_peer_pool *pool, const char *endpoint, int known_only);

/** Adds an address learned from the peer at relay, which can introduce us to it (BEP 55). */
void tsw_peer_pool_add_via(tsw_peer_pool *pool, const char *endpoint, const char *relay);

/** Copies the next address not yet handed out and its relay ("" when none). @return 1, or 0 when there is none. */
int tsw_peer_pool_take(tsw_peer_pool *pool, char endpoint[128], char relay[128]);

#endif
