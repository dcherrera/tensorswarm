/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_peer_source.h
 * @brief Downloads from one peer: handshake under a lookup key, reads its `tsw` record and bitfield, gets unchoked,
 *        fetches the piece layer (hash requests) and whole pieces (pipelined 16 KiB block requests).
 *        Verification is the caller's job (tsw_fetch); this only moves bytes.
 *
 * @status None
 * @issues A choke mid-piece fails that piece (Phase 1 simplification).
 * @todo None
 */

#ifndef TSW_PEER_SOURCE_H
#define TSW_PEER_SOURCE_H

#include <stddef.h>
#include <stdint.h>

#include "../net/tsw_tcp_socket.h"
#include "../wire/tsw_extended_handshake.h"

typedef struct {
    int                    fd;
    tsw_peer_stream        stream;
    tsw_extended_handshake remote;          /* remote.has_record: the peer told us its record */
    uint8_t               *bitfield;
    size_t                 bitfield_bytes;
    uint64_t               piece_count;
    uint32_t               queue_depth;
    int                    unchoked;
    char                   endpoint[128];
} tsw_peer_source;

/**
 * Connects, handshakes with `key` (lookup key or truncated v2 infohash), waits for record, bitfield and unchoke.
 * @param piece_count pieces in the file (from its size). @return 0, or -1 with a reason on stderr.
 */
int  tsw_peer_source_open(tsw_peer_source *source, const char *endpoint, const uint8_t key[20], uint64_t piece_count);
void tsw_peer_source_close(tsw_peer_source *source);

/** Fetches `count` piece-layer hashes (unverified) into layer. @return 0, or -1. */
int tsw_peer_source_fetch_piece_layer(tsw_peer_source *source, const uint8_t root[32], uint64_t count, uint8_t *layer);

/** Fetches a whole piece (unverified). @return 0, -1 transfer error, -2 the peer does not have it. */
int tsw_peer_source_fetch_piece(tsw_peer_source *source, uint32_t piece_index, uint8_t *buffer, size_t piece_bytes);

#endif
