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
#include "tsw_peer_pool.h"
#include "tsw_rate_limiter.h"
#include "../utp/tsw_utp.h"

/** How we present ourselves to a peer and how we connect. Zeroed: TCP only, no listen port, PEX heard but not kept. */
typedef struct {
    uint16_t       listen_port;   /* told to the peer as `p` (0: we do not accept connections) */
    tsw_peer_pool *pex_pool;      /* peers the peer tells us about (ut_pex) go here; NULL: ignored */
    tsw_utp       *utp;           /* uTP engine: tried when TCP fails (NULL: TCP only) */
    int            utp_only;      /* skip TCP (tests, and peers reachable only over uTP) */
} tsw_peer_source_options;
#include "../wire/tsw_extended_handshake.h"
#include "../wire/tsw_holepunch_message.h"

typedef struct {
    int                    fd;
    tsw_peer_stream        stream;
    tsw_extended_handshake remote;          /* remote.has_record: the peer told us its record */
    uint8_t               *bitfield;
    size_t                 bitfield_bytes;
    uint64_t               piece_count;
    uint32_t               queue_depth;
    int                    unchoked;
    tsw_rate_limiter      *download_limiter;  /* shared download cap, NULL: none */
    int64_t                next_keepalive_ms;
    tsw_peer_pool         *pex_pool;
    char                   endpoint[128];
    int                    through_relay;      /* reached by a BEP 55 holepunch */
    int                    holepunch_received; /* a ut_holepunch message arrived (kept in holepunch) */
    tsw_holepunch_message  holepunch;
} tsw_peer_source;

/**
 * Connects (TCP, then uTP when options give an engine), handshakes with `key` (lookup key or truncated v2 infohash), sends our extended handshake when the peer
 * supports BEP 10 (options may be NULL), says interested, and reads the opening
 * messages (record, bitfield, unchoke) for up to a few seconds. A peer that keeps us choked is still opened
 * (source->unchoked = 0): its upload slots may free up later.
 * @param piece_count pieces in the file (from its size). @return 0, or -1 with a reason on stderr.
 */
int  tsw_peer_source_open(tsw_peer_source *source, const char *endpoint, const uint8_t key[20], uint64_t piece_count,
                          const tsw_peer_source_options *options);
void tsw_peer_source_close(tsw_peer_source *source);

/** As tsw_peer_source_open; when the peer cannot be reached and relay is given, asks the peer at relay (over uTP,
 *  ut_holepunch rendezvous) to introduce us, then connects over uTP (BEP 55; needs options->utp). */
int tsw_peer_source_open_via(tsw_peer_source *source, const char *endpoint, const char *relay, const uint8_t key[20],
                             uint64_t piece_count, const tsw_peer_source_options *options);

/** Fetches `count` piece-layer hashes (unverified) into layer. @return 0, or -1. */
int tsw_peer_source_fetch_piece_layer(tsw_peer_source *source, const uint8_t root[32], uint64_t count, uint8_t *layer);

/** Fetches a whole piece (unverified). @return 0, -1 transfer error, -2 the peer does not have it, -3 choked. */
int tsw_peer_source_fetch_piece(tsw_peer_source *source, uint32_t piece_index, uint8_t *buffer, size_t piece_bytes);

/** Reads the messages that arrive within timeout_ms (state, PEX, holepunch), sending a keep-alive when one is due.
 *  @return 0, or -1 on error or close. */
int tsw_peer_source_poll(tsw_peer_source *source, int timeout_ms);

/** Reads messages (sending keep-alives) until the peer unchokes us. @return 0 unchoked, 1 still choked after
 *  timeout_ms, -1 on error. */
int tsw_peer_source_wait_unchoked(tsw_peer_source *source, int timeout_ms);

#endif
