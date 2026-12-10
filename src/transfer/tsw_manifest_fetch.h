/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_manifest_fetch.h
 * @brief `tsw_get` client: a connection under any 20-byte key that fetches objects in 16 KiB pieces (at most 1 MiB
 *        buffered), and the manifest fetch on top of it (BEP 3 handshake under K_man; kept only if sha256 = id).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_MANIFEST_FETCH_H
#define TSW_MANIFEST_FETCH_H

#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "../utp/tsw_utp.h"
#include "../net/tsw_tcp_socket.h"

/** One connection that fetches `tsw_get` objects (manifests, key sets, release records) in turn. */
typedef struct {
    int             fd;
    tsw_peer_stream stream;
    uint8_t         remote_get_id;
} tsw_get_session;

/** Connects (TCP, then uTP when utp is given; only uTP when utp_only), BEP 3 handshake under key, BEP 10 handshakes.
 *  @return 0, or -1 (no connection, or the peer does not speak tsw_get). */
int  tsw_get_session_open(tsw_get_session *session, const char *endpoint, const uint8_t key[20], tsw_utp *utp, int utp_only);

/** Fetches object id in order into out (replaced); nothing is checked but sizes: total ≤ max_total (≤ 1 MiB).
 *  @return 0; -1 refused, timed out or malformed; -2 the size is over max_total or changed between pieces. */
int  tsw_get_session_fetch(tsw_get_session *session, const uint8_t id[32], uint32_t max_total, tsw_byte_buffer *out);

/** Closes the connection. Safe to call twice. */
void tsw_get_session_close(tsw_get_session *session);

/**
 * Fetches manifest `id` from the peer at endpoint ("host:port") into out (replaced). Connects over TCP, then over
 * uTP when utp is given (only uTP when utp_only).
 * @return 0 verified; -1 no connection, refused or timed out; -2 the peer sent bytes that are not this manifest.
 */
int tsw_manifest_fetch(const char *endpoint, const uint8_t id[32], tsw_utp *utp, int utp_only, tsw_byte_buffer *out);

#endif
