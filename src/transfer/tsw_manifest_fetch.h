/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_manifest_fetch.h
 * @brief Fetches a manifest by id from one peer: BEP 3 handshake under K_man, BEP 10 handshakes, then `tsw_get`
 *        pieces in order. The bytes are kept only if their sha256 is the id (at most 1 MiB is ever buffered).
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

/**
 * Fetches manifest `id` from the peer at endpoint ("host:port") into out (replaced). Connects over TCP, then over
 * uTP when utp is given (only uTP when utp_only).
 * @return 0 verified; -1 no connection, refused or timed out; -2 the peer sent bytes that are not this manifest.
 */
int tsw_manifest_fetch(const char *endpoint, const uint8_t id[32], tsw_utp *utp, int utp_only, tsw_byte_buffer *out);

#endif
