/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_extended_handshake.h
 * @brief BEP 10 extended handshake carrying the TensorSwarm file record (spec §5): a peer found by the publisher's
 *        sha256 tells the downloader the file's size and pieces root. Unknown keys from stock clients are ignored.
 *
 * @status None
 * @issues None
 * @todo `ingot` records and `manifests` (Phase 3).
 */

#ifndef TSW_EXTENDED_HANDSHAKE_H
#define TSW_EXTENDED_HANDSHAKE_H

#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "../record/tsw_file_record.h"

#define TSW_CLIENT_VERSION "TensorSwarm 0.1"

typedef struct {
    int             has_record;
    tsw_file_record record;
    uint32_t        request_queue_depth;   /* reqq; 0 when absent */
} tsw_extended_handshake;

/** Appends the bencoded handshake body (not the wire header). @return 0, or -1. */
int tsw_extended_handshake_encode(const tsw_file_record *record, uint32_t request_queue_depth, tsw_byte_buffer *out);

/** @return 0 (has_record says whether a valid `tsw` record was present), or -1 when the body is not bencode. */
int tsw_extended_handshake_decode(const uint8_t *body, size_t length, tsw_extended_handshake *handshake);

#endif
