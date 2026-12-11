/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_metadata_message.h
 * @brief BEP 9 `ut_metadata` extension message: the info dict in 16 KiB pieces, so a client holding only a magnet
 *        (spec §20.1) can start. Body = bencoded dict {msg_type, piece, total_size?}: request (0), data (1, followed
 *        by the piece's bytes), reject (2). Decoding checks every length against a fixed cap before anything is used.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_METADATA_MESSAGE_H
#define TSW_METADATA_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_METADATA_PIECE_SIZE 16384u
#define TSW_METADATA_MAX_SIZE   (1u << 20)   /* canonical info dicts are a few hundred bytes; nothing larger is taken */

typedef enum {
    TSW_METADATA_REQUEST = 0,
    TSW_METADATA_DATA    = 1,
    TSW_METADATA_REJECT  = 2,
} tsw_metadata_type;

typedef struct {
    tsw_metadata_type type;
    uint32_t          piece;
    uint32_t          total_size;   /* data only: info dict size in bytes */
    const uint8_t    *data;         /* data only: points into the decoded body */
    size_t            data_length;
} tsw_metadata_message;

/** Number of 16 KiB pieces of an info dict of total_size bytes. */
uint32_t tsw_metadata_piece_count(uint32_t total_size);

/** Encodes a message (data, data_length and total_size only for TSW_METADATA_DATA). @return 0, or -1. */
int tsw_metadata_encode(const tsw_metadata_message *message, tsw_byte_buffer *out);

/**
 * Decodes a body. Request and reject carry nothing after the dict; data has 0 < total_size ≤ TSW_METADATA_MAX_SIZE,
 * piece < piece count and exactly that piece's bytes after the dict. Keys may come in any order.
 * @return 0; 1 for an unknown msg_type (BEP 9: ignore it); -1 malformed.
 */
int tsw_metadata_decode(const uint8_t *body, size_t length, tsw_metadata_message *message);

#endif
