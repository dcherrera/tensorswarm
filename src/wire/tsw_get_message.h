/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_get_message.h
 * @brief `tsw_get` BEP 10 extension message (spec §5): fetch a manifest by id in 16 KiB pieces.
 *        Body = bencoded dict {data?, id, msg_type, piece, total_size?}: request (0), data (1), reject (2).
 *        Decoding checks every length against the 1 MiB manifest cap before anything is used.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_GET_MESSAGE_H
#define TSW_GET_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_GET_PIECE_SIZE  16384u
#define TSW_GET_MAX_TOTAL   (1u << 20)     /* = TSW_MANIFEST_MAX_BYTES */

typedef enum {
    TSW_GET_REQUEST = 0,
    TSW_GET_DATA    = 1,
    TSW_GET_REJECT  = 2,
} tsw_get_type;

typedef struct {
    tsw_get_type   type;
    uint8_t        id[32];          /* manifest id */
    uint32_t       piece;
    uint32_t       total_size;      /* data only: manifest size in bytes */
    const uint8_t *data;            /* data only: points into the decoded body */
    size_t         data_length;
} tsw_get_message;

/** Number of 16 KiB pieces of a manifest of total_size bytes. */
uint32_t tsw_get_piece_count(uint32_t total_size);

/** Encodes a message (data/data_length/total_size only for TSW_GET_DATA). @return 0, or -1. */
int tsw_get_encode(const tsw_get_message *message, tsw_byte_buffer *out);

/**
 * Decodes a body. For data: 0 < total_size ≤ 1 MiB, piece < piece count, data length = that piece's exact length.
 * @return 0, or -1.
 */
int tsw_get_decode(const uint8_t *body, size_t length, tsw_get_message *message);

#endif
