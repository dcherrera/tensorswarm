/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_wire_message.h
 * @brief BitTorrent peer wire messages (BEP 3, 10, 52): handshake, length-prefixed messages, and an incremental
 *        parser that pulls complete messages out of a receive buffer with per-type size limits.
 *
 * @status None
 * @issues BEP 52's text gives no byte widths for hash request/hashes; this follows libtorrent's layout
 *         (32-byte root, then four big-endian u32: base layer, index, length, proof layers). Interop check open.
 * @todo None
 */

#ifndef TSW_WIRE_MESSAGE_H
#define TSW_WIRE_MESSAGE_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"

#define TSW_WIRE_HANDSHAKE_SIZE   68
#define TSW_WIRE_BLOCK_SIZE       16384u
#define TSW_WIRE_MAX_HASHES       512u

typedef enum {
    TSW_WIRE_KEEPALIVE      = -1,
    TSW_WIRE_CHOKE          = 0,
    TSW_WIRE_UNCHOKE        = 1,
    TSW_WIRE_INTERESTED     = 2,
    TSW_WIRE_NOT_INTERESTED = 3,
    TSW_WIRE_HAVE           = 4,
    TSW_WIRE_BITFIELD       = 5,
    TSW_WIRE_REQUEST        = 6,
    TSW_WIRE_PIECE          = 7,
    TSW_WIRE_CANCEL         = 8,
    TSW_WIRE_EXTENDED       = 20,
    TSW_WIRE_HASH_REQUEST   = 21,
    TSW_WIRE_HASHES         = 22,
    TSW_WIRE_HASH_REJECT    = 23,
} tsw_wire_message_type;

typedef struct {
    uint8_t reserved[8];
    uint8_t infohash[20];
    uint8_t peer_id[20];
} tsw_wire_handshake;

typedef struct {
    uint8_t  pieces_root[32];
    uint32_t base_layer;
    uint32_t index;
    uint32_t length;
    uint32_t proof_layers;
} tsw_wire_hash_request;

/* A parsed message. Pointers refer into the receive buffer and stay valid until it is consumed. */
typedef struct {
    int                   type;                /* tsw_wire_message_type, or another id (ignored by callers) */
    uint32_t              piece_index;         /* have, request, piece, cancel */
    uint32_t              begin;               /* request, piece, cancel */
    uint32_t              length;              /* request, cancel */
    const uint8_t        *payload;             /* bitfield bits, piece block, extended body, hashes */
    size_t                payload_length;
    uint8_t               extended_id;         /* extended */
    tsw_wire_hash_request hash_request;        /* hash request, hashes, hash reject */
} tsw_wire_message;

/** Our handshake: extension protocol bit (BEP 10) set. */
void tsw_wire_handshake_encode(const uint8_t infohash[20], const uint8_t peer_id[20], uint8_t out[TSW_WIRE_HANDSHAKE_SIZE]);
/** @return 0, or -1 when the protocol string is wrong. */
int  tsw_wire_handshake_decode(const uint8_t in[TSW_WIRE_HANDSHAKE_SIZE], tsw_wire_handshake *handshake);
int  tsw_wire_handshake_supports_extensions(const tsw_wire_handshake *handshake);

void tsw_wire_append_simple(tsw_byte_buffer *out, tsw_wire_message_type type);   /* choke .. not interested */
void tsw_wire_append_keepalive(tsw_byte_buffer *out);
void tsw_wire_append_have(tsw_byte_buffer *out, uint32_t piece_index);
void tsw_wire_append_bitfield(tsw_byte_buffer *out, const uint8_t *bits, size_t length);
void tsw_wire_append_request(tsw_byte_buffer *out, tsw_wire_message_type type, uint32_t piece_index, uint32_t begin,
                             uint32_t length);                                   /* request or cancel */
void tsw_wire_append_piece(tsw_byte_buffer *out, uint32_t piece_index, uint32_t begin, const void *block, size_t length);
void tsw_wire_append_extended(tsw_byte_buffer *out, uint8_t extended_id, const void *body, size_t length);
void tsw_wire_append_hash_message(tsw_byte_buffer *out, tsw_wire_message_type type, const tsw_wire_hash_request *request,
                                  const uint8_t *hashes, size_t hash_count);     /* hash request / hashes / reject */

/**
 * Parses the first complete message in buffer[0..length).
 * @param max_bitfield_bytes largest bitfield accepted (from the piece count).
 * @return bytes consumed (> 0) with *message filled; 0 when more bytes are needed; -1 on a malformed or oversized
 *         message (drop the peer).
 */
long tsw_wire_parse_message(const uint8_t *buffer, size_t length, size_t max_bitfield_bytes, tsw_wire_message *message);

#endif
