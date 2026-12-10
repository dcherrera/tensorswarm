/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_wire_message.c
 * @brief Implementation of BitTorrent peer wire message encoding and incremental parsing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_wire_message.h"

#include <string.h>

#define WIRE_PROTOCOL_NAME        "BitTorrent protocol"
#define WIRE_MAX_EXTENDED_BODY    (1u << 20)   /* largest extended message accepted (manifest chunks are 16 KiB) */
#define WIRE_HASH_HEADER_SIZE     48u          /* root + four u32 */

static void put_u32(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static uint32_t get_u32(const uint8_t *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | bytes[3];
}

void tsw_wire_handshake_encode(const uint8_t infohash[20], const uint8_t peer_id[20], uint8_t out[TSW_WIRE_HANDSHAKE_SIZE]) {
    out[0] = 19;
    memcpy(out + 1, WIRE_PROTOCOL_NAME, 19);
    memset(out + 20, 0, 8);
    out[25] |= 0x10;
    memcpy(out + 28, infohash, 20);
    memcpy(out + 48, peer_id, 20);
}

int tsw_wire_handshake_decode(const uint8_t in[TSW_WIRE_HANDSHAKE_SIZE], tsw_wire_handshake *handshake) {
    if (in[0] != 19 || memcmp(in + 1, WIRE_PROTOCOL_NAME, 19) != 0) return -1;
    memcpy(handshake->reserved, in + 20, 8);
    memcpy(handshake->infohash, in + 28, 20);
    memcpy(handshake->peer_id, in + 48, 20);
    return 0;
}

int tsw_wire_handshake_supports_extensions(const tsw_wire_handshake *handshake) {
    return (handshake->reserved[5] & 0x10) != 0;
}

/* Writes the 4-byte length prefix and the id for a message whose body (after the id) is body_length bytes. */
static void append_header(tsw_byte_buffer *out, uint8_t id, size_t body_length) {
    uint8_t header[5];
    put_u32(header, (uint32_t)(body_length + 1));
    header[4] = id;
    tsw_byte_buffer_append(out, header, sizeof header);
}

void tsw_wire_append_keepalive(tsw_byte_buffer *out) {
    uint8_t zero[4] = { 0 };
    tsw_byte_buffer_append(out, zero, sizeof zero);
}

void tsw_wire_append_simple(tsw_byte_buffer *out, tsw_wire_message_type type) {
    append_header(out, (uint8_t)type, 0);
}

void tsw_wire_append_have(tsw_byte_buffer *out, uint32_t piece_index) {
    uint8_t body[4];
    put_u32(body, piece_index);
    append_header(out, TSW_WIRE_HAVE, sizeof body);
    tsw_byte_buffer_append(out, body, sizeof body);
}

void tsw_wire_append_bitfield(tsw_byte_buffer *out, const uint8_t *bits, size_t length) {
    append_header(out, TSW_WIRE_BITFIELD, length);
    tsw_byte_buffer_append(out, bits, length);
}

void tsw_wire_append_request(tsw_byte_buffer *out, tsw_wire_message_type type, uint32_t piece_index, uint32_t begin,
                             uint32_t length) {
    uint8_t body[12];
    put_u32(body, piece_index);
    put_u32(body + 4, begin);
    put_u32(body + 8, length);
    append_header(out, (uint8_t)type, sizeof body);
    tsw_byte_buffer_append(out, body, sizeof body);
}

void tsw_wire_append_piece(tsw_byte_buffer *out, uint32_t piece_index, uint32_t begin, const void *block, size_t length) {
    uint8_t body[8];
    put_u32(body, piece_index);
    put_u32(body + 4, begin);
    append_header(out, TSW_WIRE_PIECE, sizeof body + length);
    tsw_byte_buffer_append(out, body, sizeof body);
    tsw_byte_buffer_append(out, block, length);
}

void tsw_wire_append_extended(tsw_byte_buffer *out, uint8_t extended_id, const void *body, size_t length) {
    append_header(out, TSW_WIRE_EXTENDED, 1 + length);
    tsw_byte_buffer_append(out, &extended_id, 1);
    tsw_byte_buffer_append(out, body, length);
}

void tsw_wire_append_hash_message(tsw_byte_buffer *out, tsw_wire_message_type type, const tsw_wire_hash_request *request,
                                  const uint8_t *hashes, size_t hash_count) {
    uint8_t header[WIRE_HASH_HEADER_SIZE];
    memcpy(header, request->pieces_root, 32);
    put_u32(header + 32, request->base_layer);
    put_u32(header + 36, request->index);
    put_u32(header + 40, request->length);
    put_u32(header + 44, request->proof_layers);
    append_header(out, (uint8_t)type, sizeof header + hash_count * 32);
    tsw_byte_buffer_append(out, header, sizeof header);
    if (hash_count) tsw_byte_buffer_append(out, hashes, hash_count * 32);
}

static int parse_body(const uint8_t *body, size_t body_length, size_t max_bitfield_bytes, tsw_wire_message *message) {
    switch (message->type) {
    case TSW_WIRE_CHOKE: case TSW_WIRE_UNCHOKE: case TSW_WIRE_INTERESTED: case TSW_WIRE_NOT_INTERESTED:
        return body_length == 0 ? 0 : -1;
    case TSW_WIRE_HAVE:
        if (body_length != 4) return -1;
        message->piece_index = get_u32(body);
        return 0;
    case TSW_WIRE_BITFIELD:
        if (body_length > max_bitfield_bytes) return -1;
        break;
    case TSW_WIRE_REQUEST: case TSW_WIRE_CANCEL:
        if (body_length != 12) return -1;
        message->piece_index = get_u32(body);
        message->begin = get_u32(body + 4);
        message->length = get_u32(body + 8);
        return 0;
    case TSW_WIRE_PIECE:
        if (body_length < 8 || body_length - 8 > TSW_WIRE_BLOCK_SIZE) return -1;
        message->piece_index = get_u32(body);
        message->begin = get_u32(body + 4);
        message->payload = body + 8;
        message->payload_length = body_length - 8;
        return 0;
    case TSW_WIRE_EXTENDED:
        if (body_length < 1) return -1;
        message->extended_id = body[0];
        message->payload = body + 1;
        message->payload_length = body_length - 1;
        return 0;
    case TSW_WIRE_HASH_REQUEST: case TSW_WIRE_HASHES: case TSW_WIRE_HASH_REJECT:
        if (body_length < WIRE_HASH_HEADER_SIZE || (body_length - WIRE_HASH_HEADER_SIZE) % 32 != 0) return -1;
        if (message->type != TSW_WIRE_HASHES && body_length != WIRE_HASH_HEADER_SIZE) return -1;
        memcpy(message->hash_request.pieces_root, body, 32);
        message->hash_request.base_layer = get_u32(body + 32);
        message->hash_request.index = get_u32(body + 36);
        message->hash_request.length = get_u32(body + 40);
        message->hash_request.proof_layers = get_u32(body + 44);
        message->payload = body + WIRE_HASH_HEADER_SIZE;
        message->payload_length = body_length - WIRE_HASH_HEADER_SIZE;
        return 0;
    default:
        break;   /* unknown ids: payload passed through, callers ignore */
    }
    message->payload = body;
    message->payload_length = body_length;
    return 0;
}

static size_t largest_body_for(int type, size_t max_bitfield_bytes) {
    switch (type) {
    case TSW_WIRE_BITFIELD: return max_bitfield_bytes;
    case TSW_WIRE_PIECE:    return 8 + TSW_WIRE_BLOCK_SIZE;
    case TSW_WIRE_EXTENDED: return 1 + WIRE_MAX_EXTENDED_BODY;
    case TSW_WIRE_HASHES:   return WIRE_HASH_HEADER_SIZE + 32 * (2 * TSW_WIRE_MAX_HASHES);   /* hashes + proofs */
    default:                return 64;
    }
}

long tsw_wire_parse_message(const uint8_t *buffer, size_t length, size_t max_bitfield_bytes, tsw_wire_message *message) {
    if (length < 4) return 0;
    uint32_t message_length = get_u32(buffer);
    memset(message, 0, sizeof *message);
    if (message_length == 0) {
        message->type = TSW_WIRE_KEEPALIVE;
        return 4;
    }
    if (length < 5) return 0;
    message->type = buffer[4];
    if (message_length - 1 > largest_body_for(message->type, max_bitfield_bytes)) return -1;
    if (length < 4 + (size_t)message_length) return 0;
    if (parse_body(buffer + 5, message_length - 1, max_bitfield_bytes, message) != 0) return -1;
    return 4 + (long)message_length;
}
