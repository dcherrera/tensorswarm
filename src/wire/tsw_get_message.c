/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_get_message.c
 * @brief Implementation of the `tsw_get` message codec.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_get_message.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define GET_MAX_NODES 16

uint32_t tsw_get_piece_count(uint32_t total_size) {
    return (total_size + TSW_GET_PIECE_SIZE - 1) / TSW_GET_PIECE_SIZE;
}

int tsw_get_encode(const tsw_get_message *message, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    if (message->type == TSW_GET_DATA) {
        tsw_bencode_write_key(&writer, "data");
        tsw_bencode_write_string(&writer, message->data, message->data_length);
    }
    tsw_bencode_write_key(&writer, "id");
    tsw_bencode_write_string(&writer, message->id, 32);
    tsw_bencode_write_key(&writer, "msg_type");
    tsw_bencode_write_integer(&writer, message->type);
    tsw_bencode_write_key(&writer, "piece");
    tsw_bencode_write_integer(&writer, message->piece);
    if (message->type == TSW_GET_DATA) {
        tsw_bencode_write_key(&writer, "total_size");
        tsw_bencode_write_integer(&writer, message->total_size);
    }
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer);
}

static long find_integer(const tsw_bencode_document *document, const char *key, int64_t low, int64_t high, int64_t *value) {
    long node = tsw_bencode_dict_find(document, 0, key);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_INTEGER) return -1;
    if (document->nodes[node].integer < low || document->nodes[node].integer > high) return -1;
    *value = document->nodes[node].integer;
    return node;
}

static int decode_data(const tsw_bencode_document *document, tsw_get_message *message) {
    int64_t total;
    if (find_integer(document, "total_size", 1, TSW_GET_MAX_TOTAL, &total) < 0) return -1;
    message->total_size = (uint32_t)total;
    uint32_t pieces = tsw_get_piece_count(message->total_size);
    if (message->piece >= pieces) return -1;
    size_t expected = message->piece + 1 < pieces ? TSW_GET_PIECE_SIZE
                                                  : message->total_size - (size_t)message->piece * TSW_GET_PIECE_SIZE;
    long data = tsw_bencode_dict_find(document, 0, "data");
    if (data < 0 || document->nodes[data].type != TSW_BENCODE_STRING || document->nodes[data].string_length != expected) return -1;
    message->data = document->nodes[data].string;
    message->data_length = expected;
    return 0;
}

int tsw_get_decode(const uint8_t *body, size_t length, tsw_get_message *message) {
    tsw_bencode_node nodes[GET_MAX_NODES];
    tsw_bencode_document document = { nodes, GET_MAX_NODES, 0 };
    memset(message, 0, sizeof *message);
    if (tsw_bencode_decode(body, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;
    int64_t type, piece;
    if (find_integer(&document, "msg_type", TSW_GET_REQUEST, TSW_GET_REJECT, &type) < 0) return -1;
    if (find_integer(&document, "piece", 0, TSW_GET_MAX_TOTAL / TSW_GET_PIECE_SIZE - 1, &piece) < 0) return -1;
    long id = tsw_bencode_dict_find(&document, 0, "id");
    if (id < 0 || nodes[id].type != TSW_BENCODE_STRING || nodes[id].string_length != 32) return -1;
    memcpy(message->id, nodes[id].string, 32);
    message->type = (tsw_get_type)type;
    message->piece = (uint32_t)piece;
    return message->type == TSW_GET_DATA ? decode_data(&document, message) : 0;
}
