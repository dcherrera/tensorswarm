/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_metadata_message.c
 * @brief Implementation of the `ut_metadata` message codec.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_metadata_message.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define METADATA_MAX_NODES 16

uint32_t tsw_metadata_piece_count(uint32_t total_size) {
    return (total_size + TSW_METADATA_PIECE_SIZE - 1) / TSW_METADATA_PIECE_SIZE;
}

int tsw_metadata_encode(const tsw_metadata_message *message, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "msg_type");
    tsw_bencode_write_integer(&writer, message->type);
    tsw_bencode_write_key(&writer, "piece");
    tsw_bencode_write_integer(&writer, message->piece);
    if (message->type == TSW_METADATA_DATA) {
        tsw_bencode_write_key(&writer, "total_size");
        tsw_bencode_write_integer(&writer, message->total_size);
    }
    tsw_bencode_end(&writer);
    if (message->type == TSW_METADATA_DATA && message->data_length) tsw_byte_buffer_append(out, message->data, message->data_length);
    return tsw_bencode_writer_status(&writer) == 0 && !out->out_of_memory ? 0 : -1;
}

static int find_integer(const tsw_bencode_document *document, const char *key, int64_t low, int64_t high, int64_t *value) {
    long node = tsw_bencode_dict_find(document, 0, key);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_INTEGER) return -1;
    if (document->nodes[node].integer < low || document->nodes[node].integer > high) return -1;
    *value = document->nodes[node].integer;
    return 0;
}

static int decode_data(const tsw_bencode_document *document, const uint8_t *trailing, size_t trailing_length,
                       tsw_metadata_message *message) {
    int64_t total;
    if (find_integer(document, "total_size", 1, TSW_METADATA_MAX_SIZE, &total) != 0) return -1;
    message->total_size = (uint32_t)total;
    uint32_t pieces = tsw_metadata_piece_count(message->total_size);
    if (message->piece >= pieces) return -1;
    size_t expected = message->piece + 1 < pieces ? TSW_METADATA_PIECE_SIZE
                                                  : message->total_size - (size_t)message->piece * TSW_METADATA_PIECE_SIZE;
    if (trailing_length != expected) return -1;
    message->data = trailing;
    message->data_length = expected;
    return 0;
}

int tsw_metadata_decode(const uint8_t *body, size_t length, tsw_metadata_message *message) {
    tsw_bencode_node nodes[METADATA_MAX_NODES];
    tsw_bencode_document document = { nodes, METADATA_MAX_NODES, 0 };
    size_t consumed;
    memset(message, 0, sizeof *message);
    if (tsw_bencode_decode_prefix_unsorted(body, length, &document, &consumed) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;
    int64_t type, piece;
    long type_node = tsw_bencode_dict_find(&document, 0, "msg_type");
    if (type_node < 0 || nodes[type_node].type != TSW_BENCODE_INTEGER) return -1;
    type = nodes[type_node].integer;
    if (type < TSW_METADATA_REQUEST || type > TSW_METADATA_REJECT) return 1;
    if (find_integer(&document, "piece", 0, TSW_METADATA_MAX_SIZE / TSW_METADATA_PIECE_SIZE - 1, &piece) != 0) return -1;
    message->type = (tsw_metadata_type)type;
    message->piece = (uint32_t)piece;
    if (message->type == TSW_METADATA_DATA) return decode_data(&document, body + consumed, length - consumed, message);
    return consumed == length ? 0 : -1;
}
