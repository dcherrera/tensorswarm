/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_extended_handshake.c
 * @brief Implementation of the BEP 10 extended handshake with the `tsw` file record.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_extended_handshake.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define HANDSHAKE_MAX_NODES 256

int tsw_extended_handshake_encode(const tsw_file_record *record, uint32_t request_queue_depth, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "m");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "reqq");
    tsw_bencode_write_integer(&writer, request_queue_depth);
    tsw_bencode_write_key(&writer, "tsw");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "root");
    tsw_bencode_write_string(&writer, record->pieces_root, 32);
    tsw_bencode_write_key(&writer, "sha256");
    tsw_bencode_write_string(&writer, record->sha256, 32);
    tsw_bencode_write_key(&writer, "size");
    tsw_bencode_write_integer(&writer, (int64_t)record->size);
    tsw_bencode_end(&writer);
    tsw_bencode_write_key(&writer, "v");
    tsw_bencode_write_text(&writer, TSW_CLIENT_VERSION);
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer);
}

static int copy_hash_field(const tsw_bencode_document *document, long dict, const char *key, uint8_t out[32]) {
    long value = tsw_bencode_dict_find(document, (size_t)dict, key);
    if (value < 0 || document->nodes[value].type != TSW_BENCODE_STRING || document->nodes[value].string_length != 32) return -1;
    memcpy(out, document->nodes[value].string, 32);
    return 0;
}

int tsw_extended_handshake_decode(const uint8_t *body, size_t length, tsw_extended_handshake *handshake) {
    tsw_bencode_node nodes[HANDSHAKE_MAX_NODES];
    tsw_bencode_document document = { nodes, HANDSHAKE_MAX_NODES, 0 };
    memset(handshake, 0, sizeof *handshake);
    if (tsw_bencode_decode(body, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;

    long queue = tsw_bencode_dict_find(&document, 0, "reqq");
    if (queue > 0 && nodes[queue].type == TSW_BENCODE_INTEGER && nodes[queue].integer > 0 && nodes[queue].integer < 100000)
        handshake->request_queue_depth = (uint32_t)nodes[queue].integer;

    long record = tsw_bencode_dict_find(&document, 0, "tsw");
    if (record < 0 || nodes[record].type != TSW_BENCODE_DICT) return 0;
    long size = tsw_bencode_dict_find(&document, (size_t)record, "size");
    if (size < 0 || nodes[size].type != TSW_BENCODE_INTEGER || nodes[size].integer <= 0) return 0;
    if (copy_hash_field(&document, record, "sha256", handshake->record.sha256) != 0) return 0;
    if (copy_hash_field(&document, record, "root", handshake->record.pieces_root) != 0) return 0;
    handshake->record.size = (uint64_t)nodes[size].integer;
    handshake->has_record = 1;
    return 0;
}
