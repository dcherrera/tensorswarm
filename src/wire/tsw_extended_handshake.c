/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_extended_handshake.c
 * @brief Implementation of the extended handshake: {m: {tsw_get, ut_holepunch, ut_metadata?, ut_pex},
 *        metadata_size?, p?, reqq, tsw: {manifests, root, sha256, size}, v}.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_extended_handshake.h"
#include "tsw_metadata_message.h"
#include "../bencode/tsw_bencode.h"

#include <string.h>

#define HANDSHAKE_MAX_NODES 256

int tsw_extended_handshake_encode(const tsw_file_record *record, uint32_t request_queue_depth,
                                  const uint8_t (*manifest_ids)[32], int manifest_count, uint16_t listen_port,
                                  tsw_byte_buffer *out) {
    if (manifest_count > TSW_HANDSHAKE_MAX_MANIFESTS) manifest_count = TSW_HANDSHAKE_MAX_MANIFESTS;
    size_t metadata_size = 0;
    if (record) {   /* BEP 9: what a magnet-only client must fetch */
        tsw_byte_buffer info;
        tsw_byte_buffer_init(&info);
        int encoded = tsw_file_record_encode_info_dict(record, &info);
        metadata_size = info.length;
        tsw_byte_buffer_free(&info);
        if (encoded != 0) return -1;
    }
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "m");
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "tsw_get");
    tsw_bencode_write_integer(&writer, TSW_GET_LOCAL_EXTENSION_ID);
    tsw_bencode_write_key(&writer, "ut_holepunch");
    tsw_bencode_write_integer(&writer, TSW_HOLEPUNCH_LOCAL_EXTENSION_ID);
    if (record) {
        tsw_bencode_write_key(&writer, "ut_metadata");
        tsw_bencode_write_integer(&writer, TSW_METADATA_LOCAL_EXTENSION_ID);
    }
    tsw_bencode_write_key(&writer, "ut_pex");
    tsw_bencode_write_integer(&writer, TSW_PEX_LOCAL_EXTENSION_ID);
    tsw_bencode_end(&writer);
    if (record) {
        tsw_bencode_write_key(&writer, "metadata_size");
        tsw_bencode_write_integer(&writer, (int64_t)metadata_size);
    }
    if (listen_port) {
        tsw_bencode_write_key(&writer, "p");
        tsw_bencode_write_integer(&writer, listen_port);
    }
    tsw_bencode_write_key(&writer, "reqq");
    tsw_bencode_write_integer(&writer, request_queue_depth);
    tsw_bencode_write_key(&writer, "tsw");
    tsw_bencode_begin_dict(&writer);
    if (manifest_count > 0) {
        tsw_bencode_write_key(&writer, "manifests");
        tsw_bencode_begin_list(&writer);
        for (int i = 0; i < manifest_count; i++) tsw_bencode_write_string(&writer, manifest_ids[i], 32);
        tsw_bencode_end(&writer);
    }
    if (record) {
        tsw_bencode_write_key(&writer, "root");
        tsw_bencode_write_string(&writer, record->pieces_root, 32);
        tsw_bencode_write_key(&writer, "sha256");
        tsw_bencode_write_string(&writer, record->sha256, 32);
        tsw_bencode_write_key(&writer, "size");
        tsw_bencode_write_integer(&writer, (int64_t)record->size);
    }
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

/* An integer field of dict in [low, high], or 0. */
static int64_t bounded_integer(const tsw_bencode_document *document, long dict, const char *key, int64_t low, int64_t high) {
    long value = tsw_bencode_dict_find(document, (size_t)dict, key);
    if (value <= 0 || document->nodes[value].type != TSW_BENCODE_INTEGER) return 0;
    int64_t integer = document->nodes[value].integer;
    return integer >= low && integer <= high ? integer : 0;
}

static void decode_extension_ids(const tsw_bencode_document *document, tsw_extended_handshake *handshake) {
    long names = tsw_bencode_dict_find(document, 0, "m");
    if (names < 0 || document->nodes[names].type != TSW_BENCODE_DICT) return;
    handshake->tsw_get_id = (uint8_t)bounded_integer(document, names, "tsw_get", 1, 255);
    handshake->pex_id = (uint8_t)bounded_integer(document, names, "ut_pex", 1, 255);
    handshake->holepunch_id = (uint8_t)bounded_integer(document, names, "ut_holepunch", 1, 255);
    handshake->metadata_id = (uint8_t)bounded_integer(document, names, "ut_metadata", 1, 255);
}

static void decode_manifests(const tsw_bencode_document *document, long tsw, tsw_extended_handshake *handshake) {
    long list = tsw_bencode_dict_find(document, (size_t)tsw, "manifests");
    if (list < 0 || document->nodes[list].type != TSW_BENCODE_LIST) return;
    for (size_t i = 0; i < document->nodes[list].child_count && handshake->manifest_count < TSW_HANDSHAKE_MAX_MANIFESTS; i++) {
        long item = tsw_bencode_child(document, (size_t)list, i);
        if (document->nodes[item].type != TSW_BENCODE_STRING || document->nodes[item].string_length != 32) continue;
        memcpy(handshake->manifests[handshake->manifest_count++], document->nodes[item].string, 32);
    }
}

int tsw_extended_handshake_decode(const uint8_t *body, size_t length, tsw_extended_handshake *handshake) {
    tsw_bencode_node nodes[HANDSHAKE_MAX_NODES];
    tsw_bencode_document document = { nodes, HANDSHAKE_MAX_NODES, 0 };
    memset(handshake, 0, sizeof *handshake);
    if (tsw_bencode_decode(body, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT) return -1;

    long queue = tsw_bencode_dict_find(&document, 0, "reqq");
    if (queue > 0 && nodes[queue].type == TSW_BENCODE_INTEGER && nodes[queue].integer > 0 && nodes[queue].integer < 100000)
        handshake->request_queue_depth = (uint32_t)nodes[queue].integer;
    decode_extension_ids(&document, handshake);
    handshake->listen_port = (uint16_t)bounded_integer(&document, 0, "p", 1, 65535);
    handshake->metadata_size = (uint32_t)bounded_integer(&document, 0, "metadata_size", 1, TSW_METADATA_MAX_SIZE);

    long record = tsw_bencode_dict_find(&document, 0, "tsw");
    if (record < 0 || nodes[record].type != TSW_BENCODE_DICT) return 0;
    decode_manifests(&document, record, handshake);
    long size = tsw_bencode_dict_find(&document, (size_t)record, "size");
    if (size < 0 || nodes[size].type != TSW_BENCODE_INTEGER || nodes[size].integer <= 0) return 0;
    if (copy_hash_field(&document, record, "sha256", handshake->record.sha256) != 0) return 0;
    if (copy_hash_field(&document, record, "root", handshake->record.pieces_root) != 0) return 0;
    handshake->record.size = (uint64_t)nodes[size].integer;
    handshake->has_record = 1;
    return 0;
}
