/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_key_set.c
 * @brief Implementation of publisher key set encoding and strict parsing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_key_set.h"
#include "tsw_signature_object.h"
#include "../bencode/tsw_bencode.h"
#include "../hash/tsw_sha256.h"

#include <string.h>

#define KEY_SET_MAX_NODES 16

int tsw_key_set_encode(const tsw_hybrid_public *keys, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "alg");
    tsw_algorithm_list_write(&writer, TSW_ALGORITHMS_REQUIRED);
    tsw_bencode_write_key(&writer, "ed25519");
    tsw_bencode_write_string(&writer, keys->ed25519, TSW_ED25519_PUBLIC_KEY_SIZE);
    tsw_bencode_write_key(&writer, "ml-dsa-65");
    tsw_bencode_write_string(&writer, keys->mldsa65, TSW_MLDSA65_PUBLIC_KEY_SIZE);
    tsw_bencode_write_key(&writer, "tensorswarm-keyset");
    tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer) == 0 && !out->out_of_memory ? 0 : -1;
}

static int read_key(const tsw_bencode_document *document, const char *name, size_t size, uint8_t *out) {
    long node = tsw_bencode_dict_find(document, 0, name);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_STRING || document->nodes[node].string_length != size) return -1;
    memcpy(out, document->nodes[node].string, size);
    return 0;
}

int tsw_key_set_parse(const uint8_t *bytes, size_t length, tsw_key_set *key_set) {
    tsw_bencode_node nodes[KEY_SET_MAX_NODES];
    tsw_bencode_document document = { nodes, KEY_SET_MAX_NODES, 0 };
    memset(key_set, 0, sizeof *key_set);
    if (length > TSW_KEY_SET_MAX_SIZE || tsw_bencode_decode(bytes, length, &document) != 0) return -1;
    if (nodes[0].type != TSW_BENCODE_DICT || nodes[0].child_count != 8) return -1;
    long version = tsw_bencode_dict_find(&document, 0, "tensorswarm-keyset");
    if (version < 0 || nodes[version].type != TSW_BENCODE_INTEGER || nodes[version].integer != 1) return -1;
    if (tsw_algorithm_list_read(&document, tsw_bencode_dict_find(&document, 0, "alg"), &key_set->algorithms) != 0 ||
        key_set->algorithms != TSW_ALGORITHMS_REQUIRED)
        return -1;
    if (read_key(&document, "ed25519", TSW_ED25519_PUBLIC_KEY_SIZE, key_set->keys.ed25519) != 0 ||
        read_key(&document, "ml-dsa-65", TSW_MLDSA65_PUBLIC_KEY_SIZE, key_set->keys.mldsa65) != 0) {
        memset(key_set, 0, sizeof *key_set);
        return -1;
    }
    tsw_sha256_digest(bytes, length, key_set->id);
    return 0;
}
