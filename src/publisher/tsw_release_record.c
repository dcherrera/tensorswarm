/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_release_record.c
 * @brief Implementation of release record signing, strict parsing and verification.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_release_record.h"
#include "../bencode/tsw_bencode.h"
#include "../hash/tsw_sha256.h"
#include "../../third_party/monocypher/monocypher.h"

#include <string.h>

#define RELEASE_MAX_NODES   32
#define MANIFEST_MAX_SIZE   (1u << 20)

int tsw_release_name_valid(const char *name) {
    size_t length = strnlen(name, TSW_RELEASE_NAME_MAX + 1);
    if (length == 0 || length > TSW_RELEASE_NAME_MAX || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    for (size_t i = 0; i < length; i++) {
        char c = name[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

void tsw_release_slot(const uint8_t key_set_id[32], const char *name, uint8_t slot[32]) {
    tsw_sha256_context context;
    tsw_sha256_init(&context);
    tsw_sha256_update(&context, TSW_RELEASE_SLOT_TAG, strlen(TSW_RELEASE_SLOT_TAG));
    tsw_sha256_update(&context, key_set_id, 32);
    tsw_sha256_update(&context, name, strlen(name));
    tsw_sha256_final(&context, slot);
}

static int release_fields_valid(const tsw_release *release) {
    return tsw_release_name_valid(release->name) && release->seq >= 1 && release->manifest_size >= 1 &&
           release->manifest_size <= MANIFEST_MAX_SIZE;
}

static int encode_body(const tsw_release *release, tsw_byte_buffer *out) {
    tsw_bencode_writer writer;
    tsw_bencode_writer_init(&writer, out);
    tsw_bencode_begin_dict(&writer);
    tsw_bencode_write_key(&writer, "alg");
    tsw_algorithm_list_write(&writer, release->algorithms);
    tsw_bencode_write_key(&writer, "key");
    tsw_bencode_write_string(&writer, release->key_set_id, 32);
    tsw_bencode_write_key(&writer, "manifest");
    tsw_bencode_write_string(&writer, release->manifest_id, 32);
    tsw_bencode_write_key(&writer, "manifest size");
    tsw_bencode_write_integer(&writer, (int64_t)release->manifest_size);
    tsw_bencode_write_key(&writer, "name");
    tsw_bencode_write_text(&writer, release->name);
    tsw_bencode_write_key(&writer, "seq");
    tsw_bencode_write_integer(&writer, release->seq);
    tsw_bencode_write_key(&writer, "tensorswarm-release");
    tsw_bencode_write_integer(&writer, 1);
    tsw_bencode_end(&writer);
    return tsw_bencode_writer_status(&writer) == 0 && !out->out_of_memory ? 0 : -1;
}

int tsw_release_sign(const tsw_release *release, const tsw_hybrid_secret *secret, tsw_byte_buffer *out) {
    if (!release_fields_valid(release) || release->algorithms != TSW_ALGORITHMS_REQUIRED) return -1;
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    tsw_signature_object signature;
    int result = encode_body(release, &body);
    if (result == 0) result = tsw_signature_object_sign(TSW_SIGNED_RELEASE, body.bytes, body.length, secret, release->key_set_id, &signature);
    if (result == 0) {
        tsw_bencode_writer writer;
        tsw_bencode_writer_init(&writer, out);
        tsw_bencode_begin_dict(&writer);
        tsw_bencode_write_key(&writer, "release");
        tsw_bencode_write_string(&writer, body.bytes, body.length);
        tsw_bencode_write_key(&writer, "sig");
        tsw_signature_object_write(&writer, &signature);
        tsw_bencode_end(&writer);
        result = tsw_bencode_writer_status(&writer) == 0 && !out->out_of_memory && out->length <= TSW_RELEASE_MAX_SIZE ? 0 : -1;
    }
    tsw_byte_buffer_free(&body);
    return result;
}

static int read_fixed_string(const tsw_bencode_document *document, const char *key, size_t size, uint8_t *out) {
    long node = tsw_bencode_dict_find(document, 0, key);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_STRING || document->nodes[node].string_length != size) return -1;
    memcpy(out, document->nodes[node].string, size);
    return 0;
}

static int read_integer(const tsw_bencode_document *document, const char *key, int64_t low, int64_t high, int64_t *value) {
    long node = tsw_bencode_dict_find(document, 0, key);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_INTEGER) return -1;
    if (document->nodes[node].integer < low || document->nodes[node].integer > high) return -1;
    *value = document->nodes[node].integer;
    return 0;
}

/* The signed body: exactly its seven fields, each in range. */
static int parse_body(const uint8_t *bytes, size_t length, tsw_release *release) {
    tsw_bencode_node nodes[RELEASE_MAX_NODES];
    tsw_bencode_document document = { nodes, RELEASE_MAX_NODES, 0 };
    if (tsw_bencode_decode(bytes, length, &document) != 0 || nodes[0].type != TSW_BENCODE_DICT || nodes[0].child_count != 14)
        return -1;
    int64_t version, size;
    if (read_integer(&document, "tensorswarm-release", 1, 1, &version) != 0) return -1;
    if (read_integer(&document, "seq", 1, INT64_MAX, &release->seq) != 0) return -1;
    if (read_integer(&document, "manifest size", 1, MANIFEST_MAX_SIZE, &size) != 0) return -1;
    release->manifest_size = (uint64_t)size;
    if (read_fixed_string(&document, "key", 32, release->key_set_id) != 0) return -1;
    if (read_fixed_string(&document, "manifest", 32, release->manifest_id) != 0) return -1;
    long name = tsw_bencode_dict_find(&document, 0, "name");
    if (name < 0 || nodes[name].type != TSW_BENCODE_STRING || nodes[name].string_length == 0 ||
        nodes[name].string_length > TSW_RELEASE_NAME_MAX)
        return -1;
    memcpy(release->name, nodes[name].string, nodes[name].string_length);
    release->name[nodes[name].string_length] = '\0';
    if (!tsw_release_name_valid(release->name)) return -1;   /* also refuses an embedded NUL */
    return tsw_algorithm_list_read(&document, tsw_bencode_dict_find(&document, 0, "alg"), &release->algorithms);
}

/* Splits the wire record into its body bytes and signature object. */
static int parse_record(const uint8_t *bytes, size_t length, tsw_release *release, tsw_signature_object *signature,
                        const uint8_t **body, size_t *body_length) {
    tsw_bencode_node nodes[RELEASE_MAX_NODES];
    tsw_bencode_document document = { nodes, RELEASE_MAX_NODES, 0 };
    memset(release, 0, sizeof *release);
    memset(signature, 0, sizeof *signature);
    if (length > TSW_RELEASE_MAX_SIZE || tsw_bencode_decode(bytes, length, &document) != 0) return -1;
    if (nodes[0].type != TSW_BENCODE_DICT || nodes[0].child_count != 4) return -1;
    long release_node = tsw_bencode_dict_find(&document, 0, "release");
    if (release_node < 0 || nodes[release_node].type != TSW_BENCODE_STRING) return -1;
    if (tsw_signature_object_read(&document, tsw_bencode_dict_find(&document, 0, "sig"), signature) != 0) return -1;
    *body = nodes[release_node].string;
    *body_length = nodes[release_node].string_length;
    if (parse_body(*body, *body_length, release) != 0) {
        memset(release, 0, sizeof *release);
        return -1;
    }
    return 0;
}

int tsw_release_parse(const uint8_t *bytes, size_t length, tsw_release *release, tsw_signature_object *signature) {
    const uint8_t *body;
    size_t body_length;
    return parse_record(bytes, length, release, signature, &body, &body_length);
}

int tsw_release_verify(const uint8_t *bytes, size_t length, const tsw_key_set *key_set, const char *name, tsw_release *release) {
    tsw_signature_object signature;
    const uint8_t *body;
    size_t body_length;
    if (parse_record(bytes, length, release, &signature, &body, &body_length) != 0) return -1;
    int valid = crypto_verify32(release->key_set_id, key_set->id) == 0 && strcmp(release->name, name) == 0 &&
                crypto_verify32(signature.key_set_id, release->key_set_id) == 0 && signature.algorithms == release->algorithms &&
                tsw_signature_object_verify(&signature, key_set, TSW_SIGNED_RELEASE, body, body_length) == 0;
    if (!valid) memset(release, 0, sizeof *release);
    return valid ? 0 : -1;
}
