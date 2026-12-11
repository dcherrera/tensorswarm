/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_signature_object.c
 * @brief Implementation of signature objects, the algorithm-list rules and the verifier policy.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_signature_object.h"
#include "tsw_key_set.h"
#include "../hash/tsw_sha256.h"
#include "../../third_party/monocypher/monocypher.h"

#include <string.h>

#define SIGNATURE_MAX_NODES 16

static const struct {
    unsigned    bit;
    const char *id;
} known_algorithms[] = {   /* ascending byte order of the ids */
    { TSW_ALGORITHM_ED25519, "ed25519" },
    { TSW_ALGORITHM_MLDSA65, "ml-dsa-65" },
};
#define KNOWN_ALGORITHM_COUNT (sizeof known_algorithms / sizeof known_algorithms[0])

static const char *type_tag(tsw_signed_type type) {
    switch (type) {
    case TSW_SIGNED_MANIFEST: return "manifest";
    case TSW_SIGNED_RELEASE:  return "release";
    default:                  return "keyset";
    }
}

size_t tsw_signature_message(tsw_signed_type type, const uint8_t *object, size_t length, uint8_t message[TSW_SIGNATURE_MESSAGE_MAX]) {
    const char *tag = type_tag(type);
    size_t used = 0;
    memcpy(message, TSW_SIGNATURE_DOMAIN, sizeof TSW_SIGNATURE_DOMAIN);   /* with its NUL separator */
    used += sizeof TSW_SIGNATURE_DOMAIN;
    memcpy(message + used, tag, strlen(tag) + 1);
    used += strlen(tag) + 1;
    tsw_sha256_digest(object, length, message + used);
    return used + 32;
}

int tsw_signature_object_sign(tsw_signed_type type, const uint8_t *object, size_t length, const tsw_hybrid_secret *secret,
                              const uint8_t key_set_id[32], tsw_signature_object *signature) {
    uint8_t message[TSW_SIGNATURE_MESSAGE_MAX];
    size_t message_length = tsw_signature_message(type, object, length, message);
    memset(signature, 0, sizeof *signature);
    memcpy(signature->key_set_id, key_set_id, 32);
    signature->algorithms = TSW_ALGORITHMS_REQUIRED;
    return tsw_hybrid_sign(secret, message, message_length, &signature->signature);
}

void tsw_algorithm_list_write(tsw_bencode_writer *writer, unsigned mask) {
    tsw_bencode_begin_list(writer);
    for (size_t i = 0; i < KNOWN_ALGORITHM_COUNT; i++)
        if (mask & known_algorithms[i].bit) tsw_bencode_write_text(writer, known_algorithms[i].id);
    tsw_bencode_end(writer);
}

/* @return the index in known_algorithms of the id, or -1. */
static int algorithm_index(const uint8_t *text, size_t length) {
    for (size_t i = 0; i < KNOWN_ALGORITHM_COUNT; i++)
        if (strlen(known_algorithms[i].id) == length && memcmp(known_algorithms[i].id, text, length) == 0) return (int)i;
    return -1;
}

int tsw_algorithm_list_read(const tsw_bencode_document *document, long node, unsigned *mask) {
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_LIST) return -1;
    int previous = -1;
    *mask = 0;
    for (size_t i = 0; i < document->nodes[node].child_count; i++) {
        long item = tsw_bencode_child(document, (size_t)node, i);
        if (item < 0 || document->nodes[item].type != TSW_BENCODE_STRING) return -1;
        int index = algorithm_index(document->nodes[item].string, document->nodes[item].string_length);
        if (index <= previous) return -1;   /* unknown (-1), repeated or out of order */
        previous = index;
        *mask |= known_algorithms[index].bit;
    }
    return 0;
}

void tsw_signature_object_write(tsw_bencode_writer *writer, const tsw_signature_object *signature) {
    tsw_bencode_begin_dict(writer);
    tsw_bencode_write_key(writer, "alg");
    tsw_algorithm_list_write(writer, signature->algorithms);
    tsw_bencode_write_key(writer, "key");
    tsw_bencode_write_string(writer, signature->key_set_id, 32);
    tsw_bencode_write_key(writer, "sig");
    tsw_bencode_begin_dict(writer);
    if (signature->algorithms & TSW_ALGORITHM_ED25519) {
        tsw_bencode_write_key(writer, "ed25519");
        tsw_bencode_write_string(writer, signature->signature.ed25519, TSW_ED25519_SIGNATURE_SIZE);
    }
    if (signature->algorithms & TSW_ALGORITHM_MLDSA65) {
        tsw_bencode_write_key(writer, "ml-dsa-65");
        tsw_bencode_write_string(writer, signature->signature.mldsa65, TSW_MLDSA65_SIGNATURE_SIZE);
    }
    tsw_bencode_end(writer);
    tsw_bencode_write_key(writer, "v");
    tsw_bencode_write_integer(writer, 1);
    tsw_bencode_end(writer);
}

/* The "sig" dict: exactly one entry per listed algorithm, each of its exact size. */
static int read_signatures(const tsw_bencode_document *document, long node, tsw_signature_object *signature) {
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_DICT) return -1;
    size_t expected = 0;
    for (size_t i = 0; i < KNOWN_ALGORITHM_COUNT; i++)
        if (signature->algorithms & known_algorithms[i].bit) expected++;
    if (document->nodes[node].child_count != 2 * expected) return -1;
    long ed25519 = tsw_bencode_dict_find(document, (size_t)node, "ed25519");
    long mldsa65 = tsw_bencode_dict_find(document, (size_t)node, "ml-dsa-65");
    if ((ed25519 >= 0) != ((signature->algorithms & TSW_ALGORITHM_ED25519) != 0)) return -1;
    if ((mldsa65 >= 0) != ((signature->algorithms & TSW_ALGORITHM_MLDSA65) != 0)) return -1;
    if (ed25519 >= 0) {
        const tsw_bencode_node *value = &document->nodes[ed25519];
        if (value->type != TSW_BENCODE_STRING || value->string_length != TSW_ED25519_SIGNATURE_SIZE) return -1;
        memcpy(signature->signature.ed25519, value->string, TSW_ED25519_SIGNATURE_SIZE);
    }
    if (mldsa65 >= 0) {
        const tsw_bencode_node *value = &document->nodes[mldsa65];
        if (value->type != TSW_BENCODE_STRING || value->string_length != TSW_MLDSA65_SIGNATURE_SIZE) return -1;
        memcpy(signature->signature.mldsa65, value->string, TSW_MLDSA65_SIGNATURE_SIZE);
    }
    return 0;
}

int tsw_signature_object_read(const tsw_bencode_document *document, long node, tsw_signature_object *signature) {
    memset(signature, 0, sizeof *signature);
    if (node < 0 || document->nodes[node].type != TSW_BENCODE_DICT || document->nodes[node].child_count != 8) return -1;
    long version = tsw_bencode_dict_find(document, (size_t)node, "v");
    long key = tsw_bencode_dict_find(document, (size_t)node, "key");
    if (version < 0 || document->nodes[version].type != TSW_BENCODE_INTEGER || document->nodes[version].integer != 1) return -1;
    if (key < 0 || document->nodes[key].type != TSW_BENCODE_STRING || document->nodes[key].string_length != 32) return -1;
    memcpy(signature->key_set_id, document->nodes[key].string, 32);
    if (tsw_algorithm_list_read(document, tsw_bencode_dict_find(document, (size_t)node, "alg"), &signature->algorithms) != 0)
        return -1;
    return read_signatures(document, tsw_bencode_dict_find(document, (size_t)node, "sig"), signature);
}

int tsw_signature_object_parse(const uint8_t *bytes, size_t length, tsw_signature_object *signature) {
    tsw_bencode_node nodes[SIGNATURE_MAX_NODES];
    tsw_bencode_document document = { nodes, SIGNATURE_MAX_NODES, 0 };
    memset(signature, 0, sizeof *signature);
    if (length > TSW_SIGNATURE_OBJECT_MAX_SIZE || tsw_bencode_decode(bytes, length, &document) != 0) return -1;
    return tsw_signature_object_read(&document, 0, signature);
}

int tsw_signature_object_verify(const tsw_signature_object *signature, const tsw_key_set *key_set, tsw_signed_type type,
                                const uint8_t *object, size_t length) {
    if ((signature->algorithms & TSW_ALGORITHMS_REQUIRED) != TSW_ALGORITHMS_REQUIRED) return -1;
    if ((key_set->algorithms & signature->algorithms) != signature->algorithms) return -1;
    if (crypto_verify32(signature->key_set_id, key_set->id) != 0) return -1;
    uint8_t message[TSW_SIGNATURE_MESSAGE_MAX];
    size_t message_length = tsw_signature_message(type, object, length, message);
    int all_verify = 1;   /* every listed algorithm must verify */
    if (signature->algorithms & TSW_ALGORITHM_ED25519)
        all_verify &= tsw_ed25519_verify(key_set->keys.ed25519, signature->signature.ed25519, message, message_length) == 0;
    if (signature->algorithms & TSW_ALGORITHM_MLDSA65)
        all_verify &= tsw_mldsa65_verify(key_set->keys.mldsa65, signature->signature.mldsa65, message, message_length) == 0;
    return all_verify ? 0 : -1;
}
