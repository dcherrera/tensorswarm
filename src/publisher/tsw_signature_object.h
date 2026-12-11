/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_signature_object.h
 * @brief Signature objects (spec §18.2): `{"alg": [...], "key": <key set id>, "sig": {"ed25519": 64 B,
 *        "ml-dsa-65": 3,309 B}, "v": 1}` over `"tensorswarm-sig-v1" 0x00 <type> 0x00 SHA-256(object bytes)`.
 *        Policy: only known algorithm ids, listed once in ascending order, each with exactly one signature; a
 *        signature is valid only when the required set {ed25519, ml-dsa-65} is listed and every listed algorithm
 *        verifies (no downgrade, no stripping).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_SIGNATURE_OBJECT_H
#define TSW_SIGNATURE_OBJECT_H

#include <stddef.h>
#include <stdint.h>

#include "../bencode/tsw_bencode.h"
#include "../crypto/tsw_hybrid_signature.h"

#define TSW_ALGORITHM_ED25519   0x1u
#define TSW_ALGORITHM_MLDSA65   0x2u
#define TSW_ALGORITHMS_REQUIRED (TSW_ALGORITHM_ED25519 | TSW_ALGORITHM_MLDSA65)

#define TSW_SIGNATURE_DOMAIN          "tensorswarm-sig-v1"
#define TSW_SIGNATURE_MESSAGE_MAX     64
#define TSW_SIGNATURE_OBJECT_MAX_SIZE 4096

typedef enum {
    TSW_SIGNED_MANIFEST,
    TSW_SIGNED_RELEASE,
    TSW_SIGNED_KEY_SET,
} tsw_signed_type;

typedef struct tsw_key_set tsw_key_set;

typedef struct {
    uint8_t              key_set_id[32];
    unsigned             algorithms;      /* TSW_ALGORITHM_* bits listed in "alg" (each has its signature) */
    tsw_hybrid_signature signature;
} tsw_signature_object;

/** The domain-separated message both algorithms sign. @return its length (≤ TSW_SIGNATURE_MESSAGE_MAX). */
size_t tsw_signature_message(tsw_signed_type type, const uint8_t *object, size_t length, uint8_t message[TSW_SIGNATURE_MESSAGE_MAX]);

/** Signs object bytes of type with both algorithms under key_set_id. @return 0, or -1. */
int tsw_signature_object_sign(tsw_signed_type type, const uint8_t *object, size_t length, const tsw_hybrid_secret *secret,
                              const uint8_t key_set_id[32], tsw_signature_object *signature);

/** Writes an algorithm list (ascending ids) for the bits of mask. */
void tsw_algorithm_list_write(tsw_bencode_writer *writer, unsigned mask);

/** Reads an algorithm list: strings, known ids only, strictly ascending. @return 0 with *mask set, or -1. */
int tsw_algorithm_list_read(const tsw_bencode_document *document, long node, unsigned *mask);

/** Writes the object as a bencode value (inside another value or on its own). */
void tsw_signature_object_write(tsw_bencode_writer *writer, const tsw_signature_object *signature);

/** Reads the object from the dict at node. @return 0, or -1 (any field missing, unknown, mis-sized or extra). */
int tsw_signature_object_read(const tsw_bencode_document *document, long node, tsw_signature_object *signature);

/** Parses a detached object (canonical bencode, ≤ TSW_SIGNATURE_OBJECT_MAX_SIZE). @return 0, or -1. */
int tsw_signature_object_parse(const uint8_t *bytes, size_t length, tsw_signature_object *signature);

/** Applies the policy and verifies over object bytes of type with key_set. @return 0 valid, -1 rejected. */
int tsw_signature_object_verify(const tsw_signature_object *signature, const tsw_key_set *key_set, tsw_signed_type type,
                                const uint8_t *object, size_t length);

#endif
