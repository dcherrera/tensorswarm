/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_release_record.h
 * @brief Signed release records (spec §4.5): a publisher's name → manifest binding. The signed body is canonical
 *        bencode `{"alg", "key" (key set id), "manifest" (id), "manifest size", "name", "seq",
 *        "tensorswarm-release": 1}`; the record on the wire is `{"release": <body bytes>, "sig": <signature object>}`
 *        (≤ 16 KiB). Holders announce K_pub = slot[0:20], slot = SHA-256("tensorswarm-publisher-v1" ‖ key set id ‖
 *        name), and serve the record under the slot id with `tsw_get`.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_RELEASE_RECORD_H
#define TSW_RELEASE_RECORD_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "tsw_key_set.h"
#include "tsw_signature_object.h"

#define TSW_RELEASE_MAX_SIZE        16384
#define TSW_RELEASE_NAME_MAX        128
#define TSW_RELEASE_SLOT_TAG        "tensorswarm-publisher-v1"

typedef struct {
    uint8_t  key_set_id[32];
    char     name[TSW_RELEASE_NAME_MAX + 1];
    int64_t  seq;                      /* ≥ 1; the highest verified seq wins */
    uint8_t  manifest_id[32];
    uint64_t manifest_size;            /* 1 .. 1 MiB */
    unsigned algorithms;               /* "alg" of the body; must equal the signature's */
} tsw_release;

/** Names: 1–128 bytes of [A-Za-z0-9._-], not "." or "..". @return 1 valid, 0 not. */
int  tsw_release_name_valid(const char *name);

/** slot = SHA-256(TSW_RELEASE_SLOT_TAG ‖ key set id ‖ name); its first 20 bytes are the DHT key K_pub. */
void tsw_release_slot(const uint8_t key_set_id[32], const char *name, uint8_t slot[32]);

/** Signs release (its key_set_id must be the secret's key set) into wire bytes. @return 0, or -1 (bad field, OOM). */
int  tsw_release_sign(const tsw_release *release, const tsw_hybrid_secret *secret, tsw_byte_buffer *out);

/** Parses wire bytes without checking the signature. @return 0, or -1 (malformed, non-canonical, out of range). */
int  tsw_release_parse(const uint8_t *bytes, size_t length, tsw_release *release, tsw_signature_object *signature);

/**
 * Full check: parses, then requires the record's key set id = key_set->id, its name = name, the signature's key and
 * algorithms = the body's, and the signature to pass tsw_signature_object_verify. @return 0 valid, -1 rejected.
 */
int  tsw_release_verify(const uint8_t *bytes, size_t length, const tsw_key_set *key_set, const char *name, tsw_release *release);

#endif
