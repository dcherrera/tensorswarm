/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_key_set.h
 * @brief Publisher key sets (spec §4.5): canonical bencode `{"alg": ["ed25519", "ml-dsa-65"], "ed25519": 32 B,
 *        "ml-dsa-65": 1,952 B, "tensorswarm-keyset": 1}`. Key set id = SHA-256 of those bytes; trust in an id comes
 *        from where the publisher posts it, never from the network.
 *
 * @status None
 * @issues None
 * @todo Optional SLH-DSA root key and its signature over the set.
 */

#ifndef TSW_KEY_SET_H
#define TSW_KEY_SET_H

#include <stddef.h>
#include <stdint.h>

#include "../buffer/tsw_byte_buffer.h"
#include "../crypto/tsw_hybrid_signature.h"

#define TSW_KEY_SET_MAX_SIZE 4096

struct tsw_key_set {
    uint8_t           id[32];
    unsigned          algorithms;   /* TSW_ALGORITHM_* bits */
    tsw_hybrid_public keys;
};
typedef struct tsw_key_set tsw_key_set;

/** Canonical key set bytes for the public keys. @return 0, or -1. */
int tsw_key_set_encode(const tsw_hybrid_public *keys, tsw_byte_buffer *out);

/** Parses key set bytes (canonical, ≤ TSW_KEY_SET_MAX_SIZE, both keys, nothing else) and sets id = SHA-256(bytes).
 *  @return 0, or -1. */
int tsw_key_set_parse(const uint8_t *bytes, size_t length, tsw_key_set *key_set);

#endif
