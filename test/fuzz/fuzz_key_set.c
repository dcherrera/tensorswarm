/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_key_set.c
 * @brief Fuzz target: publisher key sets. An accepted key set must re-encode to exactly its input and carry its
 *        sha256 as id.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/hash/tsw_sha256.h"
#include "../../src/publisher/tsw_key_set.h"
#include "../../src/publisher/tsw_signature_object.h"
#include "fuzz_publisher_seed.h"

#include <stdlib.h>
#include <string.h>

const char *const tsw_fuzz_seeds[] = { (const char *)fuzz_seed_key_set };
const size_t tsw_fuzz_seed_lengths[] = { sizeof fuzz_seed_key_set };
const size_t tsw_fuzz_seed_count = 1;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_key_set key_set;
    if (tsw_key_set_parse(data, size, &key_set) != 0) return 0;
    uint8_t id[32];
    tsw_sha256_digest(data, size, id);
    if (memcmp(id, key_set.id, 32) != 0 || key_set.algorithms != TSW_ALGORITHMS_REQUIRED) abort();
    tsw_byte_buffer again;
    tsw_byte_buffer_init(&again);
    if (tsw_key_set_encode(&key_set.keys, &again) != 0 || again.length != size || memcmp(again.bytes, data, size) != 0) abort();
    tsw_byte_buffer_free(&again);
    return 0;
}
