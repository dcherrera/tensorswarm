/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_signature.c
 * @brief Fuzz target: detached signature objects. An accepted object re-encodes to exactly its input; any input
 *        other than the seed that verifies under the seed's key set is a forgery (abort; verification on one input
 *        in eight).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/publisher/tsw_key_set.h"
#include "../../src/publisher/tsw_signature_object.h"
#include "fuzz_publisher_seed.h"

#include <stdlib.h>
#include <string.h>

const char *const tsw_fuzz_seeds[] = { (const char *)fuzz_seed_signature };
const size_t tsw_fuzz_seed_lengths[] = { sizeof fuzz_seed_signature };
const size_t tsw_fuzz_seed_count = 1;

static unsigned long inputs_seen;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_signature_object signature;
    int parsed = tsw_signature_object_parse(data, size, &signature) == 0;
    if (parsed) {
        tsw_byte_buffer again;
        tsw_byte_buffer_init(&again);
        tsw_bencode_writer writer;
        tsw_bencode_writer_init(&writer, &again);
        tsw_signature_object_write(&writer, &signature);
        if (again.length != size || memcmp(again.bytes, data, size) != 0) abort();
        tsw_byte_buffer_free(&again);
    }
    if (inputs_seen++ % 8 != 0 || !parsed) return 0;
    tsw_key_set key_set;
    if (tsw_key_set_parse(fuzz_seed_key_set, sizeof fuzz_seed_key_set, &key_set) != 0) abort();
    int is_seed = size == sizeof fuzz_seed_signature && memcmp(data, fuzz_seed_signature, size) == 0;
    int verified = tsw_signature_object_verify(&signature, &key_set, TSW_SIGNED_MANIFEST, (const uint8_t *)"manifest", 8) == 0;
    if (verified != is_seed) abort();
    return 0;
}
