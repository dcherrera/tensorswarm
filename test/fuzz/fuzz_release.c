/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_release.c
 * @brief Fuzz target: signed release records. Every parsed record is in range; any input other than the seed that
 *        verifies under the seed's key set is a forgery (abort). Full verification runs on one input in eight to
 *        keep the run short (ML-DSA under ASan).
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/publisher/tsw_key_set.h"
#include "../../src/publisher/tsw_release_record.h"
#include "fuzz_publisher_seed.h"

#include <stdlib.h>
#include <string.h>

const char *const tsw_fuzz_seeds[] = { (const char *)fuzz_seed_release };
const size_t tsw_fuzz_seed_lengths[] = { sizeof fuzz_seed_release };
const size_t tsw_fuzz_seed_count = 1;

static unsigned long inputs_seen;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_release release;
    tsw_signature_object signature;
    if (tsw_release_parse(data, size, &release, &signature) == 0) {
        if (!tsw_release_name_valid(release.name) || release.seq < 1 || release.manifest_size < 1 ||
            release.manifest_size > (1u << 20) || size > TSW_RELEASE_MAX_SIZE)
            abort();
    }
    if (inputs_seen++ % 8 != 0) return 0;
    tsw_key_set key_set;
    if (tsw_key_set_parse(fuzz_seed_key_set, sizeof fuzz_seed_key_set, &key_set) != 0) abort();
    int is_seed = size == sizeof fuzz_seed_release && memcmp(data, fuzz_seed_release, size) == 0;
    int verified = tsw_release_verify(data, size, &key_set, FUZZ_SEED_RELEASE_NAME, &release) == 0;
    if (verified != is_seed) abort();
    return 0;
}
